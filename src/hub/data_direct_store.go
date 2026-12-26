package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	errDirectDisabled    = errors.New("server-side direct data sources are disabled (BSL_DATA_KEY_FILE is not configured)")
	errDirectNotFound    = errors.New("data source not found")
	errDirectConflict    = errors.New("data source id already exists")
	errPasswordRequired  = errors.New("password_required")
	errInvalidSourceID   = errors.New("invalid data_source_id (use 1..63 chars: a-z, 0-9, -, _)")
	errSSRFBlocked       = errors.New("direct URL target is not a public HTTPS host")
	errRedirectsDisabled = errors.New("HTTP redirects are disabled for direct 1C connections")
)

var (
	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	prefixBench4     = netip.MustParsePrefix("198.18.0.0/15")
	prefixThisNet4   = netip.MustParsePrefix("0.0.0.0/8")
	prefixIETF4      = netip.MustParsePrefix("192.0.0.0/24")
	prefixDoc1       = netip.MustParsePrefix("192.0.2.0/24")
	prefixDoc2       = netip.MustParsePrefix("198.51.100.0/24")
	prefixDoc3       = netip.MustParsePrefix("203.0.113.0/24")
	prefixReserved4  = netip.MustParsePrefix("240.0.0.0/4")
	prefixDiscard6   = netip.MustParsePrefix("100::/64")
	prefixDoc6       = netip.MustParsePrefix("2001:db8::/32")
	prefixNAT64Local = netip.MustParsePrefix("64:ff9b::/96")
)

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}
	if addr.Is4() {
		if prefixCGNAT.Contains(addr) ||
			prefixBench4.Contains(addr) ||
			prefixThisNet4.Contains(addr) ||
			prefixIETF4.Contains(addr) ||
			prefixDoc1.Contains(addr) ||
			prefixDoc2.Contains(addr) ||
			prefixDoc3.Contains(addr) ||
			prefixReserved4.Contains(addr) {
			return false
		}
	} else {
		if prefixDiscard6.Contains(addr) ||
			prefixDoc6.Contains(addr) ||
			prefixNAT64Local.Contains(addr) {
			return false
		}
	}
	return true
}

func validDataSourceID(id string) bool {
	if len(id) == 0 || len(id) > 63 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLower && !isDigit {
			return false
		}
		if !isLower && !isDigit && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

type directOriginAllowlist struct {
	origins   map[string]bool // "http://10.5.1.74:18560"
	hostPorts map[string]bool // "10.5.1.74:18560"
}

func parseDirectOriginAllowlist(raw string) (*directOriginAllowlist, error) {
	al := &directOriginAllowlist{
		origins:   make(map[string]bool),
		hostPorts: make(map[string]bool),
	}
	for _, part := range strings.Split(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return nil, fmt.Errorf("invalid BSL_DATA_DIRECT_ALLOW_ORIGINS entry %q (expected scheme://host[:port])", s)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return nil, fmt.Errorf("invalid scheme in BSL_DATA_DIRECT_ALLOW_ORIGINS entry %q", s)
		}
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		port := u.Port()
		if port == "" {
			if scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		hp := net.JoinHostPort(host, port)
		al.origins[scheme+"://"+hp] = true
		al.hostPorts[hp] = true
	}
	return al, nil
}

func (a *directOriginAllowlist) allowsOrigin(u *url.URL) bool {
	if a == nil || len(a.origins) == 0 || u == nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return a.origins[scheme+"://"+net.JoinHostPort(host, port)]
}

func (a *directOriginAllowlist) allowsHostPort(host, port string) bool {
	if a == nil || len(a.hostPorts) == 0 {
		return false
	}
	return a.hostPorts[net.JoinHostPort(strings.ToLower(strings.TrimSpace(host)), port)]
}

// validateUserDirectURL enforces strict HTTPS public-host validation for user-supplied direct URLs.
// Returns (resolvedEndpointWithHS, cleanDisplayURL, err).
func validateUserDirectURL(raw string) (string, string, error) {
	return validateUserDirectURLWithAllowlist(raw, nil)
}

func validateUserDirectURLWithAllowlist(raw string, allow *directOriginAllowlist) (string, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("url is required")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", errors.New("invalid url format")
	}
	if u.User != nil {
		return "", "", errors.New("direct URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", "", errors.New("direct URL must not contain query or fragment")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", "", errors.New("direct URL host is required")
	}
	if p := u.Port(); p != "" {
		portNum, portErr := net.LookupPort("tcp", p)
		if portErr != nil || portNum <= 0 || portNum > 65535 {
			return "", "", errors.New("invalid port in direct URL")
		}
	}

	if !allow.allowsOrigin(u) {
		if !strings.EqualFold(u.Scheme, "https") {
			return "", "", errors.New("direct URL must use https://")
		}
		if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
			strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
			return "", "", errSSRFBlocked
		}
		if ip := net.ParseIP(host); ip != nil {
			if !isPublicIP(ip) {
				return "", "", errSSRFBlocked
			}
		} else if !strings.Contains(host, ".") {
			// Reject bare single-label hostnames (e.g. Docker internal services "casdoor", "bsl").
			return "", "", errSSRFBlocked
		}
	}

	display := strings.TrimRight(s, "/")
	endpoint := display
	lowerPath := strings.ToLower(strings.TrimRight(u.Path, "/"))
	if !strings.Contains(lowerPath, "/hs/") && !strings.HasSuffix(lowerPath, "/bsl-data") {
		endpoint = display + "/hs/bsl-data"
	}
	return endpoint, display, nil
}

// newSafeDirectHTTPClient creates an HTTP client that resolves DNS inside DialContext,
// blocks all non-public IP addresses, dials the verified IP directly (preserving TLS ServerName),
// ignores environment proxies, and rejects HTTP redirects.
func newSafeDirectHTTPClient() *http.Client {
	return newSafeDirectHTTPClientWithAllowlist(nil)
}

func newSafeDirectHTTPClientWithAllowlist(allow *directOriginAllowlist) *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		Proxy:               nil, // Ignore HTTP_PROXY / HTTPS_PROXY env vars
		MaxIdleConns:        16,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if allow.allowsHostPort(host, port) {
				return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
			}
			if ip := net.ParseIP(host); ip != nil {
				if !isPublicIP(ip) {
					return nil, errSSRFBlocked
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no DNS records for %s", host)
			}
			// Reject if ANY resolved address is non-public (prevents split-horizon/rebinding bypass).
			for _, ipAddr := range ips {
				if !isPublicIP(ipAddr.IP) {
					return nil, errSSRFBlocked
				}
			}
			var lastErr error
			for _, ipAddr := range ips {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errRedirectsDisabled
		},
	}
}

// --- AES-256-GCM credential encryption ---

type directSecretBox struct {
	aead cipher.AEAD
}

func loadDirectSecretBox(keyFile string) (*directSecretBox, error) {
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read BSL_DATA_KEY_FILE: %w", err)
	}
	var key []byte
	if len(raw) == 32 {
		key = raw
	} else {
		trimmed := strings.TrimSpace(string(raw))
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == 32 {
			key = decoded
		} else if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) == 32 {
			key = decoded
		}
	}
	if len(key) != 32 {
		return nil, errors.New("BSL_DATA_KEY_FILE must contain a 32-byte key (raw, 64-char hex, or base64)")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &directSecretBox{aead: aead}, nil
}

func (b *directSecretBox) encrypt(owner, id, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	aad := []byte(owner + "|" + id)
	sealed := b.aead.Seal(nonce, nonce, []byte(plaintext), aad)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func (b *directSecretBox) decrypt(owner, id, encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", errors.New("corrupted encrypted credential")
	}
	ns := b.aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("corrupted encrypted credential")
	}
	aad := []byte(owner + "|" + id)
	plain, err := b.aead.Open(nil, raw[:ns], raw[ns:], aad)
	if err != nil {
		return "", errors.New("failed to decrypt credential (wrong key or tampered record)")
	}
	return string(plain), nil
}

// --- Single-file atomic store (/sync-state/data-sources.json) ---

type storedDirectRecord struct {
	Owner          string   `json:"owner"`
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	URL            string   `json:"url"`
	EndpointURL    string   `json:"endpoint_url"`
	Username       string   `json:"username"`
	PasswordEnc    string   `json:"password_enc,omitempty"`
	HasPassword    bool     `json:"has_password"`
	Repositories   []string `json:"repositories,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	Paused         bool     `json:"paused,omitempty"`
	ExpectedIBID   string   `json:"expected_infobase_id,omitempty"`
	PrivacyMode    string   `json:"privacy_mode,omitempty"`
	MaskColumns    []string `json:"mask_columns,omitempty"`
}

type storedDirectFile struct {
	Version int                  `json:"version"`
	Sources []storedDirectRecord `json:"sources"`
}

type directFileStore struct {
	mu   sync.Mutex
	path string
	box  *directSecretBox
}

func newDirectFileStore(stateRoot, keyFile string) (*directFileStore, error) {
	keyFile = strings.TrimSpace(keyFile)
	if keyFile == "" || strings.TrimSpace(stateRoot) == "" {
		return nil, nil // disabled cleanly; existing file untouched
	}
	box, err := loadDirectSecretBox(keyFile)
	if err != nil {
		return nil, err
	}
	return &directFileStore{
		path: filepath.Join(stateRoot, "data-sources.json"),
		box:  box,
	}, nil
}

func (s *directFileStore) loadAll() ([]storedDirectRecord, map[string]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, map[string]string{}, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", s.path, err)
	}
	var doc storedDirectFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, fmt.Errorf("parse %s: %w", s.path, err)
	}
	passwords := make(map[string]string, len(doc.Sources))
	for _, rec := range doc.Sources {
		if rec.PasswordEnc != "" {
			plain, err := s.box.decrypt(rec.Owner, rec.ID, rec.PasswordEnc)
			if err != nil {
				return nil, nil, fmt.Errorf("decrypt %s/%s: %w", rec.Owner, rec.ID, err)
			}
			passwords[rec.Owner+"|"+rec.ID] = plain
		}
	}
	return doc.Sources, passwords, nil
}

func (s *directFileStore) saveAll(records []storedDirectRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	sorted := slices.Clone(records)
	slices.SortFunc(sorted, func(a, b storedDirectRecord) int {
		if c := strings.Compare(a.Owner, b.Owner); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	payload, err := json.MarshalIndent(storedDirectFile{
		Version: 1,
		Sources: sorted,
	}, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".data-sources-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
