package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const requiredScope = "bsl:read"
const organization = "bsl"

var errAccessDenied = errors.New("access to BSL Sync Hub is no longer available")

type identity struct {
	subject string
	bearer  string
}

type identityKey struct{}

type guard struct {
	verifier       *oidc.IDTokenVerifier
	userinfo       string
	metadata       string
	client         *http.Client
	org            string
	scope          string
	strictAudience string
}

func newGuard(ctx context.Context, audience, issuer string, base *url.URL, org, scope string) *guard {
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(ctx, client), env("JWKS"))
	return &guard{
		verifier: oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: audience, SupportedSigningAlgs: []string{"RS256"}}),
		userinfo: env("USERINFO"), metadata: base.Scheme + "://" + base.Host + metadataPath(base),
		client: client, org: org, scope: scope,
	}
}

func metadataPath(resource *url.URL) string {
	return "/.well-known/oauth-protected-resource" + resource.Path
}

func exposeMetadata(mux *http.ServeMux, resource *url.URL, issuer, scope string) {
	mux.HandleFunc("GET "+metadataPath(resource), protectedResourceMetadata(resource, issuer, scope, ""))
}

func protectedResourceMetadata(resource *url.URL, issuer, scope, clientID string) http.HandlerFunc {
	metadata := map[string]any{
		"resource": resource.String(), "authorization_servers": []string{issuer},
		"scopes_supported": []string{scope}, "bearer_methods_supported": []string{"header"},
	}
	if clientID != "" {
		metadata["client_id"] = clientID
		metadata["hub_version"] = hubVersion
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(metadata)
	}
}

func currentIdentity(ctx context.Context) (identity, bool) {
	user, ok := ctx.Value(identityKey{}).(identity)
	return user, ok
}

// Casdoor checks both the token record and the account's current status.
// The subject check also covers deletion and re-creation under the same login.
func (g *guard) check(ctx context.Context, user identity) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.userinfo, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+user.bearer)
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return errors.New("Casdoor unavailable")
	}
	var info struct {
		Sub string `json:"sub"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&info) != nil || info.Sub != user.subject {
		return errAccessDenied
	}
	return nil
}

func (g *guard) authorize(next http.Handler) http.Handler {
	requests := make(chan struct{}, 32)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		reject := func(code int) {
			if code == 401 || code == 403 {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer resource_metadata=%q, scope=%q", g.metadata, g.scope))
			}
			http.Error(w, http.StatusText(code), code)
		}
		select {
		case requests <- struct{}{}:
			defer func() { <-requests }()
		default:
			reject(503)
			return
		}
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			reject(401)
			return
		}
		token, err := g.verifier.Verify(r.Context(), parts[1])
		if err != nil {
			reject(401)
			return
		}
		if g.strictAudience != "" && (len(token.Audience) != 1 || token.Audience[0] != g.strictAudience) {
			reject(401)
			return
		}
		var claims struct {
			Scope     string
			TokenType string
			Owner     string
		}
		if err := token.Claims(&claims); err != nil || claims.TokenType != "access-token" {
			reject(401)
			return
		}
		if claims.Owner != g.org || !subjectPattern.MatchString(token.Subject) || !slices.Contains(strings.Fields(claims.Scope), g.scope) {
			reject(403)
			return
		}
		user := identity{token.Subject, parts[1]}
		if err := g.check(r.Context(), user); err != nil {
			if errors.Is(err, errAccessDenied) {
				reject(401)
			} else {
				reject(503)
			}
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, user)))
	})
}
