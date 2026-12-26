package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type relayPending struct {
	ch       chan dataRelayFrame
	accepted bool
}

type relayClient struct {
	owner      string
	clientID   string
	generation int64
	conn       *wsConn

	mu      sync.Mutex
	sources map[string]dataSourceInfo
	pending map[string]*relayPending
}

type directSource struct {
	cfg        directDataSourceConfig
	displayURL string
	password   string
	hasPwd     bool
	readonly   bool
	client     *http.Client

	mu                 sync.Mutex
	paused             bool
	busy               bool
	quarantineUntil    time.Time
	trialPending       bool
	blocked            bool
	lastError          string
	infobaseID         string
	platformVersion    string
	configName         string
	configVersion      string
	extensionVersion   string
	protocolVersion    int
	t1Default          time.Duration
	t2Timeout          time.Duration
	quarantineDuration time.Duration
}

type dataHub struct {
	mu          sync.RWMutex
	direct      map[string]*directSource            // static admin direct sources (id -> source)
	userDirect  map[string]map[string]*directSource // owner -> id -> user-managed direct source
	relays      map[string][]*relayClient           // owner -> active relay clients
	genSeq      atomic.Int64
	httpCli     *http.Client // for static admin direct sources
	safeHTTPCli *http.Client // SSRF-safe client for user-managed direct sources
	validateURL func(string) (string, string, error)
	store       *directFileStore
	privacy     *dataPrivacyEngine
}

func newDataHub() *dataHub {
	return &dataHub{
		direct:     make(map[string]*directSource),
		userDirect: make(map[string]map[string]*directSource),
		relays:     make(map[string][]*relayClient),
		httpCli: &http.Client{
			Transport: &http.Transport{
				MaxIdleConns:        16,
				IdleConnTimeout:     60 * time.Second,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
		safeHTTPCli: newSafeDirectHTTPClient(),
		validateURL: validateUserDirectURL,
		privacy:     newDefaultDataPrivacyEngine(),
	}
}

func (d *dataHub) initPrivacyFromEnv(stateDir string) error {
	eng, err := loadDataPrivacyEngineFromEnv(stateDir)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.privacy = eng
	d.mu.Unlock()
	return nil
}

func (d *dataHub) privacyEngine() *dataPrivacyEngine {
	d.mu.RLock()
	eng := d.privacy
	d.mu.RUnlock()
	if eng == nil {
		return newDefaultDataPrivacyEngine()
	}
	return eng
}

func (d *dataHub) configureDirectAllowlist(rawOrigins string) error {
	al, err := parseDirectOriginAllowlist(rawOrigins)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.safeHTTPCli = newSafeDirectHTTPClientWithAllowlist(al)
	d.validateURL = func(raw string) (string, string, error) {
		return validateUserDirectURLWithAllowlist(raw, al)
	}
	for _, sources := range d.userDirect {
		for _, ds := range sources {
			ds.client = d.safeHTTPCli
		}
	}
	d.mu.Unlock()
	return nil
}

func (d *dataHub) initUserDirectStore(stateRoot, keyFile string) error {
	store, err := newDirectFileStore(stateRoot, keyFile)
	if err != nil {
		return err
	}
	if store == nil {
		return nil // disabled cleanly; existing file untouched
	}
	records, passwords, err := store.loadAll()
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.store = store
	for _, rec := range records {
		if rec.Owner == "" || rec.ID == "" {
			continue
		}
		pwd := passwords[rec.Owner+"|"+rec.ID]
		t1 := dataDefaultT1Seconds * time.Second
		if rec.TimeoutSeconds > 0 {
			t1 = time.Duration(rec.TimeoutSeconds) * time.Second
		}
		name := rec.Name
		if name == "" {
			name = rec.ID
		}
		endpoint := rec.EndpointURL
		if endpoint == "" {
			endpoint = rec.URL
		}
		ds := &directSource{
			cfg: directDataSourceConfig{
				ID:             rec.ID,
				Name:           name,
				URL:            endpoint,
				Username:       rec.Username,
				Repositories:   slices.Clone(rec.Repositories),
				TimeoutSeconds: rec.TimeoutSeconds,
				ExpectedIBID:   rec.ExpectedIBID,
				PrivacyMode:    rec.PrivacyMode,
				MaskColumns:    slices.Clone(rec.MaskColumns),
			},
			displayURL:         rec.URL,
			password:           pwd,
			hasPwd:             rec.HasPassword || pwd != "",
			readonly:           false,
			client:             d.safeHTTPCli,
			paused:             rec.Paused,
			t1Default:          t1,
			t2Timeout:          dataDefaultT2Seconds * time.Second,
			quarantineDuration: dataQuarantineSec * time.Second,
		}
		if d.userDirect[rec.Owner] == nil {
			d.userDirect[rec.Owner] = make(map[string]*directSource)
		}
		d.userDirect[rec.Owner][rec.ID] = ds
	}
	d.mu.Unlock()
	return nil
}

func (d *dataHub) loadDirectFromEnv() error {
	path := strings.TrimSpace(os.Getenv("BSL_DATA_SOURCES_FILE"))
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read BSL_DATA_SOURCES_FILE: %w", err)
	}
	var cfgs []directDataSourceConfig
	if err := json.Unmarshal(raw, &cfgs); err != nil {
		return fmt.Errorf("parse BSL_DATA_SOURCES_FILE: %w", err)
	}
	for _, cfg := range cfgs {
		if err := d.registerDirect(cfg); err != nil {
			return err
		}
	}
	return nil
}

func (d *dataHub) registerDirect(cfg directDataSourceConfig) error {
	cfg.ID = strings.TrimSpace(cfg.ID)
	cfg.URL = strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	if cfg.ID == "" || cfg.URL == "" {
		return errors.New("direct data source requires non-empty id and url")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid direct data source URL for %q", cfg.ID)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Host)) {
		return fmt.Errorf("direct data source %q must use https (or loopback http for local testing)", cfg.ID)
	}
	pwd := cfg.Password
	if cfg.PasswordFile != "" {
		raw, err := os.ReadFile(cfg.PasswordFile)
		if err != nil {
			return fmt.Errorf("read password_file for %q: %w", cfg.ID, err)
		}
		pwd = strings.TrimSpace(string(raw))
	}
	t1 := dataDefaultT1Seconds * time.Second
	if cfg.TimeoutSeconds > 0 {
		t1 = time.Duration(cfg.TimeoutSeconds) * time.Second
	}
	if cfg.Name == "" {
		cfg.Name = cfg.ID
	}
	normPrivacy, err := normalizePrivacyModeInput(cfg.PrivacyMode)
	if err != nil {
		return fmt.Errorf("direct data source %q: %w", cfg.ID, err)
	}
	cfg.PrivacyMode = normPrivacy
	ds := &directSource{
		cfg:                cfg,
		displayURL:         cfg.URL,
		password:           pwd,
		hasPwd:             pwd != "",
		readonly:           true,
		client:             d.httpCli,
		t1Default:          t1,
		t2Timeout:          dataDefaultT2Seconds * time.Second,
		quarantineDuration: dataQuarantineSec * time.Second,
	}
	d.mu.Lock()
	d.direct[cfg.ID] = ds
	d.mu.Unlock()
	return nil
}

func (d *dataHub) listSources(owner string) []dataSourceInfo {
	d.mu.RLock()
	defer d.mu.RUnlock()

	seen := make(map[string]dataSourceInfo)
	for _, ds := range d.direct {
		info := ds.snapshot()
		seen[info.ID] = info
	}
	for _, ds := range d.userDirect[owner] {
		info := ds.snapshot()
		seen[info.ID] = info
	}
	for _, rc := range d.relays[owner] {
		rc.mu.Lock()
		for _, info := range rc.sources {
			if _, conflict := seen[info.ID]; conflict {
				continue
			}
			info.Transport = "relay"
			seen[info.ID] = info
		}
		rc.mu.Unlock()
	}

	out := make([]dataSourceInfo, 0, len(seen))
	for _, info := range seen {
		out = append(out, info)
	}
	slices.SortFunc(out, func(a, b dataSourceInfo) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func (d *dataHub) listSourcesForMCP(owner string) []dataSourceInfo {
	eng := d.privacyEngine()
	raw := d.listSources(owner)
	d.mu.RLock()
	expected := make(map[string]string, len(raw))
	for _, s := range raw {
		if ds := d.userDirect[owner][s.ID]; ds != nil {
			expected[s.ID] = ds.cfg.ExpectedIBID
		} else if ds := d.direct[s.ID]; ds != nil {
			expected[s.ID] = ds.cfg.ExpectedIBID
		}
	}
	d.mu.RUnlock()
	for i := range raw {
		raw[i] = eng.sanitizeSourceInfo(raw[i], expected[raw[i].ID])
	}
	return raw
}

func (d *dataHub) hasMaskedSources(owner string) bool {
	eng := d.privacyEngine()
	if eng.enforced() {
		return true
	}
	sources := d.listSources(owner)
	if len(sources) == 0 {
		return eng.effectiveMode("") == dataPrivacyModeMasked
	}
	for _, s := range sources {
		if eng.effectiveMode(s.PrivacyMode) == dataPrivacyModeMasked {
			return true
		}
	}
	return false
}

func (d *dataHub) listManageSources(owner string) []dataSourceManageItem {
	eng := d.privacyEngine()
	d.mu.RLock()
	defer d.mu.RUnlock()

	seen := make(map[string]dataSourceManageItem)
	for _, ds := range d.direct {
		item := ds.manageSnapshot(false)
		item.PrivacyMode = eng.effectiveMode(item.PrivacyMode)
		item.PrivacyEnforced = eng.enforced()
		seen[item.ID] = item
	}
	for _, ds := range d.userDirect[owner] {
		item := ds.manageSnapshot(true)
		item.PrivacyMode = eng.effectiveMode(item.PrivacyMode)
		item.PrivacyEnforced = eng.enforced()
		seen[item.ID] = item
	}
	for _, rc := range d.relays[owner] {
		rc.mu.Lock()
		for _, info := range rc.sources {
			if _, conflict := seen[info.ID]; conflict {
				continue
			}
			seen[info.ID] = dataSourceManageItem{
				ID:                info.ID,
				Name:              info.Name,
				Kind:              info.Kind,
				Transport:         "relay",
				Repositories:      slices.Clone(info.Repositories),
				PrivacyMode:       eng.effectiveMode(info.PrivacyMode),
				PrivacyEnforced:   eng.enforced(),
				MaskColumns:       slices.Clone(info.MaskColumns),
				State:             info.State,
				InfobaseID:        info.InfobaseID,
				PlatformVersion:   info.PlatformVersion,
				ConfigName:        info.ConfigName,
				ConfigVersion:     info.ConfigVersion,
				ExtensionVersion:  info.ExtensionVersion,
				ProtocolVersion:   info.ProtocolVersion,
				RetryAfterSeconds: info.RetryAfterSeconds,
				LastError:         info.LastError,
			}
		}
		rc.mu.Unlock()
	}

	out := make([]dataSourceManageItem, 0, len(seen))
	for _, item := range seen {
		out = append(out, item)
	}
	slices.SortFunc(out, func(a, b dataSourceManageItem) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func (d *dataHub) hasActiveRelaySourceLocked(owner, sourceID string) bool {
	for _, rc := range d.relays[owner] {
		rc.mu.Lock()
		_, has := rc.sources[sourceID]
		rc.mu.Unlock()
		if has {
			return true
		}
	}
	return false
}

func (d *dataHub) buildStoredRecordsLocked() ([]storedDirectRecord, error) {
	if d.store == nil {
		return nil, errDirectDisabled
	}
	var out []storedDirectRecord
	for owner, sources := range d.userDirect {
		for id, ds := range sources {
			ds.mu.Lock()
			enc, err := d.store.box.encrypt(owner, id, ds.password)
			if err != nil {
				ds.mu.Unlock()
				return nil, err
			}
			out = append(out, storedDirectRecord{
				Owner:          owner,
				ID:             id,
				Name:           ds.cfg.Name,
				URL:            ds.displayURL,
				EndpointURL:    ds.cfg.URL,
				Username:       ds.cfg.Username,
				PasswordEnc:    enc,
				HasPassword:    ds.hasPwd,
				Repositories:   slices.Clone(ds.cfg.Repositories),
				TimeoutSeconds: ds.cfg.TimeoutSeconds,
				Paused:         ds.paused,
				ExpectedIBID:   ds.cfg.ExpectedIBID,
				PrivacyMode:    ds.cfg.PrivacyMode,
				MaskColumns:    slices.Clone(ds.cfg.MaskColumns),
			})
			ds.mu.Unlock()
		}
	}
	return out, nil
}

func (d *dataHub) upsertUserDirect(owner, id string, req directSourcePutRequest) (dataSourceManageItem, int, error) {
	id = strings.TrimSpace(id)
	if !validDataSourceID(id) {
		return dataSourceManageItem{}, http.StatusBadRequest, errInvalidSourceID
	}
	endpointURL, displayURL, err := d.validateURL(req.URL)
	if err != nil {
		return dataSourceManageItem{}, http.StatusBadRequest, err
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = id
	}
	username := strings.TrimSpace(req.Username)
	t1Sec := req.TimeoutSeconds
	if t1Sec <= 0 {
		t1Sec = dataDefaultT1Seconds
	} else if t1Sec > dataDefaultT2Seconds {
		t1Sec = dataDefaultT2Seconds
	}
	var repos []string
	for _, r := range req.Repositories {
		if s := strings.TrimSpace(r); s != "" {
			repos = append(repos, s)
		}
	}
	normPrivacy, err := normalizePrivacyModeInput(req.PrivacyMode)
	if err != nil {
		return dataSourceManageItem{}, http.StatusBadRequest, err
	}
	var maskCols []string
	for _, mc := range req.MaskColumns {
		if s := strings.TrimSpace(mc); s != "" {
			maskCols = append(maskCols, s)
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.store == nil {
		return dataSourceManageItem{}, http.StatusServiceUnavailable, errDirectDisabled
	}
	if _, isStatic := d.direct[id]; isStatic {
		return dataSourceManageItem{}, http.StatusConflict, errDirectConflict
	}
	if d.hasActiveRelaySourceLocked(owner, id) {
		return dataSourceManageItem{}, http.StatusConflict, errors.New("data source id is already used by an active relay source")
	}

	existing := d.userDirect[owner][id]
	if req.Create && existing != nil {
		return dataSourceManageItem{}, http.StatusConflict, errDirectConflict
	}
	if !req.Create && existing == nil {
		return dataSourceManageItem{}, http.StatusNotFound, errDirectNotFound
	}

	newPwd := req.Password
	hasPwd := newPwd != ""
	var prevIBID, prevPlatVer, prevCfgName, prevCfgVer string
	if existing != nil {
		existing.mu.Lock()
		sameTarget := existing.cfg.URL == endpointURL && existing.cfg.Username == username
		if newPwd == "" {
			if existing.hasPwd {
				if !sameTarget {
					existing.mu.Unlock()
					return dataSourceManageItem{}, http.StatusBadRequest, errPasswordRequired
				}
				newPwd = existing.password
				hasPwd = true
			}
		}
		if sameTarget {
			prevIBID = existing.infobaseID
			prevPlatVer = existing.platformVersion
			prevCfgName = existing.configName
			prevCfgVer = existing.configVersion
		}
		existing.mu.Unlock()
	}

	nextDS := &directSource{
		cfg: directDataSourceConfig{
			ID:             id,
			Name:           name,
			URL:            endpointURL,
			Username:       username,
			Repositories:   repos,
			TimeoutSeconds: t1Sec,
			PrivacyMode:    normPrivacy,
			MaskColumns:    maskCols,
		},
		displayURL:         displayURL,
		password:           newPwd,
		hasPwd:             hasPwd,
		readonly:           false,
		client:             d.safeHTTPCli,
		paused:             req.Paused,
		infobaseID:         prevIBID,
		platformVersion:    prevPlatVer,
		configName:         prevCfgName,
		configVersion:      prevCfgVer,
		t1Default:          time.Duration(t1Sec) * time.Second,
		t2Timeout:          dataDefaultT2Seconds * time.Second,
		quarantineDuration: dataQuarantineSec * time.Second,
	}
	if existing != nil && !req.Reset {
		existing.mu.Lock()
		nextDS.blocked = existing.blocked
		nextDS.trialPending = existing.trialPending
		nextDS.quarantineUntil = existing.quarantineUntil
		if existing.cfg.URL == endpointURL && existing.cfg.Username == username {
			nextDS.lastError = existing.lastError
		}
		existing.mu.Unlock()
	}

	if d.userDirect[owner] == nil {
		d.userDirect[owner] = make(map[string]*directSource)
	}
	d.userDirect[owner][id] = nextDS

	records, err := d.buildStoredRecordsLocked()
	if err == nil {
		err = d.store.saveAll(records)
	}
	if err != nil {
		// Roll back in-memory state if persistence failed.
		if existing != nil {
			d.userDirect[owner][id] = existing
		} else {
			delete(d.userDirect[owner], id)
		}
		return dataSourceManageItem{}, http.StatusInternalServerError, err
	}
	eng := d.privacy
	if eng == nil {
		eng = newDefaultDataPrivacyEngine()
	}
	item := nextDS.manageSnapshot(true)
	item.PrivacyMode = eng.effectiveMode(item.PrivacyMode)
	item.PrivacyEnforced = eng.enforced()
	return item, http.StatusOK, nil
}

func (d *dataHub) deleteUserDirect(owner, id string) (int, error) {
	id = strings.TrimSpace(id)
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.store == nil {
		return http.StatusServiceUnavailable, errDirectDisabled
	}
	existing := d.userDirect[owner][id]
	if existing == nil {
		return http.StatusNotFound, errDirectNotFound
	}
	delete(d.userDirect[owner], id)
	records, err := d.buildStoredRecordsLocked()
	if err == nil {
		err = d.store.saveAll(records)
	}
	if err != nil {
		d.userDirect[owner][id] = existing
		return http.StatusInternalServerError, err
	}
	return http.StatusNoContent, nil
}

func (d *dataHub) testUserDirect(ctx context.Context, owner string, req directSourceTestRequest) (dataCallResult, int) {
	endpointURL, _, err := d.validateURL(req.URL)
	if err != nil {
		return dataCallResult{OK: false, DataSourceID: req.ID, ErrorCode: "invalid_request", Error: err.Error()}, http.StatusBadRequest
	}
	username := strings.TrimSpace(req.Username)
	pwd := req.Password
	var matchedExisting *directSource

	if id := strings.TrimSpace(req.ID); id != "" {
		d.mu.RLock()
		existing := d.userDirect[owner][id]
		d.mu.RUnlock()
		if existing != nil {
			existing.mu.Lock()
			sameTarget := existing.cfg.URL == endpointURL && existing.cfg.Username == username
			if pwd == "" && existing.hasPwd {
				if !sameTarget {
					existing.mu.Unlock()
					return dataCallResult{OK: false, DataSourceID: id, ErrorCode: "password_required", Error: "URL или логин изменились — введите пароль заново"}, http.StatusBadRequest
				}
				pwd = existing.password
			}
			if sameTarget {
				matchedExisting = existing
			}
			existing.mu.Unlock()
		}
	}

	probe := &directSource{
		cfg: directDataSourceConfig{
			ID:       strings.TrimSpace(req.ID),
			URL:      endpointURL,
			Username: username,
		},
		password: pwd,
		client:   d.safeHTTPCli,
	}
	probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	res, _, _ := probe.doHTTP(probeCtx, "ping", nil)

	if matchedExisting != nil {
		matchedExisting.mu.Lock()
		if res.OK {
			matchedExisting.infobaseID = probe.infobaseID
			matchedExisting.platformVersion = probe.platformVersion
			matchedExisting.configName = probe.configName
			matchedExisting.configVersion = probe.configVersion
			matchedExisting.lastError = ""
		} else {
			matchedExisting.lastError = res.Error
		}
		matchedExisting.mu.Unlock()
	}
	return res, http.StatusOK
}

func (d *dataHub) handleListManageHTTP(owner string, w http.ResponseWriter, _ *http.Request) {
	eng := d.privacyEngine()
	d.mu.RLock()
	directEnabled := d.store != nil
	d.mu.RUnlock()
	writeSyncJSON(w, http.StatusOK, map[string]any{
		"direct_enabled":   directEnabled,
		"privacy_policy":   eng.policy,
		"privacy_enforced": eng.enforced(),
		"sources":          d.listManageSources(owner),
	})
}

func (d *dataHub) handlePutDirectHTTP(owner, id string, w http.ResponseWriter, r *http.Request) {
	var req directSourcePutRequest
	if !readSyncJSON(w, r, &req) {
		return
	}
	item, code, err := d.upsertUserDirect(owner, id, req)
	if err != nil {
		writeSyncJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeSyncJSON(w, code, map[string]any{"ok": true, "source": item})
}

func (d *dataHub) handleDeleteDirectHTTP(owner, id string, w http.ResponseWriter, _ *http.Request) {
	code, err := d.deleteUserDirect(owner, id)
	if err != nil {
		writeSyncJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	w.WriteHeader(code)
}

func (d *dataHub) handleTestDirectHTTP(owner string, w http.ResponseWriter, r *http.Request) {
	var req directSourceTestRequest
	if !readSyncJSON(w, r, &req) {
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	res, code := d.testUserDirect(r.Context(), owner, req)
	writeSyncJSON(w, code, res)
}

func (d *dataHub) handleDataSourcesHTTP(owner string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeLocalJSON(w, map[string]any{"sources": d.listSources(owner)})
	}
}

func (d *dataHub) handleRelayHTTP(owner string, w http.ResponseWriter, r *http.Request) {
	conn, err := wsAccept(w, r)
	if err != nil {
		return
	}
	gen := d.genSeq.Add(1)
	rc := &relayClient{
		owner:      owner,
		generation: gen,
		conn:       conn,
		sources:    make(map[string]dataSourceInfo),
		pending:    make(map[string]*relayPending),
	}

	d.mu.Lock()
	d.relays[owner] = append(d.relays[owner], rc)
	d.mu.Unlock()

	defer func() {
		_ = conn.Close()
		d.removeRelay(owner, rc)
		rc.failAllPending()
	}()

	// Periodic heartbeat pings from Hub to detect dead clients quickly.
	pingDone := make(chan struct{})
	go func() {
		defer close(pingDone)
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-conn.Done():
				return
			case <-ticker.C:
				if err := conn.WritePing([]byte("hb")); err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()
	defer func() { <-pingDone }()

	for {
		msg, err := conn.ReadMessage(90 * time.Second)
		if err != nil {
			if !errors.Is(err, errWSClosed) && !errors.Is(err, io.EOF) {
				log.Printf("data-relay read error (owner=%s gen=%d): %v", owner, gen, err)
			}
			return
		}
		var frame dataRelayFrame
		if err := json.Unmarshal(msg, &frame); err != nil {
			continue
		}
		switch frame.Type {
		case "register", "state":
			d.applyRelaySources(owner, rc, frame)
		case "heartbeat":
			_ = rc.send(dataRelayFrame{Type: "heartbeat", Generation: gen})
		case "accepted":
			rc.mu.Lock()
			if p, ok := rc.pending[frame.RequestID]; ok {
				p.accepted = true
			}
			rc.mu.Unlock()
		case "result":
			rc.mu.Lock()
			p, ok := rc.pending[frame.RequestID]
			if ok {
				delete(rc.pending, frame.RequestID)
			}
			rc.mu.Unlock()
			if ok {
				select {
				case p.ch <- frame:
				default:
				}
			}
		case "drain":
			return
		}
	}
}

func (d *dataHub) applyRelaySources(owner string, rc *relayClient, frame dataRelayFrame) {
	if frame.ClientID != "" {
		rc.mu.Lock()
		rc.clientID = frame.ClientID
		rc.mu.Unlock()
	}
	next := make(map[string]dataSourceInfo, len(frame.Sources))
	for _, s := range frame.Sources {
		if strings.TrimSpace(s.ID) == "" {
			continue
		}
		s.Transport = "relay"
		next[s.ID] = s
	}

	// Fencing & collision guard: reject relay IDs already claimed by static or owner direct sources,
	// and remove claimed source IDs from older relay connections of the same owner.
	d.mu.Lock()
	for id := range next {
		if _, isStatic := d.direct[id]; isStatic {
			delete(next, id)
			continue
		}
		if _, isUserDirect := d.userDirect[owner][id]; isUserDirect {
			delete(next, id)
		}
	}
	for _, other := range d.relays[owner] {
		if other == rc || other.generation > rc.generation {
			continue
		}
		other.mu.Lock()
		for id := range next {
			delete(other.sources, id)
		}
		other.mu.Unlock()
	}
	rc.mu.Lock()
	rc.sources = next
	rc.mu.Unlock()
	d.mu.Unlock()
}

func (d *dataHub) removeRelay(owner string, rc *relayClient) {
	d.mu.Lock()
	defer d.mu.Unlock()
	list := d.relays[owner]
	out := list[:0]
	for _, item := range list {
		if item != rc {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		delete(d.relays, owner)
	} else {
		d.relays[owner] = out
	}
}

func (rc *relayClient) send(frame dataRelayFrame) error {
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	return rc.conn.WriteText(raw)
}

func (rc *relayClient) failAllPending() {
	rc.mu.Lock()
	pending := rc.pending
	rc.pending = make(map[string]*relayPending)
	rc.mu.Unlock()
	for reqID, p := range pending {
		code := "execution_unknown"
		msg := "relay connection lost while executing request"
		if !p.accepted {
			code = "execution_unknown"
			msg = "relay connection lost after request dispatch"
		}
		select {
		case p.ch <- dataRelayFrame{
			Type:      "result",
			RequestID: reqID,
			OK:        false,
			ErrorCode: code,
			Error:     msg,
		}:
		default:
		}
	}
}

func (d *dataHub) findRelay(owner, sourceID string) (*relayClient, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var best *relayClient
	for _, rc := range d.relays[owner] {
		rc.mu.Lock()
		_, has := rc.sources[sourceID]
		rc.mu.Unlock()
		if has && (best == nil || rc.generation > best.generation) {
			best = rc
		}
	}
	return best, best != nil
}

func (d *dataHub) execute(ctx context.Context, owner, sourceID, operation string, q *dataQueryInput) dataCallResult {
	sourceID = strings.TrimSpace(sourceID)
	if sourceID == "" {
		return dataCallResult{OK: false, ErrorCode: "invalid_request", Error: "data_source_id is required"}
	}
	eng := d.privacyEngine()
	d.mu.RLock()
	userDS := d.userDirect[owner][sourceID]
	staticDS := d.direct[sourceID]
	d.mu.RUnlock()

	applyPrivacy := func(res dataCallResult, expectedIBID, cachedIBID, cachedExtVer, requestedMode string, maskCols []string) dataCallResult {
		switch operation {
		case "query":
			return eng.transformQueryResult(res, sourceID, expectedIBID, cachedIBID, cachedExtVer, requestedMode, maskCols)
		case "ping":
			return eng.transformPingResult(res, sourceID, expectedIBID, requestedMode)
		default:
			return res
		}
	}

	if userDS != nil {
		res := userDS.execute(ctx, operation, q)
		userDS.mu.Lock()
		expectedIBID, cachedIBID, cachedExtVer := userDS.cfg.ExpectedIBID, userDS.infobaseID, userDS.extensionVersion
		reqMode, maskCols := userDS.cfg.PrivacyMode, slices.Clone(userDS.cfg.MaskColumns)
		userDS.mu.Unlock()
		return applyPrivacy(res, expectedIBID, cachedIBID, cachedExtVer, reqMode, maskCols)
	}
	if rc, ok := d.findRelay(owner, sourceID); ok {
		rc.mu.Lock()
		srcInfo := rc.sources[sourceID]
		rc.mu.Unlock()
		res := d.executeRelay(ctx, rc, sourceID, operation, q)
		return applyPrivacy(res, "", srcInfo.InfobaseID, srcInfo.ExtensionVersion, srcInfo.PrivacyMode, srcInfo.MaskColumns)
	}
	if staticDS != nil {
		res := staticDS.execute(ctx, operation, q)
		staticDS.mu.Lock()
		expectedIBID, cachedIBID, cachedExtVer := staticDS.cfg.ExpectedIBID, staticDS.infobaseID, staticDS.extensionVersion
		reqMode, maskCols := staticDS.cfg.PrivacyMode, slices.Clone(staticDS.cfg.MaskColumns)
		staticDS.mu.Unlock()
		return applyPrivacy(res, expectedIBID, cachedIBID, cachedExtVer, reqMode, maskCols)
	}
	return dataCallResult{
		OK:           false,
		DataSourceID: sourceID,
		ErrorCode:    "not_found",
		Error:        fmt.Sprintf("data source %q is not registered or relay is offline", sourceID),
	}
}

func randomRequestID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "dq_" + hex.EncodeToString(b[:])
}

func (d *dataHub) executeRelay(ctx context.Context, rc *relayClient, sourceID, operation string, q *dataQueryInput) dataCallResult {
	t1 := dataDefaultT1Seconds * time.Second
	if q != nil && q.TimeoutSeconds > 0 {
		t1 = time.Duration(q.TimeoutSeconds) * time.Second
		if t1 > 10*time.Minute {
			t1 = 10 * time.Minute
		}
	}
	execCtx, cancel := context.WithTimeout(ctx, t1)
	defer cancel()
	deadline, _ := execCtx.Deadline()

	reqID := randomRequestID()
	p := &relayPending{ch: make(chan dataRelayFrame, 1)}
	rc.mu.Lock()
	rc.pending[reqID] = p
	rc.mu.Unlock()

	var relayQ *dataQueryInput
	if q != nil {
		qCopy := *q
		qCopy.ProtocolVersion = dataRequiredProtocolV2
		relayQ = &qCopy
	}
	frame := dataRelayFrame{
		Type:         "execute",
		RequestID:    reqID,
		DataSourceID: sourceID,
		Generation:   rc.generation,
		Operation:    operation,
		DeadlineMs:   deadline.UnixMilli(),
		Query:        relayQ,
	}
	if err := rc.send(frame); err != nil {
		rc.mu.Lock()
		delete(rc.pending, reqID)
		rc.mu.Unlock()
		return dataCallResult{
			OK:           false,
			DataSourceID: sourceID,
			ErrorCode:    "relay_offline",
			Error:        "failed to send request to relay client: " + err.Error(),
		}
	}

	select {
	case resp := <-p.ch:
		return dataCallResult{
			OK:                resp.OK,
			StatusCode:        resp.StatusCode,
			DataSourceID:      sourceID,
			Payload:           resp.Payload,
			ErrorCode:         resp.ErrorCode,
			Error:             resp.Error,
			RetryAfterSeconds: resp.RetryAfterSeconds,
			AutomaticRetry:    false,
		}
	case <-execCtx.Done():
		rc.mu.Lock()
		delete(rc.pending, reqID)
		rc.mu.Unlock()
		_ = rc.send(dataRelayFrame{Type: "cancel", RequestID: reqID, DataSourceID: sourceID})
		return dataCallResult{
			OK:             false,
			DataSourceID:   sourceID,
			ErrorCode:      "execution_unknown",
			Error:          "MCP timeout or cancellation reached; execution outcome on 1C server is unknown",
			AutomaticRetry: false,
		}
	}
}

// --- Direct HTTPS transport (external published 1C databases) ---

func (ds *directSource) snapshot() dataSourceInfo {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	state := "ready"
	retryAfter := 0
	now := time.Now()
	switch {
	case ds.paused:
		state = "maintenance"
	case ds.blocked:
		state = "blocked"
	case ds.busy:
		state = "busy"
	case now.Before(ds.quarantineUntil):
		state = "unavailable"
		retryAfter = int(time.Until(ds.quarantineUntil).Seconds()) + 1
	}
	return dataSourceInfo{
		ID:                ds.cfg.ID,
		Name:              ds.cfg.Name,
		Kind:              "external",
		Transport:         "direct",
		Repositories:      slices.Clone(ds.cfg.Repositories),
		State:             state,
		InfobaseID:        ds.infobaseID,
		PlatformVersion:   ds.platformVersion,
		ConfigName:        ds.configName,
		ConfigVersion:     ds.configVersion,
		ExtensionVersion:  ds.extensionVersion,
		ProtocolVersion:   ds.protocolVersion,
		PrivacyMode:       ds.cfg.PrivacyMode,
		MaskColumns:       slices.Clone(ds.cfg.MaskColumns),
		RetryAfterSeconds: retryAfter,
		LastError:         ds.lastError,
	}
}

func (ds *directSource) manageSnapshot(includeOwnerMeta bool) dataSourceManageItem {
	info := ds.snapshot()
	ds.mu.Lock()
	defer ds.mu.Unlock()
	item := dataSourceManageItem{
		ID:                info.ID,
		Name:              info.Name,
		Kind:              info.Kind,
		Transport:         "direct",
		ReadOnly:          ds.readonly,
		Paused:            ds.paused,
		Repositories:      info.Repositories,
		TimeoutSeconds:    ds.cfg.TimeoutSeconds,
		PrivacyMode:       ds.cfg.PrivacyMode,
		MaskColumns:       slices.Clone(ds.cfg.MaskColumns),
		State:             info.State,
		InfobaseID:        info.InfobaseID,
		PlatformVersion:   info.PlatformVersion,
		ConfigName:        info.ConfigName,
		ConfigVersion:     info.ConfigVersion,
		ExtensionVersion:  info.ExtensionVersion,
		ProtocolVersion:   info.ProtocolVersion,
		RetryAfterSeconds: info.RetryAfterSeconds,
		LastError:         info.LastError,
	}
	if includeOwnerMeta {
		item.URL = ds.displayURL
		item.Username = ds.cfg.Username
		item.HasPassword = ds.hasPwd
	}
	return item
}

func (ds *directSource) resetBlocked() {
	ds.mu.Lock()
	ds.blocked = false
	ds.trialPending = false
	ds.quarantineUntil = time.Time{}
	ds.lastError = ""
	ds.mu.Unlock()
}

func (ds *directSource) acquireSlot() (bool, dataCallResult) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	now := time.Now()
	if ds.paused {
		return false, dataCallResult{
			OK:           false,
			DataSourceID: ds.cfg.ID,
			ErrorCode:    "maintenance",
			Error:        "data source is paused (maintenance mode)",
		}
	}
	if ds.blocked {
		return false, dataCallResult{
			OK:           false,
			DataSourceID: ds.cfg.ID,
			ErrorCode:    "blocked",
			Error:        "data source is blocked after repeated execution_unknown; manual reset required",
		}
	}
	if ds.busy {
		return false, dataCallResult{
			OK:                false,
			DataSourceID:      ds.cfg.ID,
			ErrorCode:         "busy",
			Error:             "previous_query_running",
			RetryAfterSeconds: 5,
		}
	}
	if now.Before(ds.quarantineUntil) {
		return false, dataCallResult{
			OK:                false,
			DataSourceID:      ds.cfg.ID,
			ErrorCode:         "execution_unknown",
			Error:             "data source is in quarantine after previous execution_unknown",
			RetryAfterSeconds: int(time.Until(ds.quarantineUntil).Seconds()) + 1,
		}
	}
	ds.busy = true
	return true, dataCallResult{}
}

func (ds *directSource) finishSuccess() {
	ds.mu.Lock()
	ds.busy = false
	ds.trialPending = false
	ds.quarantineUntil = time.Time{}
	ds.lastError = ""
	ds.mu.Unlock()
}

func (ds *directSource) finishNormalError(errMsg string) {
	ds.mu.Lock()
	ds.busy = false
	ds.lastError = errMsg
	ds.mu.Unlock()
}

func (ds *directSource) finishExecutionUnknown(errMsg string) {
	ds.mu.Lock()
	ds.busy = false
	ds.lastError = errMsg
	if ds.trialPending {
		ds.blocked = true
		ds.trialPending = false
	} else {
		ds.trialPending = true
		ds.quarantineUntil = time.Now().Add(ds.quarantineDuration)
	}
	ds.mu.Unlock()
}

func (ds *directSource) execute(ctx context.Context, operation string, q *dataQueryInput) dataCallResult {
	ok, denied := ds.acquireSlot()
	if !ok {
		return denied
	}

	t1 := ds.t1Default
	if q != nil && q.TimeoutSeconds > 0 {
		t1 = time.Duration(q.TimeoutSeconds) * time.Second
		if t1 > ds.t2Timeout {
			t1 = ds.t2Timeout
		}
	}
	t1Ctx, cancelT1 := context.WithTimeout(ctx, t1)
	defer cancelT1()

	// Independent HTTP execution context up to T2 so MCP timeout T1 does NOT drop the HTTP connection.
	done := make(chan dataCallResult, 1)
	go func() {
		httpCtx, cancelT2 := context.WithTimeout(context.Background(), ds.t2Timeout)
		defer cancelT2()
		res, isUnknown, isHandlerReply := ds.doHTTP(httpCtx, operation, q)
		if isHandlerReply {
			if res.OK {
				ds.finishSuccess()
			} else {
				ds.finishNormalError(res.Error)
			}
		} else if isUnknown {
			ds.finishExecutionUnknown(res.Error)
		} else {
			ds.finishNormalError(res.Error)
		}
		done <- res
	}()

	select {
	case res := <-done:
		return res
	case <-t1Ctx.Done():
		// Slot remains busy until the background T2 goroutine receives a valid 1C handler reply or expires!
		return dataCallResult{
			OK:             false,
			DataSourceID:   ds.cfg.ID,
			ErrorCode:      "execution_unknown",
			Error:          "MCP deadline T1 reached; HTTP request kept open until T2 to track actual completion",
			AutomaticRetry: false,
		}
	}
}

func (ds *directSource) doHTTP(ctx context.Context, operation string, q *dataQueryInput) (res dataCallResult, isUnknown bool, isHandlerReply bool) {
	var endpoint, method string
	var bodyBytes []byte
	switch operation {
	case "ping":
		endpoint = ds.cfg.URL + "/ping"
		method = http.MethodGet
	case "query":
		if q == nil || strings.TrimSpace(q.Text) == "" {
			return dataCallResult{OK: false, DataSourceID: ds.cfg.ID, ErrorCode: "invalid_request", Error: "query text is required"}, false, false
		}
		maxRows := q.MaxRows
		if maxRows <= 0 {
			maxRows = dataDefaultMaxRows
		} else if maxRows > dataHardMaxRows {
			maxRows = dataHardMaxRows
		}
		maxBytes := q.MaxBytes
		if maxBytes <= 0 {
			maxBytes = dataDefaultMaxBytes
		} else if maxBytes > dataHardMaxBytes {
			maxBytes = dataHardMaxBytes
		}
		payload := map[string]any{
			"text":             q.Text,
			"max_rows":         maxRows,
			"max_bytes":        maxBytes,
			"protocol_version": dataRequiredProtocolV2,
		}
		if len(q.Params) > 0 {
			payload["params"] = q.Params
		}
		var err error
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return dataCallResult{OK: false, DataSourceID: ds.cfg.ID, ErrorCode: "invalid_request", Error: err.Error()}, false, false
		}
		endpoint = ds.cfg.URL + "/query"
		method = http.MethodPost
	default:
		return dataCallResult{OK: false, DataSourceID: ds.cfg.ID, ErrorCode: "invalid_request", Error: "unsupported operation"}, false, false
	}

	var bodyReader io.Reader
	if bodyBytes != nil {
		bodyReader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return dataCallResult{OK: false, DataSourceID: ds.cfg.ID, ErrorCode: "invalid_request", Error: err.Error()}, false, false
	}
	if ds.cfg.Username != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(ds.cfg.Username + ":" + ds.password))
		req.Header.Set("Authorization", "Basic "+cred)
	}
	if bodyBytes != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}

	resp, err := ds.client.Do(req)
	if err != nil {
		// Timeout or transport reset during execution -> execution_unknown.
		return dataCallResult{
			OK:           false,
			DataSourceID: ds.cfg.ID,
			ErrorCode:    "execution_unknown",
			Error:        err.Error(),
		}, true, false
	}
	defer resp.Body.Close()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, dataHardMaxBytes+64*1024))
	if readErr != nil {
		return dataCallResult{
			OK:           false,
			DataSourceID: ds.cfg.ID,
			ErrorCode:    "execution_unknown",
			Error:        readErr.Error(),
		}, true, false
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	isJSON := strings.Contains(ct, "application/json")
	if isJSON && json.Valid(raw) {
		var envelope struct {
			OK               *bool  `json:"ok"`
			Error            string `json:"error"`
			InfobaseID       string `json:"infobase_id"`
			PlatformVersion  string `json:"platform_version"`
			ConfigName       string `json:"config_name"`
			ConfigVersion    string `json:"config_version"`
			ExtensionVersion string `json:"extension_version"`
			ProtocolVersion  int    `json:"protocol_version"`
		}
		if json.Unmarshal(raw, &envelope) == nil && envelope.OK != nil {
			if operation == "ping" && *envelope.OK {
				if ds.cfg.ExpectedIBID != "" && envelope.InfobaseID != "" && ds.cfg.ExpectedIBID != envelope.InfobaseID {
					return dataCallResult{
						OK:           false,
						StatusCode:   http.StatusConflict,
						DataSourceID: ds.cfg.ID,
						ErrorCode:    "infobase_mismatch",
						Error:        fmt.Sprintf("infobase_id mismatch: expected %q, got %q", ds.cfg.ExpectedIBID, envelope.InfobaseID),
					}, false, true
				}
				ds.mu.Lock()
				ds.infobaseID = envelope.InfobaseID
				ds.platformVersion = envelope.PlatformVersion
				ds.configName = envelope.ConfigName
				ds.configVersion = envelope.ConfigVersion
				ds.extensionVersion = envelope.ExtensionVersion
				ds.protocolVersion = envelope.ProtocolVersion
				ds.mu.Unlock()
			} else if operation == "query" && *envelope.OK {
				ds.mu.Lock()
				if ds.infobaseID == "" && envelope.InfobaseID != "" {
					ds.infobaseID = envelope.InfobaseID
				}
				if envelope.ExtensionVersion != "" {
					ds.extensionVersion = envelope.ExtensionVersion
				}
				if envelope.ProtocolVersion > 0 {
					ds.protocolVersion = envelope.ProtocolVersion
				}
				ds.mu.Unlock()
			}
			return dataCallResult{
				OK:           *envelope.OK,
				StatusCode:   resp.StatusCode,
				DataSourceID: ds.cfg.ID,
				Payload:      json.RawMessage(raw),
				ErrorCode:    ternary(*envelope.OK, "", "query_error"),
				Error:        envelope.Error,
			}, false, true
		}
	}

	// Non-JSON response (1C platform HTML/text error or upstream proxy error).
	text := strings.TrimSpace(string(raw))
	code := classify1CPlatformError(resp.StatusCode, text)
	if len(text) > 512 {
		text = text[:512]
	}
	return dataCallResult{
		OK:           false,
		StatusCode:   resp.StatusCode,
		DataSourceID: ds.cfg.ID,
		ErrorCode:    code,
		Error:        text,
	}, code == "execution_unknown", false
}

func classify1CPlatformError(statusCode int, body string) string {
	lower := strings.ToLower(body)
	switch {
	case strings.Contains(lower, "сеанс работы завершен администратором") ||
		strings.Contains(lower, "session terminated by administrator"):
		return "session_terminated"
	case strings.Contains(lower, "начало сеансов запрещено") ||
		strings.Contains(lower, "блокировка начала сеансов") ||
		strings.Contains(lower, "infobase sessions are locked"):
		return "locked"
	case statusCode == http.StatusUnauthorized:
		return "unauthorized"
	case statusCode == http.StatusForbidden:
		return "forbidden"
	case statusCode == http.StatusNotFound:
		return "not_found"
	case statusCode == http.StatusBadGateway || statusCode == http.StatusGatewayTimeout || statusCode == http.StatusServiceUnavailable:
		return "execution_unknown"
	default:
		return "platform_error"
	}
}

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
