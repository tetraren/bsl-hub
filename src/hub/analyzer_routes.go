package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
)

type analyzerProfile struct {
	ID       string `json:"id"`
	Owner    string `json:"owner"`
	Endpoint string `json:"endpoint"`
	Project  string `json:"project,omitempty"`
	Version  string `json:"version,omitempty"`
}

type analyzerLink struct {
	ID      string `json:"id"`
	URL     string `json:"url"`
	Default bool   `json:"default"`
}

func analyzerProfiles(primary, owner, alternatives string) ([]analyzerProfile, error) {
	profiles := []analyzerProfile{{ID: "default", Owner: owner, Endpoint: primary}}
	if alternatives != "" {
		var extra []analyzerProfile
		decoder := json.NewDecoder(strings.NewReader(alternatives))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&extra) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
			return nil, errors.New("invalid BSL_ALTERNATIVES JSON")
		}
		profiles = append(profiles, extra...)
	}
	ids, targets := map[string]bool{}, map[string]bool{}
	for i, p := range profiles {
		u, err := url.Parse(p.Endpoint)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.Path == "" || u.RawPath != "" || path.Clean(u.Path) != u.Path {
			return nil, fmt.Errorf("invalid analyzer endpoint at index %d", i)
		}
		if !projectPattern.MatchString(p.ID) || ids[p.ID] || targets[p.Endpoint] {
			return nil, fmt.Errorf("invalid or duplicate analyzer profile at index %d", i)
		}
		if !(i == 0 && p.Owner == "") && !subjectPattern.MatchString(p.Owner) {
			return nil, fmt.Errorf("isolated analyzer owner required at index %d", i)
		}
		if (p.Project != "" || p.Version != "") && (!projectPattern.MatchString(p.Project) || !digestPattern.MatchString(p.Version)) {
			return nil, fmt.Errorf("invalid pinned project at index %d", i)
		}
		ids[p.ID], targets[p.Endpoint] = true, true
	}
	return profiles, nil
}

func profileURL(base *url.URL, p analyzerProfile) *url.URL {
	u := *base
	if p.ID != "default" {
		u.Path = path.Join(path.Dir(base.Path), "profiles", p.ID, "mcp")
	}
	return &u
}

func registerAnalyzerRoutes(ctx context.Context, mux *http.ServeMux, base *url.URL, issuer string, primary *guard, endpoint string, legacy http.Handler, syncAPI *syncAPI) error {
	profiles, err := analyzerProfiles(endpoint, os.Getenv("BSL_ENDPOINT_OWNER"), os.Getenv("BSL_ALTERNATIVES"))
	if err != nil {
		return err
	}
	var store *syncStore
	var control *managedAnalyzer
	if syncAPI != nil {
		store = syncAPI.store
		if syncAPI.index != nil && syncAPI.index.analyzer != nil {
			control = syncAPI.index.analyzer.managed
		}
	}
	list := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := currentIdentity(r.Context())
		links := []analyzerLink{}
		for _, p := range profiles {
			if (p.Owner == user.subject || (p.ID == "default" && p.Owner == "")) && p.current(store) {
				links = append(links, analyzerLink{p.ID, profileURL(base, p).String(), p.ID == "default"})
			}
		}
		writeSyncJSON(w, http.StatusOK, map[string]any{"servers": links})
	})
	mux.Handle("GET "+path.Join(path.Dir(base.Path), "list_bsl_servers"), primary.authorize(list))
	if syncAPI != nil {
		syncAPI.discovery = list
	}
	for _, p := range profiles {
		u := profileURL(base, p)
		g := primary
		if p.ID != "default" {
			g = newGuard(ctx, u.String(), issuer, u, organization, requiredScope)
			exposeMetadata(mux, u, issuer, requiredScope)
		}
		target, _ := url.Parse(p.Endpoint)
		managed := p.ID == "default" && control != nil
		backend := newAnalyzerProxy(target)
		if managed {
			backend = control.proxy(target)
		}
		h := analyzerProfileHandler(p, u, managed, backend, legacy, store, control, syncAPI)
		mux.Handle(u.Path, g.authorize(http.NewCrossOriginProtection().Handler(http.MaxBytesHandler(h, 1<<20))))
	}
	return nil
}

func analyzerProfileHandler(
	p analyzerProfile,
	u *url.URL,
	managed bool,
	backend http.Handler,
	legacy http.Handler,
	store *syncStore,
	control *managedAnalyzer,
	syncAPI *syncAPI,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, _ := currentIdentity(r.Context())
		if p.Owner == "" && p.ID == "default" && !managed {
			legacy.ServeHTTP(w, r)
			return
		}
		if p.Owner != "" && p.Owner != user.subject {
			http.Error(w, "analyzer unavailable for this identity", http.StatusForbidden)
			return
		}
		if !p.current(store) {
			http.Error(w, "project revision unavailable", http.StatusConflict)
			return
		}
		if r.Method == http.MethodGet {
			rejectStandaloneSSE(w)
			return
		}
		scope := managedMCPScope{owner: user.subject, route: u.Path}
		if managed {
			if signed := r.Header.Get("Mcp-Session-Id"); signed != "" {
				id, ok := control.openSession(scope, signed)
				if !ok {
					http.Error(w, "MCP session unavailable", http.StatusNotFound)
					return
				}
				scope.session = id
			}
		}
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
			if err != nil {
				http.Error(w, "invalid or oversized MCP request", http.StatusRequestEntityTooLarge)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			var envelope mcpEnvelope
			decodeErr := json.Unmarshal(body, &envelope)
			if decodeErr == nil {
				if envelope.Method == "tools/list" {
					scope.isToolsList = true
					if syncAPI != nil && syncAPI.data != nil {
						scope.injectDataTools = true
						scope.dataPrivacyMasked = syncAPI.data.hasMaskedSources(user.subject)
					}
				}
				if envelope.Method == "tools/call" {
					if syncAPI != nil && syncAPI.data != nil && syncAPI.data.handleMCPToolCall(w, r, user.subject, body) {
						return
					}
					scope.redactToolCall = shouldRedactMCPToolCall(envelope.Params.Name)
				}
			}
			if managed {
				if decodeErr != nil {
					http.Error(w, "invalid MCP request", http.StatusBadRequest)
					return
				}
				unlock, ok := syncAPI.managedRead(r.Context(), w, envelope, &scope)
				if !ok {
					return
				}
				defer unlock()
			} else if syncAPI != nil && (decodeErr != nil || (envelope.Method != "initialize" && envelope.Method != "tools/list" && !strings.HasPrefix(envelope.Method, "notifications/"))) {
				unlock := p.readView(syncAPI.store)
				if unlock == nil {
					http.Error(w, "project publication in progress", http.StatusServiceUnavailable)
					return
				}
				defer unlock()
				if p.ID == "default" && syncAPI.index != nil {
					if syncAPI.index.buildingFor(p.Owner) {
						http.Error(w, "project index is in progress", http.StatusServiceUnavailable)
						return
					}
					syncAPI.index.touchOwner(p.Owner)
				}
			}
		}
		if managed {
			r = withManagedScope(r, scope)
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		backend.ServeHTTP(w, r)
	}
}

func (p analyzerProfile) readView(store *syncStore) func() {
	if p.Project != "" {
		view, release := store.projectLocks(syncKey{p.Owner, p.Project})
		if !view.source.TryRLock() {
			release()
			return nil
		}
		unlock := func() { view.source.RUnlock(); release() }
		if !p.current(store) {
			unlock()
			return nil
		}
		return unlock
	}
	unlock := store.tryReadView(syncKey{owner: p.Owner})
	if unlock == nil {
		return nil
	}
	names, err := store.workspaces.projects(p.Owner)
	if err == nil {
		for _, name := range names {
			state, readErr := store.load(syncKey{p.Owner, name})
			if errors.Is(readErr, fs.ErrNotExist) {
				continue
			}
			if readErr != nil || state.Applying || state.Deleting || state.WritingTree {
				unlock()
				return nil
			}
		}
		return unlock
	}
	unlock()
	return nil
}

func (p analyzerProfile) current(store *syncStore) bool {
	if p.Project == "" {
		return true
	}
	if store == nil {
		return false
	}
	k := syncKey{p.Owner, p.Project}
	state, err := store.load(k)
	return err == nil && !state.Deleting && !state.Applying && !state.WritingTree &&
		state.versionAt(k, state.publishedRevision()) == p.Version && store.workspaces.hasProject(p.Owner, p.Project)
}

func newAnalyzerProxy(target *url.URL) *httputil.ReverseProxy {
	// Forward only MCP transport headers. OAuth and any caller-supplied proxy
	// credentials terminate here. The upstream session ID remains end-to-end.
	return &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host, p.Out.URL.Path = target.Scheme, target.Host, target.Path
			p.Out.URL.RawPath, p.Out.URL.RawQuery, p.Out.Host = "", "", target.Host
			p.Out.Header = make(http.Header)
			for _, key := range []string{"Accept", "Content-Type", "MCP-Protocol-Version", "Mcp-Session-Id", "Last-Event-ID", "Mcp-Method", "Mcp-Name"} {
				if values := p.In.Header.Values(key); len(values) > 0 {
					p.Out.Header[http.CanonicalHeaderKey(key)] = values
				}
			}
		},
		Transport:     &http.Transport{DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, ResponseHeaderTimeout: 15 * time.Minute, IdleConnTimeout: 60 * time.Second, MaxIdleConnsPerHost: 12},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "analyzer unavailable", http.StatusBadGateway)
		},
	}
}
