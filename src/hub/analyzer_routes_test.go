package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNativeCatalogueChange(t *testing.T) {
	var updated atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			updated.Store(true)
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		name := "first_tool"
		if updated.Load() {
			name = "new_vendor_tool"
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"%s","inputSchema":{"type":"object","properties":{"native":{"type":"integer"}}}}]}}`, name)
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL + "/mcp")
	proxy := httptest.NewServer(newAnalyzerProxy(target))
	defer proxy.Close()
	check := func(method, want string) {
		t.Helper()
		req, err := http.NewRequest(method, proxy.URL+"/bsl/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list","id":1}`))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := proxy.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != 200 || !strings.Contains(string(body), want) {
			t.Fatalf("%d %s %v", resp.StatusCode, body, err)
		}
	}
	check(http.MethodPost, "first_tool")
	check(http.MethodGet, "notifications/tools/list_changed")
	check(http.MethodPost, `"name":"new_vendor_tool","inputSchema":{"type":"object","properties":{"native":{"type":"integer"}}}`)
}

func TestPinnedReadDuringIndexing(t *testing.T) {
	k := syncKey{"11111111-1111-4111-8111-111111111111", "demo"}
	store := openTestStore(t, t.TempDir(), t.TempDir())
	if _, _, err := store.create(k); err != nil {
		t.Fatal(err)
	}
	if err := store.workspaces.root.MkdirAll(path.Join(k.owner, k.project), 0750); err != nil {
		t.Fatal(err)
	}
	state, err := store.load(k)
	if err != nil {
		t.Fatal(err)
	}
	p := analyzerProfile{Owner: k.owner, Project: k.project, Version: state.version(k)}
	alt := p
	alt.ID, alt.Endpoint = "rust", "http://rust/mcp"
	config, err := json.Marshal([]analyzerProfile{alt})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BSL_ALTERNATIVES", string(config))
	t.Setenv("BSL_ENDPOINT_OWNER", k.owner)
	t.Setenv("JWKS", "http://issuer/keys")
	t.Setenv("USERINFO", "http://issuer/userinfo")
	api := &syncAPI{store: store}
	base, _ := url.Parse("https://test/bsl/mcp")
	if err := registerAnalyzerRoutes(t.Context(), http.NewServeMux(), base, "https://issuer", &guard{}, "http://java/mcp", nil, api); err != nil {
		t.Fatal(err)
	}
	checkListed := func(want bool) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/bsl/list_bsl_servers", nil)
		r = r.WithContext(context.WithValue(r.Context(), identityKey{}, identity{k.owner, "test"}))
		w := httptest.NewRecorder()
		api.discovery.ServeHTTP(w, r)
		var list struct{ Servers []analyzerLink }
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list.Servers) == 0 || !list.Servers[0].Default ||
			(len(list.Servers) == 2) != want || (want && list.Servers[1].ID != alt.ID) {
			t.Fatalf("discovery: %s", w.Body.String())
		}
	}
	stopIndex := store.lockView(k)
	defer stopIndex()
	read := p.readView(store)
	if read == nil {
		t.Fatal("pinned tree unavailable during indexing")
	}
	read()
	stopWrite := store.lockSource(k)
	if read = p.readView(store); read != nil {
		read()
		t.Error("read during publication")
	}
	stopWrite()
	state.Revision++
	state.Pending = []string{"next-plan"}
	if err := store.save(k, state); err != nil {
		t.Fatal(err)
	}
	checkListed(true)
	if read = p.readView(store); read == nil {
		t.Fatal("an accepted upload invalidated the published version")
	}
	read()
	state.WritingTree = true
	if err := store.save(k, state); err != nil {
		t.Fatal(err)
	}
	checkListed(false)
	state.WritingTree = false
	state.Pending = nil
	if err := store.save(k, state); err != nil {
		t.Fatal(err)
	}
	if read = p.readView(store); read != nil {
		read()
		t.Fatal("stale profile")
	}
	checkListed(false)
}

func TestProfileIsolationAndProxyTransport(t *testing.T) {
	const owner = "11111111-1111-4111-8111-111111111111"
	base, _ := url.Parse("https://example.org/bsl/mcp")
	profiles, err := analyzerProfiles("http://java/mcp", owner, `[{"id":"rust","owner":"11111111-1111-4111-8111-111111111111","endpoint":"http://rust/mcp"}]`)
	if err != nil || profileURL(base, profiles[1]).Path != "/bsl/profiles/rust/mcp" {
		t.Fatal(profiles, err)
	}
	for _, s := range []string{`[{"id":"rust","endpoint":"http://rust/mcp"}]`, `[{"id":"default","endpoint":"http://rust/mcp","owner":"` + owner + `"}]`} {
		if _, err := analyzerProfiles("http://java/mcp", owner, s); err == nil {
			t.Fatal("accepted invalid profile", s)
		}
	}
	const body = `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"next"}}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		if r.URL.RequestURI() != "/mcp" || string(data) != body || r.Header.Get("Mcp-Session-Id") != "abc" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("upstream received incorrect request")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: message\ndata: example\n\n")
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL + "/mcp")
	r := httptest.NewRequest("POST", "https://example.org/bsl/mcp", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer test")
	r.Header.Set("Cookie", "s=test")
	r.Header.Set("Mcp-Session-Id", "abc")
	w := httptest.NewRecorder()
	newAnalyzerProxy(u).ServeHTTP(w, r)
	if w.Body.String() != "event: message\ndata: example\n\n" || w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestAnalyzerRouteRejectsStandaloneSSE(t *testing.T) {
	const owner = "11111111-1111-4111-8111-111111111111"
	var upstreamSawGet atomic.Bool
	var upstreamDeleteSession string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			upstreamSawGet.Store(true)
			<-r.Context().Done()
			return
		}
		if r.Method == http.MethodDelete {
			upstreamDeleteSession = r.Header.Get("Mcp-Session-Id")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	target, _ := url.Parse(upstream.URL + "/mcp")
	routeURL, _ := url.Parse("https://example.org/bsl/mcp")
	control := &managedAnalyzer{token: "secret-token"}
	h := analyzerProfileHandler(
		analyzerProfile{ID: "default", Endpoint: target.String()},
		routeURL,
		true,
		control.proxy(target),
		nil,
		nil,
		control,
		nil,
	)

	req := httptest.NewRequest(http.MethodGet, "https://example.org/bsl/mcp", nil)
	req.Header.Set("Accept", "text/event-stream")
	req = req.WithContext(context.WithValue(req.Context(), identityKey{}, identity{subject: owner, bearer: "tok"}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /bsl/mcp status=%d, want 405", rec.Code)
	}
	if got := rec.Header().Get("Allow"); got != "POST, DELETE" {
		t.Fatalf("GET /bsl/mcp Allow=%q, want %q", got, "POST, DELETE")
	}
	if upstreamSawGet.Load() {
		t.Fatal("upstream unexpectedly received GET /mcp")
	}

	signed := control.signSession(managedMCPScope{owner: owner, route: routeURL.Path}, "srv-sess-1")
	delReq := httptest.NewRequest(http.MethodDelete, "https://example.org/bsl/mcp", nil)
	delReq.Header.Set("Mcp-Session-Id", signed)
	delReq = delReq.WithContext(context.WithValue(delReq.Context(), identityKey{}, identity{subject: owner, bearer: "tok"}))
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /bsl/mcp status=%d, want 200", delRec.Code)
	}
	if upstreamDeleteSession != "srv-sess-1" {
		t.Fatalf("DELETE /bsl/mcp upstream Mcp-Session-Id=%q, want %q", upstreamDeleteSession, "srv-sess-1")
	}
}
