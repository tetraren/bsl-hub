package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebSocketRoundTripAndLargeMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := wsAccept(w, r)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			msg, err := c.ReadMessage(5 * time.Second)
			if err != nil {
				return
			}
			if err := c.WriteText(msg); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	c, err := wsDial(context.Background(), wsURL, nil, nil)
	if err != nil {
		t.Fatalf("wsDial: %v", err)
	}
	defer c.Close()

	// Small message
	if err := c.WriteText([]byte("hello-bsl-data")); err != nil {
		t.Fatalf("write small: %v", err)
	}
	got, err := c.ReadMessage(5 * time.Second)
	if err != nil || string(got) != "hello-bsl-data" {
		t.Fatalf("read small: got=%q err=%v", string(got), err)
	}

	// Large >64KiB message (uses 64-bit extended length)
	big := bytes.Repeat([]byte("A"), 90_000)
	if err := c.WriteText(big); err != nil {
		t.Fatalf("write big: %v", err)
	}
	gotBig, err := c.ReadMessage(5 * time.Second)
	if err != nil || !bytes.Equal(gotBig, big) {
		t.Fatalf("read big: len=%d err=%v", len(gotBig), err)
	}
}

func TestDataHubRelayFlowAndFencing(t *testing.T) {
	dh := newDataHub()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dh.handleRelayHTTP(localOwner, w, r)
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	// Connect client 1 and register source db1
	c1, err := wsDial(context.Background(), wsURL, nil, nil)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()

	reg1, _ := json.Marshal(dataRelayFrame{
		Type:     "register",
		ClientID: "client-1",
		Sources:  []dataSourceInfo{{ID: "db1", Name: "DB 1", Kind: "file", State: "ready"}},
	})
	if err := c1.WriteText(reg1); err != nil {
		t.Fatalf("register c1: %v", err)
	}

	// Wait until hub sees db1
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(dh.listSources(localOwner)) == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if got := dh.listSources(localOwner); len(got) != 1 || got[0].ID != "db1" {
		t.Fatalf("expected db1 registered, got %+v", got)
	}

	// Connect newer client 2 claiming db1 (fencing)
	c2, err := wsDial(context.Background(), wsURL, nil, nil)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()

	reg2, _ := json.Marshal(dataRelayFrame{
		Type:     "register",
		ClientID: "client-2",
		Sources:  []dataSourceInfo{{ID: "db1", Name: "DB 1 v2", Kind: "file", State: "ready"}},
	})
	if err := c2.WriteText(reg2); err != nil {
		t.Fatalf("register c2: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	// Responder on c2
	go func() {
		raw, err := c2.ReadMessage(5 * time.Second)
		if err != nil {
			return
		}
		var req dataRelayFrame
		_ = json.Unmarshal(raw, &req)
		acc, _ := json.Marshal(dataRelayFrame{Type: "accepted", RequestID: req.RequestID})
		_ = c2.WriteText(acc)
		res, _ := json.Marshal(dataRelayFrame{
			Type:       "result",
			RequestID:  req.RequestID,
			OK:         true,
			StatusCode: 200,
			Payload:    json.RawMessage(`{"ok":true,"protocol_version":2,"extension_version":"0.2.0","infobase_id":"Test|File=C:/db","columns":["X"],"column_meta":[{"safe_string":false}],"returned_rows":1,"rows":[[42]]}`),
		})
		_ = c2.WriteText(res)
	}()

	// Execute query -> must go to c2 (newer generation), not c1
	res := dh.execute(context.Background(), localOwner, "db1", "query", &dataQueryInput{
		DataSourceID: "db1",
		Text:         "ВЫБРАТЬ 42",
	})
	if !res.OK || !strings.Contains(string(res.Payload), "42") {
		t.Fatalf("unexpected relay result: %+v", res)
	}

	// Closing older c1 must NOT remove db1 owned by c2
	_ = c1.Close()
	time.Sleep(50 * time.Millisecond)
	if got := dh.listSources(localOwner); len(got) != 1 || got[0].Name != "DB 1 v2" {
		t.Fatalf("fencing broken after c1 close: %+v", got)
	}
}

func TestDirectSourceT1T2LateReplyAndQuarantine(t *testing.T) {
	var mode atomic.Int32 // 0=slow-ok, 1=session-terminated, 2=hang
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			time.Sleep(250 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"returned_rows":1,"rows":[[1]]}`))
		case 1:
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("Сеанс работы завершен администратором"))
		case 2:
			time.Sleep(2 * time.Second)
		}
	}))
	defer srv.Close()

	dh := newDataHub()
	if err := dh.registerDirect(directDataSourceConfig{
		ID:             "ext1",
		Name:           "Ext 1",
		URL:            srv.URL,
		TimeoutSeconds: 1,
	}); err != nil {
		t.Fatalf("registerDirect: %v", err)
	}
	ds := dh.direct["ext1"]
	ds.t1Default = 80 * time.Millisecond
	ds.t2Timeout = 500 * time.Millisecond
	ds.quarantineDuration = 120 * time.Millisecond

	// 1. T1 fires at 80ms, HTTP continues and completes cleanly at 250ms (< T2 500ms)
	res1 := ds.execute(context.Background(), "query", &dataQueryInput{DataSourceID: "ext1", Text: "ВЫБРАТЬ 1"})
	if res1.OK || res1.ErrorCode != "execution_unknown" {
		t.Fatalf("expected execution_unknown on T1, got %+v", res1)
	}
	// Immediately after T1, slot MUST still be busy!
	resBusy := ds.execute(context.Background(), "query", &dataQueryInput{DataSourceID: "ext1", Text: "ВЫБРАТЬ 1"})
	if resBusy.OK || resBusy.ErrorCode != "busy" {
		t.Fatalf("expected busy while T2 still running, got %+v", resBusy)
	}
	// Wait for late reply at 250ms -> slot must become ready (no quarantine!)
	time.Sleep(260 * time.Millisecond)
	if snap := ds.snapshot(); snap.State != "ready" {
		t.Fatalf("expected ready after late handler reply, got %+v", snap)
	}

	// 2. Session terminated by administrator -> session_terminated (not quarantine)
	mode.Store(1)
	resTerm := ds.execute(context.Background(), "query", &dataQueryInput{DataSourceID: "ext1", Text: "ВЫБРАТЬ 1"})
	if resTerm.OK || resTerm.ErrorCode != "session_terminated" {
		t.Fatalf("expected session_terminated, got %+v", resTerm)
	}

	// 3. Hang past T2 -> quarantine -> 1 trial -> second hang -> blocked!
	mode.Store(2)
	ds.quarantineDuration = 250 * time.Millisecond
	_ = ds.execute(context.Background(), "query", &dataQueryInput{DataSourceID: "ext1", Text: "ВЫБРАТЬ 1"})
	time.Sleep(480 * time.Millisecond) // T2 (~500ms from start, ~420ms after T1) expires -> enters 250ms quarantine
	resQ := ds.execute(context.Background(), "query", &dataQueryInput{DataSourceID: "ext1", Text: "ВЫБРАТЬ 1"})
	if resQ.OK || resQ.ErrorCode != "execution_unknown" || resQ.RetryAfterSeconds <= 0 {
		t.Fatalf("expected quarantine error, got %+v", resQ)
	}
	time.Sleep(280 * time.Millisecond) // quarantine ends -> 1 trial allowed
	_ = ds.execute(context.Background(), "query", &dataQueryInput{DataSourceID: "ext1", Text: "ВЫБРАТЬ 1"})
	time.Sleep(480 * time.Millisecond) // trial fails T2 -> blocked!
	resBlocked := ds.execute(context.Background(), "query", &dataQueryInput{DataSourceID: "ext1", Text: "ВЫБРАТЬ 1"})
	if resBlocked.OK || resBlocked.ErrorCode != "blocked" {
		t.Fatalf("expected blocked after failed trial, got %+v", resBlocked)
	}
}

func TestInjectDataToolsJSONAndSSE(t *testing.T) {
	origJSON := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"document_symbols"}]}}`
	patched := injectDataToolsJSON([]byte(origJSON), true)
	if !strings.Contains(string(patched), dataToolList) ||
		!strings.Contains(string(patched), dataToolInfo) ||
		!strings.Contains(string(patched), dataToolQuery) ||
		!strings.Contains(string(patched), "PRIVACY MODE ACTIVE") {
		t.Fatalf("missing injected data tools or privacy hint in JSON: %s", string(patched))
	}

	patchedOff := injectDataToolsJSON([]byte(origJSON), false)
	if strings.Contains(string(patchedOff), "PRIVACY MODE ACTIVE") {
		t.Fatalf("unexpected privacy hint when privacyMasked=false: %s", string(patchedOff))
	}

	origSSE := "event: message\ndata: " + origJSON + "\n\n"
	patchedSSE := injectDataToolsSSE([]byte(origSSE), true)
	if !strings.Contains(string(patchedSSE), dataToolQuery) {
		t.Fatalf("missing injected data tools in SSE: %s", string(patchedSSE))
	}
}

func TestMCPDataToolInterceptInLocalHub(t *testing.T) {
	dh := newDataHub()
	h := &localHub{
		projects: make(map[string]*localProject),
		control:  &managedAnalyzer{token: "secret-token"},
		dataHub:  dh,
	}
	upstreamCalled := false
	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.WriteHeader(http.StatusOK)
	})
	handler := h.handler(proxy)

	reqBody := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"bsl_data_list","arguments":{}}}`
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:39500/mcp", strings.NewReader(reqBody))
	req.Host = "127.0.0.1:39500"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if upstreamCalled {
		t.Fatalf("bsl_data_list should be handled in Hub without calling bslls-sqlite upstream")
	}
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `\"sources\"`) {
		t.Fatalf("unexpected MCP response: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestUserDirectSSRFAndURLValidation(t *testing.T) {
	badURLs := []string{
		"",
		"http://example.com/base1c",
		"http://127.0.0.1:8080/base1c",
		"https://127.0.0.1/base1c",
		"https://localhost/base1c",
		"https://casdoor:8000/base1c",
		"https://bsl/base1c",
		"https://10.0.0.5/base1c",
		"https://192.168.1.10/base1c",
		"https://172.16.0.2/base1c",
		"https://100.64.0.1/base1c",
		"https://169.254.169.254/latest",
		"https://[::1]/base1c",
		"https://user:pass@example.com/base1c",
		"https://example.com/base1c?x=1",
		"https://example.com/base1c#frag",
		"https://server.local/base1c",
		"https://svc.internal/base1c",
	}
	for _, raw := range badURLs {
		if ep, _, err := validateUserDirectURL(raw); err == nil {
			t.Fatalf("expected SSRF/validation error for %q, got endpoint %q", raw, ep)
		}
	}

	ep, disp, err := validateUserDirectURL("https://example.com:8443/base1c/")
	if err != nil {
		t.Fatalf("valid custom port https rejected: %v", err)
	}
	if ep != "https://example.com:8443/base1c/hs/bsl-data" || disp != "https://example.com:8443/base1c" {
		t.Fatalf("unexpected normalized URL: ep=%q disp=%q", ep, disp)
	}

	ep2, _, err := validateUserDirectURL("https://example.com/base1c/hs/bsl-data/")
	if err != nil || ep2 != "https://example.com/base1c/hs/bsl-data" {
		t.Fatalf("expected clean /hs/bsl-data, got ep=%q err=%v", ep2, err)
	}

	if isPublicIP(net.ParseIP("127.0.0.1")) || isPublicIP(net.ParseIP("10.1.2.3")) || isPublicIP(net.ParseIP("100.64.1.1")) || isPublicIP(net.ParseIP("::ffff:127.0.0.1")) {
		t.Fatal("non-public IP classified as public")
	}
	if !isPublicIP(net.ParseIP("93.184.216.34")) {
		t.Fatal("public IP rejected")
	}

	// Verify safe HTTP client blocks dialing loopback even if passed directly.
	cli := newSafeDirectHTTPClient()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if _, err := cli.Get(srv.URL); err == nil {
		t.Fatal("safe HTTP client must reject loopback dial")
	}

	// Verify explicit admin allowlist allows ONLY the exact configured origin/port and still blocks other internal ports.
	al, err := parseDirectOriginAllowlist("http://10.5.1.74:18560")
	if err != nil {
		t.Fatalf("parseDirectOriginAllowlist: %v", err)
	}
	epAllow, dispAllow, err := validateUserDirectURLWithAllowlist("http://10.5.1.74:18560/dbTestBSL-remote/", al)
	if err != nil || epAllow != "http://10.5.1.74:18560/dbTestBSL-remote/hs/bsl-data" || dispAllow != "http://10.5.1.74:18560/dbTestBSL-remote" {
		t.Fatalf("allowlisted origin rejected: ep=%q disp=%q err=%v", epAllow, dispAllow, err)
	}
	if _, _, err := validateUserDirectURLWithAllowlist("http://10.5.1.74:80/dbTestBSL-remote", al); err == nil {
		t.Fatal("non-allowlisted port on same private IP must still be rejected")
	}
	if _, _, err := validateUserDirectURLWithAllowlist("http://casdoor:8000/api", al); err == nil {
		t.Fatal("casdoor must still be rejected")
	}
}

func TestUserDirectStoreCRUDCryptoOwnerIsolationAndReload(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "data-key")
	var keyBytes [32]byte
	_, _ = rand.Read(keyBytes[:])
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(keyBytes[:])+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Mock 1C TLS server for live test/execute calls
	var lastAuth atomic.Value
	srv1C := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		lastAuth.Store(u + ":" + p)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"infobase_id":"Cfg|Direct","platform_version":"8.5.1.1343","config_name":"Cfg","safe_mode":true}`))
	}))
	defer srv1C.Close()

	makeHub := func(kf string) (*dataHub, error) {
		dh := newDataHub()
		dh.safeHTTPCli = srv1C.Client()
		dh.validateURL = func(raw string) (string, string, error) {
			s := strings.TrimRight(strings.TrimSpace(raw), "/")
			return s + "/hs/bsl-data", s, nil
		}
		if err := dh.initUserDirectStore(dir, kf); err != nil {
			return nil, err
		}
		return dh, nil
	}

	dh, err := makeHub(keyPath)
	if err != nil {
		t.Fatalf("initUserDirectStore: %v", err)
	}

	// 1. Create works; duplicate create -> 409; update missing -> 404
	item, code, err := dh.upsertUserDirect("owner-a", "prod-1c", directSourcePutRequest{
		Create:       true,
		Name:         "Prod 1C",
		URL:          srv1C.URL + "/pub",
		Username:     "ai_reader",
		Password:     "TopSecret#1",
		Repositories: []string{"erp"},
	})
	if err != nil || code != http.StatusOK || !item.HasPassword || item.URL != srv1C.URL+"/pub" {
		t.Fatalf("create failed: item=%+v code=%d err=%v", item, code, err)
	}
	if _, codeDup, errDup := dh.upsertUserDirect("owner-a", "prod-1c", directSourcePutRequest{Create: true, URL: srv1C.URL + "/pub"}); errDup == nil || codeDup != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate create, got code=%d err=%v", codeDup, errDup)
	}
	if _, codeMiss, errMiss := dh.upsertUserDirect("owner-a", "ghost", directSourcePutRequest{Create: false, URL: srv1C.URL + "/pub"}); errMiss == nil || codeMiss != http.StatusNotFound {
		t.Fatalf("expected 404 on update missing, got code=%d err=%v", codeMiss, errMiss)
	}

	// 2. Stored JSON on disk must NOT contain plaintext password
	rawDisk, err := os.ReadFile(filepath.Join(dir, "data-sources.json"))
	if err != nil || strings.Contains(string(rawDisk), "TopSecret#1") {
		t.Fatalf("password leaked on disk or unreadable: err=%v", err)
	}

	// 3. Owner isolation: owner-b cannot see or execute owner-a's direct DB
	if got := dh.listSources("owner-b"); len(got) != 0 {
		t.Fatalf("owner-b saw owner-a direct sources: %+v", got)
	}
	if res := dh.execute(context.Background(), "owner-b", "prod-1c", "ping", nil); res.OK || res.ErrorCode != "not_found" {
		t.Fatalf("owner-b executed owner-a direct source: %+v", res)
	}

	// 4. Metadata-only update without password keeps saved password; changing URL or username requires password!
	if _, codeUpd, errUpd := dh.upsertUserDirect("owner-a", "prod-1c", directSourcePutRequest{
		Create:   false,
		Name:     "Prod 1C Renamed",
		URL:      srv1C.URL + "/pub",
		Username: "ai_reader",
		Paused:   true,
	}); errUpd != nil || codeUpd != http.StatusOK {
		t.Fatalf("metadata update without password failed: code=%d err=%v", codeUpd, errUpd)
	}
	if _, codeChgURL, errChgURL := dh.upsertUserDirect("owner-a", "prod-1c", directSourcePutRequest{
		Create:   false,
		Name:     "Prod 1C",
		URL:      srv1C.URL + "/evil",
		Username: "ai_reader",
	}); errChgURL == nil || codeChgURL != http.StatusBadRequest {
		t.Fatalf("changing URL without password must fail 400, got code=%d err=%v", codeChgURL, errChgURL)
	}
	if resTest, codeTest := dh.testUserDirect(context.Background(), "owner-a", directSourceTestRequest{
		ID:       "prod-1c",
		URL:      srv1C.URL + "/evil",
		Username: "ai_reader",
	}); resTest.OK || codeTest != http.StatusBadRequest || resTest.ErrorCode != "password_required" {
		t.Fatalf("test with changed URL & empty password must fail password_required, got code=%d res=%+v", codeTest, resTest)
	}

	// 5. Paused state blocks execute & survives reload from disk with decrypted password!
	if res := dh.execute(context.Background(), "owner-a", "prod-1c", "ping", nil); res.OK || res.ErrorCode != "maintenance" {
		t.Fatalf("paused direct source must return maintenance, got %+v", res)
	}

	dhReload, err := makeHub(keyPath)
	if err != nil {
		t.Fatalf("reload with same key failed: %v", err)
	}
	// Unpause and execute -> must send decrypted password "TopSecret#1"
	if _, _, err := dhReload.upsertUserDirect("owner-a", "prod-1c", directSourcePutRequest{
		Create:   false,
		Name:     "Prod 1C Renamed",
		URL:      srv1C.URL + "/pub",
		Username: "ai_reader",
		Paused:   false,
	}); err != nil {
		t.Fatalf("unpause after reload: %v", err)
	}
	resPing := dhReload.execute(context.Background(), "owner-a", "prod-1c", "ping", nil)
	if !resPing.OK || lastAuth.Load() != "ai_reader:TopSecret#1" {
		t.Fatalf("ping after reload failed: res=%+v auth=%v", resPing, lastAuth.Load())
	}

	// 6. Wrong key fails load without overwriting file; missing key disables direct cleanly
	wrongKeyPath := filepath.Join(dir, "wrong-key")
	var wrongKey [32]byte
	_, _ = rand.Read(wrongKey[:])
	_ = os.WriteFile(wrongKeyPath, []byte(hex.EncodeToString(wrongKey[:])), 0600)
	if _, err := makeHub(wrongKeyPath); err == nil {
		t.Fatal("expected error loading store with wrong key")
	}
	dhDisabled, err := makeHub("")
	if err != nil {
		t.Fatalf("disabled mode without key must start cleanly: %v", err)
	}
	if _, codeDis, errDis := dhDisabled.upsertUserDirect("owner-a", "x", directSourcePutRequest{Create: true, URL: srv1C.URL + "/x"}); errDis == nil || codeDis != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when direct disabled, got code=%d err=%v", codeDis, errDis)
	}

	// 7. Delete removes record and subsequent update returns 404 (cannot resurrect)
	if codeDel, errDel := dhReload.deleteUserDirect("owner-a", "prod-1c"); errDel != nil || codeDel != http.StatusNoContent {
		t.Fatalf("delete failed: code=%d err=%v", codeDel, errDel)
	}
	if _, codeRes, errRes := dhReload.upsertUserDirect("owner-a", "prod-1c", directSourcePutRequest{Create: false, URL: srv1C.URL + "/pub"}); errRes == nil || codeRes != http.StatusNotFound {
		t.Fatalf("update after delete must fail 404, got code=%d err=%v", codeRes, errRes)
	}
}
