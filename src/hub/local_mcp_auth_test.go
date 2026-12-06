package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestLocalMCPAllowsLoopbackWithoutControlToken(t *testing.T) {
	var upstreamToken, upstreamOwner string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamToken = r.Header.Get(localTokenHeader)
		upstreamOwner = r.Header.Get("X-BSL-Hub-Owner")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer upstream.Close()

	endpoint, err := url.Parse(upstream.URL + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	control := &managedAnalyzer{token: "secret-token"}
	h, err := openLocalHub(t.TempDir(), control)
	if err != nil {
		t.Fatalf("openLocalHub: %v", err)
	}
	defer h.data.Close()

	handler := h.handler(control.proxy(endpoint))

	// 1. /mcp without X-BSL-Hub-Token on loopback succeeds and injects token toward BSLLSmod.
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	req.Host = "127.0.0.1:39500"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /mcp without token: status=%d body=%q", rec.Code, rec.Body.String())
	}
	if upstreamToken != "secret-token" {
		t.Fatalf("upstream did not receive injected X-BSL-Hub-Token: got %q", upstreamToken)
	}
	if upstreamOwner != localOwner {
		t.Fatalf("upstream owner: got %q, want %q", upstreamOwner, localOwner)
	}

	// 2. Control endpoints still require X-BSL-Hub-Token.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/healthz"},
		{http.MethodGet, "/local/v1/projects/11111111-1111-4111-8111-111111111111"},
	} {
		ctrlReq := httptest.NewRequest(tc.method, tc.path, nil)
		ctrlReq.Host = "127.0.0.1:39500"
		ctrlRec := httptest.NewRecorder()
		handler.ServeHTTP(ctrlRec, ctrlReq)
		if ctrlRec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without token: status=%d, want 401", tc.method, tc.path, ctrlRec.Code)
		}
	}

	// 3. Non-loopback Host and Origin on /mcp are still rejected with 403.
	badHost := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	badHost.Host = "evil.example:39500"
	badHostRec := httptest.NewRecorder()
	handler.ServeHTTP(badHostRec, badHost)
	if badHostRec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback Host: status=%d, want 403", badHostRec.Code)
	}

	badOrigin := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	badOrigin.Host = "127.0.0.1:39500"
	badOrigin.Header.Set("Origin", "https://evil.example")
	badOriginRec := httptest.NewRecorder()
	handler.ServeHTTP(badOriginRec, badOrigin)
	if badOriginRec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback Origin: status=%d, want 403", badOriginRec.Code)
	}
}
