package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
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

func TestLocalMCPRejectsStandaloneSSEAndConnectsWithGoSDK(t *testing.T) {
	var upstreamSawGet atomic.Bool
	var deleteSession atomic.Value

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			// Simulate Spring WebMVC / Tomcat SSE handler that does not flush headers
			// until an event is emitted.
			upstreamSawGet.Store(true)
			<-r.Context().Done()
			return
		case http.MethodDelete:
			deleteSession.Store(r.Header.Get("Mcp-Session-Id"))
			w.WriteHeader(http.StatusOK)
			return
		case http.MethodPost:
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if err := json.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			switch req.Method {
			case "initialize":
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Mcp-Session-Id", "raw-session-1")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"bslls","version":"0.2.31"}}}`))
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
			case "tools/list":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"tools":[{"name":"list_workspace_folders","description":"List folders","inputSchema":{"type":"object"}}]}}`))
			default:
				http.Error(w, "unexpected method: "+req.Method, http.StatusBadRequest)
			}
		}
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

	hubServer := httptest.NewServer(h.handler(control.proxy(endpoint)))
	defer hubServer.Close()

	// 1. Direct GET /mcp returns 405 Method Not Allowed with Allow: POST, DELETE without hitting upstream.
	for _, sessionHeader := range []string{"", control.signSession(managedMCPScope{owner: localOwner, route: localMCPRoute}, "raw-session-1")} {
		req, err := http.NewRequest(http.MethodGet, hubServer.URL+"/mcp", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "text/event-stream")
		if sessionHeader != "" {
			req.Header.Set("Mcp-Session-Id", sessionHeader)
		}
		resp, err := hubServer.Client().Do(req)
		if err != nil {
			t.Fatalf("GET /mcp failed: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("GET /mcp status=%d, want 405", resp.StatusCode)
		}
		if got := resp.Header.Get("Allow"); got != "POST, DELETE" {
			t.Fatalf("GET /mcp Allow=%q, want %q", got, "POST, DELETE")
		}
	}

	// 2. Real Go MCP SDK client with default DisableStandaloneSSE=false connects without hanging.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "antigravity-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   hubServer.URL + "/mcp",
		HTTPClient: hubServer.Client(),
	}, nil)
	if err != nil {
		t.Fatalf("go-sdk Connect hung or failed: %v", err)
	}
	tools, err := session.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	foundWorkspaceTool := false
	for _, tool := range tools.Tools {
		if tool.Name == "list_workspace_folders" {
			foundWorkspaceTool = true
			break
		}
	}
	if !foundWorkspaceTool {
		t.Fatalf("list_workspace_folders missing in tools/list result (%d tools)", len(tools.Tools))
	}
	if err := session.Close(); err != nil {
		t.Fatalf("session.Close: %v", err)
	}
	if got, _ := deleteSession.Load().(string); got != "raw-session-1" {
		t.Fatalf("DELETE /mcp upstream Mcp-Session-Id=%q, want %q", got, "raw-session-1")
	}
	if upstreamSawGet.Load() {
		t.Fatal("upstream unexpectedly received GET /mcp")
	}
}
