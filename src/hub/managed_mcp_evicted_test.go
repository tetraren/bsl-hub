package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInjectEvictedFoldersJSONAndSSE(t *testing.T) {
	extra := []evictedWorkspaceFolder{
		{URI: "file:///workspaces/owner1/pik-bit-stroitelstvo-new/", Name: "pik-bit-stroitelstvo-new"},
		{URI: "file:///workspaces/owner1/new-ext-epl/", Name: "new-ext-epl"},
	}

	// 1. JSON response with one ready folder: appends evicted, deduplicates existing, sorts by URI.
	jsonBody := `{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{\"workspaceFolders\":[{\"uri\":\"file:///workspaces/owner1/new-ext-epl/\",\"name\":\"new-ext-epl\"}],\"hint\":\"Use the URI of a synchronized workspace.\"}"}],"isError":false}}`
	patchedJSON := injectEvictedFoldersJSON([]byte(jsonBody), extra)
	var doc map[string]any
	if err := json.Unmarshal(patchedJSON, &doc); err != nil {
		t.Fatalf("unmarshal patched JSON: %v", err)
	}
	res := doc["result"].(map[string]any)
	content := res["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	var list struct {
		WorkspaceFolders []evictedWorkspaceFolder `json:"workspaceFolders"`
		Hint             string                   `json:"hint"`
	}
	if err := json.Unmarshal([]byte(text), &list); err != nil {
		t.Fatalf("unmarshal inner payload: %v", err)
	}
	if len(list.WorkspaceFolders) != 2 {
		t.Fatalf("expected 2 folders, got %+v", list.WorkspaceFolders)
	}
	if list.WorkspaceFolders[0].Name != "new-ext-epl" || list.WorkspaceFolders[1].Name != "pik-bit-stroitelstvo-new" {
		t.Fatalf("unexpected order/content: %+v", list.WorkspaceFolders)
	}

	// 2. SSE response when upstream returns an empty list (all projects dormant):
	// appends evicted folders and upgrades the empty hint.
	sseBody := "id:evt-1\nevent:message\ndata:{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"{\\\"workspaceFolders\\\":[],\\\"hint\\\":\\\"No synchronized workspace is ready.\\\"}\"}],\"isError\":false}}\n\n"
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(sseBody)),
	}
	if err := injectEvictedFoldersResponse(resp, []evictedWorkspaceFolder{extra[0]}); err != nil {
		t.Fatalf("injectEvictedFoldersResponse: %v", err)
	}
	rawOut, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read patched SSE: %v", err)
	}
	var dataLine string
	for _, line := range strings.Split(string(rawOut), "\n") {
		if strings.HasPrefix(line, "data:") {
			dataLine = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			break
		}
	}
	if dataLine == "" {
		t.Fatalf("missing data line in SSE output: %q", string(rawOut))
	}
	var sseDoc map[string]any
	if err := json.Unmarshal([]byte(dataLine), &sseDoc); err != nil {
		t.Fatalf("unmarshal SSE data JSON: %v", err)
	}
	sseText := sseDoc["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var sseList struct {
		WorkspaceFolders []evictedWorkspaceFolder `json:"workspaceFolders"`
		Hint             string                   `json:"hint"`
	}
	if err := json.Unmarshal([]byte(sseText), &sseList); err != nil {
		t.Fatalf("unmarshal SSE inner payload: %v", err)
	}
	if len(sseList.WorkspaceFolders) != 1 || sseList.WorkspaceFolders[0].Name != "pik-bit-stroitelstvo-new" {
		t.Fatalf("unexpected SSE folders: %+v", sseList.WorkspaceFolders)
	}
	if sseList.Hint != "Use the URI of a synchronized workspace." {
		t.Fatalf("expected updated hint, got %q", sseList.Hint)
	}
}

func TestManagedReadListWorkspaceFoldersIncludesEvictedWithoutWaking(t *testing.T) {
	workspacesRoot := t.TempDir()
	store := openTestStore(t, workspacesRoot, t.TempDir())
	owner := "4eea0e98-3532-4d5a-952f-4ac71b16ca02"

	makeProject := func(name string, configure func(syncKey, *syncState)) syncKey {
		k := syncKey{owner, name}
		st, _, err := store.create(k)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(workspacesRoot, k.owner, k.project), 0o700); err != nil {
			t.Fatal(err)
		}
		configure(k, &st)
		if err := store.save(k, st); err != nil {
			t.Fatal(err)
		}
		return k
	}

	readyKey := makeProject("active-proj", func(k syncKey, st *syncState) {
		st.Revision = 3
		st.IndexedRevision = 3
		st.IndexVersion = st.version(k)
		st.IndexMode = "full"
	})
	dormantKey := makeProject("pik-bit-stroitelstvo-new", func(k syncKey, st *syncState) {
		st.Revision = 866
		st.IndexedRevision = 866
		st.IndexVersion = st.version(k)
		st.Evicted = 866
		st.IndexMode = "full"
	})
	_ = makeProject("platform-help", func(k syncKey, st *syncState) {
		st.Revision = 1
		st.IndexedRevision = 1
		st.IndexVersion = st.version(k)
		st.Evicted = 1
		st.IndexMode = platformHelpMode
	})
	_ = makeProject("deleting-proj", func(k syncKey, st *syncState) {
		st.Revision = 2
		st.IndexedRevision = 2
		st.IndexVersion = st.version(k)
		st.Evicted = 2
		st.Deleting = true
		st.IndexMode = "full"
	})

	idx := newSyncIndexer(store, nil, &runningJobs{})
	idx.setActive(map[string]bool{owner: true})
	idx.setReady(readyKey, 3)

	api := &syncAPI{store: store, index: idx}
	var env mcpEnvelope
	env.Method = "tools/call"
	env.Params.Name = "list_workspace_folders"
	scope := managedMCPScope{owner: owner}
	rec := httptest.NewRecorder()
	unlock, ok := api.managedRead(t.Context(), rec, env, &scope)
	if !ok {
		t.Fatalf("managedRead failed: %d %s", rec.Code, rec.Body.String())
	}
	defer unlock()

	if scope.projects == nil || *scope.projects != "active-proj" {
		got := "<nil>"
		if scope.projects != nil {
			got = *scope.projects
		}
		t.Fatalf("expected only ready project in X-BSL-Hub-Projects, got %q", got)
	}
	if len(scope.evictedFolders) != 1 || scope.evictedFolders[0].Name != "pik-bit-stroitelstvo-new" {
		t.Fatalf("expected 1 evicted folder pik-bit-stroitelstvo-new, got %+v", scope.evictedFolders)
	}
	wantURI := workspaceFolderURI(filepath.Join(workspacesRoot, owner, "pik-bit-stroitelstvo-new"))
	if scope.evictedFolders[0].URI != wantURI {
		t.Fatalf("unexpected evicted URI: got %q want %q", scope.evictedFolders[0].URI, wantURI)
	}

	// Critical invariant: list_workspace_folders must NOT wake or mark demand on evicted projects.
	idx.mu.RLock()
	demanded := idx.demand[dormantKey]
	idx.mu.RUnlock()
	if demanded {
		t.Fatal("list_workspace_folders unexpectedly marked demand on evicted project")
	}
	dormantState, err := store.load(dormantKey)
	if err != nil {
		t.Fatal(err)
	}
	if st := idx.status(dormantKey, dormantState).IndexState; st != "evicted" {
		t.Fatalf("expected dormant project to stay evicted, got %q", st)
	}

	// End-to-end check through managedAnalyzer.proxy ModifyResponse.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-BSL-Hub-Projects"); got != "active-proj" {
			t.Errorf("unexpected X-BSL-Hub-Projects header: %q", got)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		activeURI := workspaceFolderURI(filepath.Join(workspacesRoot, owner, "active-proj"))
		inner, _ := json.Marshal(map[string]any{
			"workspaceFolders": []map[string]string{{"uri": activeURI, "name": "active-proj"}},
			"hint":             "Use the URI of a synchronized workspace.",
		})
		outer, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      2,
			"result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(inner)}},
				"isError": false,
			},
		})
		_, _ = w.Write([]byte("event:message\ndata:" + string(outer) + "\n\n"))
	}))
	defer upstream.Close()

	targetURL, _ := url.Parse(upstream.URL)
	proxy := (&managedAnalyzer{token: "test-tok"}).proxy(targetURL)
	req := httptest.NewRequest(http.MethodPost, "/bsl/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_workspace_folders","arguments":{}}}`)))
	req = withManagedScope(req, scope)
	proxyRec := httptest.NewRecorder()
	proxy.ServeHTTP(proxyRec, req)
	if proxyRec.Code != http.StatusOK {
		t.Fatalf("proxy status=%d body=%s", proxyRec.Code, proxyRec.Body.String())
	}
	if !strings.Contains(proxyRec.Body.String(), "pik-bit-stroitelstvo-new") || !strings.Contains(proxyRec.Body.String(), "active-proj") {
		t.Fatalf("expected both active and evicted projects in proxied response, got: %s", proxyRec.Body.String())
	}
}
