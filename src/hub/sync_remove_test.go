package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestRemoveProjectResumesAndLeavesOtherWorkspacesIntact(t *testing.T) {
	workspacePath, statePath := t.TempDir(), t.TempDir()
	store := openTestStore(t, workspacePath, statePath)
	key := syncKey{"4eea0e98-3532-4d5a-952f-4ac71b16ca02", "same-name"}
	other := syncKey{"54efe865-c7b1-4285-85ca-9a83ac24022f", key.project}
	legacy := syncKey{key.owner, "legacy"}
	state, _, err := store.create(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.create(other); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(workspacePath, key.dir())
	otherFolder := filepath.Join(workspacePath, other.dir())
	legacyFolder := filepath.Join(workspacePath, legacy.dir())
	for _, path := range []string{folder, otherFolder, legacyFolder, filepath.Join(statePath, key.dir(), "staged")} {
		nested := filepath.Join(path, "nested")
		if err := os.MkdirAll(nested, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nested, "Module.bsl"), []byte("// fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fileURI := func(name string) string {
		path := filepath.ToSlash(name)
		if filepath.VolumeName(name) != "" {
			path = "/" + path
		}
		return (&url.URL{Scheme: "file", Path: path}).String()
	}

	indexing := mcp.NewServer(&mcp.Implementation{Name: "bsl-ls-fixture", Version: "1"}, nil)
	type indexedFolder struct {
		URI string `json:"uri"`
	}
	type folderList struct {
		Folders []indexedFolder `json:"workspaceFolders"`
	}
	var mu sync.Mutex
	indexed := map[string]bool{fileURI(folder): true, fileURI(otherFolder): true, fileURI(legacyFolder): true}
	mcp.AddTool(indexing, &mcp.Tool{Name: "list_workspace_folders"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, folderList, error) {
		mu.Lock()
		defer mu.Unlock()
		result := folderList{Folders: []indexedFolder{}}
		for uri := range indexed {
			result.Folders = append(result.Folders, indexedFolder{URI: uri})
		}
		return nil, result, nil
	})
	var unavailable atomic.Bool
	type removalInput struct {
		URI string `json:"workspaceFolder"`
	}
	mcp.AddTool(indexing, &mcp.Tool{Name: "unregister_workspace_folder"}, func(_ context.Context, _ *mcp.CallToolRequest, in removalInput) (*mcp.CallToolResult, map[string]bool, error) {
		if unavailable.Load() {
			return nil, nil, errors.New("fixture unavailable")
		}
		mu.Lock()
		defer mu.Unlock()
		delete(indexed, in.URI)
		return nil, map[string]bool{"stillDeclaredByRoots": false}, nil
	})
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return indexing }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"sub": key.owner})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	analysis := &analyzer{endpoint: server.URL + "/mcp", client: server.Client(), exclusive: make(chan struct{}, 1)}
	directory := &directory{}
	index := newSyncIndexer(store, analysis, &directory.jobs)
	api := &syncAPI{store: store, auth: &guard{userinfo: server.URL + "/userinfo", client: server.Client()}, index: index, dir: directory}
	deleteRequest := func(subject, project, expectedOwner, version string, want int) {
		t.Helper()
		query := url.Values{"project": {project}, "owner": {expectedOwner}, "version": {version}}
		req := httptest.NewRequest(http.MethodDelete, "/sync/v1/projects?"+query.Encode(), nil)
		req = req.WithContext(context.WithValue(t.Context(), identityKey{}, identity{subject, "fixture"}))
		response := httptest.NewRecorder()
		api.removeProject(response, req)
		if response.Code != want {
			t.Fatalf("DELETE %s as %s returned %d, want %d: %s", project, subject, response.Code, want, response.Body.String())
		}
	}
	version := index.status(key, state).Version
	deleteRequest(other.owner, key.project, key.owner, version, http.StatusForbidden)
	deleteRequest(key.owner, legacy.project, key.owner, "absent", http.StatusConflict)
	unavailable.Store(true)
	deleteRequest(key.owner, key.project, key.owner, version, http.StatusServiceUnavailable)
	if _, err := os.Stat(folder); err != nil {
		t.Fatalf("workspace was removed before the index was cleared: %v", err)
	}
	state, err = store.load(key)
	if err != nil || !state.Deleting {
		t.Fatalf("removal was not recorded for recovery: %+v, %v", state, err)
	}

	unavailable.Store(false)
	store = openTestStore(t, workspacePath, statePath)
	index = newSyncIndexer(store, analysis, &directory.jobs)
	api.store, api.index = store, index
	index.reconcileNow(t.Context(), key, false, nil)
	for _, path := range []string{folder, filepath.Join(statePath, key.dir())} {
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("project data remains after recovery: %s: %v", path, err)
		}
	}
	for _, path := range []string{otherFolder, legacyFolder} {
		if _, err := os.Stat(filepath.Join(path, "nested", "Module.bsl")); err != nil {
			t.Fatalf("unrelated workspace changed: %v", err)
		}
	}
	registered, err := analysis.registered(t.Context())
	if err != nil || registered[folder] != "" || registered[otherFolder] == "" || registered[legacyFolder] == "" {
		t.Fatalf("unexpected index after removal: %+v, %v", registered, err)
	}
	deleteRequest(key.owner, key.project, key.owner, version, http.StatusNoContent)
	if _, _, err := store.create(key); err != nil {
		t.Fatal(err)
	}
	deleteRequest(key.owner, key.project, key.owner, version, http.StatusConflict)
	// An administrator moved the workspace while the managed manifest remained.
	if err := os.Rename(folder, filepath.Join(workspacePath, "archived-fixture")); err != nil {
		t.Fatal(err)
	}
	for _, intent := range []string{"", "remove"} {
		req := httptest.NewRequest(http.MethodGet, "/sync/v1/status?project="+key.project+"&intent="+intent, nil)
		req = req.WithContext(context.WithValue(t.Context(), identityKey{}, identity{key.owner, "fixture"}))
		res := httptest.NewRecorder()
		api.status(res, req)
		if intent == "" {
			if res.Code != 404 {
				t.Fatalf("ordinary status: %d", res.Code)
			}
			continue
		}
		var remote syncStatus
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &remote) != nil || remote.Version == "" {
			t.Fatalf("missing manifest status: %s", res.Body)
		}
		deleteRequest(key.owner, key.project, key.owner, remote.Version, http.StatusServiceUnavailable)
		index.reconcileNow(t.Context(), key, false, nil)
		deleteRequest(key.owner, key.project, key.owner, remote.Version, http.StatusNoContent)
		if _, err := store.load(key); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("manifest still present: %v", err)
		}
	}
}
