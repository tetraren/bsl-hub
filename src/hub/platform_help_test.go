package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlatformHelpFileFilter(t *testing.T) {
	allowed := []string{
		"shcntx_ru.hbk",
		"SHCNTX_ROOT.HBK",
		"shlang_ru.hbk",
		"shlang_root.hbk",
		"shquery_ru.hbk",
		"shquery_root.hbk",
	}
	for _, name := range allowed {
		if !isPlatformHelpFile(name) || !validSyncPath(name) || syncFileLimit(name) == 0 {
			t.Fatalf("expected platform help file %q to be allowed", name)
		}
	}
	rejected := []string{
		"bin/shcntx_ru.hbk",
		"other.hbk",
		"1cv8.exe",
		"shcntx_ru.hbk.bak",
	}
	for _, name := range rejected {
		if isPlatformHelpFile(name) || syncFileLimit(name) != 0 {
			t.Fatalf("expected %q to be rejected", name)
		}
	}
}

func TestInspectPlatformHelpDir(t *testing.T) {
	dir := t.TempDir()
	if ok, _, _ := inspectPlatformHelpDir(dir); ok {
		t.Fatal("empty dir must not match platform help")
	}
	if err := os.WriteFile(filepath.Join(dir, "shcntx_ru.hbk"), []byte("cntx"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "shlang_ru.hbk"), []byte("lang"), 0o644); err != nil {
		t.Fatal(err)
	}
	ok, count, fp := inspectPlatformHelpDir(dir)
	if !ok || count != 2 || fp == "" {
		t.Fatalf("expected ok=true count=2 non-empty fp, got ok=%v count=%d fp=%q", ok, count, fp)
	}
	if okOnly, countOnly, fpOnly := isPlatformHelpOnlyDir(dir); !okOnly || countOnly != 2 || fpOnly != fp {
		t.Fatalf("expected help-only dir match, got ok=%v count=%d fp=%q", okOnly, countOnly, fpOnly)
	}
	// Adding a non-help file makes isPlatformHelpOnlyDir false, while inspectPlatformHelpDir still succeeds (local bin dir).
	if err := os.WriteFile(filepath.Join(dir, "1cv8.exe"), []byte("exe"), 0o644); err != nil {
		t.Fatal(err)
	}
	if okOnly, _, _ := isPlatformHelpOnlyDir(dir); okOnly {
		t.Fatal("dir with 1cv8.exe must not be treated as help-only synced repo")
	}
	if ok2, count2, _ := inspectPlatformHelpDir(dir); !ok2 || count2 != 2 {
		t.Fatalf("local bin dir with shcntx_ru.hbk must still inspect ok, got ok=%v count=%d", ok2, count2)
	}
}

func TestManagedAnalyzerBuildPassesPlatformHelpPath(t *testing.T) {
	var capturedHelpPath string
	var capturedOp string
	const gen = "00000000-0000-4000-8000-000000000099"
	token := strings.Repeat("a", 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/_hub/v1/capabilities":
			_ = json.NewEncoder(w).Encode(analyzerCapabilities{
				ProtocolVersion: 1,
				AnalyzerVersion: "0.2.30",
				Generation:      gen,
				SnapshotFormat:  8,
				IndexModes:      []string{"full", "restore", "delta", "fast-restore", "platform-help"},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/_hub/v1/workspaces/"):
			_ = json.NewEncoder(w).Encode(analyzerWorkspace{
				Generation: gen,
				Phase:      "absent",
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/prepare"):
			var req struct {
				OperationID      string `json:"operationId"`
				Path             string `json:"path"`
				PublishedVersion string `json:"publishedVersion"`
				PlatformHelpPath string `json:"platformHelpPath"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			capturedHelpPath = req.PlatformHelpPath
			capturedOp = req.OperationID
			uri := "file://" + filepath.ToSlash(req.Path)
			if !strings.HasPrefix(uri, "file:///") {
				uri = "file:///" + strings.TrimPrefix(filepath.ToSlash(req.Path), "/")
			}
			_ = json.NewEncoder(w).Encode(analyzerWorkspace{
				Generation:       gen,
				Phase:            "ready",
				OperationID:      capturedOp,
				URI:              uri,
				PublishedVersion: req.PublishedVersion,
				Snapshot:         strings.Repeat("b", 64),
				Mode:             "full",
				Documents:        1,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	control := &managedAnalyzer{
		base:   server.URL + "/_hub/v1",
		token:  token,
		client: server.Client(),
	}
	k := syncKey{owner: "00000000-0000-4000-8000-000000000001", project: "app"}
	state := syncState{Instance: "inst1", Revision: 1, HubCreated: true}
	helpDir := filepath.Join(t.TempDir(), "platform-help")
	wsDir := filepath.Join(t.TempDir(), "app")
	_, err := control.build(context.Background(), k, state, wsDir, nil, helpDir, false,
		func(analyzerCapabilities, string) error { return nil }, nil)
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}
	if capturedHelpPath != helpDir {
		t.Fatalf("expected platformHelpPath=%q, got %q", helpDir, capturedHelpPath)
	}
}
