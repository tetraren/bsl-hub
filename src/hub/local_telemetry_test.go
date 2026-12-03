package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalProjectStatusTelemetry(t *testing.T) {
	dataDir := t.TempDir()
	projectDir := t.TempDir()

	control := &managedAnalyzer{token: "secret-token"}
	h, err := openLocalHub(dataDir, control)
	if err != nil {
		t.Fatalf("openLocalHub: %v", err)
	}
	defer h.data.Close()

	root, info, err := h.openFolder(projectDir)
	if err != nil {
		t.Fatalf("openFolder: %v", err)
	}
	canonical := root.Name()
	root.Close()

	id := "11111111-1111-4111-8111-111111111111"
	binding := localBinding{Name: "demo", Root: canonical, Instance: "inst1", Version: newLocalVersion()}
	h.projects[id] = &localProject{binding: binding, state: "indexing", full: true}

	started := time.Now().UTC().Add(-1500 * time.Millisecond)
	h.markBuildStarted(id, binding, started)
	h.updateProgress(id, binding, "populate", 12, 42)
	{
		req := httptest.NewRequest(http.MethodGet, "/local/v1/projects/"+id, nil)
		req.Host = "127.0.0.1:39500"
		req.Header.Set(localTokenHeader, "secret-token")
		rec := httptest.NewRecorder()
		h.handler(http.NotFoundHandler()).ServeHTTP(rec, req)
		var prog struct {
			State           string `json:"state"`
			ProgressStage   string `json:"progressStage"`
			ProgressCurrent int    `json:"progressCurrent"`
			ProgressTotal   int    `json:"progressTotal"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &prog); err != nil {
			t.Fatalf("decode progress: %v", err)
		}
		if prog.State != "indexing" || prog.ProgressStage != "populate" || prog.ProgressCurrent != 12 || prog.ProgressTotal != 42 {
			t.Fatalf("unexpected progress: %+v", prog)
		}
	}
	receipt := &localReceipt{
		index: analyzerWorkspace{
			Phase:            "ready",
			Mode:             "full",
			Snapshot:         "snap-1",
			PublishedVersion: binding.Version,
			Documents:        42,
			DocumentsRead:    42,
		},
		rootInfo: info,
	}
	h.finish(id, binding, started, receipt, nil)

	req := httptest.NewRequest(http.MethodGet, "/local/v1/projects/"+id, nil)
	req.Host = "127.0.0.1:39500"
	req.Header.Set(localTokenHeader, "secret-token")
	rec := httptest.NewRecorder()
	h.handler(http.NotFoundHandler()).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		State               string     `json:"state"`
		IndexingStartedAt   *time.Time `json:"indexingStartedAt"`
		IndexedAt           *time.Time `json:"indexedAt"`
		LastBuildKind       string     `json:"lastBuildKind"`
		LastBuildDurationMs int64      `json:"lastBuildDurationMs"`
		Documents           int        `json:"documents"`
		DocumentsRead       int        `json:"documentsRead"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.State != "ready" || got.LastBuildKind != "full" || got.Documents != 42 || got.DocumentsRead != 42 {
		t.Fatalf("unexpected status: %+v", got)
	}
	if got.IndexingStartedAt == nil || got.IndexedAt == nil || got.LastBuildDurationMs < 1000 {
		t.Fatalf("expected timestamps and duration >= 1000ms, got %+v", got)
	}
	// Verify os.SameFile check stayed valid against canonical temp path.
	if _, err := os.Stat(filepath.Clean(canonical)); err != nil {
		t.Fatalf("stat project: %v", err)
	}
}

func TestLocalDeltaSupportsAddModifyDelete(t *testing.T) {
	dir := t.TempDir()
	canonical, err := resolveCanonicalLocalPath(dir)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if err := os.WriteFile(filepath.Join(canonical, "Existing.bsl"), []byte("Процедура А()\nКонецПроцедуры\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(canonical, "ToDelete.bsl"), []byte("Процедура Б()\nКонецПроцедуры\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(canonical)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	info, err := localRootInfo(root, canonical)
	if err != nil {
		t.Fatal(err)
	}
	existingHash := localBSLDigest(root, "Existing.bsl")
	deleteHash := localBSLDigest(root, "ToDelete.bsl")

	// Apply disk changes: add New.bsl, modify Existing.bsl, delete ToDelete.bsl.
	if err := os.WriteFile(filepath.Join(canonical, "New.bsl"), []byte("Процедура В()\nКонецПроцедуры\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(canonical, "Existing.bsl"), []byte("Процедура А()\n\tХ = 1;\nКонецПроцедуры\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(canonical, "ToDelete.bsl")); err != nil {
		t.Fatal(err)
	}

	ws := analyzerWorkspace{Phase: "ready", Generation: "g1", Snapshot: "s1", PublishedVersion: "v1"}
	cap := analyzerCapabilities{Generation: "g1", IndexModes: []string{"full", "delta", "external"}}
	work := localProject{
		paths: []string{"New.bsl", "Existing.bsl", "ToDelete.bsl"},
		ready: &localReceipt{
			index:    ws,
			rootInfo: info,
			digests:  map[string]string{"Existing.bsl": existingHash, "ToDelete.bsl": deleteHash},
		},
	}
	delta, nextDigests := localDelta(root, info, ws, work, cap)
	if delta == nil || len(delta.Changes) != 3 {
		t.Fatalf("expected 3 delta changes, got %+v", delta)
	}
	if delta.Changes[0].Action != "add" || delta.Changes[0].PreviousSHA256 != "" || delta.Changes[0].SHA256 == "" {
		t.Fatalf("unexpected add change: %+v", delta.Changes[0])
	}
	if delta.Changes[1].Action != "modify" || delta.Changes[1].PreviousSHA256 != existingHash {
		t.Fatalf("unexpected modify change: %+v", delta.Changes[1])
	}
	if delta.Changes[2].Action != "delete" || delta.Changes[2].PreviousSHA256 != deleteHash || delta.Changes[2].SHA256 != "" {
		t.Fatalf("unexpected delete change: %+v", delta.Changes[2])
	}
	if nextDigests["New.bsl"] == "" || nextDigests["Existing.bsl"] == existingHash || nextDigests["ToDelete.bsl"] != "" {
		t.Fatalf("unexpected nextDigests: %+v", nextDigests)
	}
}

func TestLocalDeltaWithoutDigestsUsesUpsertAndDelete(t *testing.T) {
	dir := t.TempDir()
	canonical, err := resolveCanonicalLocalPath(dir)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if err := os.WriteFile(filepath.Join(canonical, "Changed.bsl"), []byte("Процедура А()\nКонецПроцедуры\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(canonical)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	info, err := localRootInfo(root, canonical)
	if err != nil {
		t.Fatal(err)
	}
	ws := analyzerWorkspace{Phase: "ready", Generation: "g1", Snapshot: "s1", PublishedVersion: "v1"}
	cap := analyzerCapabilities{Generation: "g1", IndexModes: []string{"full", "delta", "external", "fast-restore"}}
	work := localProject{
		paths: []string{"Changed.bsl", "Removed.bsl"},
		ready: &localReceipt{index: ws, rootInfo: info, digests: nil},
	}
	delta, nextDigests := localDelta(root, info, ws, work, cap)
	if delta == nil || len(delta.Changes) != 2 || nextDigests != nil {
		t.Fatalf("expected 2 changes and nil digests, got delta=%+v nextDigests=%v", delta, nextDigests)
	}
	if delta.Changes[0].Action != "upsert" || delta.Changes[0].PreviousSHA256 != "" || delta.Changes[0].SHA256 == "" {
		t.Fatalf("unexpected upsert change: %+v", delta.Changes[0])
	}
	if delta.Changes[1].Action != "delete" || delta.Changes[1].PreviousSHA256 != "" || delta.Changes[1].SHA256 != "" {
		t.Fatalf("unexpected delete change: %+v", delta.Changes[1])
	}
}

func TestLocalDeltaPassesNonBSLMetadataChanges(t *testing.T) {
	dir := t.TempDir()
	canonical, err := resolveCanonicalLocalPath(dir)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}

	// Create a .bsl file for baseline
	if err := os.WriteFile(filepath.Join(canonical, "TestModule.bsl"), []byte("Процедура А()\nКонецПроцедуры\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Create only Configuration - Copy.xml on disk (Old - Copy.xml will be absent -> delete action)
	if err := os.WriteFile(filepath.Join(canonical, "Configuration - Copy.xml"), []byte("<config/>"), 0600); err != nil {
		t.Fatal(err)
	}
	// Old - Copy.xml is intentionally NOT created, so it will be detected as deleted

	root, err := os.OpenRoot(canonical)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	info, err := localRootInfo(root, canonical)
	if err != nil {
		t.Fatal(err)
	}

	// Compute hashes for .bsl and XML files
	bslHash := localBSLDigest(root, "TestModule.bsl")
	xmlContent, err := os.ReadFile(filepath.Join(canonical, "Configuration - Copy.xml"))
	if err != nil {
		t.Fatal(err)
	}
	xmlDigest := sha256.Sum256(xmlContent)
	_ = hex.EncodeToString(xmlDigest[:])

	ws := analyzerWorkspace{Phase: "ready", Generation: "g1", Snapshot: "s1", PublishedVersion: "v1"}

	// ---- Test 1: digests == nil branch with fast-restore ----
	capNil := analyzerCapabilities{Generation: "g1", IndexModes: []string{"full", "delta", "external", "fast-restore"}}
	workNil := localProject{
		paths: []string{"TestModule.bsl", "Configuration - Copy.xml", "Old - Copy.xml"},
		ready: &localReceipt{
			index:    ws,
			rootInfo: info,
			digests:  nil,
		},
	}
	deltaNil, nextDigestsNil := localDelta(root, info, ws, workNil, capNil)
	if deltaNil == nil {
		t.Fatal("expected non-nil delta for digests==nil branch with fast-restore")
	}
	actionsNil := make(map[string]string)
	for _, c := range deltaNil.Changes {
		actionsNil[c.Action] = c.Path
	}
	if _, exists := actionsNil["upsert"]; !exists {
		t.Fatalf("expected upsert action in delta.Changes (digests==nil), got %+v", deltaNil.Changes)
	}
	if _, exists := actionsNil["delete"]; !exists {
		t.Fatalf("expected delete action in delta.Changes (digests==nil), got %+v", deltaNil.Changes)
	}
	// Verify digests stays .bsl-only (should be nil since no previous digests)
	if nextDigestsNil != nil {
		t.Errorf("expected nil nextDigests (bsl-only) when starting from nil, got %v", nextDigestsNil)
	}

	// ---- Test 2: digests != nil branch with fast-restore ----
	initialDigests := map[string]string{
		"TestModule.bsl": bslHash,
	}
	capHas := analyzerCapabilities{Generation: "g1", IndexModes: []string{"full", "delta", "external", "fast-restore"}}
	workHas := localProject{
		paths: []string{"TestModule.bsl", "Configuration - Copy.xml", "Old - Copy.xml"},
		ready: &localReceipt{
			index:    ws,
			rootInfo: info,
			digests:  initialDigests,
		},
	}
	deltaHas, nextDigestsHas := localDelta(root, info, ws, workHas, capHas)
	if deltaHas == nil {
		t.Fatal("expected non-nil delta for digests!=nil branch with fast-restore")
	}
	actionsHas := make(map[string]string)
	for _, c := range deltaHas.Changes {
		actionsHas[c.Action] = c.Path
	}
	if _, exists := actionsHas["upsert"]; !exists {
		t.Fatalf("expected upsert action in delta.Changes (digests!=nil), got %+v", deltaHas.Changes)
	}
	if _, exists := actionsHas["delete"]; !exists {
		t.Fatalf("expected delete action in delta.Changes (digests!=nil), got %+v", deltaHas.Changes)
	}
	// Verify digests stays .bsl-only: should only contain TestModule.bsl, not the XML file
	if _, ok := nextDigestsHas["Configuration - Copy.xml"]; ok {
		t.Errorf("expected digests to remain .bsl-only (no XML entries), but Configuration - Copy.xml was kept: %v", nextDigestsHas)
	}
	if nextDigestsHas["TestModule.bsl"] != bslHash {
		t.Errorf("expected TestModule.bsl hash %s in nextDigests, got %s", bslHash, nextDigestsHas["TestModule.bsl"])
	}

	// ---- Test 3: Editing Configuration.xml returns delta == nil (full metadata reload) ----
	// Modify Configuration.xml on disk to simulate a change (this file is excluded from
	// non-BSL tracking, so delta falls back to full metadata reload)
	if err := os.WriteFile(filepath.Join(canonical, "Configuration.xml"), []byte("<config-modified/>"), 0600); err != nil {
		t.Fatal(err)
	}
	capEdit := analyzerCapabilities{Generation: "g1", IndexModes: []string{"full", "delta", "external", "fast-restore"}}
	workEdit := localProject{
		paths: []string{"TestModule.bsl", "Configuration.xml"},
		ready: &localReceipt{
			index:    ws,
			rootInfo: info,
			digests:  map[string]string{"TestModule.bsl": bslHash},
		},
	}
	deltaEdit, _ := localDelta(root, info, ws, workEdit, capEdit)
	if deltaEdit != nil {
		t.Errorf("expected delta == nil when editing Configuration.xml (falls back to full metadata reload), got %+v", deltaEdit)
	}
}

func TestLocalHubFastStartFlag(t *testing.T) {
	dataDir := t.TempDir()
	projectDir := t.TempDir()
	canonical, err := resolveCanonicalLocalPath(projectDir)
	if err != nil {
		t.Fatal(err)
	}
	id := "11111111-1111-4111-8111-111111111111"
	raw, err := json.Marshal(localBinding{Name: "demo", Root: canonical, Instance: "inst1", Version: newLocalVersion()})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "local-projects"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "local-projects", id+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	control := &managedAnalyzer{token: "secret-token"}

	t.Setenv("BSL_LOCAL_VERIFY_ON_START", "0")
	h2, err := openLocalHub(dataDir, control)
	if err != nil {
		t.Fatal(err)
	}
	defer h2.data.Close()
	if h2.verifyOnStart {
		t.Fatal("expected verifyOnStart=false")
	}
	if p := h2.projects[id]; p == nil || !p.startupFast {
		t.Fatalf("expected loaded project with startupFast=true, got %+v", p)
	}
}
