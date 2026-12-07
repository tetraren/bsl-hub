package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMemoryAdmission(t *testing.T) {
	base := memorySample{Generation: "jvm", Timestamp: time.Now().UnixMilli(), Limit: 1024 * mib, Headroom: 96 * mib, Current: 928 * mib, HeapMax: 700 * mib, Committed: 500 * mib, Used: 300 * mib}
	base.Headroom = 0
	if got := (&memoryGate{}).decision(base); got != "" {
		t.Fatal("a full cgroup blocked serial registration", got)
	}
	file := filepath.Join(t.TempDir(), "sample")
	gate := memoryGate{file: file, ceiling: 800 * mib}
	put := func() {
		t.Helper()
		data, _ := json.Marshal(base)
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put()
	m, err := gate.read()
	if err != nil || m.Headroom != 0 || m.Limit != 800*mib || gate.decision(m) != "waiting_memory" {
		t.Fatalf("%+v %v", m, err)
	}
	base.Timestamp = time.Now().Add(-time.Minute).UnixMilli()
	put()
	if _, err := gate.read(); err == nil {
		t.Fatal("stale sample admitted")
	}
	base.Timestamp = time.Now().UnixMilli()
	base.Limit = 0
	base.Headroom = 0
	put()
	if _, err := gate.read(); err != nil {
		t.Fatal(err)
	}
	gate.ceiling = 0
	if _, err := gate.read(); err == nil {
		t.Fatal("unbounded calibration")
	}
	base.Limit = 1024 * mib
	base.Generation = "replacement"
	put()
	worker := syncIndexer{budget: &gate}
	interrupted := syncState{Revision: 3, Attempt: &indexAttempt{Revision: 3, Generation: "previous", Limit: base.Limit, HeapMax: base.HeapMax}}
	if _, err := worker.rebuild(t.Context(), syncKey{}, interrupted); err != errIndexInterrupted {
		t.Fatalf("unfinished revision retried on replacement JVM: %v", err)
	}
}

func TestIndexRetrySchedule(t *testing.T) {
	s := syncState{Revision: 698}
	now := time.Now().UTC()
	for n, seconds := range []int{20, 40, 80, 160, 320, 640, 1200, 1200} {
		s.recordIndexFailure(698, "out_of_memory", now)
		if s.retryDue().Sub(now) != time.Duration(seconds)*time.Second || s.IndexFailures[n].ID != int64(n+1) {
			t.Fatal(s)
		}
		now = s.retryDue()
	}
	s.Revision++
	if !s.retryDue().IsZero() {
		t.Fatal("old failure delayed a new revision")
	}
	s.recordIndexFailure(699, "timeout", now)
	if s.retryDue().Sub(now) != 20*time.Second || s.IndexFailures[8].Reason != "timeout" {
		t.Fatal(s)
	}
}

func TestIndexStatusReportsAnalyzerMemoryLimit(t *testing.T) {
	file := filepath.Join(t.TempDir(), "sample.json")
	sample := memorySample{Generation: "jvm", Timestamp: time.Now().UnixMilli(), Limit: 1536 * mib, Current: 128 * mib, Headroom: 1408 * mib, HeapMax: 1024 * mib}
	content, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, content, 0600); err != nil {
		t.Fatal(err)
	}
	key := syncKey{"4eea0e98-3532-4d5a-952f-4ac71b16ca02", "sample"}
	idx := newSyncIndexer(nil, nil, nil)
	idx.budget = &memoryGate{file: file}
	idx.setActive(map[string]bool{key.owner: true})
	for _, state := range []string{"insufficient_memory", "waiting_memory", "index_interrupted"} {
		idx.setProgress(key, 1, state)
		got := idx.status(key, syncState{Revision: 1})
		if got.IndexState != state || got.AnalyzerMemoryLimitBytes != sample.Limit {
			t.Errorf("unexpected status: %+v", got)
		}
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	idx.setProgress(key, 1, "metrics_unavailable")
	if got := idx.status(key, syncState{Revision: 1}); got.AnalyzerMemoryLimitBytes != 0 || got.IndexState != "metrics_unavailable" {
		t.Fatalf("missing metrics must not diagnose memory pressure: %+v", got)
	}
}

func TestManagedReleasePollsUntilAbsentAndBuildSendsFastRestore(t *testing.T) {
	const gen = "00000000-0000-4000-8000-000000000099"
	const owner = "4eea0e98-3532-4d5a-952f-4ac71b16ca02"
	const project = "erp"
	const instance = "inst1"
	snap := hexDigest(sha256.Sum256([]byte("snap-1")))
	k := syncKey{owner, project}
	state := syncState{
		Instance:      instance,
		HubCreated:    true,
		Revision:      10,
		IndexedRevision: 10,
		IndexSnapshot: snap,
	}
	state.IndexVersion = state.versionAt(k, 10)
	folder := filepath.Join(t.TempDir(), owner, project)
	uri := "file://" + filepath.ToSlash(folder)
	if !strings.HasPrefix(uri, "file:///") {
		uri = "file:///" + strings.TrimPrefix(filepath.ToSlash(folder), "/")
	}

	var releasePolls atomic.Int32
	var buildPolls atomic.Int32
	var gotTrust atomic.Bool
	var gotExpected atomic.Value
	var lastOp atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/_hub/v1/capabilities":
			_ = json.NewEncoder(w).Encode(analyzerCapabilities{
				ProtocolVersion: 1,
				AnalyzerVersion: "1.1.0-rc.9-try2.28",
				Generation:      gen,
				SnapshotFormat:  8,
				IndexModes:      []string{"full", "restore", "delta", "fast-restore"},
			})
		case strings.HasSuffix(r.URL.Path, "/release"):
			releasePolls.Store(1)
			_ = json.NewEncoder(w).Encode(analyzerWorkspace{Generation: gen, Phase: "releasing"})
		case strings.HasSuffix(r.URL.Path, "/prepare"):
			var req struct {
				OperationID           string `json:"operationId"`
				TrustExistingSnapshot bool   `json:"trustExistingSnapshot"`
				ExpectedSnapshot      string `json:"expectedSnapshot"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotTrust.Store(req.TrustExistingSnapshot)
			gotExpected.Store(req.ExpectedSnapshot)
			lastOp.Store(req.OperationID)
			buildPolls.Store(1)
			_ = json.NewEncoder(w).Encode(analyzerWorkspace{
				Generation: gen, Phase: "building", OperationID: req.OperationID,
				Stage: "populate", StageCurrent: 50, StageTotal: 100,
			})
		default:
			if releasePolls.Load() > 0 {
				if releasePolls.Add(1) <= 2 {
					_ = json.NewEncoder(w).Encode(analyzerWorkspace{Generation: gen, Phase: "releasing"})
					return
				}
				releasePolls.Store(0)
				_ = json.NewEncoder(w).Encode(analyzerWorkspace{Generation: gen, Phase: "absent"})
				return
			}
			if op, _ := lastOp.Load().(string); op != "" && buildPolls.Load() > 0 {
				if buildPolls.Add(1) <= 2 {
					_ = json.NewEncoder(w).Encode(analyzerWorkspace{
						Generation: gen, Phase: "building", OperationID: op,
						Stage: "finalize", StageCurrent: 100, StageTotal: 100,
					})
					return
				}
				_ = json.NewEncoder(w).Encode(analyzerWorkspace{
					Generation: gen, Phase: "ready", OperationID: op, URI: uri,
					PublishedVersion: state.IndexVersion, Snapshot: snap,
					Mode: "restore", Documents: 25789, DocumentsRead: 0,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(analyzerWorkspace{Generation: gen, Phase: "ready", OperationID: "old-op", URI: uri, PublishedVersion: state.IndexVersion, Snapshot: snap})
		}
	}))
	defer srv.Close()

	managed := &managedAnalyzer{
		base:          srv.URL + "/_hub/v1",
		token:         "abcdefghijklmnopqrstuvwxyz012345",
		client:        srv.Client(),
		exclusiveRoot: true,
	}
	// 1. release() must poll "releasing" -> "absent" without returning errControlRelease.
	if err := managed.release(t.Context(), k, state, false); err != nil {
		t.Fatalf("release failed on async releasing state: %v", err)
	}

	// 2. build() on hot restore must send trustExistingSnapshot=true, expectedSnapshot, and report stages.
	var stages []string
	// Next GET workspace returns absent so build proceeds to prepare.
	lastOp.Store("")
	releasePolls.Store(3) // forces absent on initial workspace check
	ws, err := managed.build(t.Context(), k, state, folder, nil, "", false,
		func(analyzerCapabilities, string) error { return nil },
		func(stage string, cur, total int) { stages = append(stages, stage) })
	if err != nil {
		t.Fatalf("build failed: %v", err)
	}
	if !gotTrust.Load() || gotExpected.Load() != snap {
		t.Fatalf("expected fast-restore flags (trust=%v expected=%v want=%s)", gotTrust.Load(), gotExpected.Load(), snap)
	}
	if ws.Mode != "restore" || ws.Documents != 25789 {
		t.Fatalf("unexpected workspace receipt: %+v", ws)
	}
	if len(stages) < 2 || stages[0] != "populate" || stages[1] != "finalize" {
		t.Fatalf("expected live stage callbacks, got %v", stages)
	}
}

func TestRebuildUsesDeltaCostAndWakeEvictedUnblocksOnReady(t *testing.T) {
	store := openTestStore(t, t.TempDir(), t.TempDir())
	k := syncKey{"4eea0e98-3532-4d5a-952f-4ac71b16ca02", "erp"}
	state, _, err := store.create(k)
	if err != nil {
		t.Fatal(err)
	}
	// Record rev 1 -> rev 2 delta in store.
	snap1 := hexDigest(sha256.Sum256([]byte("s1")))
	h1 := hexDigest(sha256.Sum256([]byte("v1")))
	h2 := hexDigest(sha256.Sum256([]byte("v2")))
	state.Revision = 2
	state.IndexedRevision = 1
	state.IndexVersion = state.versionAt(k, 1)
	state.IndexSnapshot = snap1
	state.ModeCosts = map[string]indexCost{
		"full":  {Heap: 1800 * mib},
		"delta": {Heap: 100 * mib},
	}
	if err := store.save(k, state); err != nil {
		t.Fatal(err)
	}
	if err := store.recordDelta(k, state, 2, syncPlan{Changes: []syncChange{{Path: "Module.bsl", Action: "modify", PreviousSHA256: h1, SHA256: h2}}}); err != nil {
		t.Fatal(err)
	}
	if delta := store.indexDelta(k, state); delta == nil || len(delta.Changes) != 1 {
		t.Fatalf("expected 1-file delta, got %+v", delta)
	}

	// Verify decisionFor admits delta cost (100 MiB) when full cost (1800 MiB) would block.
	sample := memorySample{Generation: "g", Timestamp: time.Now().UnixMilli(), Limit: 3500 * mib, Headroom: 500 * mib, Current: 3000 * mib, HeapMax: 2400 * mib, Committed: 1200 * mib, Used: 900 * mib}
	gate := &memoryGate{idle: 5 * time.Second}
	if got := gate.decisionFor(sample, state.ModeCosts["full"]); got != "waiting_memory" {
		t.Fatalf("expected full build to wait for memory, got %q", got)
	}
	if got := gate.decisionFor(sample, state.ModeCosts["delta"]); got != "" {
		t.Fatalf("expected delta build to be admitted, got %q", got)
	}

	// Verify wakeEvicted unblocks immediately when setReady is called.
	idx := newSyncIndexer(store, nil, &runningJobs{})
	idx.budget = gate
	idx.setActive(map[string]bool{k.owner: true})
	done := make(chan bool, 1)
	go func() {
		done <- idx.wakeEvicted(t.Context(), k, 5*time.Second)
	}()
	time.Sleep(30 * time.Millisecond)
	idx.setReady(k, 2)
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("wakeEvicted returned false after setReady")
		}
	case <-time.After(time.Second):
		t.Fatal("wakeEvicted did not unblock on setReady")
	}
}

// Runs in a disposable analyzer container with only the approved TestBSL sample.
func TestTwoTestBSLRepositories(t *testing.T) {
	endpoint, file, fixture := os.Getenv("BSL_TEST_MCP_URL"), os.Getenv("BSL_TEST_MEMORY_SAMPLE"), os.Getenv("BSL_TEST_FIXTURE_ZIP")
	if endpoint == "" || file == "" || fixture == "" {
		t.Skip("requires private BSL LS and the TestBSL archive")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	store := openTestStore(t, t.TempDir(), t.TempDir())
	service := &analyzer{endpoint: endpoint, client: &http.Client{Timeout: 10 * time.Second}, exclusive: make(chan struct{}, 1)}
	gate := &memoryGate{file: file, idle: 0}
	idx := newSyncIndexer(store, service, &runningJobs{})
	idx.budget = gate
	const owner = "4eea0e98-3532-4d5a-952f-4ac71b16ca02"
	idx.setActive(map[string]bool{owner: true})
	archive, err := zip.OpenReader(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	project := func(name string) syncKey {
		t.Helper()
		k := syncKey{owner, name}
		state, _, err := store.create(k)
		if err != nil {
			t.Fatal(err)
		}
		files := map[string][]byte{}
		var edits []syncChange
		for _, f := range archive.File {
			if !validSyncPath(f.Name) || f.UncompressedSize64 > uint64(2*mib) {
				t.Fatalf("unexpected TestBSL entry %q", f.Name)
			}
			stream, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(stream)
			stream.Close()
			if err != nil {
				t.Fatal(err)
			}
			files[f.Name] = data
			edits = append(edits, syncChange{Path: f.Name, Action: "add", Size: int64(len(data)), SHA256: hexDigest(sha256.Sum256(data))})
		}
		if err := validateChanges(edits); err != nil {
			t.Fatal(err)
		}
		plan, err := store.plan(ctx, k, planRequest{k.project, &state.Revision, edits})
		if err != nil {
			t.Fatal(err)
		}
		for path, data := range files {
			if err := store.receive(ctx, k, plan.PlanID, path, bytes.NewReader(data)); err != nil {
				t.Fatal(err)
			}
		}
		state, err = store.load(k)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.prepareCommit(ctx, k, state); err != nil {
			t.Fatal(err)
		}
		if _, err := store.accept(k, state); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d TestBSL files accepted", name, len(files))
		return k
	}
	a, b := project("testbsl-a"), project("testbsl-b")
	state := func(k syncKey) syncState {
		t.Helper()
		s, err := store.load(k)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	status := func(k syncKey) string { return idx.status(k, state(k)).IndexState }
	sample := func(label string) memorySample {
		t.Helper()
		m, err := gate.read()
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: limit=%d current=%d headroom=%d heapUsed=%d committed=%d heapMax=%d reusable=%d cpuMillis=%d", label, m.Limit, m.Current, m.Headroom, m.Used, m.Committed, m.HeapMax, m.Reusable, m.CPUMillis)
		return m
	}
	tools := toolsForWorkspace{index: idx}
	checkSymbols := func(k syncKey) {
		t.Helper()
		folder := filepath.Join(store.workspaces.path, k.dir())
		rel := "Documents/Поступление/Ext/ObjectModule.bsl"
		symbols, err := service.symbols(ctx, folder, k.project, filepath.Join(folder, rel), rel, true)
		if err != nil || len(symbols.Symbols) != 1 || symbols.Symbols[0].Name != "ОбработкаПроведения" {
			t.Fatalf("%s: symbols=%+v: %v", k.project, symbols, err)
		}
	}
	full := sample("start")
	idx.reconcileNow(ctx, a, false, nil)
	if status(a) != "ready" {
		t.Fatalf("initial A: %s", status(a))
	}
	checkSymbols(a)
	time.Sleep(time.Second)
	warm := sample("A ready")
	t.Logf("A build sampled incremental cost: %+v", state(a).Measured)
	// Reproduce pressure via the supported policy ceiling without padding the
	// dataset, consuming extra memory or waiting for an accidental GC.
	gate.ceiling = warm.Current * 3 / 4
	lease, _, err := tools.lockReadable(owner, a.project, true)
	if err != nil {
		t.Fatal(err)
	}
	idx.reconcileNow(ctx, b, false, nil)
	during := status(b)
	checkSymbols(a)
	lease()
	if during != "waiting_memory" || status(a) != "ready" || state(b).IndexedRevision != 0 {
		t.Fatalf("A=%s B=%s", status(a), during)
	}
	idx.reconcileNow(ctx, b, false, nil)
	if status(a) != "evicted" || status(b) != "waiting_memory" {
		t.Fatalf("after lease: A=%s B=%s", status(a), status(b))
	}
	time.Sleep(time.Second)
	sample("A unloaded; policy ceiling still active")
	idx.reconcileNow(ctx, b, false, nil)
	if status(b) != "waiting_memory" {
		t.Fatal("index admitted without observed headroom")
	}
	// Restore the original budget and check recovery of both existing receipts.
	gate.ceiling = 0
	idx.reconcileNow(ctx, b, false, nil)
	if status(b) != "ready" || status(a) != "evicted" {
		t.Fatalf("after restoring budget: A=%s B=%s", status(a), status(b))
	}
	checkSymbols(b)
	// A new Hub worker sees the same files and the still-running JVM. Reuse
	// the confirmed B generation and keep A dormant.
	before := state(b).IndexedAt
	idx = newSyncIndexer(store, service, &runningJobs{})
	idx.budget = gate
	idx.setActive(map[string]bool{owner: true})
	tools.index = idx
	idx.reconcileAllNow(ctx)
	if status(a) != "evicted" || status(b) != "ready" || before == nil || !state(b).IndexedAt.Equal(*before) {
		t.Fatal("Hub recovery did not preserve the ready and evicted projects")
	}
	if _, _, err := tools.lockReadable(owner, a.project, true); err == nil {
		t.Fatal("evicted A unexpectedly readable")
	}
	idx.reconcileNow(ctx, a, false, nil)
	if status(a) != "ready" || state(a).Revision != 1 || state(b).Revision != 1 {
		t.Fatal("MCP demand did not restore A or receipts changed")
	}
	checkSymbols(a)
	end := sample("both ready")
	t.Logf("sampled cgroup peak=%d oom_kill before=%d after=%d", end.Peak, full.OOMKills, end.OOMKills)
	if end.Generation != full.Generation || end.OOMKills != full.OOMKills {
		t.Fatal("analyzer restarted or suffered an OOM kill")
	}
	for _, k := range []syncKey{a, b} {
		if err := service.unindex(ctx, filepath.Join(store.workspaces.path, k.dir())); err != nil {
			t.Fatal(err)
		}
	}
}
