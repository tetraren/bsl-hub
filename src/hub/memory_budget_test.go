package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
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
