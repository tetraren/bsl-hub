package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestCommitDuringWorkspaceIndexing(t *testing.T) {
	k := syncKey{"4eea0e98-3532-4d5a-952f-4ac71b16ca02", "testbsl"}
	accepted := openTestStore(t, t.TempDir(), t.TempDir())
	if _, _, err := accepted.create(k); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"sub": k.owner})
	})
	service := mcp.NewServer(&mcp.Implementation{Name: "index-fixture", Version: "1"}, nil)
	type folder struct {
		URI string `json:"uri"`
	}
	type listed struct {
		Folders []folder `json:"workspaceFolders"`
	}
	type added struct {
		Folder folder `json:"workspaceFolder"`
	}
	type registration struct {
		Path string `json:"path"`
		Name string `json:"name"`
	}
	var indexURI string
	var registrationFailure string
	var mu sync.Mutex
	ready, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	mcp.AddTool(service, &mcp.Tool{Name: "list_workspace_folders"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, listed, error) {
		mu.Lock()
		defer mu.Unlock()
		result := listed{Folders: []folder{}}
		if indexURI != "" {
			result.Folders = []folder{{indexURI}}
		}
		return nil, result, nil
	})
	type removal struct {
		Folder string `json:"workspaceFolder"`
	}
	mcp.AddTool(service, &mcp.Tool{Name: "unregister_workspace_folder"}, func(context.Context, *mcp.CallToolRequest, removal) (*mcp.CallToolResult, map[string]bool, error) {
		mu.Lock()
		defer mu.Unlock()
		indexURI = ""
		return nil, map[string]bool{"stillDeclaredByRoots": false}, nil
	})
	var first sync.Once
	const module = "src/Module.bsl"
	const initial = "Процедура Первая()\nКонецПроцедуры"
	mcp.AddTool(service, &mcp.Tool{Name: "register_workspace_folder"}, func(ctx context.Context, _ *mcp.CallToolRequest, in registration) (*mcp.CallToolResult, added, error) {
		mu.Lock()
		failure := registrationFailure
		mu.Unlock()
		if failure != "" {
			return nil, added{}, errors.New(failure)
		}
		var firstErr error
		first.Do(func() {
			name := filepath.Join(in.Path, module)
			file, err := os.Open(name)
			if err != nil {
				firstErr = err
				return
			}
			defer file.Close()
			close(ready)
			select {
			case <-release:
			case <-ctx.Done():
				firstErr = ctx.Err()
				return
			case <-time.After(8 * time.Second):
				firstErr = errors.New("uploads blocked by indexer")
				return
			}
			data, err := io.ReadAll(file)
			if err != nil || string(data) != initial {
				firstErr = errors.New("open file changed")
				return
			}
			for name, want := range map[string]string{module: initial, "Meta.xml": "<rev1/>", "Old.bsl": "old"} {
				data, err := os.ReadFile(filepath.Join(in.Path, name))
				if err != nil || string(data) != want {
					firstErr = errors.New("workspace revision changed while indexing")
					return
				}
			}
			if _, err := os.Stat(filepath.Join(in.Path, "Moved.bsl")); !os.IsNotExist(err) {
				firstErr = errors.New("rename leaked into revision 1")
			}
		})
		if firstErr != nil {
			return nil, added{}, firstErr
		}
		uriPath := filepath.ToSlash(in.Path)
		if filepath.VolumeName(in.Path) != "" {
			uriPath = "/" + uriPath
		}
		uri := (&url.URL{Scheme: "file", Path: uriPath}).String()
		mu.Lock()
		indexURI = uri
		mu.Unlock()
		return nil, added{folder{uri}}, nil
	})
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return service }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	server := httptest.NewServer(mux)
	defer server.Close()
	backend := &analyzer{client: server.Client(), endpoint: server.URL + "/mcp", exclusive: make(chan struct{}, 1)}
	dir := &directory{}
	api := &syncAPI{store: accepted, dir: dir, auth: &guard{client: server.Client(), userinfo: server.URL + "/userinfo"}, upload: make(chan struct{}, 4), index: newSyncIndexer(accepted, backend, &dir.jobs)}
	digest := func(v string) string { return hexDigest(sha256.Sum256([]byte(v))) }
	type edit struct{ name, action, value string }
	request := func(method, target string, h http.HandlerFunc, body []byte, want int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, target, bytes.NewReader(body))
		r = r.WithContext(context.WithValue(t.Context(), identityKey{}, identity{k.owner, "test"}))
		if strings.HasPrefix(target, "/sync/v1/batch?") {
			r.Header.Set("Content-Encoding", "zstd")
		}
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != want {
			t.Fatalf("%s %s returned %d: %s", method, target, w.Code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	commit := func(base int64, more bool, edits ...edit) {
		t.Helper()
		var changes []syncChange
		for _, e := range edits {
			c := syncChange{Path: e.name, Action: e.action}
			if e.action == "delete" {
				c.PreviousSHA256 = digest(e.value)
			} else {
				c.Size = int64(len(e.value))
				c.SHA256 = digest(e.value)
			}
			changes = append(changes, c)
		}
		body, _ := json.Marshal(planRequest{Project: k.project, BaseRevision: &base, Changes: changes})
		var plan planResult
		if err := json.Unmarshal(request("POST", "/sync/v1/plan", api.plan, body, 200), &plan); err != nil {
			t.Fatal(err)
		}
		query := url.Values{"project": {k.project}, "planId": {plan.PlanID}}
		var records []byte
		var count uint16
		for _, e := range edits {
			if e.action == "delete" {
				continue
			}
			count++
			records = binary.BigEndian.AppendUint16(records, uint16(len(e.name)))
			records = binary.BigEndian.AppendUint32(records, uint32(len(e.value)))
			records = append(append(records, e.name...), e.value...)
		}
		encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
		if err != nil {
			t.Fatal(err)
		}
		defer encoder.Close()
		raw := append(binary.BigEndian.AppendUint16([]byte(batchMagic), count), records...)
		request("PUT", "/sync/v1/batch?"+query.Encode(), api.batch, encoder.EncodeAll(raw, nil), 204)
		body, _ = json.Marshal(map[string]string{"project": k.project, "planId": plan.PlanID})
		var status syncStatus
		endpoint := "/sync/v1/commit"
		if more {
			endpoint += "?more=1"
		}
		if err := json.Unmarshal(request("POST", endpoint, api.commit, body, 200), &status); err != nil || status.Revision != base+1 {
			t.Fatalf("commit %+v, %v", status, err)
		}
		retry := request("POST", endpoint, api.commit, body, 200)
		var again syncStatus
		if err := json.Unmarshal(retry, &again); err != nil || again.Revision != status.Revision {
			t.Fatalf("lost receipt retry: %s", retry)
		}
	}
	api.index.setActive(map[string]bool{k.owner: true})
	commit(0, false, edit{module, "add", initial}, edit{"Meta.xml", "add", "<rev1/>"}, edit{"Old.bsl", "add", "old"})
	st, err := accepted.load(k)
	if err != nil || time.Until(st.IndexAfter) <= 0 {
		t.Fatal("single commit did not start quiet period", err)
	}
	unavailable := &analyzer{client: server.Client(), endpoint: server.URL + "/offline", exclusive: make(chan struct{}, 1)}
	blocked := newSyncIndexer(accepted, unavailable, &dir.jobs)
	blocked.setActive(map[string]bool{k.owner: true})
	blocked.reconcileNow(t.Context(), k, false, nil)
	st, err = accepted.load(k)
	if err != nil || len(st.Pending) != 1 || blocked.status(k, st).PublicationState != "waiting_workspace" {
		t.Fatalf("lost publication before confirming workspace release: %+v, %v", st, err)
	}
	api.index.budget = &memoryGate{file: filepath.Join(t.TempDir(), "missing-metrics")}
	api.index.reconcileNow(t.Context(), k, false, nil)
	st, err = accepted.load(k)
	if err != nil || st.publishedRevision() != 1 || len(st.Pending) != 0 || st.IndexedRevision != 0 {
		t.Fatalf("publication during the index quiet period without JVM metrics: %+v, %v", st, err)
	}
	api.index.budget = nil
	st.IndexAfter = time.Now().Add(-time.Second)
	if err := accepted.save(k, st); err != nil {
		t.Fatal(err)
	}
	go func() { defer close(done); api.index.reconcileNow(t.Context(), k, false, nil) }()
	select {
	case <-ready:
		if s := api.index.status(k, st); !s.Indexing || s.IndexState != "pending" {
			t.Fatalf("missing active registration: %+v", s)
		}
	case <-done:
		t.Fatal("indexing never reached the analyzer")
	case <-time.After(5 * time.Second):
		t.Fatal("analysis timed out")
	}
	commit(1, true, edit{module, "modify", strings.Repeat("x", 768<<10)}, edit{"Meta.xml", "modify", "<rev2/>"}, edit{"Old.bsl", "delete", "old"}, edit{"Moved.bsl", "add", "old"})
	st, err = accepted.load(k)
	if err != nil || time.Until(st.IndexAfter) <= 0 {
		t.Fatal("missing durable bulk delay", err)
	}
	previousDeadline := st.IndexAfter
	commit(2, false, edit{module, "modify", "version 3"}, edit{"Meta.xml", "delete", "<rev2/>"}, edit{"Old.bsl", "add", "recreated"})
	close(release)
	<-done
	st, err = accepted.load(k)
	if err != nil || st.IndexedRevision != 1 || st.Revision != 3 || !st.IndexAfter.After(previousDeadline) || len(st.Pending) != 2 {
		t.Fatalf("index clobbered receipts: %+v, %v", st, err)
	}
	if api.index.status(k, st).IndexState == "ready" {
		t.Fatal("revision 3 reported ready before analysis")
	}
	// A fresh store and worker have only the durable journal and analyzer workspace.
	reopened := openTestStore(t, accepted.workspaces.path, accepted.state.Name())
	worker := newSyncIndexer(reopened, backend, &dir.jobs)
	worker.setActive(map[string]bool{k.owner: true})
	status := worker.status(k, st)
	if status.Revision != 3 || status.PublishedRevision != 1 || status.IndexedRevision != 1 || status.PublicationState != "pending" {
		t.Fatalf("accepted prefix after restart: %+v", status)
	}
	// Replay an interruption after one replacement but before its journal entry
	// was removed. The last fully published revision is still 1.
	p, err := reopened.readAcceptedPlan(k, st.Pending[0])
	if err != nil {
		t.Fatal(err)
	}
	repo, err := reopened.openProject(k)
	if err != nil {
		t.Fatal(err)
	}
	err = reopened.applyChange(repo, k, p, 0, p.Changes[0])
	repo.Close()
	if err != nil {
		t.Fatal(err)
	}
	st.WritingTree = true
	st.IndexAfter = time.Now().Add(-time.Second)
	if err := reopened.save(k, st); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "sample.json")
	sample := memorySample{Generation: "jvm", Timestamp: time.Now().UnixMilli(), Limit: 1024 * mib, Current: 1000 * mib, Headroom: 24 * mib, HeapMax: 700 * mib}
	data, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	worker.budget = &memoryGate{file: file, ceiling: sample.Current}
	worker.reconcileNow(t.Context(), k, true, nil)
	st, err = reopened.load(k)
	status = worker.status(k, st)
	if err != nil || status.PublishedRevision != 3 || status.PublishedVersion != status.Version ||
		status.IndexedRevision != 1 || status.IndexState != "waiting_memory" || status.PublicationState != "ready" || len(st.Pending) != 0 {
		t.Fatalf("published under memory pressure: %+v, %v", status, err)
	}
	worker.budget = nil
	worker.reconcileNow(t.Context(), k, false, nil)
	st, err = reopened.load(k)
	if err != nil || len(st.Pending) != 0 || st.IndexedRevision != 3 || worker.status(k, st).IndexState != "ready" {
		t.Fatalf("recovery: %+v, %v", st, err)
	}
	for name, want := range map[string]string{module: "version 3", "Moved.bsl": "old", "Old.bsl": "recreated"} {
		b, err := os.ReadFile(filepath.Join(reopened.workspaces.path, k.dir(), name))
		if err != nil || string(b) != want {
			t.Fatalf("revision 3 mismatch at %s: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(reopened.workspaces.path, k.dir(), "Meta.xml")); !os.IsNotExist(err) {
		t.Fatalf("missing deletion: %v", err)
	}

	// A lost workspace forces another registration of the same revision.
	// Restart the Hub worker between attempts to exercise the durable schedule.
	mu.Lock()
	indexURI, registrationFailure = "", "java.lang.OutOfMemoryError: Java heap space"
	mu.Unlock()
	for n, reason := range []string{"out_of_memory", "registration"} {
		worker = newSyncIndexer(reopened, backend, &dir.jobs)
		worker.setActive(map[string]bool{k.owner: true})
		worker.reconcileNow(t.Context(), k, true, nil)
		st, err = reopened.load(k)
		if err != nil || len(st.IndexFailures) != n+1 {
			t.Fatalf("missing failure receipt: %+v, %v", st, err)
		}
		f := st.IndexFailures[n]
		if f.ID != int64(n+1) || f.Reason != reason || st.retryDue().Sub(f.At) != time.Duration(20<<n)*time.Second {
			t.Fatalf("incorrect failure or retry: %+v", st)
		}
		if _, ready := worker.nextRevision(t.Context(), k, false, nil); ready {
			t.Fatal("retried before the scheduled time")
		}
		st.IndexRetryAt = time.Now().Add(-time.Second)
		if err := reopened.save(k, st); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		registrationFailure = "workspace unavailable"
		mu.Unlock()
	}
	mu.Lock()
	registrationFailure = ""
	mu.Unlock()
	worker.reconcileNow(t.Context(), k, true, nil)
	st, err = reopened.load(k)
	if err != nil || !st.IndexRetryAt.IsZero() || st.ConsecutiveFailures != 0 || len(st.IndexFailures) != 2 || worker.status(k, st).IndexState != "ready" {
		t.Fatalf("retry did not recover: %+v, %v", st, err)
	}
}

func TestInterruptedBulkTransferIndexesLastReceiptAfterIdle(t *testing.T) {
	k := syncKey{"4eea0e98-3532-4d5a-952f-4ac71b16ca02", "bulk"}
	store := openTestStore(t, t.TempDir(), t.TempDir())
	state, _, err := store.create(k)
	if err != nil {
		t.Fatal(err)
	}
	state.Revision = 1
	past := time.Now().Add(-time.Minute)
	state.IndexAfter = past
	if err := store.save(k, state); err != nil {
		t.Fatal(err)
	}
	req := planRequest{k.project, &state.Revision, []syncChange{{Path: "next.bsl", Action: "add", Size: 1, SHA256: hexDigest(sha256.Sum256([]byte("x")))}}}
	p, err := store.plan(t.Context(), k, req)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.load(k)
	if err != nil || !state.IndexAfter.After(time.Now()) {
		t.Fatal("new plan did not extend bulk wait", err)
	}
	state.IndexAfter = past
	if err := store.save(k, state); err != nil {
		t.Fatal(err)
	}
	if _, err = store.plan(t.Context(), k, req); err != nil {
		t.Fatal(err)
	}
	if err = store.receive(t.Context(), k, p.PlanID, "next.bsl", bytes.NewReader([]byte("x"))); err != nil {
		t.Fatal(err)
	}
	worker := newSyncIndexer(store, nil, &runningJobs{})
	worker.setActive(map[string]bool{k.owner: true})
	if _, ready := worker.nextRevision(t.Context(), k, false, nil); ready || !worker.scheduled[k].due.After(time.Now()) {
		t.Fatal("new bytes did not extend the idle period")
	}
	name := filepath.Join(store.state.Name(), stageFile(k, p.PlanID, 0))
	if err := os.Chtimes(name, past, past); err != nil {
		t.Fatal(err)
	}
	current, ready := worker.nextRevision(t.Context(), k, false, nil)
	if !ready || current.Revision != 1 || current.Plan == nil || !current.IndexAfter.Equal(past) {
		t.Fatalf("did not select last accepted revision after idle: %+v", current)
	}
}
