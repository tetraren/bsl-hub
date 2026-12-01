package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type controlFixture func(*http.Request) (*http.Response, error)

func (f controlFixture) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestManagedPublicationAndRemovalProceedDuringAnotherBuild(t *testing.T) {
	store := openTestStore(t, t.TempDir(), t.TempDir())
	const owner = "4eea0e98-3532-4d5a-952f-4ac71b16ca02"
	const generation = "cb17893f-bfd2-440f-993d-fc65d2e90cee"
	a, b := syncKey{owner, "a"}, syncKey{owner, "b"}
	original, _, err := store.create(a)
	if err != nil {
		t.Fatal(err)
	}
	original.Revision = 1
	if err := store.save(a, original); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.create(b); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	var operation atomic.Pointer[string]
	control := &managedAnalyzer{base: "http://bsl" + controlPath, client: &http.Client{Transport: controlFixture(
		func(req *http.Request) (*http.Response, error) {
			var value any = analyzerWorkspace{Generation: generation, Phase: "absent"}
			if strings.HasSuffix(req.URL.Path, "/capabilities") {
				value = analyzerCapabilities{1, "fixture", generation, 8, []string{"full"}}
			} else if strings.Contains(req.URL.Path, "/a/") {
				if strings.HasSuffix(req.URL.Path, "/prepare") {
					var input struct{ OperationID string }
					if err := json.NewDecoder(req.Body).Decode(&input); err != nil {
						return nil, err
					}
					operation.Store(&input.OperationID)
					close(started)
				}
				if id := operation.Load(); id != nil {
					value = analyzerWorkspace{Generation: generation, Phase: "building", OperationID: *id}
				}
			}
			data, err := json.Marshal(value)
			if err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data))}, nil
		},
	)}}
	index := newSyncIndexer(store, &analyzer{managed: control}, &runningJobs{})
	index.setActive(map[string]bool{owner: true})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	stopped := make(chan struct{})
	go func() { defer close(stopped); index.run(ctx) }()
	defer func() { cancel(); <-stopped }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("index A did not start")
	}

	const fileName = "Module.bsl"
	content := []byte("// published B")
	lock := store.lock(b)
	base := int64(0)
	plan, planErr := store.plan(ctx, b, planRequest{b.project, &base, []syncChange{{
		Path: fileName, Action: "add", Size: int64(len(content)), SHA256: hexDigest(sha256.Sum256(content)),
	}}})
	lock()
	if planErr != nil {
		t.Fatal(planErr)
	}
	if err := store.receive(ctx, b, plan.PlanID, fileName, bytes.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	lock = store.lock(b)
	state, loadErr := store.load(b)
	if loadErr == nil {
		loadErr = store.prepareCommit(ctx, b, state)
	}
	if loadErr == nil {
		state.IndexAfter = time.Now().Add(bulkQuietTime)
		state, loadErr = store.accept(b, state)
	}
	lock()
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	index.signal(b)
	for {
		current, err := store.load(b)
		if err == nil && current.publishedRevision() == state.Revision {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("B publication waited for A's unfinished index")
		case <-time.After(20 * time.Millisecond):
		}
	}
	got, err := os.ReadFile(filepath.Join(store.workspaces.path, b.dir(), fileName))
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("B has wrong published bytes: %v", err)
	}
	lock = store.lock(b)
	err = store.beginRemoval(b, state.version(b), ctx.Err)
	lock()
	if err != nil {
		t.Fatal(err)
	}
	index.signal(b)
	if !store.removalComplete(ctx, b, state.version(b)) {
		t.Fatal("B deletion waited for A's unfinished index")
	}
	stateA, err := store.load(a)
	if err != nil || stateA.Attempt == nil || stateA.IndexedRevision != 0 {
		t.Fatalf("A's build was disrupted: %+v %v", stateA, err)
	}
}
