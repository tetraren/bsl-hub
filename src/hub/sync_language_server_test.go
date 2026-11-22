package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Observe the first real registration request after the transport has written
// it. Neither direction of the MCP exchange is paused by the test.
type registrationObserver struct {
	written chan struct{}
	once    sync.Once
}

func (o *registrationObserver) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.GetBody != nil {
		body, err := r.GetBody()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(body)
		body.Close()
		if err != nil {
			return nil, err
		}
		if bytes.Contains(data, []byte(`"register_workspace_folder"`)) {
			trace := &httptrace.ClientTrace{WroteRequest: func(info httptrace.WroteRequestInfo) {
				if info.Err == nil {
					o.once.Do(func() { close(o.written) })
				}
			}}
			r = r.WithContext(httptrace.WithClientTrace(r.Context(), trace))
		}
	}
	return http.DefaultTransport.RoundTrip(r)
}

// Run with an isolated BSL LS sharing the test's temporary filesystem.
func TestRevisionIndexWithLanguageServer(t *testing.T) {
	endpoint := os.Getenv("BSL_TEST_MCP_URL")
	if endpoint == "" {
		t.Skip("set BSL_TEST_MCP_URL for the standalone analyzer test")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	store := openTestStore(t, t.TempDir(), t.TempDir())
	key := syncKey{"4eea0e98-3532-4d5a-952f-4ac71b16ca03", "integration"}
	if _, _, err := store.create(key); err != nil {
		t.Fatal(err)
	}
	observer := &registrationObserver{written: make(chan struct{})}
	service := &analyzer{endpoint: endpoint, client: &http.Client{Timeout: 15 * time.Second, Transport: observer}, exclusive: make(chan struct{}, 1)}
	folder := filepath.Join(store.workspaces.path, key.dir())
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if err := service.unindex(cleanup, folder); err != nil {
			t.Error(err)
		}
	}()
	idx := newSyncIndexer(store, service, &runningJobs{})
	idx.setActive(map[string]bool{key.owner: true})
	const module = "src/CommonModules/Test/Module.bsl"
	submit := func(rev int64, action, symbolName string) {
		t.Helper()
		data := "Процедура " + symbolName + "() Экспорт\nКонецПроцедуры\n"
		change := syncChange{Path: module, Action: action, Size: int64(len(data)), SHA256: hexDigest(sha256.Sum256([]byte(data)))}
		unlock := store.lock(key)
		plan, err := store.plan(ctx, key, planRequest{key.project, &rev, []syncChange{change}})
		unlock()
		if err != nil {
			t.Fatal(err)
		}
		if err = store.receive(ctx, key, plan.PlanID, module, strings.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		defer store.lock(key)()
		state, err := store.load(key)
		if err != nil {
			t.Fatal(err)
		}
		if err = store.prepareCommit(ctx, key, state); err != nil {
			t.Fatal(err)
		}
		if _, err = store.accept(key, state); err != nil {
			t.Fatal(err)
		}
	}
	check := func(revision int64, name string) {
		t.Helper()
		st, err := store.load(key)
		if err != nil || st.IndexedRevision != revision {
			t.Fatalf("indexed revision %d, wanted %d: %v", st.IndexedRevision, revision, err)
		}
		result, err := service.symbols(ctx, folder, key.project, filepath.Join(folder, filepath.FromSlash(module)), module, true)
		if err != nil || len(result.Symbols) != 1 || result.Symbols[0].Name != name {
			t.Fatalf("expected %s, got %+v: %v", name, result, err)
		}
	}
	submit(0, "add", "ПерваяВерсия")
	done := make(chan struct{})
	go func() { defer close(done); idx.reconcileProject(ctx, key, false, nil) }()
	defer func() { cancel(); <-done }()
	select {
	case <-observer.written:
	case <-done:
		t.Fatal("worker finished before registration reached BSL LS")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	started := time.Now()
	submit(1, "modify", "НоваяВерсия")
	select {
	case <-done:
		t.Log("the standalone analyzer finished registration before the second receipt")
	default:
		t.Logf("second revision accepted in %s while first registration was outstanding", time.Since(started))
	}
	<-done
	check(1, "ПерваяВерсия")
	accepted, err := store.load(key)
	if err != nil {
		t.Fatal(err)
	}
	quiet := time.NewTimer(time.Until(accepted.IndexAfter))
	defer quiet.Stop()
	select {
	case <-quiet.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	idx.reconcileProject(ctx, key, false, nil)
	check(2, "НоваяВерсия")
}
