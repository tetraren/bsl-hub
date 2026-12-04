package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestSyncOAuthDiscoveryAtResourceURL(t *testing.T) {
	const resource = "https://hub.example.test/bsl/sync"
	const issuer = "https://hub.example.test/bsl/auth/orgs/bsl"
	const clientID = "public-native-client"
	t.Setenv("SYNC_CLIENT_ID", clientID)
	t.Setenv("SYNC_RESOURCE", resource)
	t.Setenv("SYNC_STATE_ROOT", t.TempDir())
	t.Setenv("JWKS", issuer+"/.well-known/jwks")
	t.Setenv("USERINFO", issuer+"/userinfo")
	mux := http.NewServeMux()
	api, err := registerSync(t.Context(), mux, &workspaces{}, &directory{}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { api.store.state.Close() })
	want := map[string]any{
		"resource": resource, "authorization_servers": []any{issuer}, "scopes_supported": []any{syncScope},
		"bearer_methods_supported": []any{"header"}, "client_id": clientID, "hub_version": hubVersion,
	}
	for _, urlPath := range []string{"/bsl/sync", "/.well-known/oauth-protected-resource/bsl/sync"} {
		resp := httptest.NewRecorder()
		mux.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, urlPath, nil))
		got := map[string]any{}
		if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: HTTP %d, %s", urlPath, resp.Code, resp.Body.String())
		}
	}
}

type observedReadDeadlines struct {
	*httptest.ResponseRecorder
	deadlines chan time.Time
}

func (w observedReadDeadlines) SetReadDeadline(deadline time.Time) error {
	w.deadlines <- deadline
	return nil
}

func TestUploadStartsReadDeadlineAfterAdmission(t *testing.T) {
	api, k, target := testUploadRequest(t)
	req := httptest.NewRequest(http.MethodPut, "/sync/v1/files?"+target, strings.NewReader("x"))
	req = req.WithContext(context.WithValue(t.Context(), identityKey{}, identity{k.owner, "test"}))
	w := observedReadDeadlines{httptest.NewRecorder(), make(chan time.Time, 3)}

	unlock := api.store.lock(k)
	locked := true
	defer func() {
		if locked {
			unlock()
		}
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		api.files(w, req)
	}()
	select {
	case deadline := <-w.deadlines:
		if !deadline.IsZero() {
			t.Fatal("upload deadline set before waiting for admission")
		}
	case <-time.After(time.Second):
		t.Fatal("general request deadline was not cleared")
	}
	select {
	case deadline := <-w.deadlines:
		t.Fatalf("upload deadline set while waiting for admission: %v", deadline)
	case <-time.After(25 * time.Millisecond):
	}
	unlock()
	locked = false
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("upload did not finish")
	}
	if w.Code != http.StatusNoContent || len(w.deadlines) != 1 || !(<-w.deadlines).After(time.Now()) {
		t.Fatalf("accepted upload returned %d and did not set a body deadline", w.Code)
	}
}

func TestUploadReadTimeoutIsNotAContentError(t *testing.T) {
	api, k, target := testUploadRequest(t)
	for _, test := range []struct {
		name, encoding string
		handle         http.HandlerFunc
	}{
		{"files", "", api.files},
		{"batch", "zstd", api.batch},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/sync/v1/"+test.name+"?"+target, iotest.ErrReader(os.ErrDeadlineExceeded))
			req.Header.Set("Content-Encoding", test.encoding)
			req = req.WithContext(context.WithValue(t.Context(), identityKey{}, identity{k.owner, "test"}))
			w := httptest.NewRecorder()
			test.handle(w, req)
			if w.Code != http.StatusRequestTimeout || w.Body.String() != "upload body read timed out\n" {
				t.Fatalf("timed-out upload returned %d: %s", w.Code, w.Body)
			}
		})
	}
}

func testUploadRequest(t *testing.T) (*syncAPI, syncKey, string) {
	t.Helper()
	k := syncKey{"4eea0e98-3532-4d5a-952f-4ac71b16ca02", "upload"}
	store := openTestStore(t, t.TempDir(), t.TempDir())
	state, _, err := store.create(k)
	if err != nil {
		t.Fatal(err)
	}
	change := syncChange{Path: "Test.bsl", Action: "add", Size: 1, SHA256: hexDigest(sha256.Sum256([]byte("x")))}
	p, err := store.plan(t.Context(), k, planRequest{k.project, &state.Revision, []syncChange{change}})
	if err != nil {
		t.Fatal(err)
	}
	target := url.Values{"project": {k.project}, "planId": {p.PlanID}, "path": {change.Path}}.Encode()
	return &syncAPI{store: store, dir: &directory{}, upload: make(chan struct{}, 4)}, k, target
}
