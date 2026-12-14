package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

type syncAPI struct {
	discovery http.Handler
	store     *syncStore
	auth      *guard
	dir       *directory
	index     *syncIndexer
	data      *dataHub
	upload    chan struct{}
}

func registerSync(ctx context.Context, mux *http.ServeMux, store *workspaces, dir *directory, issuer string) (*syncAPI, error) {
	clientID := os.Getenv("SYNC_CLIENT_ID")
	if clientID == "" {
		return nil, nil
	}
	if len(clientID) > 128 || strings.ContainsAny(clientID, ":/ \t\r\n") {
		return nil, errors.New("invalid sync client ID")
	}
	base, err := url.Parse(os.Getenv("SYNC_RESOURCE"))
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
		base.RawQuery != "" || base.Fragment != "" || !strings.HasSuffix(base.Path, "/sync") ||
		base.Path != strings.TrimRight(base.EscapedPath(), "/") {
		return nil, errors.New("invalid sync resource")
	}
	state, err := os.OpenRoot(os.Getenv("SYNC_STATE_ROOT"))
	if err != nil {
		return nil, fmt.Errorf("sync state root: %w", err)
	}
	files := &syncStore{state: state, workspaces: store}
	auth := newGuard(ctx, clientID, issuer, base, organization, syncScope)
	auth.strictAudience = clientID
	index := newSyncIndexer(files, dir.analyzer, &dir.jobs)
	index.budget, err = configuredMemoryGate()
	if err != nil {
		state.Close()
		return nil, err
	}
	api := &syncAPI{store: files, auth: auth, dir: dir, index: index, upload: make(chan struct{}, 4)}
	dir.syncIndex = index
	api.routes(mux, base.Path)
	metadata := protectedResourceMetadata(base, issuer, syncScope, clientID)
	mux.HandleFunc("GET "+base.Path, metadata)
	mux.HandleFunc("GET "+metadataPath(base), metadata)
	return api, nil
}

func (a *syncAPI) routes(mux *http.ServeMux, base string) {
	v1 := http.NewServeMux()
	v1.HandleFunc("GET "+base+"/v1/list_bsl_servers", func(w http.ResponseWriter, r *http.Request) {
		if a.discovery == nil {
			http.Error(w, "discovery unavailable", http.StatusServiceUnavailable)
			return
		}
		a.discovery.ServeHTTP(w, r)
	})
	v1.HandleFunc("POST "+base+"/v1/projects", a.projects)
	v1.HandleFunc("DELETE "+base+"/v1/projects", a.removeProject)
	v1.HandleFunc("POST "+base+"/v1/plan", a.plan)
	v1.HandleFunc("PUT "+base+"/v1/files", a.files)
	v1.HandleFunc("PUT "+base+"/v1/batch", a.batch)
	v1.HandleFunc("POST "+base+"/v1/commit", a.commit)
	v1.HandleFunc("GET "+base+"/v1/status", a.status)
	v1.HandleFunc("GET "+base+dataRelaySyncSubpath, func(w http.ResponseWriter, r *http.Request) {
		if a.data == nil {
			http.Error(w, "data relay unavailable", http.StatusServiceUnavailable)
			return
		}
		user, _ := currentIdentity(r.Context())
		a.data.handleRelayHTTP(user.subject, w, r)
	})
	v1.HandleFunc("GET "+base+"/v1/data-sources", func(w http.ResponseWriter, r *http.Request) {
		if a.data == nil {
			writeSyncJSON(w, http.StatusOK, map[string]any{"direct_enabled": false, "sources": []dataSourceManageItem{}})
			return
		}
		user, _ := currentIdentity(r.Context())
		a.data.handleListManageHTTP(user.subject, w, r)
	})
	v1.HandleFunc("POST "+base+"/v1/data-sources/test", func(w http.ResponseWriter, r *http.Request) {
		if a.data == nil {
			writeSyncJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "data hub unavailable"})
			return
		}
		user, _ := currentIdentity(r.Context())
		a.data.handleTestDirectHTTP(user.subject, w, r)
	})
	v1.HandleFunc("PUT "+base+"/v1/data-sources/{id}", func(w http.ResponseWriter, r *http.Request) {
		if a.data == nil {
			writeSyncJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "data hub unavailable"})
			return
		}
		user, _ := currentIdentity(r.Context())
		a.data.handlePutDirectHTTP(user.subject, r.PathValue("id"), w, r)
	})
	v1.HandleFunc("DELETE "+base+"/v1/data-sources/{id}", func(w http.ResponseWriter, r *http.Request) {
		if a.data == nil {
			writeSyncJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "data hub unavailable"})
			return
		}
		user, _ := currentIdentity(r.Context())
		a.data.handleDeleteDirectHTTP(user.subject, r.PathValue("id"), w, r)
	})
	mux.Handle(base+"/v1/", a.auth.authorize(http.NewCrossOriginProtection().Handler(v1)))
}

func writeSyncJSON(w http.ResponseWriter, code int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}

func readSyncJSON(w http.ResponseWriter, r *http.Request, data any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(data) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
		http.Error(w, "invalid JSON request", http.StatusBadRequest)
		return false
	}
	return true
}

func syncError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, errUnknownProject):
		http.Error(w, "unknown sync project", http.StatusNotFound)
	case errors.Is(err, errSyncConflict), errors.Is(err, errNotManaged), errors.Is(err, errNeedsBytes):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, errContent):
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
	case errors.Is(err, errAccessDenied):
		http.Error(w, "access denied", http.StatusUnauthorized)
	case errors.Is(err, errDeleting):
		http.Error(w, errDeleting.Error(), http.StatusServiceUnavailable)
	case errors.Is(err, errApplying), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		http.Error(w, "sync temporarily unavailable", http.StatusServiceUnavailable)
	default:
		log.Printf("sync request failed: %v", err)
		http.Error(w, "sync storage temporarily unavailable", http.StatusServiceUnavailable)
	}
}

func requestProject(w http.ResponseWriter, r *http.Request, project string) (syncKey, bool) {
	user, ok := currentIdentity(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return syncKey{}, false
	}
	k := syncKey{user.subject, project}
	if !k.valid() {
		http.Error(w, "invalid project", http.StatusBadRequest)
		return syncKey{}, false
	}
	return k, true
}

func (a *syncAPI) projects(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Project string `json:"project"`
	}
	if !readSyncJSON(w, r, &in) {
		return
	}
	k, ok := requestProject(w, r, in.Project)
	if !ok {
		return
	}
	defer a.store.lock(k)()
	state, created, err := a.store.create(k)
	if err != nil {
		syncError(w, err)
		return
	}
	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}
	writeSyncJSON(w, code, a.index.status(k, state))
}

func (a *syncAPI) plan(w http.ResponseWriter, r *http.Request) {
	var in planRequest
	if !readSyncJSON(w, r, &in) {
		return
	}
	k, ok := requestProject(w, r, in.Project)
	if !ok {
		return
	}
	if in.BaseRevision == nil || *in.BaseRevision < 0 {
		http.Error(w, "baseRevision is required", http.StatusBadRequest)
		return
	}
	if err := validateChanges(in.Changes); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer a.store.lock(k)()
	result, err := a.store.plan(r.Context(), k, in)
	if err != nil {
		syncError(w, err)
		return
	}
	result.BatchUpload = true
	result.BatchMaxFileBytes = maxBatchFileSize
	writeSyncJSON(w, http.StatusOK, result)
}

func (a *syncAPI) files(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	k, ok := requestProject(w, r, query.Get("project"))
	if !ok {
		return
	}
	id, file := query.Get("planId"), query.Get("path")
	if !digestPattern.MatchString(id) || !validSyncPath(file) {
		http.Error(w, "invalid plan or file path", http.StatusBadRequest)
		return
	}
	encoding := r.Header.Get("Content-Encoding")
	if !slices.Contains([]string{"", "identity", "zstd"}, encoding) {
		http.Error(w, "unsupported Content-Encoding", http.StatusUnsupportedMediaType)
		return
	}
	a.readUpload(w, r, k, id, maxUploadBody, encoding, func(ctx context.Context, input io.Reader) error {
		return a.store.receive(ctx, k, id, file, input)
	})
}

func (a *syncAPI) readUpload(w http.ResponseWriter, r *http.Request, k syncKey, id string, limit int64, encoding string, receive func(context.Context, io.Reader) error) {
	if r.ContentLength > limit {
		http.Error(w, "upload exceeds limit", http.StatusRequestEntityTooLarge)
		return
	}
	select {
	case a.upload <- struct{}{}:
		defer func() { <-a.upload }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "upload slots busy", http.StatusServiceUnavailable)
		return
	}
	ctx, finish := a.dir.jobs.start(r.Context(), k.owner)
	defer finish()
	controller := http.NewResponseController(w)
	// The server's general read deadline must not consume the upload budget
	// while the plan is being admitted.
	_ = controller.SetReadDeadline(time.Time{})
	complete, err := a.store.beginUpload(ctx, k, id)
	if err != nil {
		syncError(w, err)
		return
	}
	defer complete()
	_ = controller.SetReadDeadline(time.Now().Add(35 * time.Second))
	stop := context.AfterFunc(ctx, func() { _ = controller.SetReadDeadline(time.Now()) })
	defer stop()
	body := http.MaxBytesReader(w, r.Body, limit)
	defer body.Close()
	var input io.Reader = body
	if encoding == "zstd" {
		decoder, err := zstd.NewReader(body, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(8<<20))
		if err != nil {
			syncError(w, errContent)
			return
		}
		defer decoder.Close()
		input = decoder
	}
	if err := receive(ctx, input); err != nil {
		var overflow *http.MaxBytesError
		var networkError net.Error
		switch {
		case ctx.Err() != nil:
			syncError(w, ctx.Err())
		case errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &networkError) && networkError.Timeout():
			http.Error(w, "upload body read timed out", http.StatusRequestTimeout)
		case errors.As(err, &overflow), errors.Is(err, errBatchTooLarge):
			http.Error(w, "upload exceeds limit", http.StatusRequestEntityTooLarge)
		case errors.Is(err, errBatchFormat):
			http.Error(w, err.Error(), http.StatusBadRequest)
		default:
			syncError(w, err)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *syncAPI) commit(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Project string `json:"project"`
		PlanID  string `json:"planId"`
	}
	if !readSyncJSON(w, r, &in) {
		return
	}
	k, ok := requestProject(w, r, in.Project)
	if !ok {
		return
	}
	if !digestPattern.MatchString(in.PlanID) {
		http.Error(w, "invalid plan ID", http.StatusBadRequest)
		return
	}
	ctx, finish := a.dir.jobs.start(r.Context(), k.owner)
	defer finish()
	defer a.index.signal(k)
	defer a.store.lock(k)()
	state, err := a.store.load(k)
	if err != nil {
		syncError(w, err)
		return
	}
	if state.Deleting {
		syncError(w, errDeleting)
		return
	}
	if state.Applying {
		syncError(w, errApplying)
		return
	}
	if state.LastPlanID == in.PlanID {
		writeSyncJSON(w, http.StatusOK, a.index.status(k, state))
		return
	}
	if state.Plan == nil || state.Plan.ID != in.PlanID || !time.Now().Before(state.Plan.ExpiresAt) {
		syncError(w, errSyncConflict)
		return
	}
	if err := a.store.prepareCommit(ctx, k, state); err != nil {
		syncError(w, err)
		return
	}
	user, _ := currentIdentity(ctx)
	if err := a.auth.check(ctx, user); err != nil {
		syncError(w, err)
		return
	}
	if err := ctx.Err(); err != nil {
		syncError(w, err)
		return
	}
	state.IndexAfter = time.Now().UTC().Add(bulkQuietTime)
	state, err = a.store.accept(k, state)
	if err != nil {
		syncError(w, err)
		return
	}
	if !a.store.workspaces.hasProject(k.owner, k.project) {
		syncError(w, errUnknownProject)
		return
	}
	writeSyncJSON(w, http.StatusOK, a.index.status(k, state))
}

func (a *syncAPI) status(w http.ResponseWriter, r *http.Request) {
	k, ok := requestProject(w, r, r.URL.Query().Get("project"))
	if !ok {
		return
	}
	state, err := a.store.load(k)
	if err != nil {
		syncError(w, err)
		return
	}
	// A removal needs the manifest version even when the workspace has vanished.
	if r.URL.Query().Get("intent") != "remove" && !state.Deleting && !a.store.workspaces.hasProject(k.owner, k.project) {
		syncError(w, errUnknownProject)
		return
	}
	writeSyncJSON(w, http.StatusOK, a.index.status(k, state))
}
