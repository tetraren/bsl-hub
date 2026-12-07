package main

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"time"
)

var errProjectAbsent = errors.New("sync project has already been removed")

const removalRetry = 300 * time.Millisecond

func (a *syncAPI) removeProject(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	k, ok := requestProject(w, r, query.Get("project"))
	if !ok {
		return
	}
	if expectedOwner := query.Get("owner"); expectedOwner != "" && expectedOwner != k.owner {
		http.Error(w, "project belongs to a different BSL account", http.StatusForbidden)
		return
	}
	version := query.Get("version")
	if version != "absent" && !digestPattern.MatchString(version) {
		http.Error(w, "project version is required", http.StatusBadRequest)
		return
	}

	ctx, finish := a.dir.jobs.start(r.Context(), k.owner)
	defer finish()
	user, _ := currentIdentity(ctx)
	if err := a.auth.check(ctx, user); err != nil {
		syncError(w, err)
		return
	}
	unlock := a.store.lock(k)
	err := a.store.beginRemoval(k, version, ctx.Err)
	unlock()
	if errors.Is(err, errProjectAbsent) {
		// A retry after a completed deletion is safe.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		syncError(w, err)
		return
	}
	// The worker will finish the durable marker even when this connection
	// closes. Poll only the short journal receipt, not the analyzer or tree.
	a.index.signal(k)
	wait, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	if a.store.removalComplete(wait, k, version) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	syncError(w, errDeleting)
}

func (s *syncStore) removalComplete(ctx context.Context, k syncKey, version string) bool {
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		unlock := s.lock(k)
		state, err := s.load(k)
		done := err == nil && state.version(k) != version
		if errors.Is(err, fs.ErrNotExist) {
			exists, checkErr := projectDirExists(s.workspaces.root, k)
			done = checkErr == nil && !exists
		}
		unlock()
		if done {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
	}
}

// A missing project is success only if no unmanaged workspace with that name exists.
func (s *syncStore) beginRemoval(k syncKey, version string, authorize func() error) error {
	stateExists, err := projectDirExists(s.state, k)
	if err != nil {
		return err
	}
	workspaceExists, err := projectDirExists(s.workspaces.root, k)
	if err != nil {
		return err
	}
	if !stateExists {
		if workspaceExists {
			return errNotManaged
		}
		return errProjectAbsent
	}
	state, err := s.load(k)
	if errors.Is(err, fs.ErrNotExist) {
		if workspaceExists {
			return errNotManaged
		}
		return errProjectAbsent
	}
	if err != nil {
		return err
	}
	if state.version(k) != version {
		return errSyncConflict
	}
	if err := authorize(); err != nil {
		return err
	}
	if state.Deleting {
		return nil
	}
	state.Deleting = true
	return s.save(k, state)
}

func projectDirExists(root *os.Root, k syncKey) (bool, error) {
	if !k.valid() {
		return false, errUnknownProject
	}
	for _, name := range []string{k.owner, k.dir()} {
		info, err := root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if !info.IsDir() {
			return false, errNotManaged
		}
	}
	return true, nil
}

// The caller owns the project and owner views. Uploads and registration
// are sealed by the durable marker while the tree and cache are removed.
func (i *syncIndexer) finishRemoval(ctx context.Context, k syncKey, state syncState) error {
	defer i.store.lockSource(k)()
	if err := syncDirectory(i.store.state, k.dir()); err != nil {
		return err
	}
	folder := filepath.Join(i.store.workspaces.path, k.dir())
	wasHelp := state.IndexMode == platformHelpMode
	if !wasHelp {
		if ok, _, _ := isPlatformHelpOnlyDir(folder); ok {
			wasHelp = true
		}
	}
	if state.IndexMode != platformHelpMode {
		if err := i.analyzer.releaseWorkspace(ctx, k, state, folder, true); err != nil {
			return err
		}
	}
	if err := i.store.removeProjectFiles(k, state); err != nil {
		return err
	}
	i.mu.Lock()
	delete(i.progress, k)
	delete(i.resident, k)
	delete(i.demand, k)
	i.mu.Unlock()
	if wasHelp {
		i.signalOwnerProjects(k.owner, k.project)
	}
	return nil
}

func (s *syncStore) removeProjectFiles(k syncKey, deletion syncState) error {
	workspace := s.workspaces.root
	exists, err := projectDirExists(workspace, k)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if exists {
		if err := workspace.RemoveAll(k.dir()); err != nil {
			return err
		}
	}
	// A retry must also fsync a directory whose entries were removed just before a crash.
	if err := syncDirectory(workspace, k.owner); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	entries, err := fs.ReadDir(s.state.FS(), k.dir())
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != "state.json" {
			if err := s.state.RemoveAll(path.Join(k.dir(), entry.Name())); err != nil {
				return err
			}
		}
	}
	// The marker is the final receipt. Serialize only its removal against
	// recreating the same name or another DELETE.
	defer s.lock(k)()
	current, err := s.load(k)
	if err != nil {
		return err
	}
	if !current.Deleting || current.Instance != deletion.Instance || current.Revision != deletion.Revision {
		return errSyncConflict
	}
	if err := s.state.RemoveAll(k.dir()); err != nil {
		return err
	}
	return syncDirectory(s.state, k.owner)
}
