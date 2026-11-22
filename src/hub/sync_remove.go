package main

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"time"
)

var errProjectAbsent = errors.New("sync project has already been removed")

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
	defer a.index.signal()
	defer a.store.lock(k)()
	user, _ := currentIdentity(ctx)
	err := a.store.beginRemoval(k, version, func() error {
		if err := a.auth.check(ctx, user); err != nil {
			return err
		}
		return ctx.Err()
	})
	if errors.Is(err, errProjectAbsent) {
		// A retry after a completed deletion is safe.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		syncError(w, err)
		return
	}
	// The marker is durable. A busy index or MCP reader can finish and the
	// reconciliation worker will complete the deletion. Never wait for the
	// tree while holding the receipt lock.
	view, release := a.store.projectLocks(k)
	defer release()
	if !view.tree.TryLock() {
		syncError(w, errDeleting)
		return
	}
	defer view.tree.Unlock()
	if err := a.index.finishRemoval(ctx, k); err != nil {
		log.Printf("sync project removal will retry: %v", err)
		syncError(w, errDeleting)
		return
	}
	w.WriteHeader(http.StatusNoContent)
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
	if state.Applying {
		return errApplying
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

// The caller holds the project lock. The marker remains until the index,
// workspace and staged uploads are gone, so a restart can finish the removal.
func (i *syncIndexer) finishRemoval(ctx context.Context, k syncKey) error {
	if err := syncDirectory(i.store.state, k.dir()); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := i.analyzer.unindex(ctx, filepath.Join(i.store.workspaces.path, k.owner, k.project)); err != nil {
		return err
	}
	if err := i.store.removeProjectFiles(k); err != nil {
		return err
	}
	i.mu.Lock()
	delete(i.progress, k)
	delete(i.resident, k)
	delete(i.demand, k)
	i.mu.Unlock()
	return nil
}

func (s *syncStore) removeProjectFiles(k syncKey) error {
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
	// state.json is the last remaining entry. Before its removal, both the
	// index and the server copy have already been removed durably.
	if err := s.state.RemoveAll(k.dir()); err != nil {
		return err
	}
	return syncDirectory(s.state, k.owner)
}
