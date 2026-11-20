package main

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"path/filepath"
	"sync"
	"time"
)

type indexProgress struct {
	revision int64
	state    string
}

type syncIndexer struct {
	store    *syncStore
	analyzer *analyzer
	jobs     *runningJobs
	wakeup   chan struct{}

	mu       sync.RWMutex
	active   map[string]bool
	progress map[syncKey]indexProgress
}

func newSyncIndexer(store *syncStore, analyzer *analyzer, jobs *runningJobs) *syncIndexer {
	return &syncIndexer{store: store, analyzer: analyzer, jobs: jobs,
		wakeup: make(chan struct{}, 1), progress: make(map[syncKey]indexProgress)}
}

func (i *syncIndexer) signal() {
	select {
	case i.wakeup <- struct{}{}:
	default:
	}
}

func (i *syncIndexer) setActive(active map[string]bool) {
	i.mu.Lock()
	i.active = active
	for k := range i.progress {
		if !active[k.owner] {
			delete(i.progress, k)
		}
	}
	i.mu.Unlock()
	i.signal()
}

func (i *syncIndexer) status(k syncKey, state syncState) syncStatus {
	result := syncStatus{
		Project: k.project, Owner: k.owner, Revision: state.Revision,
		Version:    state.version(k),
		LastPlanID: state.LastPlanID, SyncState: "ready", IndexState: "pending",
		IndexedRevision: state.IndexedRevision, IndexedAt: state.IndexedAt,
	}
	switch {
	case state.Deleting:
		result.SyncState, result.IndexState = "deleting", "empty"
		return result
	case state.Applying:
		result.SyncState = "recovering"
		return result
	case state.Plan != nil && time.Now().Before(state.Plan.ExpiresAt):
		result.SyncState = "uploading"
	}
	if state.Revision == 0 {
		result.IndexState = "empty"
	} else {
		i.mu.RLock()
		progress, ok := i.progress[k]
		i.mu.RUnlock()
		if ok && progress.revision == state.Revision {
			result.IndexState = progress.state
		}
	}
	return result
}

func (i *syncIndexer) setProgress(k syncKey, rev int64, state string) {
	i.mu.Lock()
	if i.active[k.owner] {
		i.progress[k] = indexProgress{rev, state}
	}
	i.mu.Unlock()
}

func (i *syncIndexer) run(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	i.reconcile(ctx, true)
	for {
		select {
		case <-ctx.Done():
			return
		case <-i.wakeup:
			i.reconcile(ctx, false)
		case <-tick.C:
			i.reconcile(ctx, true)
		}
	}
}

func (i *syncIndexer) reconcile(ctx context.Context, periodic bool) {
	owners, err := fs.ReadDir(i.store.state.FS(), ".")
	if err != nil {
		log.Printf("sync index state: %v", err)
		return
	}
	if len(owners) == 0 {
		return
	}
	var folders map[string]string
	if periodic {
		probe, cancel := context.WithTimeout(ctx, 10*time.Second)
		folders, err = i.analyzer.registered(probe)
		cancel()
	}
	for _, owner := range owners {
		if ctx.Err() != nil {
			return
		}
		if !owner.IsDir() || !subjectPattern.MatchString(owner.Name()) {
			continue
		}
		projects, err := fs.ReadDir(i.store.state.FS(), owner.Name())
		if err != nil {
			log.Printf("sync index projects: %v", err)
			continue
		}
		for _, project := range projects {
			k := syncKey{owner.Name(), project.Name()}
			if project.IsDir() && k.valid() && ctx.Err() == nil {
				i.reconcileProject(ctx, k, periodic, folders)
			}
		}
	}
}

func (i *syncIndexer) reconcileProject(ctx context.Context, k syncKey, periodic bool, folders map[string]string) {
	unlock := i.store.lock(k)
	defer unlock()
	state, err := i.store.load(k)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("sync state read: %v", err)
		}
		return
	}
	if state.Deleting {
		if err := i.finishRemoval(ctx, k); err != nil {
			log.Printf("sync project removal recovery: %v", err)
		}
		return
	}
	if state.Applying {
		state, err = i.store.publish(k, state)
		if err != nil {
			log.Printf("sync publication recovery: %v", err)
			return
		}
	}
	if periodic {
		i.store.expire(k, &state)
	}
	i.mu.RLock()
	active := i.active[k.owner]
	progress := i.progress[k]
	i.mu.RUnlock()
	if !active || state.Revision == 0 {
		return
	}
	folder := filepath.Join(i.store.workspaces.path, k.owner, k.project)
	if _, registered := folders[folder]; progress.revision == state.Revision && progress.state == "ready" &&
		(!periodic || registered) {
		return
	}
	i.setProgress(k, state.Revision, "pending")
	ctx, finish := i.jobs.start(ctx, k.owner)
	defer finish()
	if err := i.analyzer.refresh(ctx, folder, k.project); err != nil {
		log.Printf("sync indexing revision %d: %v", state.Revision, err)
		i.setProgress(k, state.Revision, "error")
		return
	}
	now := time.Now().UTC()
	state.IndexedAt, state.IndexedRevision = &now, state.Revision
	if err := i.store.save(k, state); err != nil {
		log.Printf("sync index status: %v", err)
		i.setProgress(k, state.Revision, "error")
		return
	}
	i.setProgress(k, state.Revision, "ready")
}
