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

const bulkQuietTime = 10 * time.Second

type indexProgress struct {
	revision int64
	state    string
	failures int
	retryAt  time.Time
}

type syncIndexer struct {
	store    *syncStore
	analyzer *analyzer
	jobs     *runningJobs
	wakeup   chan struct{}
	nextWake time.Time // owned by the reconciliation goroutine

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
		progress := i.progress[k]
		if progress.revision != rev || state == "ready" {
			progress = indexProgress{revision: rev}
		}
		progress.state = state
		if state == "error" {
			progress.failures++
			progress.retryAt = time.Now().Add(time.Second * time.Duration(10<<min(progress.failures-1, 6)))
		}
		i.progress[k] = progress
	}
	i.mu.Unlock()
}

func (i *syncIndexer) run(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	i.reconcile(ctx, true)
	for {
		var alarm <-chan time.Time
		var timer *time.Timer
		if !i.nextWake.IsZero() {
			timer = time.NewTimer(time.Until(i.nextWake))
			alarm = timer.C
		}
		periodic := false
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-alarm:
		case <-i.wakeup:
		case <-tick.C:
			periodic = true
		}
		if timer != nil {
			timer.Stop()
		}
		i.reconcile(ctx, periodic)
	}
}

func (i *syncIndexer) reconcile(ctx context.Context, periodic bool) {
	i.nextWake = time.Time{}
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
	state, ready := i.nextRevision(ctx, k, periodic, folders)
	if !ready {
		return
	}
	defer i.store.lockView(k)()
	// Deletion can win the tree between scheduling and pinning. Only the
	// reconciliation worker materializes normal receipts.
	unlock := i.store.lock(k)
	current, err := i.store.load(k)
	if err != nil || current.Instance != state.Instance {
		unlock()
		return
	}
	if current.Deleting || current.Applying {
		defer unlock()
		if current.Deleting {
			err = i.finishRemoval(ctx, k)
		} else {
			_, err = i.store.publish(k, current)
		}
		if err != nil {
			log.Printf("sync project recovery: %v", err)
		} else {
			i.signal()
		}
		return
	}
	unlock()
	job, finish := i.jobs.startFor(ctx, k.owner, indexTimeout)
	defer finish()
	i.mu.RLock()
	active := i.active[k.owner]
	i.mu.RUnlock()
	if !active {
		return
	}
	folder := filepath.Join(i.store.workspaces.path, k.owner, k.project)
	if err := i.analyzer.refresh(job, folder, k.project, func() error {
		return i.store.materialize(job, k, state.Instance, state.Pending)
	}); err != nil {
		log.Printf("sync indexing revision %d: %v", state.Revision, err)
		i.setProgress(k, state.Revision, "error")
		return
	}
	defer i.store.lock(k)()
	current, err = i.store.load(k)
	if err != nil || current.Instance != state.Instance || current.Deleting || job.Err() != nil {
		return
	}
	now := time.Now().UTC()
	current.IndexedAt, current.IndexedRevision = &now, state.Revision
	if err := i.store.save(k, current); err != nil {
		log.Printf("sync index status: %v", err)
		i.setProgress(k, state.Revision, "error")
		return
	}
	i.setProgress(k, state.Revision, "ready")
}

// A scan of a ready project only inspects the receipt. MCP readers may keep
// using its index during this check.
func (i *syncIndexer) nextRevision(ctx context.Context, k syncKey, periodic bool, folders map[string]string) (syncState, bool) {
	defer i.store.lock(k)()
	if ctx.Err() != nil {
		return syncState{}, false
	}
	state, err := i.store.load(k)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("sync state read: %v", err)
		}
		return state, false
	}
	if state.Deleting || state.Applying {
		return state, true
	}
	if periodic {
		i.store.expire(k, &state)
	}
	i.mu.RLock()
	active := i.active[k.owner]
	progress := i.progress[k]
	i.mu.RUnlock()
	if !active || state.Revision == 0 {
		return state, false
	}
	due := state.IndexAfter
	if !due.IsZero() && state.Plan != nil {
		// Actual writes in the next plan extend the idle interval. Polling the
		// status endpoint and retrying an acknowledged commit do not touch it.
		dir := stageDir(k, state.Plan.ID)
		entries, _ := fs.ReadDir(i.store.state.FS(), dir)
		for _, e := range entries {
			if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
				next := info.ModTime().Add(bulkQuietTime)
				if next.After(due) {
					due = next
				}
			}
		}
	}
	if progress.revision == state.Revision && progress.retryAt.After(due) {
		due = progress.retryAt
	}
	if time.Now().Before(due) {
		if i.nextWake.IsZero() || due.Before(i.nextWake) {
			i.nextWake = due
		}
		return state, false
	}
	folder := filepath.Join(i.store.workspaces.path, k.owner, k.project)
	if _, registered := folders[folder]; progress.revision == state.Revision && progress.state == "ready" &&
		(!periodic || registered) {
		return state, false
	}
	i.setProgress(k, state.Revision, "pending")
	return state, true
}
