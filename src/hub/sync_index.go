package main

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"maps"
	"path/filepath"
	"sync"
	"time"
)

type indexProgress struct {
	revision     int64
	state        string
	failures     int
	retryAt      time.Time
	reason       string
	startedAt    time.Time
	stage        string
	stageCurrent int
	stageTotal   int
}

type indexFailure struct {
	ID       int64     `json:"id"`
	Revision int64     `json:"revision"`
	At       time.Time `json:"at"`
	Reason   string    `json:"reason"`
}

func (s *syncState) recordIndexFailure(rev int64, reason string, now time.Time) {
	var id int64 = 1
	if n := len(s.IndexFailures); n > 0 {
		last := s.IndexFailures[n-1]
		id = last.ID + 1
		if last.Revision != rev {
			s.ConsecutiveFailures = 0
		}
	}
	s.ConsecutiveFailures++
	delay := min(20*time.Second<<min(6, s.ConsecutiveFailures-1), 20*time.Minute)
	s.IndexRetryAt = now.Add(delay)
	s.Attempt = nil
	s.IndexFailures = append(s.IndexFailures, indexFailure{id, rev, now, reason})
	// Retain more than a full day at the capped retry interval.
	if len(s.IndexFailures) > 96 {
		s.IndexFailures = s.IndexFailures[len(s.IndexFailures)-96:]
	}
}

func (s syncState) retryDue() time.Time {
	if n := len(s.IndexFailures); n > 0 && s.IndexFailures[n-1].Revision == s.Revision {
		return s.IndexRetryAt
	}
	return time.Time{}
}

type syncIndexer struct {
	budget       *memoryGate
	resident     map[syncKey]time.Time
	demand       map[syncKey]bool
	nextEviction time.Time // owned by the single build worker
	store        *syncStore
	analyzer     *analyzer
	jobs         *runningJobs
	wakeup       chan struct{}
	buildWakeup  chan struct{}

	mu            sync.RWMutex
	active        map[string]bool
	progress      map[syncKey]indexProgress
	building      map[syncKey]bool
	scheduled     map[syncKey]scheduledProject
	scanRequested bool
	queued        map[syncKey]bool
	builds        []syncKey
	waiters       map[syncKey][]chan struct{}
}

func newSyncIndexer(store *syncStore, analyzer *analyzer, jobs *runningJobs) *syncIndexer {
	return &syncIndexer{store: store, analyzer: analyzer, jobs: jobs, resident: make(map[syncKey]time.Time), demand: make(map[syncKey]bool),
		wakeup: make(chan struct{}, 1), buildWakeup: make(chan struct{}, 1),
		progress: make(map[syncKey]indexProgress), building: make(map[syncKey]bool),
		scheduled: make(map[syncKey]scheduledProject), queued: make(map[syncKey]bool),
		waiters: make(map[syncKey][]chan struct{})}
}

func (i *syncIndexer) setActive(active map[string]bool) {
	i.mu.Lock()
	changed := i.active == nil || !maps.Equal(i.active, active)
	i.active = active
	for k := range i.progress {
		if !active[k.owner] {
			delete(i.progress, k)
			delete(i.resident, k)
			delete(i.demand, k)
		}
	}
	i.mu.Unlock()
	if changed {
		i.signal()
	}
}

func (i *syncIndexer) status(k syncKey, state syncState) syncStatus {
	published := state.publishedRevision()
	result := syncStatus{
		IndexFailures:       state.IndexFailures,
		IndexRetryAt:        state.retryDue(),
		Project:             k.project,
		Owner:               k.owner,
		Revision:            state.Revision,
		Version:             state.version(k),
		PublishedRevision:   published,
		PublishedVersion:    state.versionAt(k, published),
		PublicationState:    "ready",
		LastPlanID:          state.LastPlanID,
		SyncState:           "ready",
		IndexState:          "pending",
		IndexedRevision:     state.IndexedRevision,
		IndexedAt:           state.IndexedAt,
		LastBuildKind:       state.IndexMode,
		LastBuildDurationMs: state.LastBuildDurationMs,
		Documents:           state.Documents,
		DocumentsRead:       state.DocumentsRead,
	}
	switch {
	case state.Deleting:
		result.PublicationState = "deleting"
		result.SyncState, result.IndexState = "deleting", "empty"
		return result
	case state.Applying:
		result.PublicationState = "recovering"
		result.SyncState = "recovering"
		return result
	case state.Plan != nil && time.Now().Before(state.Plan.ExpiresAt):
		result.SyncState = "uploading"
	}
	if state.WritingTree {
		result.PublicationState = "publishing"
	} else if len(state.Pending) > 0 {
		result.PublicationState = "pending"
	}
	if state.Revision == 0 {
		result.IndexState = "empty"
	} else {
		i.mu.RLock()
		progress, ok := i.progress[k]
		evicted := state.Evicted == state.Revision && !i.demand[k]
		i.mu.RUnlock()
		if !result.IndexRetryAt.IsZero() {
			result.IndexState = "error"
		}
		if ok && progress.revision == state.Revision {
			switch progress.state {
			case "indexing":
				result.IndexState, result.Indexing = "pending", true
				result.IndexRetryAt = time.Time{}
				if !progress.startedAt.IsZero() {
					started := progress.startedAt
					result.IndexingStartedAt = &started
				}
				result.ProgressStage = progress.stage
				result.ProgressCurrent = progress.stageCurrent
				result.ProgressTotal = progress.stageTotal
			case "waiting_workspace", "publication_error":
				result.AnalyzerWaitReason = progress.reason
				if len(state.Pending) > 0 {
					result.PublicationState = progress.state
				} else {
					result.IndexState = progress.state
				}
			default:
				result.IndexState = progress.state
			}
		}
		if evicted {
			result.IndexState = "evicted"
		}
		if state.IndexMode == platformHelpMode && i.receiptMatches(k, state) {
			result.IndexState = "ready"
			return result
		}
		switch result.IndexState {
		case "ready":
			if !i.receiptMatches(k, state) {
				result.IndexState = "pending"
				break
			}
			if i.budget != nil {
				sample, err := i.budget.read()
				if err != nil {
					result.IndexState = "metrics_unavailable"
				} else if sample.Generation != state.IndexGeneration {
					result.IndexState = "pending"
				}
			}
		case "waiting_memory", "insufficient_memory", "index_interrupted":
			if i.budget != nil {
				if sample, err := i.budget.read(); err == nil {
					result.AnalyzerMemoryLimitBytes = sample.Limit
				}
			}
		}
	}
	return result
}

func (i *syncIndexer) setProgress(k syncKey, rev int64, state string) {
	i.updateProgress(k, rev, state, "", 0)
}

func (i *syncIndexer) updateProgress(k syncKey, rev int64, state, reason string, delay time.Duration) {
	var retry time.Time
	i.mu.Lock()
	if i.active[k.owner] {
		progress := i.progress[k]
		if progress.revision != rev || state == "ready" {
			progress = indexProgress{revision: rev}
		}
		progress.state, progress.reason, progress.retryAt = state, reason, time.Time{}
		if state == "indexing" {
			if progress.startedAt.IsZero() {
				progress.startedAt = time.Now().UTC()
			}
			if progress.stage == "" {
				progress.stage = "prepare"
			}
		} else {
			progress.startedAt, progress.stage, progress.stageCurrent, progress.stageTotal = time.Time{}, "", 0, 0
		}
		if state == "waiting_workspace" || state == "publication_error" {
			progress.failures++
			if delay == 0 {
				delay = time.Second * time.Duration(10<<min(progress.failures-1, 6))
			}
			retry = time.Now().Add(delay)
			progress.retryAt = retry
		} else {
			progress.failures = 0
		}
		i.progress[k] = progress
		if state == "ready" || state == "error" || state == "insufficient_memory" {
			i.notifyWaitersLocked(k)
		}
	}
	i.mu.Unlock()
	i.deferProject(k, retry)
}

func (i *syncIndexer) setStageProgress(k syncKey, rev int64, stage string, current, total int) {
	if stage == "" {
		return
	}
	i.mu.Lock()
	if i.active[k.owner] {
		progress := i.progress[k]
		if progress.revision == rev && progress.state == "indexing" {
			progress.stage = stage
			progress.stageCurrent = current
			progress.stageTotal = total
			i.progress[k] = progress
		}
	}
	i.mu.Unlock()
}

func (i *syncIndexer) notifyWaitersLocked(k syncKey) {
	list := i.waiters[k]
	if len(list) == 0 {
		return
	}
	delete(i.waiters, k)
	for _, ch := range list {
		close(ch)
	}
}

func (i *syncIndexer) ownerPlatformHelp(owner string) (string, string) {
	if i.store == nil || i.store.workspaces == nil || owner == "" {
		return "", ""
	}
	names, err := i.store.workspaces.projects(owner)
	if err != nil {
		return "", ""
	}
	var bestPath, bestHash string
	var bestTime time.Time
	for _, name := range names {
		k := syncKey{owner, name}
		state, err := i.store.load(k)
		if err != nil || state.Deleting || state.Applying || state.WritingTree || len(state.Pending) > 0 || state.Revision == 0 {
			continue
		}
		folder := filepath.Join(i.store.workspaces.path, k.dir())
		ok, _, fp := isPlatformHelpOnlyDir(folder)
		if !ok {
			continue
		}
		var ts time.Time
		if state.IndexedAt != nil {
			ts = *state.IndexedAt
		}
		if bestPath == "" || ts.After(bestTime) || (ts.Equal(bestTime) && folder > bestPath) {
			bestPath, bestHash, bestTime = folder, fp, ts
		}
	}
	return bestPath, bestHash
}

func (i *syncIndexer) signalOwnerProjects(owner, excludeProject string) {
	if i.store == nil || i.store.workspaces == nil || owner == "" {
		return
	}
	names, err := i.store.workspaces.projects(owner)
	if err != nil {
		return
	}
	for _, name := range names {
		if name == excludeProject {
			continue
		}
		i.signal(syncKey{owner, name})
	}
}

// An observation can only confirm a receipt for the tree that was actually
// passed to the analyzer. The same path may name many revisions and instances.
func (i *syncIndexer) receiptMatches(k syncKey, state syncState) bool {
	if state.IndexedRevision != state.Revision || state.IndexVersion != state.version(k) ||
		len(state.Pending) != 0 || state.Applying || state.WritingTree || state.Deleting || state.Evicted != 0 {
		return false
	}
	if state.IndexMode == platformHelpMode {
		folder := filepath.Join(i.store.workspaces.path, k.dir())
		ok, _, fp := isPlatformHelpOnlyDir(folder)
		return ok && fp == state.IndexSnapshot
	}
	if i.analyzer != nil && i.analyzer.managed != nil {
		generation := i.analyzer.managed.generation.Load()
		if generation == nil || *generation != state.ControlGeneration || !digestPattern.MatchString(state.IndexSnapshot) {
			return false
		}
		helpPath, helpHash := i.ownerPlatformHelp(k.owner)
		return state.PlatformHelpPath == helpPath && state.PlatformHelpHash == helpHash
	}
	return state.ControlGeneration == ""
}

func (i *syncIndexer) isActive(owner string) bool {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.active[owner]
}

func (i *syncIndexer) buildingFor(owner string) bool {
	i.mu.RLock()
	defer i.mu.RUnlock()
	for key := range i.building {
		if key.owner == owner {
			return true
		}
	}
	return false
}

// Only publication and deletion take an exclusive owner view. The build
// worker owns one project, so other trees can still make progress.
func (i *syncIndexer) prepareProject(ctx context.Context, k syncKey, periodic bool, folders map[string]string) bool {
	state, work := i.nextRevision(ctx, k, periodic, folders)
	if !work {
		return false
	}
	inactive := !i.isActive(k.owner)
	if state.Deleting || state.Applying || len(state.Pending) != 0 || inactive {
		unlock := i.store.tryLockView(k, true)
		if unlock == nil {
			i.deferProject(k, time.Now().Add(250*time.Millisecond))
			return false
		}
		var ok bool
		current, err := i.store.load(k)
		if err == nil && current.Instance == state.Instance {
			ok = i.changeProject(ctx, k, current)
		}
		unlock()
		if !ok {
			return false
		}
		state, work = i.nextRevision(ctx, k, false, nil)
		if !work {
			return false
		}
	}
	if periodic && i.analyzer.managed != nil && state.IndexedRevision == state.Revision && state.IndexSnapshot != "" {
		if i.reconcileManagedReceipt(ctx, k, state) {
			return false
		}
	}
	return true
}

// The project and owner views are held here. No analyzer call holds a journal
// lock, and the materializer cuts its prefix before allowing more commits.
func (i *syncIndexer) changeProject(ctx context.Context, k syncKey, state syncState) bool {
	folder := filepath.Join(i.store.workspaces.path, k.dir())
	release, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	switch {
	case state.Deleting:
		if err := i.finishRemoval(release, k, state); err != nil {
			i.deferProject(k, time.Now().Add(removalRetry))
			log.Printf("sync removal project=%s instance=%s revision=%d: %v", k.project, state.Instance, state.Revision, err)
		}
		return false
	case !i.isActive(k.owner):
		if i.analyzer.managed != nil && (state.Attempt != nil || state.IndexedRevision > 0) {
			_ = i.analyzer.releaseWorkspace(release, k, state, folder, false)
		}
		return false
	case state.Applying || len(state.Pending) > 0:
		started := time.Now()
		if err := i.analyzer.releaseWorkspace(release, k, state, folder, false); err != nil {
			log.Printf("sync release project=%s instance=%s revision=%d: %v", k.project, state.Instance, state.Revision, err)
			var delay time.Duration
			if errors.Is(err, errControlRelease) {
				delay = removalRetry
			}
			i.updateProgress(k, state.Revision, "waiting_workspace", controlWait(err), delay)
			return false
		}
		released := time.Now()
		i.mu.Lock()
		delete(i.resident, k)
		i.mu.Unlock()

		var err error
		if state.Applying {
			lock := i.store.lock(k)
			current, readErr := i.store.load(k)
			if readErr == nil && !current.Deleting && current.Instance == state.Instance && current.Applying {
				_, err = i.store.publish(k, current)
			} else {
				err = errors.Join(readErr, errSyncConflict)
			}
			lock()
		} else {
			err = i.store.materialize(ctx, k, state.Instance, state.Pending)
		}
		if err != nil {
			log.Printf("sync publication project=%s instance=%s revision=%d: %v", k.project, state.Instance, state.Revision, err)
			i.setProgress(k, state.Revision, "publication_error")
			return false
		}
		log.Printf("sync published project=%s instance=%s revision=%d release=%s materialize=%s",
			k.project, state.Instance, state.Revision, released.Sub(started).Round(time.Millisecond), time.Since(released).Round(time.Millisecond))
		i.setProgress(k, state.Revision, "pending")
		return true
	default:
		return true
	}
}

func (i *syncIndexer) reconcileManagedReceipt(ctx context.Context, k syncKey, state syncState) bool {
	if state.IndexMode == platformHelpMode {
		if i.receiptMatches(k, state) {
			i.setReady(k, state.Revision)
			return true
		}
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	control := i.analyzer.managed
	cap, err := control.capabilities(ctx)
	if err != nil {
		i.setProgress(k, state.Revision, controlWait(err))
		return true
	}
	if i.receiptMatches(k, state) && i.sameMetricGeneration(state) {
		route, err := controlWorkspace(k, state)
		if err == nil {
			workspace, err := control.workspace(ctx, route, cap.Generation)
			if err != nil {
				i.setProgress(k, state.Revision, controlWait(err))
				return true
			}
			if workspace.Phase == "ready" && workspace.PublishedVersion == state.IndexVersion &&
				workspace.Snapshot == state.IndexSnapshot && fileURLPath(workspace.URI) == filepath.Join(i.store.workspaces.path, k.dir()) {
				i.setReady(k, state.Revision)
				return true
			}
		}
	}
	i.setProgress(k, state.Revision, "pending")
	return false
}

func (i *syncIndexer) sameMetricGeneration(state syncState) bool {
	if i.budget == nil {
		return true
	}
	sample, err := i.budget.read()
	return err == nil && sample.Generation == state.IndexGeneration
}

func (i *syncIndexer) setReady(k syncKey, rev int64) {
	i.setProgress(k, rev, "ready")
	var idle time.Duration
	if i.budget != nil {
		idle = i.budget.idle
	}
	i.mu.Lock()
	if i.active[k.owner] {
		if _, seen := i.resident[k]; !seen {
			// A freshly indexed repository with no MCP reads yet can yield immediately
			// if another repository needs memory; actual MCP reads refresh via touch().
			i.resident[k] = time.Now().UTC().Add(-idle)
		}
		delete(i.demand, k)
		i.notifyWaitersLocked(k)
	}
	i.mu.Unlock()
}

func (i *syncIndexer) buildProject(ctx context.Context, k syncKey) {
	legacy := i.analyzer.managed == nil
	// Drain any existing native legacy calls before changing their workspace.
	// Keep the owner lock only for admission, since registration can take minutes.
	var scope *projectView
	var releaseScope func()
	if legacy {
		scope, releaseScope = i.store.projectLocks(syncKey{owner: k.owner})
		if !scope.tree.TryLock() {
			releaseScope()
			i.deferProject(k, time.Now().Add(250*time.Millisecond))
			return
		}
	}
	unlock := i.store.tryLockView(k, false)
	if unlock != nil {
		i.mu.Lock()
		i.building[k] = true
		i.mu.Unlock()
	}
	if legacy {
		scope.tree.Unlock()
		releaseScope()
	}
	if unlock == nil {
		i.deferProject(k, time.Now().Add(250*time.Millisecond))
		return
	}
	defer func() {
		i.mu.Lock()
		delete(i.building, k)
		i.mu.Unlock()
		unlock()
	}()

	state, work := i.nextRevision(ctx, k, false, nil)
	if !work || !i.isActive(k.owner) || state.Deleting || state.Applying || state.WritingTree || len(state.Pending) > 0 {
		return
	}
	revision := state.publishedRevision()
	if revision == 0 || !i.store.workspaces.hasProject(k.owner, k.project) {
		return
	}
	folder := filepath.Join(i.store.workspaces.path, k.dir())
	if ok, count, fp := isPlatformHelpOnlyDir(folder); ok {
		lock := i.store.lock(k)
		current, err := i.store.load(k)
		if err != nil || current.Instance != state.Instance || current.Deleting ||
			current.publishedRevision() != revision || current.WritingTree {
			lock()
			return
		}
		now := time.Now().UTC()
		current.IndexGeneration = ""
		current.ControlGeneration = ""
		current.IndexSnapshot = fp
		current.IndexVersion = state.versionAt(k, revision)
		current.IndexMode = platformHelpMode
		current.Documents = count
		current.DocumentsRead = count
		current.LastBuildDurationMs = 0
		current.Attempt = nil
		current.IndexRetryAt = time.Time{}
		current.ConsecutiveFailures = 0
		current.Evicted = 0
		current.IndexedAt, current.IndexedRevision = &now, revision
		err = i.store.save(k, current)
		lock()
		if err != nil {
			log.Printf("sync platform help receipt project=%s instance=%s revision=%d: %v", k.project, state.Instance, revision, err)
			i.setProgress(k, revision, "error")
			return
		}
		log.Printf("sync platform help ready project=%s instance=%s revision=%d files=%d", k.project, state.Instance, revision, count)
		i.setProgress(k, revision, "ready")
		i.signalOwnerProjects(k.owner, k.project)
		return
	}
	job, finish := i.jobs.startFor(ctx, k.owner, indexTimeout)
	defer finish()
	started := time.Now()
	receipt, err := i.rebuild(job, k, state)
	if err != nil {
		i.indexFailed(job, k, state, err)
		return
	}

	lock := i.store.lock(k)
	current, err := i.store.load(k)
	if err != nil || current.Instance != state.Instance || current.Deleting ||
		current.publishedRevision() != revision || current.WritingTree || job.Err() != nil {
		lock()
		return
	}
	now := time.Now().UTC()
	current.IndexGeneration = receipt.generation
	current.ControlGeneration = receipt.workspace.Generation
	current.IndexSnapshot = receipt.workspace.Snapshot
	current.IndexVersion = state.versionAt(k, revision)
	current.IndexMode = receipt.workspace.Mode
	current.Documents = receipt.workspace.Documents
	current.DocumentsRead = receipt.workspace.DocumentsRead
	current.LastBuildDurationMs = max(int64(0), time.Since(started).Milliseconds())
	current.PlatformHelpPath = receipt.platformHelpPath
	current.PlatformHelpHash = receipt.platformHelpHash
	if receipt.cost.PeakCgroup > 0 {
		current.Measured = receipt.cost
		if current.ModeCosts == nil {
			current.ModeCosts = make(map[string]indexCost)
		}
		current.ModeCosts[receipt.workspace.Mode] = receipt.cost
	}
	current.Attempt = nil
	current.IndexRetryAt = time.Time{}
	current.ConsecutiveFailures = 0
	current.Evicted = 0
	current.IndexedAt, current.IndexedRevision = &now, revision
	err = i.store.save(k, current)
	lock()
	if err != nil {
		log.Printf("sync index receipt project=%s instance=%s revision=%d: %v", k.project, state.Instance, revision, err)
		i.setProgress(k, revision, "error")
		return
	}
	var queueTime time.Duration
	if !state.IndexAfter.IsZero() {
		queueTime = max(0, started.Sub(state.IndexAfter.Add(-bulkQuietTime)))
	}
	log.Printf("sync index ready project=%s instance=%s revision=%d mode=%s documents=%d documents_read=%d snapshot_bytes=%d queue=%s duration=%s heap_peak=%d cgroup_peak=%d",
		k.project, state.Instance, revision, receipt.workspace.Mode, receipt.workspace.Documents,
		receipt.workspace.DocumentsRead, receipt.workspace.SnapshotBytes, queueTime.Round(time.Millisecond),
		time.Since(started).Round(time.Millisecond), receipt.cost.PeakHeap, receipt.cost.PeakCgroup)
	i.setReady(k, revision)
	i.signal(k)
}

func (i *syncIndexer) indexFailed(job context.Context, k syncKey, state syncState, err error) {
	var wait admissionWait
	if errors.As(err, &wait) {
		evicted := false
		if wait == "waiting_memory" && !time.Now().Before(i.nextEviction) {
			evicted = i.evictIdle(job, k)
		}
		delay := 2 * time.Second
		if evicted {
			delay = 750 * time.Millisecond
		} else if wait == "waiting_workspace" {
			delay = removalRetry
		}
		i.updateProgress(k, state.Revision, string(wait), string(wait), delay)
		i.deferProject(k, time.Now().Add(delay))
		return
	}
	if errors.Is(job.Err(), context.Canceled) {
		return
	}
	reason := "registration"
	switch {
	case errors.Is(err, errIndexMemory):
		reason = "out_of_memory"
	case errors.Is(err, errIndexInterrupted):
		reason = "interrupted"
	case errors.Is(err, errIndexInputMismatch):
		reason = "published_input_mismatch"
	case errors.Is(job.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		reason = "timeout"
	}
	log.Printf("sync index failed project=%s instance=%s revision=%d reason=%s", k.project, state.Instance, state.Revision, reason)
	lock := i.store.lock(k)
	current, saveErr := i.store.load(k)
	if saveErr == nil && current.Instance == state.Instance && !current.Deleting && current.publishedRevision() == state.publishedRevision() {
		attempt := current.Attempt
		current.recordIndexFailure(state.publishedRevision(), reason, time.Now().UTC())
		if reason == "timeout" && i.analyzer.managed != nil {
			current.Attempt = attempt
		}
		saveErr = i.store.save(k, current)
		i.deferProject(k, current.retryDue())
	}
	lock()
	if saveErr != nil {
		log.Printf("sync index failure receipt: %v", saveErr)
	}
	i.setProgress(k, state.Revision, "error")
}

// A normal event touches only its journal. The periodic pass expires uploads
// and verifies that the process which issued the receipt still serves it.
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
	if state.Deleting {
		return state, true
	}
	if periodic {
		i.store.expire(k, &state)
	}
	i.mu.RLock()
	active := i.active[k.owner]
	rosterLoaded := i.active != nil
	progress := i.progress[k]
	wanted := i.demand[k]
	i.mu.RUnlock()
	if !active {
		return state, rosterLoaded && periodic && i.analyzer != nil && i.analyzer.managed != nil &&
			(state.Attempt != nil || state.IndexedRevision > 0)
	}
	if state.Applying {
		return state, true
	}
	if state.Revision == 0 {
		return state, false
	}
	if len(state.Pending) > 0 {
		if progress.revision == state.Revision && i.deferProject(k, progress.retryAt) {
			return state, false
		}
		return state, true
	}
	if state.Evicted == state.Revision && !wanted {
		return state, false
	}

	if state.IndexMode == platformHelpMode && i.receiptMatches(k, state) {
		i.setProgress(k, state.Revision, "ready")
		return state, false
	}
	if progress.state == "ready" && progress.revision == state.Revision && !periodic && i.receiptMatches(k, state) &&
		i.sameMetricGeneration(state) {
		return state, false
	}
	due := i.store.indexDue(k, state, time.Now())
	if retry := state.retryDue(); retry.After(due) {
		due = retry
	}
	if progress.revision == state.Revision && progress.retryAt.After(due) {
		due = progress.retryAt
	}
	if i.deferProject(k, due) {
		return state, false
	}
	folder := filepath.Join(i.store.workspaces.path, k.dir())
	if periodic && folders[folder] != "" && i.budget != nil && i.receiptMatches(k, state) &&
		i.sameMetricGeneration(state) && state.Attempt == nil {
		i.setReady(k, state.Revision)
		return state, false
	}
	if periodic && i.analyzer != nil && i.analyzer.managed == nil && progress.state == "ready" {
		i.setProgress(k, state.Revision, "pending")
	}
	return state, true
}
