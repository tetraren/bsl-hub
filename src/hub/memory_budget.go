package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"
)

const mib int64 = 1 << 20

type memorySample struct {
	Peak, OOMKills                                                                     int64
	Generation                                                                         string
	Timestamp, Limit, Headroom, Current, Used, Committed, HeapMax, Reusable, CPUMillis int64
}

type memoryGate struct {
	file    string
	ceiling int64
	idle    time.Duration
}

func configuredMemoryGate() (*memoryGate, error) {
	file := os.Getenv("BSL_MEMORY_SAMPLE")
	if file == "" {
		file = "/run/bsl-budget/sample.json"
	}
	value := os.Getenv("BSL_MEMORY_CEILING")
	var ceiling int64
	if value != "" {
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil || parsed < 0 {
			return nil, errors.New("invalid BSL_MEMORY_CEILING in bytes")
		}
		ceiling = parsed
	}
	return &memoryGate{file: file, ceiling: ceiling, idle: 5 * time.Second}, nil
}

func (g *memoryGate) read() (memorySample, error) {
	var m memorySample
	data, err := os.ReadFile(g.file)
	if err != nil {
		return m, err
	}
	if err = json.Unmarshal(data, &m); err != nil {
		return m, err
	}
	age := time.Since(time.UnixMilli(m.Timestamp))
	if m.Generation == "" || age < -time.Second || age > 3*time.Second || m.Current <= 0 || m.Limit < 0 || m.Headroom < 0 ||
		m.Headroom > m.Limit || m.Used < 0 || m.Committed < m.Used || m.HeapMax < m.Committed || m.HeapMax == 0 ||
		m.Reusable < 0 || m.Reusable > m.Committed-m.Used {
		return m, errors.New("invalid or stale analyzer memory sample")
	}
	if g.ceiling > 0 {
		available := max(int64(0), g.ceiling-m.Current)
		if m.Limit == 0 {
			m.Headroom = available
			m.Limit = g.ceiling
		} else {
			m.Headroom = min(m.Headroom, available)
			m.Limit = min(m.Limit, g.ceiling)
		}
	}
	if m.Limit == 0 {
		return m, errors.New("no finite analyzer budget")
	}
	return m, nil
}

// Bytes of additional live heap and native allocation expected during one build.
type indexCost struct {
	Heap, Native         int64
	PeakHeap, PeakCgroup int64
}

type indexAttempt struct {
	Revision          int64
	Generation        string
	Limit, HeapMax    int64
	ControlGeneration string `json:"controlGeneration,omitempty"`
	OperationID       string `json:"operationId,omitempty"`
}

type indexReceipt struct {
	generation       string
	workspace        analyzerWorkspace
	cost             indexCost
	platformHelpPath string
	platformHelpHash string
}

// The cgroup enforces its own limit, including reclaimable pages. An
// administrator can still impose a separate admission ceiling explicitly.
func (g *memoryGate) decision(m memorySample) string {
	if g.ceiling > 0 && m.Current >= g.ceiling {
		return "waiting_memory"
	}
	return ""
}

func (g *memoryGate) decisionFor(m memorySample, cost indexCost) string {
	if reason := g.decision(m); reason != "" {
		return reason
	}
	if cost.Heap > m.HeapMax {
		return "insufficient_memory"
	}
	if cost.Heap > m.HeapMax-m.Used || g.ceiling > 0 && cost.Native > m.Headroom {
		return "waiting_memory"
	}
	return ""
}

// The scheduler runs one build at a time. Sample incremental usage over
// that interval; lifetime cgroup peaks cannot be attributed to a project.
func (g *memoryGate) measure(start memorySample) func() indexCost {
	done := make(chan struct{})
	result := make(chan indexCost, 1)
	go func() {
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		peak := indexCost{PeakHeap: start.Used, PeakCgroup: start.Current}
		for {
			sample, err := g.read()
			if err == nil && sample.Generation == start.Generation {
				heap := max(int64(0), sample.Used-start.Used)
				peak.PeakHeap = max(peak.PeakHeap, sample.Used)
				peak.PeakCgroup = max(peak.PeakCgroup, sample.Current)
				peak.Heap = max(peak.Heap, heap)
				peak.Native = max(peak.Native, sample.Current-start.Current-heap)
			}
			select {
			case <-done:
				result <- peak
				return
			case <-tick.C:
			}
		}
	}()
	return func() indexCost { close(done); return <-result }
}

func (i *syncIndexer) touch(k syncKey) {
	i.mu.Lock()
	if _, ok := i.resident[k]; ok {
		i.resident[k] = time.Now()
	}
	i.mu.Unlock()
}

// Native tools may span several workspaces and do not share an argument schema.
func (i *syncIndexer) touchOwner(owner string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	now := time.Now()
	for k := range i.resident {
		if k.owner == owner {
			i.resident[k] = now
		}
	}
}

func (i *syncIndexer) requestEvicted(k syncKey) {
	i.mu.Lock()
	i.demand[k] = true
	i.mu.Unlock()
	i.signal(k)
}

// wakeEvicted requests reload of an evicted workspace and waits up to timeout
// for fast hot-restore to finish so MCP callers succeed transparently.
func (i *syncIndexer) wakeEvicted(ctx context.Context, k syncKey, timeout time.Duration) bool {
	waiter := make(chan struct{})
	i.mu.Lock()
	if i.waiters == nil {
		i.waiters = make(map[syncKey][]chan struct{})
	}
	i.demand[k] = true
	i.waiters[k] = append(i.waiters[k], waiter)
	i.mu.Unlock()
	i.signal(k)

	defer func() {
		i.mu.Lock()
		list := i.waiters[k]
		for idx, ch := range list {
			if ch == waiter {
				list = append(list[:idx], list[idx+1:]...)
				if len(list) == 0 {
					delete(i.waiters, k)
				} else {
					i.waiters[k] = list
				}
				break
			}
		}
		i.mu.Unlock()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-waiter:
		return true
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

func (i *syncIndexer) hasAnyResident() bool {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return len(i.resident) > 0
}

func (i *syncIndexer) hasOtherResident(target syncKey) bool {
	i.mu.RLock()
	defer i.mu.RUnlock()
	for k := range i.resident {
		if k != target {
			return true
		}
	}
	return false
}

// Do not wait on another repository's readers. Prefer evicting the target
// owner's LRU idle workspace first, falling back to other owners' idle
// workspaces when the shared JVM still lacks headroom.
func (i *syncIndexer) evictIdle(ctx context.Context, target syncKey) bool {
	type candidate struct {
		key  syncKey
		last time.Time
	}
	var sameOwner, otherOwner []candidate
	cutoff := time.Now().Add(-i.budget.idle)
	i.mu.RLock()
	for k, last := range i.resident {
		if k == target || last.After(cutoff) {
			continue
		}
		if k.owner == target.owner {
			sameOwner = append(sameOwner, candidate{k, last})
		} else {
			otherOwner = append(otherOwner, candidate{k, last})
		}
	}
	i.mu.RUnlock()
	sort.Slice(sameOwner, func(a, b int) bool { return sameOwner[a].last.Before(sameOwner[b].last) })
	sort.Slice(otherOwner, func(a, b int) bool { return otherOwner[a].last.Before(otherOwner[b].last) })
	candidates := append(sameOwner, otherOwner...)
	for _, item := range candidates {
		if i.tryEvict(ctx, target, item.key, cutoff) {
			i.nextEviction = time.Now().Add(time.Second)
			i.signal(item.key)
			return true
		}
	}
	return false
}

func (i *syncIndexer) tryEvict(ctx context.Context, target, k syncKey, cutoff time.Time) bool {
	if k != target {
		unlock := i.store.tryLockView(k, true)
		if unlock == nil {
			return false
		}
		defer unlock()
	}
	i.mu.RLock()
	last, ok := i.resident[k]
	i.mu.RUnlock()
	if !ok || last.After(cutoff) {
		return false
	}
	state, err := i.store.load(k)
	if err != nil || state.Deleting || state.Applying {
		return false
	}
	release, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := i.analyzer.releaseWorkspace(release, k, state, filepath.Join(i.store.workspaces.path, k.dir()), false); err != nil {
		return false
	}
	defer i.store.lock(k)()
	current, err := i.store.load(k)
	if err == nil && current.Instance == state.Instance && !current.Deleting {
		// Only a fully indexed, unchanged revision can sleep until the next read.
		if k != target && current.IndexedRevision == current.Revision {
			current.Evicted = current.Revision
		}
		err = i.store.save(k, current)
	}
	i.mu.Lock()
	delete(i.resident, k)
	delete(i.progress, k)
	i.mu.Unlock()
	return err == nil
}

type admissionWait string

func (w admissionWait) Error() string { return string(w) }

// The build worker holds the project view. Check the live budget again
// immediately before the analyzer starts consuming it.
func (i *syncIndexer) rebuild(ctx context.Context, k syncKey, state syncState) (indexReceipt, error) {
	var receipt indexReceipt
	var sample memorySample
	var stop func() indexCost
	revision := state.publishedRevision()
	var delta *indexDelta
	if i.analyzer != nil && i.analyzer.managed != nil && i.store != nil {
		delta = i.store.indexDelta(k, state)
	}
	mode := "full"
	switch {
	case state.IndexVersion == state.versionAt(k, revision) && state.IndexSnapshot != "":
		mode = "restore"
	case delta != nil:
		mode = "delta"
	}
	if i.budget != nil {
		var err error
		sample, err = i.budget.read()
		if err != nil {
			return receipt, admissionWait("metrics_unavailable")
		}
		if attempt := state.Attempt; attempt != nil && attempt.Revision == revision && attempt.Generation != sample.Generation {
			return receipt, errIndexInterrupted
		}
	}
	before := func(control analyzerCapabilities, operation string) error {
		if i.budget != nil {
			fresh, err := i.budget.read()
			if err != nil {
				return admissionWait("metrics_unavailable")
			}
			if fresh.Generation != sample.Generation {
				return errIndexInterrupted
			}
			if state.Attempt == nil || state.Attempt.OperationID != operation || operation == "" {
				reason := i.budget.decisionFor(fresh, state.ModeCosts[mode])
				// Proactively evict idle workspaces before a first cold build when heap is already occupied.
				if reason == "" && mode == "full" && state.ModeCosts[mode].Heap == 0 && i.hasOtherResident(k) && fresh.Used > fresh.HeapMax/3 {
					reason = "waiting_memory"
				}
				// Never deadlock on a stale high-watermark cost when zero workspaces are loaded and heap is idle.
				if reason == "waiting_memory" && i.budget.decision(fresh) == "" && !i.hasAnyResident() && fresh.Used <= fresh.HeapMax/3 {
					reason = ""
				}
				if reason != "" {
					return admissionWait(reason)
				}
			}
			sample = fresh
		}
		if i.budget != nil || operation != "" {
			defer i.store.lock(k)()
			current, err := i.store.load(k)
			if err != nil {
				return err
			}
			if current.Deleting || current.Instance != state.Instance || current.publishedRevision() != revision ||
				current.Applying || current.WritingTree {
				return errSyncConflict
			}
			current.Attempt = &indexAttempt{
				Revision: revision, Generation: sample.Generation, Limit: sample.Limit, HeapMax: sample.HeapMax,
				ControlGeneration: control.Generation, OperationID: operation,
			}
			if err := i.store.save(k, current); err != nil {
				return err
			}
			if i.budget != nil {
				stop = i.budget.measure(sample)
			}
		}
		i.setProgress(k, revision, "indexing")
		return nil
	}

	folder := filepath.Join(i.store.workspaces.path, k.dir())
	helpPath, helpHash := i.ownerPlatformHelp(k.owner)
	forceReload := state.PlatformHelpPath != helpPath || state.PlatformHelpHash != helpHash
	var err error
	if i.analyzer.managed != nil {
		onProgress := func(stage string, current, total int) {
			i.setStageProgress(k, revision, stage, current, total)
		}
		receipt.workspace, err = i.analyzer.managed.build(ctx, k, state, folder, delta, helpPath, forceReload, before, onProgress)
		receipt.platformHelpPath = helpPath
		receipt.platformHelpHash = helpHash
	} else {
		// Avoid taking down a resident workspace just to discover there is
		// insufficient memory for a new registration.
		if i.budget != nil {
			if reason := i.budget.decisionFor(sample, state.ModeCosts[mode]); reason != "" {
				return receipt, admissionWait(reason)
			}
		}
		receipt.workspace.Mode = mode
		err = i.analyzer.refresh(ctx, folder, k.project, func() error { return before(analyzerCapabilities{}, "") })
	}
	if stop != nil {
		receipt.cost = stop()
	}
	if i.budget != nil {
		fresh, readErr := i.budget.read()
		if readErr == nil {
			if fresh.Generation == sample.Generation && sample.OOMKills >= 0 && fresh.OOMKills > sample.OOMKills {
				return receipt, errIndexMemory
			}
			if fresh.Generation != sample.Generation && !errors.Is(err, errIndexMemory) {
				return receipt, errIndexInterrupted
			}
		} else if err == nil {
			return receipt, admissionWait("metrics_unavailable")
		}
	}
	if err != nil {
		if i.analyzer.managed != nil && isControlWait(err, ctx) {
			return receipt, admissionWait(controlWait(err))
		}
		return receipt, err
	}
	receipt.generation = sample.Generation
	return receipt, nil
}

func controlWait(err error) string {
	switch {
	case errors.Is(err, errControlAuth):
		return "waiting_control_auth"
	case errors.Is(err, errControlProtocol):
		return "waiting_control_protocol"
	case errors.Is(err, context.DeadlineExceeded):
		return "waiting_control_timeout"
	case errors.Is(err, errControlBusy), errors.Is(err, errControlRelease), errors.Is(err, errControlConflict):
		return "waiting_workspace"
	default:
		return "waiting_analyzer"
	}
}

func isControlWait(err error, ctx context.Context) bool {
	var network interface{ Timeout() bool }
	return errors.Is(err, errControlAuth) || errors.Is(err, errControlProtocol) ||
		errors.Is(err, errControlBusy) || errors.Is(err, errControlRelease) || errors.Is(err, errControlConflict) ||
		(ctx.Err() == nil && errors.As(err, &network))
}

func budgetMessage(status string) string {
	switch status {
	case "waiting_memory":
		return "project index is waiting for analyzer memory"
	case "insufficient_memory":
		return "analyzer budget is below the minimum startup reserve"
	case "metrics_unavailable":
		return "analyzer memory measurements are unavailable"
	case "index_interrupted":
		return "analyzer restarted during registration; retry scheduled"
	case "evicted":
		return "project index was unloaded; reload requested"
	case "waiting_control_auth", "waiting_control_protocol", "waiting_control_timeout", "waiting_workspace", "waiting_analyzer":
		return "project index is waiting for its analyzer"
	}
	return ""
}
