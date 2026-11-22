package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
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
	return &memoryGate{file: file, ceiling: ceiling, idle: time.Minute}, nil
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
type indexCost struct{ Heap, Native int64 }
type indexAttempt struct {
	Revision       int64
	Generation     string
	Limit, HeapMax int64
}

func (m memorySample) decision(cost indexCost) string {
	heapReserve := max(16*mib, m.HeapMax/12)
	reserve := max(32*mib, m.Limit/10)
	if cost.Heap > m.HeapMax-heapReserve || cost.Native > m.Limit-reserve || cost.Heap > m.Limit-reserve-cost.Native {
		return "insufficient_memory"
	}
	if cost.Heap > m.HeapMax-m.Used-heapReserve || cost.Native > m.Headroom-reserve ||
		max(int64(0), cost.Heap-m.Reusable) > m.Headroom-reserve-cost.Native {
		return "waiting_memory"
	}
	return ""
}

// Initial sizing is deliberately an estimate. Pending writes may replace
// existing files; count the last accepted version of each touched path once.
func (i *syncIndexer) estimate(ctx context.Context, k syncKey, state syncState) (indexCost, error) {
	i.mu.RLock()
	cached := i.progress[k]
	i.mu.RUnlock()
	if cached.costRevision == state.Revision && cached.cost.Heap > 0 {
		return cached.cost, nil
	}
	edited := map[string]int64{}
	for _, id := range state.Pending {
		if err := ctx.Err(); err != nil {
			return indexCost{}, err
		}
		plan, err := i.store.readAcceptedPlan(k, id)
		if err != nil {
			return indexCost{}, err
		}
		for _, c := range plan.Changes {
			if c.Action == "delete" {
				edited[c.Path] = -1
			} else {
				edited[c.Path] = c.Size
			}
		}
	}
	folder := filepath.Join(i.store.workspaces.path, k.dir())
	base, err := sizeIndex(ctx, folder, edited)
	if err != nil {
		return indexCost{}, err
	}
	c := indexCost{scaledEstimate(base.Heap, state.Measured.Heap, state.MeasuredSize.Heap), scaledEstimate(base.Native, state.Measured.Native, state.MeasuredSize.Native)}
	i.mu.Lock()
	p := i.progress[k]
	if p.revision != state.Revision {
		p = indexProgress{revision: state.Revision, state: "pending"}
	}
	p.costRevision = state.Revision
	p.cost = c
	p.size = base
	i.progress[k] = p
	i.mu.Unlock()
	return c, nil
}

// A peak from a much larger revision must not keep a shrunken project
// permanently out of the queue. Keep the initial cost as a lower bound.
func scaledEstimate(current, measured, previous int64) int64 {
	if current < previous {
		measured = int64(float64(measured) * (float64(current) / float64(previous)))
	}
	return max(current, measured)
}

func sizeIndex(ctx context.Context, folder string, edited map[string]int64) (indexCost, error) {
	var bytes, files int64
	err := fs.WalkDir(os.DirFS(folder), ".", func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.IsDir() || !e.Type().IsRegular() || syncFileLimit(path) == 0 {
			return nil
		}
		if _, ok := edited[path]; ok {
			return nil
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		files++
		bytes += info.Size()
		return nil
	})
	if err != nil {
		return indexCost{}, err
	}
	for _, size := range edited {
		if size >= 0 {
			files++
			bytes += size
		}
	}
	// Initial calibration coefficients; subsequent samples can raise the estimate.
	return indexCost{Heap: max(32*mib, bytes*8+files*(64<<10)), Native: max(16*mib, bytes/2+files*4096)}, nil
}

// The scheduler runs one build at a time. Sample incremental usage over
// that interval; lifetime cgroup peaks cannot be attributed to a project.
func (g *memoryGate) measure(start memorySample) func() indexCost {
	done := make(chan struct{})
	result := make(chan indexCost, 1)
	go func() {
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		var peak indexCost
		for {
			sample, err := g.read()
			if err == nil && sample.Generation == start.Generation {
				heap := max(int64(0), sample.Used-start.Used)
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

func (i *syncIndexer) requestEvicted(k syncKey) {
	i.mu.Lock()
	i.demand[k] = true
	i.mu.Unlock()
	i.signal()
}

// Do not wait on another repository's readers or evict across users. The
// current job already pins its own tree. Recheck last access after locking.
func (i *syncIndexer) evictIdle(ctx context.Context, target syncKey) {
	type candidate struct {
		key  syncKey
		last time.Time
	}
	var candidates []candidate
	cutoff := time.Now().Add(-i.budget.idle)
	i.mu.RLock()
	for k, last := range i.resident {
		if k.owner == target.owner && !last.After(cutoff) {
			candidates = append(candidates, candidate{k, last})
		}
	}
	i.mu.RUnlock()
	sort.Slice(candidates, func(a, b int) bool { return candidates[a].last.Before(candidates[b].last) })
	for _, item := range candidates {
		if i.tryEvict(ctx, target, item.key, cutoff) {
			i.nextEviction = time.Now().Add(5 * time.Second)
			i.signal()
			return
		}
	}
}

func (i *syncIndexer) tryEvict(ctx context.Context, target, k syncKey, cutoff time.Time) bool {
	if k != target {
		v, release := i.store.projectLocks(k)
		defer release()
		if !v.tree.TryLock() {
			return false
		}
		defer v.tree.Unlock()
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
	if err := i.analyzer.unindex(ctx, filepath.Join(i.store.workspaces.path, k.dir())); err != nil {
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

// The worker owns the project view. A second admission check inside the JVM
// registration slot accounts for changes during materialization and legacy reads.
func (i *syncIndexer) rebuild(ctx context.Context, k syncKey, state syncState) (string, indexCost, error) {
	var sample memorySample
	var cost, peak indexCost
	var err error
	if i.budget != nil {
		sample, err = i.budget.read()
		if err != nil {
			return "", peak, admissionWait("metrics_unavailable")
		}
		if a := state.Attempt; a != nil && a.Revision == state.Revision && a.Generation != sample.Generation && sample.Limit <= a.Limit && sample.HeapMax <= a.HeapMax {
			return "", peak, admissionWait("index_interrupted")
		}
		cost, err = i.estimate(ctx, k, state)
		if err != nil {
			return "", peak, err
		}
		if reason := sample.decision(cost); reason != "" {
			return "", peak, admissionWait(reason)
		}
	}
	var stop func() indexCost
	folder := filepath.Join(i.store.workspaces.path, k.dir())
	err = i.analyzer.refresh(ctx, folder, k.project, func() error {
		if err := i.store.materialize(ctx, k, state.Instance, state.Pending); err != nil {
			return err
		}
		if i.budget == nil {
			return nil
		}
		fresh, err := i.budget.read()
		if err != nil || fresh.Generation != sample.Generation {
			return admissionWait("metrics_unavailable")
		}
		if reason := fresh.decision(cost); reason != "" {
			return admissionWait(reason)
		}
		defer i.store.lock(k)()
		current, err := i.store.load(k)
		if err != nil {
			return err
		}
		if current.Deleting || current.Instance != state.Instance {
			return errSyncConflict
		}
		current.Attempt = &indexAttempt{state.Revision, fresh.Generation, fresh.Limit, fresh.HeapMax}
		if err := i.store.save(k, current); err != nil {
			return err
		}
		stop = i.budget.measure(fresh)
		return nil
	})
	if stop != nil {
		peak = stop()
	}
	if err != nil {
		return "", peak, err
	}
	if i.budget != nil {
		fresh, err := i.budget.read()
		if err != nil || fresh.Generation != sample.Generation {
			return "", peak, admissionWait("metrics_unavailable")
		}
	}
	return sample.Generation, peak, nil
}

func budgetMessage(status string) string {
	switch status {
	case "waiting_memory":
		return "project index is waiting for analyzer memory"
	case "insufficient_memory":
		return "estimated index memory exceeds the analyzer budget"
	case "metrics_unavailable":
		return "analyzer memory measurements are unavailable"
	case "index_interrupted":
		return "analyzer restarted during this revision; waiting for a new revision or a larger budget"
	case "evicted":
		return "project index was unloaded; reload requested"
	}
	return ""
}
