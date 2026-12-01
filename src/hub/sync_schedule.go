package main

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"time"
)

type scheduledProject struct {
	due       time.Time
	reconcile bool
}

func (i *syncIndexer) signal(keys ...syncKey) {
	if len(keys) == 0 {
		i.mu.Lock()
		i.scanRequested = true
		i.mu.Unlock()
		wake(i.wakeup)
		return
	}
	for _, k := range keys {
		i.schedule(k, time.Time{}, false)
	}
}

func wake(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (i *syncIndexer) schedule(k syncKey, due time.Time, reconcile bool) {
	i.mu.Lock()
	entry, exists := i.scheduled[k]
	if !exists || due.Before(entry.due) {
		entry.due = due
	}
	entry.reconcile = entry.reconcile || reconcile
	i.scheduled[k] = entry
	i.mu.Unlock()
	wake(i.wakeup)
}

func (i *syncIndexer) deferProject(k syncKey, due time.Time) bool {
	if !time.Now().Before(due) {
		return false
	}
	i.schedule(k, due, false)
	return true
}

func (i *syncIndexer) takeProjects(now time.Time) (map[syncKey]scheduledProject, time.Time) {
	i.mu.Lock()
	defer i.mu.Unlock()
	ready := make(map[syncKey]scheduledProject)
	var next time.Time
	for k, entry := range i.scheduled {
		if !now.Before(entry.due) {
			ready[k] = entry
			delete(i.scheduled, k)
		} else if next.IsZero() || entry.due.Before(next) {
			next = entry.due
		}
	}
	return ready, next
}

func (i *syncIndexer) run(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		i.runBuilds(ctx)
	}()
	defer func() { <-done }()

	i.signal()
	for ctx.Err() == nil {
		i.mu.Lock()
		rescan := i.scanRequested
		i.scanRequested = false
		i.mu.Unlock()
		if rescan {
			i.scanProjects(ctx)
		}
		projects, next := i.takeProjects(time.Now())
		// The legacy API lists all workspaces in one request. A failed
		// observation conveys no knowledge of the resident indexes.
		var folders map[string]string
		probed := false
		for k, entry := range projects {
			if ctx.Err() != nil {
				return
			}
			if entry.reconcile && !probed && i.analyzer.managed == nil {
				probed = true
				probe, cancel := context.WithTimeout(ctx, 2*time.Second)
				folders, _ = i.analyzer.registered(probe)
				cancel()
			}
			if i.prepareProject(ctx, k, entry.reconcile, folders) {
				i.queueBuild(k)
			}
		}
		var timer *time.Timer
		var timerC <-chan time.Time
		if !next.IsZero() {
			timer = time.NewTimer(time.Until(next))
			timerC = timer.C
		}
		select {
		case <-ctx.Done():
		case <-timerC:
		case <-i.wakeup:
		case <-tick.C:
			i.signal()
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (i *syncIndexer) scanProjects(ctx context.Context) {
	owners, err := fs.ReadDir(i.store.state.FS(), ".")
	if err != nil {
		log.Printf("sync index state: %v", err)
		return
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
			if !errors.Is(err, fs.ErrNotExist) {
				log.Printf("sync index projects: %v", err)
			}
			continue
		}
		for _, project := range projects {
			k := syncKey{owner.Name(), project.Name()}
			if project.IsDir() && k.valid() {
				i.schedule(k, time.Time{}, true)
			}
		}
	}
}

func (i *syncIndexer) queueBuild(k syncKey) {
	i.mu.Lock()
	if !i.queued[k] {
		i.queued[k] = true
		i.builds = append(i.builds, k)
	}
	i.mu.Unlock()
	wake(i.buildWakeup)
}

func (i *syncIndexer) takeBuild() (syncKey, bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(i.builds) == 0 {
		return syncKey{}, false
	}
	k := i.builds[0]
	i.builds[0] = syncKey{}
	i.builds = i.builds[1:]
	delete(i.queued, k)
	return k, true
}

func (i *syncIndexer) runBuilds(ctx context.Context) {
	for ctx.Err() == nil {
		if k, found := i.takeBuild(); found {
			i.buildProject(ctx, k)
			continue
		}
		select {
		case <-ctx.Done():
		case <-i.buildWakeup:
		}
	}
}
