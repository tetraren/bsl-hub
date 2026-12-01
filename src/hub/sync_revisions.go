package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"path"
	"slices"
	"sync"
)

// The only commit point is state.json. An unreferenced manifest or upload may be
// collected. Referenced bytes must survive a restart until the tree is durable.
func (s *syncStore) accept(k syncKey, state syncState) (syncState, error) {
	p := state.Plan
	data, err := json.Marshal(p)
	if err != nil {
		return state, err
	}
	if err = writeAtomic(s.state, path.Join(stageDir(k, p.ID), "accepted.json"), ".manifest-tmp", 0600, bytes.NewReader(data)); err != nil {
		return state, err
	}
	state.Revision++
	state.LastPlanID = p.ID
	state.Pending = append(state.Pending, p.ID)
	state.Plan = nil
	return state, s.save(k, state)
}

func (s *syncStore) readAcceptedPlan(k syncKey, id string) (syncPlan, error) {
	var p syncPlan
	if !digestPattern.MatchString(id) {
		return p, errors.New("invalid accepted plan identifier")
	}
	raw, err := s.state.ReadFile(path.Join(stageDir(k, id), "accepted.json"))
	if err != nil {
		return p, err
	}
	if err = json.Unmarshal(raw, &p); err != nil {
		return p, err
	}
	if p.ID != id {
		return p, errors.New("accepted plan identifier mismatch")
	}
	return p, nil
}

// Apply only the pinned prefix. Each batch is replayable after interruption.
// A later commit extends the tail and cannot change the bytes consumed here.
func (s *syncStore) materialize(ctx context.Context, k syncKey, instance string, ids []string) error {
	defer s.lockSource(k)()
	repo, err := s.openProject(k)
	if err != nil {
		return err
	}
	defer repo.Close()
	if len(ids) == 0 {
		return nil
	}
	unlock := s.lock(k)
	current, err := s.load(k)
	if err == nil && (current.Instance != instance || current.Deleting) {
		err = errSyncConflict
	}
	if err == nil && (len(current.Pending) < len(ids) || !slices.Equal(current.Pending[:len(ids)], ids)) {
		err = errSyncConflict
	}
	if err == nil {
		current.WritingTree = true
		err = s.save(k, current)
	}
	first := current.publishedRevision() + 1
	unlock()
	if err != nil {
		return err
	}
	for n, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		p, err := s.readAcceptedPlan(k, id)
		if err != nil {
			return err
		}
		for i, c := range p.Changes {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := s.applyChange(repo, k, p, i, c); err != nil {
				return err
			}
		}
		target := first + int64(n)
		if err := s.recordDelta(k, current, target, p); err != nil {
			return err
		}
		// Upload reads the durable overlay while these paths are being replaced.
		// Drop it only after every replacement and its parent directory were synced.
		unlock := s.lock(k)
		state, err := s.load(k)
		if err == nil {
			if state.Instance != instance || state.Deleting || len(state.Pending) == 0 || state.Pending[0] != id {
				err = errSyncConflict
			} else {
				state.Pending = state.Pending[1:]
				state.WritingTree = n+1 < len(ids)
				err = s.save(k, state)
			}
		}
		unlock()
		if err != nil {
			return err
		}
		// The journal prefix was durably removed. Periodic cleanup retries
		// any deletion interrupted here.
		_ = s.state.RemoveAll(stageDir(k, id))
		if target%maxIndexDeltaBatches == 0 || n+1 == len(ids) {
			if err := s.expireDelta(k, target); err != nil {
				log.Printf("sync delta cleanup project=%s: %v", k.project, err)
			}
		}
	}
	return nil
}

// Each project has a separate lease on its analyzer tree. Receiving and
// confirming upload plans never acquires this lease.
type projectView struct {
	tree   sync.RWMutex
	source sync.RWMutex
	state  sync.Mutex
	refs   int
}

func (s *syncStore) projectLocks(k syncKey) (*projectView, func()) {
	s.viewsMu.Lock()
	if s.views == nil {
		s.views = make(map[syncKey]*projectView)
	}
	v := s.views[k]
	if v == nil {
		v = &projectView{}
		s.views[k] = v
	}
	v.refs++
	s.viewsMu.Unlock()
	return v, func() {
		s.viewsMu.Lock()
		v.refs--
		if v.refs == 0 {
			delete(s.views, k)
		}
		s.viewsMu.Unlock()
	}
}

func (s *syncStore) lock(k syncKey) func() {
	v, release := s.projectLocks(k)
	v.state.Lock()
	return func() { v.state.Unlock(); release() }
}

func (s *syncStore) lockView(k syncKey) func() {
	// Native MCP calls can traverse all folders of an owner in one request.
	scope, releaseScope := s.projectLocks(syncKey{owner: k.owner})
	scope.tree.Lock()
	v, release := s.projectLocks(k)
	v.tree.Lock()
	return func() { v.tree.Unlock(); release(); scope.tree.Unlock(); releaseScope() }
}

// A busy build or reader must not hold up the publication queue. The next
// project can proceed while this one waits for its own view.
func (s *syncStore) tryLockView(k syncKey, ownerScope bool) func() {
	unlockOwner := func() {}
	if ownerScope {
		scope, release := s.projectLocks(syncKey{owner: k.owner})
		if !scope.tree.TryLock() {
			release()
			return nil
		}
		unlockOwner = func() { scope.tree.Unlock(); release() }
	}
	v, release := s.projectLocks(k)
	if !v.tree.TryLock() {
		release()
		unlockOwner()
		return nil
	}
	return func() { v.tree.Unlock(); release(); unlockOwner() }
}

// A pinned alternative reads the published files independently of the Java index.
func (s *syncStore) lockSource(k syncKey) func() {
	v, release := s.projectLocks(k)
	v.source.Lock()
	return func() { v.source.Unlock(); release() }
}

func (s *syncStore) tryReadView(k syncKey) func() {
	v, release := s.projectLocks(k)
	if !v.tree.TryRLock() {
		release()
		return nil
	}
	return func() { v.tree.RUnlock(); release() }
}
