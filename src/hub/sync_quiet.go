package main

import (
	"context"
	"io/fs"
	"strconv"
	"time"
)

const bulkQuietTime = 10 * time.Second

type uploadProject struct {
	key      syncKey
	instance string
}

func acceptsUpload(state syncState, id string) bool {
	return !state.Applying && !state.Deleting && state.Plan != nil &&
		state.Plan.ID == id && time.Now().Before(state.Plan.ExpiresAt)
}

// Register the body read under the same project lock used for index admission.
func (s *syncStore) beginUpload(ctx context.Context, k syncKey, id string) (func(), error) {
	defer s.lock(k)()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	state, err := s.load(k)
	if err != nil {
		return nil, err
	}
	if !acceptsUpload(state, id) {
		return nil, errSyncConflict
	}
	project := uploadProject{k, state.Instance}
	s.uploadMu.Lock()
	if s.receiving == nil {
		s.receiving = make(map[uploadProject]int)
	}
	s.receiving[project]++
	s.uploadMu.Unlock()
	return func() {
		s.uploadMu.Lock()
		if s.receiving[project] == 1 {
			delete(s.receiving, project)
		} else {
			s.receiving[project]--
		}
		s.uploadMu.Unlock()
	}, nil
}

// indexDue is called with the project lock. Only committed revisions can
// become index targets. Staged files move the deadline but never the target.
func (s *syncStore) indexDue(k syncKey, state syncState, now time.Time) time.Time {
	due := state.IndexAfter
	if now.Before(due) {
		return due
	}
	s.uploadMu.Lock()
	busy := s.receiving[uploadProject{k, state.Instance}] != 0
	s.uploadMu.Unlock()
	if busy {
		return now.Add(time.Second)
	}
	if state.Plan == nil || !now.Before(state.Plan.ExpiresAt) {
		return due
	}
	entries, _ := fs.ReadDir(s.state.FS(), stageDir(k, state.Plan.ID))
	for _, entry := range entries {
		slot, err := strconv.Atoi(entry.Name())
		if err != nil || slot < 0 || slot >= len(state.Plan.Changes) ||
			strconv.Itoa(slot) != entry.Name() || state.Plan.Changes[slot].Action == "delete" {
			continue
		}
		if info, err := entry.Info(); err == nil && info.Mode().IsRegular() {
			next := info.ModTime().Add(bulkQuietTime)
			if next.After(due) {
				due = next
			}
		}
	}
	return due
}
