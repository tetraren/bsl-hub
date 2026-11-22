package main

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestQuietWindowTracksOnlyItsProjectAndEndsAfterInterruptedTransfer(t *testing.T) {
	k := syncKey{"4eea0e98-3532-4d5a-952f-4ac71b16ca02", "quiet"}
	store := openTestStore(t, t.TempDir(), t.TempDir())
	state, _, err := store.create(k)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Millisecond)
	past := now.Add(-time.Minute)
	state.Revision = 1
	state.IndexAfter = past
	if err := store.save(k, state); err != nil {
		t.Fatal(err)
	}
	data := []byte("x")
	in := planRequest{k.project, &state.Revision,
		[]syncChange{{Path: "a.bsl", Action: "add", Size: int64(len(data)), SHA256: hexDigest(sha256.Sum256(data))}}}
	p, err := store.plan(t.Context(), k, in)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.load(k)
	if err != nil || time.Until(state.IndexAfter) <= 0 {
		t.Fatal("new plan did not postpone the index", err)
	}
	state.IndexAfter = past
	if err := store.save(k, state); err != nil {
		t.Fatal(err)
	}
	if _, err := store.plan(t.Context(), k, in); err != nil {
		t.Fatal(err)
	}
	again, err := store.load(k)
	if err != nil || !again.IndexAfter.Equal(past) {
		t.Fatal("replaying a plan extended the deadline", err)
	}
	finish, err := store.beginUpload(t.Context(), k, p.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	other := syncKey{k.owner, "other"}
	if !store.indexDue(k, again, now).After(now) || store.indexDue(other, syncState{IndexAfter: past}, now).After(now) {
		t.Error("active body read must postpone only its own project")
	}
	finish()
	if store.indexDue(k, again, now).After(now) {
		t.Fatal("abandoned body without verified bytes left the index paused")
	}
	if err := store.receive(t.Context(), k, p.PlanID, "a.bsl", bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(store.state.Name(), stageFile(k, p.PlanID, 0))
	if err := os.Chtimes(staged, now, now); err != nil {
		t.Fatal(err)
	}
	deadline := now.Add(bulkQuietTime)
	if due := store.indexDue(k, again, now); due.Sub(deadline).Abs() > time.Millisecond {
		t.Fatalf("stage receipt deadline %s, expected %s", due, deadline)
	}
	if due := store.indexDue(k, again, deadline.Add(time.Second)); due.After(deadline.Add(time.Second)) {
		t.Fatal("uncommitted plan kept a previous revision waiting after the quiet period")
	}
}
