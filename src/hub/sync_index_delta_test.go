package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestIndexDeltaChainPreservesFirstHashAndFinalBytes(t *testing.T) {
	store := openTestStore(t, t.TempDir(), t.TempDir())
	key := syncKey{"4eea0e98-3532-4d5a-952f-4ac71b16ca02", "delta"}
	state, _, err := store.create(key)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(data string) string { return hexDigest(sha256.Sum256([]byte(data))) }
	state.Revision, state.IndexedRevision = 4, 1
	state.IndexVersion, state.IndexSnapshot = state.versionAt(key, 1), digest("base snapshot")

	for offset, changes := range [][]syncChange{
		{{Path: "a.bsl", Action: "modify", PreviousSHA256: digest("one"), SHA256: digest("two")},
			{Path: "temporary.bsl", Action: "add", SHA256: digest("temp")}},
		{{Path: "a.bsl", Action: "modify", PreviousSHA256: digest("two"), SHA256: digest("one")},
			{Path: "temporary.bsl", Action: "delete", PreviousSHA256: digest("temp")}},
		{{Path: "a.bsl", Action: "modify", PreviousSHA256: digest("one"), SHA256: digest("final")}},
	} {
		if err := store.recordDelta(key, state, int64(offset)+2, syncPlan{Changes: changes}); err != nil {
			t.Fatal(err)
		}
	}
	delta := store.indexDelta(key, state)
	want := indexChange{"a.bsl", "modify", digest("one"), digest("final")}
	if delta == nil || len(delta.Changes) != 1 || delta.Changes[0] != want || delta.BaseSnapshot != state.IndexSnapshot {
		t.Fatalf("unexpected chain: %+v", delta)
	}
	if err := os.Remove(filepath.Join(store.state.Name(), deltaPath(key, 3))); err != nil {
		t.Fatal(err)
	}
	if got := store.indexDelta(key, state); got != nil {
		t.Fatalf("chain with a missing receipt: %+v", got)
	}
}
