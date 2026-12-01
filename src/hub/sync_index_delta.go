package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
)

const (
	indexDeltaDirectory  = "index-deltas"
	maxIndexDeltaBatches = 24
	maxIndexDeltaFiles   = 256
)

type indexChange struct {
	Path           string `json:"path"`
	Action         string `json:"action"`
	PreviousSHA256 string `json:"previousSha256,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
}

type indexChangeSet struct {
	From    string        `json:"from"`
	To      string        `json:"to"`
	Changes []indexChange `json:"changes"`
}

type indexDelta struct {
	BaseVersion  string        `json:"baseVersion"`
	BaseSnapshot string        `json:"baseSnapshot"`
	Changes      []indexChange `json:"changes"`
}

func deltaPath(k syncKey, revision int64) string {
	return path.Join(k.dir(), indexDeltaDirectory, strconv.FormatInt(revision, 10)+".json")
}

func (s *syncStore) recordDelta(k syncKey, state syncState, target int64, plan syncPlan) error {
	changes := make([]indexChange, 0, len(plan.Changes))
	for _, change := range plan.Changes {
		item := indexChange{change.Path, change.Action, change.PreviousSHA256, change.SHA256}
		if !item.valid() {
			// Old journals may lack a previous hash for modify. A gap
			// disables delta. The accepted bytes can still be published.
			return nil
		}
		changes = append(changes, item)
	}
	delta := indexChangeSet{state.versionAt(k, target-1), state.versionAt(k, target), changes}
	data, err := json.Marshal(delta)
	if err != nil {
		return err
	}
	file := deltaPath(k, target)
	if err := mkdirs(s.state, path.Dir(file), 0700); err != nil {
		return err
	}
	return writeAtomic(s.state, file, ".delta-tmp", 0600, bytes.NewReader(data))
}

func (s *syncStore) expireDelta(k syncKey, published int64) error {
	dir := path.Join(k.dir(), indexDeltaDirectory)
	entries, err := fs.ReadDir(s.state.FS(), dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || len(entry.Name()) <= 5 || path.Ext(entry.Name()) != ".json" {
			continue
		}
		number := entry.Name()[:len(entry.Name())-5]
		revision, err := strconv.ParseInt(number, 10, 64)
		if err == nil && strconv.FormatInt(revision, 10) == number && revision <= published-maxIndexDeltaBatches {
			if err := s.state.Remove(path.Join(dir, entry.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return syncDirectory(s.state, dir)
}

func (change indexChange) valid() bool {
	if !validSyncPath(change.Path) {
		return false
	}
	old, next := change.PreviousSHA256, change.SHA256
	switch change.Action {
	case "add":
		return old == "" && digestPattern.MatchString(next)
	case "modify":
		return digestPattern.MatchString(old) && digestPattern.MatchString(next)
	case "delete":
		return digestPattern.MatchString(old) && next == ""
	default:
		return false
	}
}

func (s *syncStore) readIndexDelta(k syncKey, revision int64, current syncState) (indexChangeSet, error) {
	var delta indexChangeSet
	file, err := s.state.Open(deltaPath(k, revision))
	if err != nil {
		return delta, err
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, 256<<10))
	if err := decoder.Decode(&delta); err != nil || decoder.Decode(new(json.RawMessage)) != io.EOF ||
		delta.From != current.versionAt(k, revision-1) || delta.To != current.versionAt(k, revision) ||
		len(delta.Changes) > maxChanges {
		return delta, errors.New("invalid published delta")
	}
	return delta, nil
}

func (s *syncStore) indexDelta(k syncKey, state syncState) *indexDelta {
	base, target := state.IndexedRevision, state.publishedRevision()
	if base <= 0 || target <= base || target-base > maxIndexDeltaBatches || !digestPattern.MatchString(state.IndexSnapshot) ||
		state.IndexVersion != state.versionAt(k, base) {
		return nil
	}
	changes := make(map[string]indexChange)
	for rev := base + 1; rev <= target; rev++ {
		batch, err := s.readIndexDelta(k, rev, state)
		if err != nil {
			return nil
		}
		seen := make(map[string]bool, len(batch.Changes))
		for _, change := range batch.Changes {
			if !change.valid() || seen[change.Path] {
				return nil
			}
			seen[change.Path] = true
			if earlier, present := changes[change.Path]; present {
				if earlier.SHA256 != change.PreviousSHA256 {
					return nil
				}
				change.PreviousSHA256 = earlier.PreviousSHA256
			}
			switch {
			case change.PreviousSHA256 == "":
				change.Action = "add"
			case change.SHA256 == "":
				change.Action = "delete"
			default:
				change.Action = "modify"
			}
			changes[change.Path] = change
			if len(changes) > maxIndexDeltaFiles {
				return nil
			}
		}
	}
	list := make([]indexChange, 0, len(changes))
	for _, change := range changes {
		if change.PreviousSHA256 != change.SHA256 {
			list = append(list, change)
		}
	}
	sort.Slice(list, func(a, b int) bool { return list[a].Path < list[b].Path })
	return &indexDelta{state.IndexVersion, state.IndexSnapshot, list}
}
