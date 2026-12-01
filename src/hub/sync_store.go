package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	errSyncConflict = errors.New("project revision or plan changed")
	errNotManaged   = errors.New("project already exists outside sync")
	errNeedsBytes   = errors.New("planned files have not all been uploaded")
	errApplying     = errors.New("project publication is recovering")
	errDeleting     = errors.New("project deletion is in progress")
)

type syncStore struct {
	state      *os.Root
	workspaces *workspaces
	createMu   sync.Mutex
	uploadMu   sync.Mutex
	receiving  map[uploadProject]int
	viewsMu    sync.Mutex
	views      map[syncKey]*projectView
}

func (s *syncStore) load(k syncKey) (syncState, error) {
	var state syncState
	raw, err := s.state.ReadFile(path.Join(k.dir(), "state.json"))
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return state, fmt.Errorf("read sync state: %w", err)
	}
	return state, nil
}

func (s *syncStore) save(k syncKey, state syncState) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	name := path.Join(k.dir(), "state.json")
	return writeAtomic(s.state, name, ".state-tmp", 0600, strings.NewReader(string(raw)))
}

// mkdirs checks each component and persists new entries before they can be referenced by a journal.
func mkdirs(root *os.Root, dir string, mode fs.FileMode) error {
	if dir == "." {
		return nil
	}
	current := "."
	for _, part := range strings.Split(dir, "/") {
		parent := current
		current = path.Join(current, part)
		err := root.Mkdir(current, mode)
		if err == nil {
			if err = syncDirectory(root, parent); err != nil {
				return err
			}
		} else if !errors.Is(err, fs.ErrExist) {
			return err
		}
		info, err := root.Lstat(current)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return errors.New("directory component is not a directory")
		}
	}
	return nil
}

func writeAtomic(root *os.Root, name, tempName string, mode fs.FileMode, body io.Reader) error {
	dir := path.Dir(name)
	temp := path.Join(dir, tempName)
	if err := root.Remove(temp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	file, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer root.Remove(temp)
	_, copyErr := io.Copy(file, body)
	if copyErr == nil {
		copyErr = file.Sync()
	}
	if err := errors.Join(copyErr, file.Close()); err != nil {
		return err
	}
	if err := root.Rename(temp, name); err != nil {
		return err
	}
	return syncDirectory(root, dir)
}

func (s *syncStore) create(k syncKey) (syncState, bool, error) {
	s.createMu.Lock()
	defer s.createMu.Unlock()
	var empty syncState
	state, err := s.load(k)
	if err == nil {
		if state.Deleting {
			return state, false, errDeleting
		}
		// A restart between reserving a name and mkdir is safe to retry.
		if state.Revision == 0 && state.Plan == nil {
			err = mkdirs(s.workspaces.root, k.dir(), 0750)
		} else if !s.workspaces.hasProject(k.owner, k.project) {
			err = errors.New("workspace is missing")
		}
		return state, false, err
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return empty, false, err
	}
	if err := s.workspaces.ensureOwner(k.owner); err != nil {
		return empty, false, err
	}
	if err := syncDirectory(s.workspaces.root, "."); err != nil {
		return empty, false, err
	}
	if _, err := s.workspaces.root.Lstat(k.dir()); !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return empty, false, err
		}
		return empty, false, errNotManaged
	}
	names, err := s.workspaces.projects(k.owner)
	if err != nil {
		return empty, false, err
	}
	if len(names) >= maxProjects {
		return empty, false, fmt.Errorf("%w: project limit reached", errSyncConflict)
	}
	if err := mkdirs(s.state, k.dir(), 0700); err != nil {
		return empty, false, err
	}
	empty.Instance = rand.Text()
	empty.HubCreated = true
	if err := s.save(k, empty); err != nil {
		return empty, false, err
	}
	return empty, true, mkdirs(s.workspaces.root, k.dir(), 0750)
}

func (s *syncStore) openProject(k syncKey) (*os.Root, error) {
	if !s.workspaces.hasProject(k.owner, k.project) {
		return nil, errUnknownProject
	}
	return s.workspaces.root.OpenRoot(k.dir())
}

// resolve reads the accepted version of a path, including revisions not yet installed
// in the analyzer workspace. Virtual directories survive deletion of their last file.
type acceptedTree struct {
	root    *os.Root
	dirs    map[string]map[string]fs.DirEntry
	pending map[string]syncChange
}

func (v *acceptedTree) resolve(name string) (*syncChange, error) {
	parts := strings.Split(name, "/")
	parent, physical := ".", true
	for i, part := range parts {
		var entry fs.DirEntry
		if physical {
			entries, ok := v.dirs[parent]
			if !ok {
				list, err := fs.ReadDir(v.root.FS(), parent)
				if err != nil {
					return nil, err
				}
				entries = make(map[string]fs.DirEntry, len(list))
				for _, child := range list {
					folded := strings.ToUpper(child.Name())
					if entries[folded] != nil {
						return nil, errSyncConflict
					}
					entries[folded] = child
				}
				v.dirs[parent] = entries
			}
			entry = entries[strings.ToUpper(part)]
		}
		parent = path.Join(parent, part)
		if staged, ok := v.pending[strings.ToUpper(parent)]; ok {
			if staged.Action == "delete" {
				return nil, nil
			}
			if staged.Path != parent {
				return nil, errSyncConflict
			}
			if i == len(parts)-1 {
				if staged.Action == "dir" {
					return nil, errSyncConflict
				}
				return &staged, nil
			}
			if staged.Action != "dir" {
				return nil, errSyncConflict
			}
			physical = entry != nil && entry.Name() == part && entry.IsDir()
			continue
		}
		if entry == nil {
			return nil, nil
		}
		if entry.Name() != part {
			return nil, errSyncConflict
		}
		if i < len(parts)-1 {
			if !entry.IsDir() {
				return nil, errSyncConflict
			}
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !safeFile(v.root, name, info, syncFileLimit(name)) {
			return nil, errSyncConflict
		}
		hash, err := hashFile(v.root, name, info.Size())
		if err != nil {
			return nil, err
		}
		return &syncChange{Path: name, Size: info.Size(), SHA256: hash}, nil
	}
	return nil, errSyncConflict
}

func (s *syncStore) lookupTargets(ctx context.Context, k syncKey, state syncState, changes []syncChange) ([]syncChange, error) {
	repo, err := s.openProject(k)
	if err != nil {
		return nil, err
	}
	defer repo.Close()
	tree := acceptedTree{root: repo, dirs: make(map[string]map[string]fs.DirEntry), pending: make(map[string]syncChange)}
	if len(state.Pending) != 0 {
		wanted := make(map[string]bool)
		for _, c := range changes {
			for p := c.Path; p != "."; p = path.Dir(p) {
				wanted[strings.ToUpper(p)] = true
			}
		}
		for _, id := range state.Pending {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			p, err := s.readAcceptedPlan(k, id)
			if err != nil {
				return nil, err
			}
			for _, c := range p.Changes {
				if key := strings.ToUpper(c.Path); wanted[key] {
					tree.pending[key] = c
				}
				if c.Action == "delete" {
					continue
				}
				for dir := path.Dir(c.Path); dir != "."; dir = path.Dir(dir) {
					if key := strings.ToUpper(dir); wanted[key] {
						tree.pending[key] = syncChange{Path: dir, Action: "dir"}
					}
				}
			}
		}
	}
	changed := make([]syncChange, 0, len(changes))
	for _, change := range changes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, err := tree.resolve(change.Path)
		if err != nil {
			return nil, err
		}
		switch {
		case entry == nil:
			if change.Action != "add" {
				return nil, errSyncConflict
			}
		case change.Action == "delete":
			if entry.SHA256 != change.PreviousSHA256 {
				return nil, errSyncConflict
			}
		case entry.SHA256 == change.SHA256 && entry.Size == change.Size:
			continue
		case change.Action == "add":
			return nil, errSyncConflict
		case entry != nil && change.Action == "modify":
			if change.PreviousSHA256 != "" && entry.SHA256 != change.PreviousSHA256 {
				return nil, errSyncConflict
			}
			change.PreviousSHA256 = entry.SHA256
		}
		changed = append(changed, change)
	}
	return changed, nil
}

func hashFile(root *os.Root, name string, size int64) (string, error) {
	file, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, size+1))
	if err != nil || n != size {
		return "", errors.New("file size changed")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func stageDir(k syncKey, id string) string { return path.Join(k.dir(), id) }
func stageFile(k syncKey, id string, slot int) string {
	return path.Join(stageDir(k, id), strconv.Itoa(slot))
}

func (s *syncStore) plan(ctx context.Context, k syncKey, req planRequest) (planResult, error) {
	state, err := s.load(k)
	if err != nil {
		return planResult{}, err
	}
	if state.Deleting {
		return planResult{}, errDeleting
	}
	if state.Applying {
		return planResult{}, errApplying
	}
	slices.SortFunc(req.Changes, func(a, b syncChange) int { return strings.Compare(a.Path, b.Path) })
	body, err := json.Marshal(req)
	if err != nil {
		return planResult{}, err
	}
	if state.Instance != "" {
		body = append([]byte(state.Instance+"\x00"), body...)
	}
	id := hexDigest(sha256.Sum256(body))
	if state.LastPlanID == id {
		return planResult{PlanID: id, Upload: []string{}}, nil
	}
	if *req.BaseRevision != state.Revision {
		return planResult{}, errSyncConflict
	}
	if p := state.Plan; p != nil && p.ID == id && time.Now().Before(p.ExpiresAt) {
		return s.missingUploads(k, *p)
	}
	changes, err := s.lookupTargets(ctx, k, state, req.Changes)
	if err != nil {
		return planResult{}, err
	}
	previous := state.Plan
	p := syncPlan{ID: id, Changes: changes, ExpiresAt: time.Now().UTC().Add(planLifetime)}
	if err := mkdirs(s.state, stageDir(k, id), 0700); err != nil {
		return planResult{}, err
	}
	state.Plan = &p
	if state.Revision != 0 && (previous == nil || previous.ID != id) {
		state.IndexAfter = time.Now().UTC().Add(bulkQuietTime)
	}
	if err := s.save(k, state); err != nil {
		return planResult{}, err
	}
	if previous != nil && previous.ID != id {
		_ = s.state.RemoveAll(stageDir(k, previous.ID))
	}
	return s.missingUploads(k, p)
}

func (s *syncStore) missingUploads(k syncKey, p syncPlan) (planResult, error) {
	result := planResult{PlanID: p.ID, Upload: []string{}}
	for i, change := range p.Changes {
		if change.Action == "delete" {
			continue
		}
		info, err := s.state.Lstat(stageFile(k, p.ID, i))
		switch {
		case err == nil && info.Mode().IsRegular() && info.Size() == change.Size:
		case err == nil || errors.Is(err, fs.ErrNotExist):
			result.Upload = append(result.Upload, change.Path)
		default:
			return planResult{}, err
		}
	}
	return result, nil
}

func (s *syncStore) verifyUpload(k syncKey, id, file string) (syncChange, int, error) {
	state, err := s.load(k)
	if err != nil {
		return syncChange{}, 0, err
	}
	if !acceptsUpload(state, id) {
		return syncChange{}, 0, errSyncConflict
	}
	for i, change := range state.Plan.Changes {
		if change.Path == file && change.Action != "delete" {
			return change, i, nil
		}
	}
	return syncChange{}, 0, errSyncConflict
}

var errContent = errors.New("uploaded bytes do not match the planned size and SHA-256")

func (s *syncStore) receive(ctx context.Context, k syncKey, id, file string, input io.Reader) error {
	return s.receiveUpload(ctx, k, id, file, -1, input)
}

func (s *syncStore) receiveUpload(ctx context.Context, k syncKey, id, file string, declared int64, input io.Reader) error {
	unlock := s.lock(k)
	change, slot, err := s.verifyUpload(k, id, file)
	unlock()
	if err != nil {
		return err
	}
	if declared >= 0 && change.Size != declared {
		return errContent
	}
	temp := path.Join(stageDir(k, id), ".upload-"+rand.Text())
	out, err := s.state.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer s.state.Remove(temp)
	hash := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, hash), io.LimitReader(input, change.Size+1))
	if copyErr != nil || n != change.Size || hex.EncodeToString(hash.Sum(nil)) != change.SHA256 {
		_ = out.Close()
		if copyErr != nil {
			return errors.Join(errContent, copyErr)
		}
		return errContent
	}
	if err := errors.Join(out.Sync(), out.Close()); err != nil {
		return err
	}
	unlock = s.lock(k)
	defer unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, _, err := s.verifyUpload(k, id, file); err != nil {
		return err
	}
	if err := s.state.Rename(temp, stageFile(k, id, slot)); err != nil {
		return err
	}
	return syncDirectory(s.state, stageDir(k, id))
}

func (s *syncStore) prepareCommit(ctx context.Context, k syncKey, state syncState) error {
	p := state.Plan
	checked, err := s.lookupTargets(ctx, k, state, p.Changes)
	if err != nil {
		return err
	}
	if len(checked) != len(p.Changes) {
		return errSyncConflict
	}
	// Upgrade older staged plans in memory. accept saves these hashes
	// with the same plan ID and the already verified file slots.
	p.Changes = checked
	for i, change := range p.Changes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if change.Action == "delete" {
			continue
		}
		file := stageFile(k, p.ID, i)
		actual, err := hashFile(s.state, file, change.Size)
		if err != nil || actual != change.SHA256 {
			// A repeated plan can now request the file again.
			_ = s.state.Remove(file)
			return errNeedsBytes
		}
	}
	return nil
}

// Once Applying is durable, replay is mandatory even if the connection disappears.
// Staging stays intact until all replacements and the new revision are durable.
func (s *syncStore) publish(k syncKey, state syncState) (syncState, error) {
	defer s.lockSource(k)()
	if !state.Applying || state.Plan == nil {
		return state, errors.New("missing publication journal")
	}
	if err := syncDirectory(s.state, k.dir()); err != nil {
		return state, err
	}
	repo, err := s.openProject(k)
	if err != nil {
		return state, err
	}
	defer repo.Close()
	for i, change := range state.Plan.Changes {
		if err := s.applyChange(repo, k, *state.Plan, i, change); err != nil {
			return state, err
		}
	}
	id := state.Plan.ID
	state.Revision++
	state.LastPlanID, state.Plan, state.Applying = id, nil, false
	if err := s.save(k, state); err != nil {
		return state, err
	}
	_ = s.state.RemoveAll(stageDir(k, id))
	return state, nil
}

func (s *syncStore) expire(k syncKey, state *syncState) {
	if state.Plan != nil && time.Now().After(state.Plan.ExpiresAt) {
		next := *state
		next.Plan = nil
		if s.save(k, next) != nil {
			return
		}
		*state = next
	}
	if syncDirectory(s.state, k.dir()) != nil {
		return
	}
	entries, err := fs.ReadDir(s.state.FS(), k.dir())
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || !digestPattern.MatchString(name) {
			continue
		}
		if (state.Plan == nil || state.Plan.ID != name) && !slices.Contains(state.Pending, name) {
			_ = s.state.RemoveAll(stageDir(k, name))
		}
	}
}

func (s *syncStore) applyChange(repo *os.Root, k syncKey, p syncPlan, slot int, change syncChange) error {
	parent := path.Dir(change.Path)
	if change.Action == "delete" {
		if err := repo.Remove(change.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return syncDirectory(repo, parent)
	}
	if err := mkdirs(repo, parent, 0750); err != nil {
		return err
	}
	file, err := s.state.Open(stageFile(k, p.ID, slot))
	if err != nil {
		return err
	}
	defer file.Close()
	return writeAtomic(repo, change.Path, ".bsl-sync-"+p.ID, 0640, file)
}
