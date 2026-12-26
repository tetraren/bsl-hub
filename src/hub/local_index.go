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
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

func openLocalHub(dataPath string, control *managedAnalyzer) (*localHub, error) {
	if !filepath.IsAbs(dataPath) {
		return nil, errors.New("BSL_LOCAL_DATA_DIR must be absolute")
	}
	dataPath, err := resolveCanonicalLocalPath(dataPath)
	if err != nil {
		return nil, err
	}
	data, err := os.OpenRoot(dataPath)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	if err := mkdirs(data, "local-projects", 0700); err != nil {
		return nil, err
	}
	state, err := data.OpenRoot("local-projects")
	if err != nil {
		return nil, err
	}
	verifyOnStart := true
	if raw := strings.TrimSpace(strings.ToLower(os.Getenv("BSL_LOCAL_VERIFY_ON_START"))); raw == "0" || raw == "false" {
		verifyOnStart = false
	}
	dh := newDataHub()
	if err := dh.initPrivacyFromEnv(dataPath); err != nil {
		state.Close()
		return nil, err
	}
	if err := dh.loadDirectFromEnv(); err != nil {
		state.Close()
		return nil, err
	}
	h := &localHub{
		projects:      make(map[string]*localProject),
		data:          state,
		dataPath:      dataPath,
		wake:          make(chan struct{}, 1),
		control:       control,
		dataHub:       dh,
		verifyOnStart: verifyOnStart,
	}
	if err := h.loadBindings(); err != nil {
		state.Close()
		return nil, err
	}
	return h, nil
}

func (h *localHub) loadBindings() error {
	entries, err := fs.ReadDir(h.data.FS(), ".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		id, jsonFile := strings.CutSuffix(entry.Name(), ".json")
		if !jsonFile || !subjectPattern.MatchString(id) {
			continue
		}
		binding, err := h.loadBinding(entry)
		if err != nil {
			return fmt.Errorf("local project %s: %w", id, err)
		}
		state := "indexing"
		if binding.Deleting {
			state = "deleting"
		}
		h.projects[id] = &localProject{binding: binding, state: state, full: true, startupFast: !h.verifyOnStart}
	}
	return nil
}

func (h *localHub) loadBinding(entry fs.DirEntry) (localBinding, error) {
	var binding localBinding
	if !entry.Type().IsRegular() {
		return binding, errors.New("invalid registration file")
	}
	file, err := h.data.Open(entry.Name())
	if err != nil {
		return binding, err
	}
	defer file.Close()
	decode := json.NewDecoder(io.LimitReader(file, 32<<10))
	if err := decode.Decode(&binding); err != nil || decode.Decode(new(json.RawMessage)) != io.EOF ||
		!projectPattern.MatchString(binding.Name) || !instancePattern.MatchString(binding.Instance) ||
		!digestPattern.MatchString(binding.Version) || !localFolder(binding.Root) ||
		binding.Root != filepath.Clean(binding.Root) ||
		localContains(h.dataPath, binding.Root) || localContains(binding.Root, h.dataPath) {
		return binding, errors.New("invalid registration")
	}
	return binding, nil
}

func (h *localHub) save(id string, binding localBinding) error {
	data, err := json.Marshal(binding)
	if err != nil {
		return err
	}
	return writeAtomic(h.data, id+".json", ".registration-tmp", 0600, strings.NewReader(string(data)))
}

func (h *localHub) openFolder(folder string) (*os.Root, fs.FileInfo, error) {
	canonical, err := resolveCanonicalLocalPath(folder)
	if err != nil || !sameLocalPath(folder, canonical) || localContains(h.dataPath, canonical) || localContains(canonical, h.dataPath) {
		return nil, nil, errLocalRoot
	}
	root, err := os.OpenRoot(canonical)
	if err != nil {
		return nil, nil, errLocalRoot
	}
	info, err := localRootInfo(root, canonical)
	if err != nil {
		root.Close()
		return nil, nil, errLocalRoot
	}
	return root, info, nil
}

func (h *localHub) notify() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

func (h *localHub) capabilities(ctx context.Context) (analyzerCapabilities, error) {
	cap, err := h.control.capabilities(ctx)
	if err == nil && !slices.Contains(cap.IndexModes, "external") {
		err = errors.New("analyzer does not support local project roots")
	}
	return cap, err
}

func (h *localHub) run(ctx context.Context) {
	ticker := time.NewTicker(localRetryInterval)
	defer ticker.Stop()
	for {
		h.mu.RLock()
		ids := slices.Sorted(maps.Keys(h.projects))
		h.mu.RUnlock()
		for _, id := range ids {
			if ctx.Err() != nil {
				return
			}
			h.reconcile(ctx, id)
		}
		select {
		case <-ctx.Done():
			return
		case <-h.wake:
		case <-ticker.C:
		}
	}
}

func (h *localHub) reconcile(ctx context.Context, id string) {
	h.mu.RLock()
	project := h.projects[id]
	if project == nil || time.Now().Before(project.next) {
		h.mu.RUnlock()
		return
	}
	work := *project
	h.mu.RUnlock()
	route := "/workspaces/" + localOwner + "/" + id + "/" + work.binding.Instance
	switch {
	case work.binding.Deleting:
		var err error
		if work.binding.Kind != platformHelpKind {
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			cap, capErr := h.capabilities(ctx)
			if capErr == nil {
				err = h.release(ctx, route, cap.Generation, true)
			} else {
				err = capErr
			}
		}
		h.finish(id, work.binding, time.Time{}, nil, err)
	case work.state == "ready":
		h.probe(ctx, id, route, work)
	default:
		started := time.Now().UTC()
		h.markBuildStarted(id, work.binding, started)
		ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
		defer cancel()
		receipt, err := h.build(ctx, id, route, work)
		if ctx.Err() != context.Canceled {
			h.finish(id, work.binding, started, receipt, err)
		}
	}
}

func (h *localHub) markBuildStarted(id string, binding localBinding, started time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	project := h.projects[id]
	if project == nil || project.binding.Instance != binding.Instance ||
		project.binding.Version != binding.Version || project.binding.Deleting != binding.Deleting {
		return
	}
	project.indexingStartedAt = started
	project.progressStage = "prepare"
	project.progressCurrent = 0
	project.progressTotal = 0
}

func (h *localHub) updateProgress(id string, binding localBinding, stage string, current, total int) {
	if stage == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	project := h.projects[id]
	if project == nil || project.state != "indexing" || project.binding.Instance != binding.Instance ||
		project.binding.Version != binding.Version || project.binding.Deleting != binding.Deleting {
		return
	}
	project.progressStage = stage
	project.progressCurrent = current
	project.progressTotal = total
}

func (h *localHub) finish(id string, binding localBinding, started time.Time, receipt *localReceipt, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	project := h.projects[id]
	if project == nil || project.binding.Instance != binding.Instance ||
		project.binding.Version != binding.Version || project.binding.Deleting != binding.Deleting {
		return
	}
	project.next = time.Now().Add(localRetryInterval)
	if err == nil && binding.Deleting {
		err = h.data.Remove(id + ".json")
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			if err = syncDirectory(h.data, "."); err == nil {
				delete(h.projects, id)
				if binding.Kind == platformHelpKind {
					h.refreshNonHelpProjectsLocked()
				}
				return
			}
		}
	}
	if err == nil && binding.Purge {
		updated := project.binding
		updated.Purge = false
		err = h.save(id, updated)
		if err == nil {
			project.binding = updated
		}
	}
	if err != nil {
		project.progressStage, project.progressCurrent, project.progressTotal = "", 0, 0
		project.state, project.message = "unavailable", err.Error()
		if binding.Deleting {
			project.state = "deleting"
		} else if errors.Is(err, errControlBusy) {
			project.state, project.message = "indexing", ""
		}
		return
	}
	project.state, project.message, project.ready = "ready", "", receipt
	project.paths, project.full, project.startupFast = nil, false, false
	project.progressStage, project.progressCurrent, project.progressTotal = "", 0, 0
	completed := time.Now().UTC()
	project.indexedAt = completed
	if !started.IsZero() {
		project.indexingStartedAt = started
		project.lastBuildDuration = max(int64(0), completed.Sub(started).Milliseconds())
	}
	if receipt != nil {
		project.lastBuildKind = receipt.index.Mode
	}
	if binding.Kind == platformHelpKind {
		h.refreshNonHelpProjectsLocked()
	}
}

func (h *localHub) localPlatformHelp() (string, string) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	var bestPath, bestHash string
	var bestTime time.Time
	for _, project := range h.projects {
		if project.binding.Kind != platformHelpKind || project.binding.Deleting || project.state != "ready" || project.ready == nil {
			continue
		}
		if bestPath == "" || project.indexedAt.After(bestTime) ||
			(project.indexedAt.Equal(bestTime) && project.binding.Root > bestPath) {
			bestPath = project.binding.Root
			bestHash = project.ready.index.Snapshot
			bestTime = project.indexedAt
		}
	}
	return bestPath, bestHash
}

func (h *localHub) refreshNonHelpProjectsLocked() {
	var bestPath, bestHash string
	var bestTime time.Time
	for _, project := range h.projects {
		if project.binding.Kind != platformHelpKind || project.binding.Deleting || project.state != "ready" || project.ready == nil {
			continue
		}
		if bestPath == "" || project.indexedAt.After(bestTime) ||
			(project.indexedAt.Equal(bestTime) && project.binding.Root > bestPath) {
			bestPath = project.binding.Root
			bestHash = project.ready.index.Snapshot
			bestTime = project.indexedAt
		}
	}
	changed := false
	for _, project := range h.projects {
		if project.binding.Kind == platformHelpKind || project.binding.Deleting || project.state != "ready" || project.ready == nil {
			continue
		}
		if project.ready.platformHelpPath != bestPath || project.ready.platformHelpHash != bestHash {
			project.state = "indexing"
			project.message = ""
			project.full = true
			project.startupFast = true
			project.next = time.Time{}
			changed = true
		}
	}
	if changed {
		h.notify()
	}
}

func (h *localHub) probe(ctx context.Context, id, route string, work localProject) {
	if err := h.checkReadyRoot(id, work.binding.Root, work.ready); err != nil {
		return
	}
	if work.binding.Kind == platformHelpKind {
		ok, _, fp := inspectPlatformHelpDir(work.binding.Root)
		if !ok || fp != work.ready.index.Snapshot {
			h.invalidate(id, work.ready, errors.New("файлы справки 1С изменились или недоступны"))
			return
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if current := h.projects[id]; current != nil && current.state == "ready" && current.ready == work.ready {
			current.next = time.Now().Add(localRetryInterval)
		}
		return
	}
	if helpPath, helpHash := h.localPlatformHelp(); helpPath != work.ready.platformHelpPath || helpHash != work.ready.platformHelpHash {
		h.mu.Lock()
		if current := h.projects[id]; current != nil && current.state == "ready" && current.ready == work.ready {
			current.state, current.message, current.full, current.startupFast = "indexing", "", true, true
			current.next = time.Time{}
			h.notify()
		}
		h.mu.Unlock()
		return
	}
	index, err := h.control.workspace(ctx, route, work.ready.index.Generation)
	if err != nil || index.Phase != "ready" || index.OperationID != work.ready.index.OperationID ||
		index.PublishedVersion != work.ready.index.PublishedVersion || index.Snapshot != work.ready.index.Snapshot {
		if err == nil {
			err = errors.New("analyzer no longer confirms the project index")
		}
		h.invalidate(id, work.ready, err)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if current := h.projects[id]; current != nil && current.state == "ready" && current.ready == work.ready {
		current.next = time.Now().Add(localRetryInterval)
	}
}

func (h *localHub) checkReadyRoot(id, path string, receipt *localReceipt) error {
	root, info, err := h.openFolder(path)
	if err == nil {
		root.Close()
		if !os.SameFile(info, receipt.rootInfo) {
			err = errLocalRoot
		}
	}
	if err != nil {
		h.invalidate(id, receipt, err)
		return err
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if current := h.projects[id]; current == nil || current.state != "ready" || current.ready != receipt {
		return errors.New("project index is changing")
	}
	return nil
}

func (h *localHub) invalidate(id string, receipt *localReceipt, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if project := h.projects[id]; project != nil && project.state == "ready" && project.ready == receipt {
		project.state, project.message, project.full, project.startupFast = "unavailable", err.Error(), true, false
		project.next = time.Time{}
		h.notify()
	}
}

func (h *localHub) build(ctx context.Context, id, route string, work localProject) (*localReceipt, error) {
	root, info, err := h.openFolder(work.binding.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if work.binding.Kind == platformHelpKind {
		ok, count, fp := inspectPlatformHelpDir(root.Name())
		if !ok {
			return nil, errors.New("в папке не найден файл справки shcntx_ru.hbk")
		}
		return &localReceipt{
			index: analyzerWorkspace{
				Phase:            "ready",
				PublishedVersion: work.binding.Version,
				Snapshot:         fp,
				Mode:             platformHelpMode,
				Documents:        count,
				DocumentsRead:    count,
			},
			rootInfo: info,
		}, nil
	}
	helpPath, helpHash := h.localPlatformHelp()
	cap, err := h.capabilities(ctx)
	if err != nil {
		return nil, err
	}
	current, err := h.control.workspace(ctx, route, cap.Generation)
	if err != nil {
		return nil, err
	}
	delta, digests := localDelta(root, info, current, work, cap)
	// Start parallel digest hashing concurrently with analyzer indexing so BSLLSmod starts immediately.
	var digestCancel context.CancelFunc
	var digestCh chan map[string]string
	startDigests := func() {
		var dCtx context.Context
		dCtx, digestCancel = context.WithCancel(ctx)
		digestCh = make(chan map[string]string, 1)
		go func() {
			digestCh <- localDigests(dCtx, root)
		}()
	}
	finishDigests := func(keep bool) map[string]string {
		if digestCh == nil {
			return digests
		}
		if !keep && digestCancel != nil {
			digestCancel()
		}
		res := <-digestCh
		if digestCancel != nil {
			digestCancel()
		}
		digestCh, digestCancel = nil, nil
		return res
	}
	defer func() {
		if digestCh != nil {
			finishDigests(false)
		}
	}()

	fastCapable := slices.Contains(cap.IndexModes, "fast-restore")
	trustExisting := work.startupFast && delta == nil && !work.binding.Purge && fastCapable
	skipLocalDigests := !h.verifyOnStart && fastCapable
	if delta == nil && !skipLocalDigests {
		startDigests()
	}
	releaseCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	err = h.release(releaseCtx, route, cap.Generation, work.binding.Purge)
	cancel()
	if err != nil {
		return nil, err
	}
	index, err := h.startIndex(ctx, id, work.binding, route, root.Name(), work.binding.Version, cap, delta, trustExisting, helpPath)
	if err != nil && delta != nil && !errors.Is(err, errControlBusy) && ctx.Err() == nil {
		// In case a file changed while the delta was being read, rescan the tree.
		releaseCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		releaseErr := h.release(releaseCtx, route, cap.Generation, false)
		cancel()
		if releaseErr != nil {
			return nil, releaseErr
		}
		if !skipLocalDigests {
			startDigests()
		}
		index, err = h.startIndex(ctx, id, work.binding, route, root.Name(), work.binding.Version, cap, nil, false, helpPath)
	}
	if err != nil {
		return nil, err
	}
	digests = finishDigests(true)
	checked, latest, err := h.openFolder(work.binding.Root)
	if err != nil {
		return nil, err
	}
	checked.Close()
	if !os.SameFile(info, latest) {
		return nil, errLocalRoot
	}
	return &localReceipt{
		index:            index,
		rootInfo:         info,
		digests:          digests,
		platformHelpPath: helpPath,
		platformHelpHash: helpHash,
	}, nil
}

func (h *localHub) startIndex(ctx context.Context, id string, binding localBinding, route, folder, version string, cap analyzerCapabilities, delta *indexDelta, trustExisting bool, platformHelpPath string) (analyzerWorkspace, error) {
	helpPath := ""
	if platformHelpPath != "" && slices.Contains(cap.IndexModes, platformHelpMode) {
		helpPath = platformHelpPath
	}
	request := struct {
		Generation            string      `json:"generation"`
		OperationID           string      `json:"operationId"`
		Path                  string      `json:"path"`
		PublishedVersion      string      `json:"publishedVersion"`
		SealedTree            bool        `json:"sealedTree"`
		Delta                 *indexDelta `json:"delta,omitempty"`
		TrustExistingSnapshot bool        `json:"trustExistingSnapshot"`
		PlatformHelpPath      string      `json:"platformHelpPath,omitempty"`
	}{cap.Generation, rand.Text(), folder, version, false, delta, trustExisting, helpPath}
	var result analyzerWorkspace
	if sendErr := h.control.call(ctx, route+"/prepare", request, &result); sendErr != nil {
		var err error
		result, err = h.control.workspace(ctx, route, cap.Generation)
		if err != nil || result.OperationID != request.OperationID {
			return result, sendErr
		}
	}
	for poll := 0; ; poll++ {
		if err := checkAnalyzerWorkspace(result, cap.Generation); err != nil {
			return result, err
		}
		if result.OperationID != request.OperationID {
			return result, errControlConflict
		}
		switch result.Phase {
		case "building":
			h.updateProgress(id, binding, result.Stage, result.StageCurrent, result.StageTotal)
			if err := waitLocalPoll(ctx, poll); err != nil {
				return result, err
			}
			var err error
			result, err = h.control.workspace(ctx, route, cap.Generation)
			if err != nil {
				return result, err
			}
		case "ready":
			return h.confirmIndex(ctx, result, folder, version, cap.Generation)
		case "failed":
			switch result.Reason {
			case "out_of_memory":
				return result, errIndexMemory
			case "input_mismatch":
				return result, errIndexInputMismatch
			default:
				return result, errors.New("analyzer could not index the project")
			}
		default:
			return result, errControlConflict
		}
	}
}

func (h *localHub) confirmIndex(ctx context.Context, result analyzerWorkspace, folder, version, generation string) (analyzerWorkspace, error) {
	cap, err := h.capabilities(ctx)
	if err != nil {
		return result, err
	}
	if cap.Generation != generation {
		return result, errIndexInterrupted
	}
	if result.PublishedVersion != version || !sameLocalPath(fileURLPath(result.URI), folder) ||
		!slices.Contains(cap.IndexModes, result.Mode) || result.Documents < 0 ||
		result.DocumentsRead < 0 || result.SnapshotBytes < 0 {
		return result, errControlProtocol
	}
	return result, nil
}

func (h *localHub) release(ctx context.Context, route, generation string, purge bool) error {
	current, err := h.control.workspace(ctx, route, generation)
	if err != nil || (current.Phase == "absent" && !purge) {
		return err
	}
	request := struct {
		Generation  string `json:"generation"`
		OperationID string `json:"operationId,omitempty"`
		Delete      bool   `json:"delete"`
	}{generation, current.OperationID, purge}
	if err := h.control.call(ctx, route+"/release", request, &current); err != nil {
		return err
	}
	for poll := 0; ; poll++ {
		if err := checkAnalyzerWorkspace(current, generation); err != nil {
			return err
		}
		if current.Phase == "absent" {
			return nil
		}
		if current.Phase != "releasing" || current.Reason == "release_failed" {
			return errControlRelease
		}
		if err := waitLocalPoll(ctx, poll); err != nil {
			return err
		}
		current, err = h.control.workspace(ctx, route, generation)
		if err != nil {
			return err
		}
	}
}

func waitLocalPoll(ctx context.Context, attempt int) error {
	delay := 300 * time.Millisecond
	switch {
	case attempt < 4:
		delay = 50 * time.Millisecond
	case attempt < 14:
		delay = 100 * time.Millisecond
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func localDelta(root *os.Root, info fs.FileInfo, current analyzerWorkspace, work localProject, cap analyzerCapabilities) (*indexDelta, map[string]string) {
	if work.full || len(work.paths) == 0 || work.ready == nil ||
		!os.SameFile(info, work.ready.rootInfo) || !slices.Contains(cap.IndexModes, "delta") ||
		current.Phase != "ready" || current.Generation != work.ready.index.Generation ||
		current.Snapshot != work.ready.index.Snapshot || current.PublishedVersion != work.ready.index.PublishedVersion {
		return nil, nil
	}
	nonBSLAllowed := slices.Contains(cap.IndexModes, "fast-restore")
	if work.ready.digests == nil {
		if !nonBSLAllowed {
			return nil, nil
		}
		delta := &indexDelta{BaseVersion: current.PublishedVersion, BaseSnapshot: current.Snapshot}
		for _, path := range work.paths {
			var digest string
			var exists bool
			var ok bool
			if strings.EqualFold(filepath.Ext(path), ".bsl") {
				digest, exists, ok = localBSLState(root, path)
			} else if nonBSLAllowed {
				digest, exists, ok = localNonBSLState(root, path)
			} else {
				return nil, nil
			}
			if !ok {
				return nil, nil
			}
			if exists {
				delta.Changes = append(delta.Changes, indexChange{Path: path, Action: "upsert", SHA256: digest})
			} else {
				delta.Changes = append(delta.Changes, indexChange{Path: path, Action: "delete"})
			}
		}
		if len(delta.Changes) == 0 {
			return nil, nil
		}
		return delta, nil
	}
	delta := &indexDelta{BaseVersion: current.PublishedVersion, BaseSnapshot: current.Snapshot}
	for _, path := range work.paths {
		if strings.EqualFold(filepath.Ext(path), ".bsl") {
			previous := work.ready.digests[path]
			digest, exists, ok := localBSLState(root, path)
			if !ok {
				return nil, nil
			}
			switch {
			case !exists && previous != "":
				delta.Changes = append(delta.Changes, indexChange{Path: path, Action: "delete", PreviousSHA256: previous})
			case exists && previous == "":
				delta.Changes = append(delta.Changes, indexChange{Path: path, Action: "add", SHA256: digest})
			case exists && previous != "" && digest != previous:
				delta.Changes = append(delta.Changes, indexChange{Path: path, Action: "modify", PreviousSHA256: previous, SHA256: digest})
			}
		} else if nonBSLAllowed {
			digest, exists, ok := localNonBSLState(root, path)
			if !ok {
				return nil, nil
			}
			if exists {
				delta.Changes = append(delta.Changes, indexChange{Path: path, Action: "upsert", SHA256: digest})
			} else {
				delta.Changes = append(delta.Changes, indexChange{Path: path, Action: "delete"})
			}
		} else {
			return nil, nil
		}
	}
	if len(delta.Changes) == 0 {
		return nil, nil
	}
	digests := maps.Clone(work.ready.digests)
	for _, change := range delta.Changes {
		if !strings.EqualFold(filepath.Ext(change.Path), ".bsl") {
			continue
		}
		if change.Action == "delete" {
			delete(digests, change.Path)
		} else {
			digests[change.Path] = change.SHA256
		}
	}
	return delta, digests
}

func localDigests(ctx context.Context, root *os.Root) map[string]string {
	workers := min(8, max(2, runtime.NumCPU()))
	jobs := make(chan string, 256)
	partials := make([]map[string]string, workers)
	var wg sync.WaitGroup
	for i := range workers {
		partials[i] = make(map[string]string)
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			out := partials[slot]
			for path := range jobs {
				if ctx.Err() != nil {
					continue
				}
				if digest := localBSLDigest(root, path); digest != "" {
					out[path] = digest
				}
			}
		}(i)
	}
	err := fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			if strings.EqualFold(entry.Name(), ".git") {
				return fs.SkipDir
			}
			return nil
		}
		if strings.EqualFold(filepath.Ext(path), ".bsl") && validSyncPath(path) {
			select {
			case jobs <- path:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	close(jobs)
	wg.Wait()
	if err != nil {
		return nil
	}
	total := 0
	for _, m := range partials {
		total += len(m)
	}
	digests := make(map[string]string, total)
	for _, m := range partials {
		maps.Copy(digests, m)
	}
	return digests
}

// isLocalDeltaNonBSL checks if a path is a non-.bsl metadata/config file that should be tracked
// by the local delta indexer. It uses validLocalRelative instead of validSyncPath because
// validSyncPath rejects .mdo/.form/.dcss outside src/ and .json, which would incorrectly
// drop valid non-BSL metadata files.
func isLocalDeltaNonBSL(path string) bool {
	if !validLocalRelative(path) || len(path) > 800 || !fs.ValidPath(path) {
		return false
	}
	base := strings.ToLower(filepath.Base(path))
	// Exclude these base names from non-BSL tracking
	switch base {
	case "configuration.xml",
		"configuration.mdo",
		".bsl-language-server.json",
		"lib.config",
		"parentconfigurations.bin":
		return false
	}
	ext := strings.ToLower(filepath.Ext(base))
	switch ext {
	case ".xml", ".mdo", ".form", ".dcss", ".json":
		return true
	default:
		return false
	}
}

// localNonBSLState computes the SHA-256 digest of a non-.bsl metadata/config file.
// It limits the read to max(maxModuleBytes, maxXMLBytes) bytes to avoid OOM on large files.
func localNonBSLState(root *os.Root, path string) (string, bool, bool) {
	if !isLocalDeltaNonBSL(path) {
		return "", false, false
	}
	relative, err := filepath.Localize(path)
	if err != nil {
		return "", false, false
	}
	if _, err := root.Lstat(relative); errors.Is(err, fs.ErrNotExist) {
		return "", false, true
	}
	file, err := openLocalFile(root, path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", false, true
		}
		return "", false, false
	}
	defer file.Close()
	maxBytes := max(maxModuleBytes, maxXMLBytes)
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(file, int64(maxBytes)+1))
	if err != nil || n > int64(maxBytes) {
		return "", true, false
	}
	return hex.EncodeToString(digest.Sum(nil)), true, true
}

// localBSLState returns the SHA-256 digest of a .bsl file, or existence status.
func localBSLState(root *os.Root, path string) (string, bool, bool) {
	if !strings.EqualFold(filepath.Ext(path), ".bsl") || !validSyncPath(path) {
		return "", false, false
	}
	relative, err := filepath.Localize(path)
	if err != nil || path == "." {
		return "", false, false
	}
	if _, err := root.Lstat(relative); errors.Is(err, fs.ErrNotExist) {
		return "", false, true
	}
	file, err := openLocalFile(root, path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", false, true
		}
		return "", false, false
	}
	defer file.Close()
	digest := sha256.New()
	max := syncFileLimit(path)
	if n, err := io.Copy(digest, io.LimitReader(file, max+1)); err != nil || n > max {
		return "", true, false
	}
	return hex.EncodeToString(digest.Sum(nil)), true, true
}

func localBSLDigest(root *os.Root, path string) string {
	digest, exists, ok := localBSLState(root, path)
	if !ok || !exists {
		return ""
	}
	return digest
}
