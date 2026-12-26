package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const controlPath = "/_hub/v1"

var (
	serviceTokenPattern   = regexp.MustCompile("^[A-Za-z0-9_-]{32,128}$")
	instancePattern       = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")
	errControlAuth        = errors.New("managed analyzer authentication failed")
	errControlProtocol    = errors.New("managed analyzer protocol incompatible")
	errControlConflict    = errors.New("managed analyzer operation changed")
	errControlBusy        = errors.New("managed analyzer busy")
	errControlRelease     = errors.New("managed workspace release unconfirmed")
	errIndexInputMismatch = errors.New("published workspace input mismatched its receipt")
)

type managedAnalyzer struct {
	base          string
	token         string
	client        *http.Client
	generation    atomic.Pointer[string]
	exclusiveRoot bool
	redactor      *codeRedactor
}

type analyzerCapabilities struct {
	ProtocolVersion int      `json:"protocolVersion"`
	AnalyzerVersion string   `json:"analyzerVersion"`
	Generation      string   `json:"generation"`
	SnapshotFormat  int      `json:"snapshotFormat"`
	IndexModes      []string `json:"indexModes"`
}

type analyzerWorkspace struct {
	Generation       string `json:"generation"`
	Phase            string `json:"phase"`
	OperationID      string `json:"operationId"`
	URI              string `json:"uri"`
	PublishedVersion string `json:"publishedVersion"`
	Snapshot         string `json:"snapshot"`
	Mode             string `json:"mode"`
	Reason           string `json:"reason"`
	Documents        int    `json:"documents"`
	DocumentsRead    int    `json:"documentsRead"`
	SnapshotBytes    int64  `json:"snapshotBytes"`
	Stage            string `json:"stage"`
	StageCurrent     int    `json:"stageCurrent"`
	StageTotal       int    `json:"stageTotal"`
}

func configureManagedAnalyzer(endpoint string, client *http.Client) (*managedAnalyzer, error) {
	address := os.Getenv("BSL_HUB_CONTROL_URL")
	if address == "" {
		return nil, nil
	}
	control, err := url.Parse(address)
	mcpURL, mcpErr := url.Parse(endpoint)
	if err != nil || mcpErr != nil || control.Scheme != mcpURL.Scheme || control.Host != mcpURL.Host ||
		(control.Scheme != "http" && control.Scheme != "https") || control.Host == "" ||
		control.Path != controlPath || control.RawPath != "" || control.User != nil ||
		control.RawQuery != "" || control.ForceQuery || control.Fragment != "" {
		return nil, errors.New("BSL_HUB_CONTROL_URL must use the analyzer origin and internal v1 path")
	}
	tokenFile := os.Getenv("BSL_HUB_CONTROL_TOKEN_FILE")
	if tokenFile == "" {
		tokenFile = "/run/bsl-hub-control-token"
	}
	raw, err := os.ReadFile(tokenFile)
	token := strings.TrimSpace(string(raw))
	if err != nil || !serviceTokenPattern.MatchString(token) {
		return nil, errors.New("managed analyzer credential unavailable or invalid")
	}
	configured := *client
	configured.Timeout = 5 * time.Second
	configured.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	exclusiveRoot := os.Getenv("BSL_HUB_EXCLUSIVE_SYNC_ROOT")
	if exclusiveRoot != "" && exclusiveRoot != "1" {
		return nil, errors.New("BSL_HUB_EXCLUSIVE_SYNC_ROOT must be empty or 1")
	}
	redactor, err := loadCodeRedactorFromEnv()
	if err != nil {
		return nil, err
	}
	return &managedAnalyzer{base: address, token: token, client: &configured, exclusiveRoot: exclusiveRoot == "1", redactor: redactor}, nil
}

type analyzerReadTransport struct {
	base                  http.RoundTripper
	token, owner, project string
}

func (t analyzerReadTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	out := req.Clone(req.Context())
	out.Header.Set("X-BSL-Hub-Token", t.token)
	out.Header.Set("X-BSL-Hub-Owner", t.owner)
	out.Header.Set("X-BSL-Hub-Project", t.project)
	return t.base.RoundTrip(out)
}

func (a *managedAnalyzer) readClient(client *http.Client, owner, project string) *http.Client {
	configured := *client
	base := configured.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	configured.Transport = analyzerReadTransport{base, a.token, owner, project}
	configured.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &configured
}

func (a *managedAnalyzer) call(ctx context.Context, route string, data, result any) error {
	method := http.MethodGet
	var input io.Reader
	if data != nil {
		body, err := json.Marshal(data)
		if err != nil {
			return err
		}
		method, input = http.MethodPost, bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, a.base+route, input)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-BSL-Hub-Token", a.token)
	response, err := a.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return errControlAuth
	case http.StatusConflict:
		return errControlConflict
	case http.StatusServiceUnavailable:
		return errControlBusy
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed:
		return errControlProtocol
	default:
		return fmt.Errorf("managed analyzer returned HTTP %d", response.StatusCode)
	}
	decode := json.NewDecoder(io.LimitReader(response.Body, 64<<10))
	if err := decode.Decode(result); err != nil || decode.Decode(new(json.RawMessage)) != io.EOF {
		return errControlProtocol
	}
	return nil
}

func (a *managedAnalyzer) capabilities(ctx context.Context) (analyzerCapabilities, error) {
	var cap analyzerCapabilities
	if err := a.call(ctx, "/capabilities", nil, &cap); err != nil {
		a.generation.Store(nil)
		return cap, err
	}
	if cap.ProtocolVersion != 1 || cap.AnalyzerVersion == "" || !subjectPattern.MatchString(cap.Generation) ||
		cap.SnapshotFormat <= 0 || !slices.Contains(cap.IndexModes, "full") {
		a.generation.Store(nil)
		return cap, errControlProtocol
	}
	a.generation.Store(&cap.Generation)
	return cap, nil
}

func controlWorkspace(k syncKey, state syncState) (string, error) {
	instance := state.Instance
	if instance == "" {
		// Pre-instance Sync journals retain their public version tokens.
		instance = state.versionAt(k, 0)
	}
	if !k.valid() || !instancePattern.MatchString(instance) {
		return "", errControlProtocol
	}
	return "/workspaces/" + k.dir() + "/" + instance, nil
}

func (a *managedAnalyzer) workspace(ctx context.Context, route, generation string) (analyzerWorkspace, error) {
	var state analyzerWorkspace
	if err := a.call(ctx, route, nil, &state); err != nil {
		return state, err
	}
	return state, checkAnalyzerWorkspace(state, generation)
}

func checkAnalyzerWorkspace(state analyzerWorkspace, generation string) error {
	if state.Generation != generation {
		return errIndexInterrupted
	}
	switch state.Phase {
	case "absent", "building", "releasing", "failed", "ready":
	default:
		return errControlProtocol
	}
	if state.Phase == "ready" && (!digestPattern.MatchString(state.PublishedVersion) ||
		!digestPattern.MatchString(state.Snapshot) || !instancePattern.MatchString(state.OperationID) ||
		fileURLPath(state.URI) == "") {
		return errControlProtocol
	}
	return nil
}

func (a *managedAnalyzer) release(ctx context.Context, k syncKey, state syncState, purge bool) error {
	route, err := controlWorkspace(k, state)
	if err != nil {
		return err
	}
	cap, err := a.capabilities(ctx)
	if err != nil {
		return err
	}
	current, err := a.workspace(ctx, route, cap.Generation)
	if err != nil {
		return err
	}
	if current.Phase == "absent" && !purge {
		return nil
	}
	request := struct {
		Generation  string `json:"generation"`
		OperationID string `json:"operationId,omitempty"`
		Delete      bool   `json:"delete"`
	}{cap.Generation, current.OperationID, purge}
	var released analyzerWorkspace
	if err := a.call(ctx, route+"/release", request, &released); err != nil {
		return err
	}
	for poll := 0; ; poll++ {
		if err := checkAnalyzerWorkspace(released, cap.Generation); err != nil {
			return err
		}
		if released.Phase == "absent" {
			return nil
		}
		if released.Phase != "releasing" || released.Reason == "release_failed" {
			return errControlRelease
		}
		if err := waitLocalPoll(ctx, poll); err != nil {
			return err
		}
		released, err = a.workspace(ctx, route, cap.Generation)
		if err != nil {
			return err
		}
	}
}

func (a *managedAnalyzer) build(ctx context.Context, k syncKey, state syncState, folder string, delta *indexDelta,
	platformHelpPath string, forceReload bool,
	before func(analyzerCapabilities, string) error, onProgress func(string, int, int)) (analyzerWorkspace, error) {
	route, err := controlWorkspace(k, state)
	if err != nil {
		return analyzerWorkspace{}, err
	}
	cap, err := a.capabilities(ctx)
	if err != nil {
		return analyzerWorkspace{}, err
	}
	if !slices.Contains(cap.IndexModes, "delta") {
		delta = nil
	}
	version := state.versionAt(k, state.publishedRevision())
	current, err := a.workspace(ctx, route, cap.Generation)
	if err != nil {
		return current, err
	}
	if !forceReload && current.Phase == "ready" && current.PublishedVersion == version && fileURLPath(current.URI) == folder {
		return a.confirmReady(ctx, current, cap, version, folder)
	}

	operation := rand.Text()
	resume := state.Attempt != nil && state.Attempt.ControlGeneration == cap.Generation &&
		state.Attempt.Revision == state.publishedRevision() && state.Attempt.OperationID != "" &&
		current.OperationID == state.Attempt.OperationID && current.Phase == "building"
	if resume {
		operation = current.OperationID
	} else if current.Phase != "absent" {
		if err := a.release(ctx, k, state, false); err != nil {
			return current, err
		}
	}

	if err := before(cap, operation); err != nil {
		return current, err
	}
	trustExisting := false
	expectedSnapshot := ""
	if delta == nil && state.IndexVersion == version && digestPattern.MatchString(state.IndexSnapshot) &&
		slices.Contains(cap.IndexModes, "fast-restore") {
		trustExisting = true
		expectedSnapshot = state.IndexSnapshot
	}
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
		TrustExistingSnapshot bool        `json:"trustExistingSnapshot,omitempty"`
		ExpectedSnapshot      string      `json:"expectedSnapshot,omitempty"`
		PlatformHelpPath      string      `json:"platformHelpPath,omitempty"`
	}{cap.Generation, operation, folder, version, a.exclusiveRoot && state.HubCreated, delta, trustExisting, expectedSnapshot, helpPath}
	if !resume {
		sendErr := a.call(ctx, route+"/prepare", request, &current)
		if sendErr != nil {
			current, err = a.workspace(ctx, route, cap.Generation)
			if err != nil || current.OperationID != operation {
				return current, sendErr
			}
		}
	}
	for poll := 0; ; poll++ {
		if err := checkAnalyzerWorkspace(current, cap.Generation); err != nil {
			return current, err
		}
		if current.OperationID != operation {
			return current, errControlConflict
		}
		switch current.Phase {
		case "building":
			if onProgress != nil && current.Stage != "" {
				onProgress(current.Stage, current.StageCurrent, current.StageTotal)
			}
			if err := waitLocalPoll(ctx, poll); err != nil {
				return current, err
			}
			current, err = a.workspace(ctx, route, cap.Generation)
			if err != nil {
				return current, err
			}
		case "ready":
			return a.confirmReady(ctx, current, cap, version, folder)
		case "failed":
			switch current.Reason {
			case "out_of_memory":
				return current, errIndexMemory
			case "input_mismatch":
				return current, errIndexInputMismatch
			default:
				return current, errors.New("managed analyzer did not confirm the index")
			}
		default:
			return current, errControlRelease
		}
	}
}

func (a *managedAnalyzer) confirmReady(ctx context.Context, state analyzerWorkspace, cap analyzerCapabilities,
	version, folder string) (analyzerWorkspace, error) {
	now, err := a.capabilities(ctx)
	if err != nil {
		return state, err
	}
	if now.Generation != cap.Generation {
		return state, errIndexInterrupted
	}
	if state.PublishedVersion != version || fileURLPath(state.URI) != filepath.Clean(folder) ||
		!slices.Contains(now.IndexModes, state.Mode) || state.Documents < 0 ||
		state.DocumentsRead < 0 || state.SnapshotBytes < 0 {
		return state, errControlProtocol
	}
	return state, nil
}
