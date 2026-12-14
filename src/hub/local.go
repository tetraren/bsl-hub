package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

const (
	localOwner         = "00000000-0000-4000-8000-000000000001"
	localTokenHeader   = "X-BSL-Hub-Token"
	localRetryInterval = 2 * time.Second
	localRoute         = "/local/v1/projects/{id}"
	localMCPRoute      = "/mcp"
)

var errLocalRoot = errors.New("project folder is unavailable or has changed; verify its location and access")

type localBinding struct {
	Name     string `json:"name"`
	Root     string `json:"root"`
	Kind     string `json:"kind,omitempty"`
	Instance string `json:"instance"`
	Version  string `json:"version"`
	Deleting bool   `json:"deleting,omitempty"`
	Purge    bool   `json:"purge,omitempty"`
}

type localProject struct {
	binding           localBinding
	state             string
	message           string
	ready             *localReceipt
	full              bool
	startupFast       bool
	paths             []string
	next              time.Time
	indexingStartedAt time.Time
	indexedAt         time.Time
	lastBuildKind     string
	lastBuildDuration int64
	progressStage     string
	progressCurrent   int
	progressTotal     int
}

type localReceipt struct {
	index            analyzerWorkspace
	rootInfo         fs.FileInfo
	digests          map[string]string
	platformHelpPath string
	platformHelpHash string
}

type localHub struct {
	mu            sync.RWMutex
	projects      map[string]*localProject
	data          *os.Root
	dataPath      string
	wake          chan struct{}
	control       *managedAnalyzer
	dataHub       *dataHub
	verifyOnStart bool
}

func serveLocalHub() {
	stop, done := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer done()
	if err := runLocalHub(stop); err != nil {
		log.Fatal(err)
	}
}

func runLocalHub(ctx context.Context) error {
	addr := os.Getenv("HUB_ADDR")
	if addr == "" {
		addr = "127.0.0.1:39500"
	}
	if _, _, err := net.SplitHostPort(addr); err != nil || !loopbackHost(addr) {
		return errors.New("local Hub must bind to loopback")
	}
	endpoint, err := url.Parse(os.Getenv("BSL_ENDPOINT"))
	if err != nil || endpoint.Scheme != "http" || !loopbackHost(endpoint.Host) ||
		endpoint.Path != localMCPRoute || endpoint.RawPath != "" || endpoint.User != nil ||
		endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return errors.New("invalid local BSL_ENDPOINT")
	}
	transport := &http.Transport{DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext}
	defer transport.CloseIdleConnections()
	control, err := configureManagedAnalyzer(endpoint.String(), &http.Client{Transport: transport})
	if err != nil {
		return err
	}
	if control == nil {
		return errors.New("local analyzer control unavailable")
	}
	h, err := openLocalHub(os.Getenv("BSL_LOCAL_DATA_DIR"), control)
	if err != nil {
		return err
	}
	defer h.data.Close()
	stop, cancel := context.WithCancel(ctx)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		h.run(stop)
	}()
	defer func() {
		cancel()
		<-finished
	}()
	server := &http.Server{Addr: addr, Handler: h.handler(control.proxy(endpoint)), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-stop.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (h *localHub) handler(proxy http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", h.guard(h.health))
	mux.HandleFunc("GET "+localRoute, h.guard(h.projectStatus))
	mux.HandleFunc("PUT "+localRoute, h.guard(h.putProject))
	mux.HandleFunc("DELETE "+localRoute, h.guard(h.deleteProject))
	mux.HandleFunc("POST "+localRoute+"/refresh", h.guard(h.refreshProject))
	if h.dataHub != nil {
		mux.HandleFunc("GET "+dataRelayLocalRoute, h.guard(func(w http.ResponseWriter, r *http.Request) {
			h.dataHub.handleRelayHTTP(localOwner, w, r)
		}))
		mux.HandleFunc("GET "+dataSourcesLocalAPI, h.guard(h.dataHub.handleDataSourcesHTTP(localOwner)))
	}
	// Local MCP endpoint is consumed directly by local AI harnesses on 127.0.0.1
	// without the internal control token; Host/Origin loopback checks still apply,
	// and managedAnalyzer.proxy injects X-BSL-Hub-Token when forwarding to BSLLSmod.
	mux.HandleFunc(localMCPRoute, h.mcp(proxy))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackHost(r.Host) {
			http.Error(w, "loopback only", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || u.Scheme != "http" || !loopbackHost(u.Host) || u.User != nil ||
				u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
				http.Error(w, "invalid origin", http.StatusForbidden)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func loopbackHost(host string) bool {
	if hostname, _, err := net.SplitHostPort(host); err == nil {
		host = hostname
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (h *localHub) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !hmac.Equal([]byte(r.Header.Get(localTokenHeader)), []byte(h.control.token)) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if id := r.PathValue("id"); id != "" && !subjectPattern.MatchString(id) {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

func (h *localHub) health(w http.ResponseWriter, r *http.Request) {
	cap, err := h.capabilities(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	writeLocalJSON(w, map[string]string{"state": "ok", "hubVersion": hubVersion, "analyzerVersion": cap.AnalyzerVersion})
}

func (h *localHub) projectStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	h.mu.RLock()
	project, exists := h.projects[id]
	var status struct {
		Name                string     `json:"name"`
		Root                string     `json:"root"`
		State               string     `json:"state"`
		Message             string     `json:"message"`
		Version             string     `json:"version"`
		Snapshot            string     `json:"snapshot,omitempty"`
		IndexingStartedAt   *time.Time `json:"indexingStartedAt,omitempty"`
		IndexedAt           *time.Time `json:"indexedAt,omitempty"`
		LastBuildKind       string     `json:"lastBuildKind,omitempty"`
		LastBuildDurationMs int64      `json:"lastBuildDurationMs,omitempty"`
		Documents           int        `json:"documents,omitempty"`
		DocumentsRead       int        `json:"documentsRead,omitempty"`
		ProgressStage       string     `json:"progressStage,omitempty"`
		ProgressCurrent     int        `json:"progressCurrent,omitempty"`
		ProgressTotal       int        `json:"progressTotal,omitempty"`
	}
	var ready *localReceipt
	if exists {
		status.Name, status.Root, status.Version = project.binding.Name, project.binding.Root, project.binding.Version
		status.State, status.Message = project.state, project.message
		if !project.indexingStartedAt.IsZero() {
			t := project.indexingStartedAt
			status.IndexingStartedAt = &t
		}
		if !project.indexedAt.IsZero() {
			t := project.indexedAt
			status.IndexedAt = &t
		}
		status.LastBuildKind = project.lastBuildKind
		status.LastBuildDurationMs = project.lastBuildDuration
		if project.state == "indexing" {
			status.ProgressStage = project.progressStage
			status.ProgressCurrent = project.progressCurrent
			status.ProgressTotal = project.progressTotal
		}
		if project.state == "ready" {
			ready = project.ready
			if ready != nil {
				status.Documents = ready.index.Documents
				status.DocumentsRead = ready.index.DocumentsRead
			}
		}
	}
	h.mu.RUnlock()
	if !exists {
		http.NotFound(w, r)
		return
	}
	if ready != nil {
		if err := h.checkReadyRoot(id, status.Root, ready); err != nil {
			status.State, status.Message = "unavailable", err.Error()
		} else {
			status.Snapshot = ready.index.Snapshot
		}
	}
	writeLocalJSON(w, status)
}

func (h *localHub) putProject(w http.ResponseWriter, r *http.Request) {
	var input struct{ Name, Root, Kind string }
	if !readLocalJSON(w, r, 16<<10, &input) || !projectPattern.MatchString(input.Name) ||
		(input.Kind != "" && input.Kind != platformHelpKind) {
		http.Error(w, "invalid project name or registration", http.StatusBadRequest)
		return
	}
	folder := filepath.Clean(input.Root)
	if !localFolder(folder) || localContains(h.dataPath, folder) || localContains(folder, h.dataPath) {
		http.Error(w, "select an absolute project folder separate from service data", http.StatusBadRequest)
		return
	}
	root, _, rootErr := h.openFolder(folder)
	if rootErr == nil {
		folder = root.Name()
		root.Close()
	}
	id := r.PathValue("id")
	h.mu.Lock()
	defer h.mu.Unlock()
	project := h.projects[id]
	if project != nil && project.binding.Deleting {
		http.Error(w, "project deletion is in progress", http.StatusConflict)
		return
	}
	for otherID, other := range h.projects {
		if id != otherID && (localContains(other.binding.Root, folder) || localContains(folder, other.binding.Root)) {
			http.Error(w, "project folder overlaps a registered project", http.StatusConflict)
			return
		}
	}
	if project == nil && len(h.projects) >= maxProjects {
		http.Error(w, "local project limit reached", http.StatusConflict)
		return
	}
	if project != nil && sameLocalPath(project.binding.Root, folder) && project.binding.Kind == input.Kind {
		if project.binding.Name != input.Name {
			binding := project.binding
			binding.Name = input.Name
			if !h.storeBinding(w, id, binding) {
				return
			}
			project.binding = binding
		}
		if rootErr != nil && project.state == "ready" {
			project.state, project.message, project.full = "unavailable", rootErr.Error(), true
			project.next = time.Time{}
			h.notify()
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	binding := localBinding{Name: input.Name, Root: folder, Kind: input.Kind, Instance: rand.Text(), Version: newLocalVersion()}
	if project != nil {
		binding.Instance, binding.Purge = project.binding.Instance, true
	}
	if !h.storeBinding(w, id, binding) {
		return
	}
	project = &localProject{binding: binding, state: "indexing", full: true}
	if rootErr != nil {
		project.state, project.message = "unavailable", rootErr.Error()
	}
	h.projects[id] = project
	h.notify()
	w.WriteHeader(http.StatusAccepted)
}

func (h *localHub) refreshProject(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Paths []string
		Full  bool
	}
	if !readLocalJSON(w, r, 1<<20, &request) {
		http.Error(w, "invalid refresh request", http.StatusBadRequest)
		return
	}
	for _, path := range request.Paths {
		if !validLocalRelative(path) {
			http.Error(w, "refresh paths must be relative to the project folder", http.StatusBadRequest)
			return
		}
	}
	id := r.PathValue("id")
	h.mu.Lock()
	defer h.mu.Unlock()
	project := h.projects[id]
	if project == nil {
		http.NotFound(w, r)
		return
	}
	if project.binding.Deleting {
		http.Error(w, "project deletion is in progress", http.StatusConflict)
		return
	}
	binding := project.binding
	binding.Version = newLocalVersion()
	if !h.storeBinding(w, id, binding) {
		return
	}
	project.binding = binding
	if project.state != "unavailable" {
		project.state, project.message = "indexing", ""
	}
	project.paths, project.full = localChanges(project.paths, request.Paths, project.full || request.Full)
	project.startupFast = false
	project.next = time.Time{}
	h.notify()
	w.WriteHeader(http.StatusAccepted)
}

func (h *localHub) deleteProject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	h.mu.Lock()
	defer h.mu.Unlock()
	project := h.projects[id]
	if project == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !project.binding.Deleting {
		binding := project.binding
		binding.Deleting = true
		if !h.storeBinding(w, id, binding) {
			return
		}
		project.binding = binding
		project.state, project.message = "deleting", ""
		project.next = time.Time{}
		h.notify()
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h *localHub) storeBinding(w http.ResponseWriter, id string, binding localBinding) bool {
	if err := h.save(id, binding); err != nil {
		log.Printf("local Hub registration %s: %v", id, err)
		http.Error(w, "cannot save local project settings", http.StatusServiceUnavailable)
		return false
	}
	return true
}

func readLocalJSON(w http.ResponseWriter, r *http.Request, max int64, body any) bool {
	decode := json.NewDecoder(http.MaxBytesReader(w, r.Body, max))
	decode.DisallowUnknownFields()
	return decode.Decode(body) == nil && decode.Decode(new(json.RawMessage)) == io.EOF
}

func writeLocalJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func newLocalVersion() string {
	digest := sha256.Sum256([]byte(rand.Text()))
	return hex.EncodeToString(digest[:])
}

func localFolder(folder string) bool {
	volume := filepath.VolumeName(folder)
	return filepath.IsAbs(folder) && filepath.Dir(folder) != folder &&
		(volume == "" || len(volume) == 2 && volume[1] == ':') &&
		!strings.Contains(folder[len(volume):], ":") && strings.IndexFunc(folder, unicode.IsControl) < 0
}

func localContains(folder, target string) bool {
	relative, err := filepath.Rel(folder, target)
	return err == nil && filepath.IsLocal(relative)
}

func sameLocalPath(a, b string) bool {
	relative, err := filepath.Rel(a, b)
	return err == nil && relative == "."
}

func validLocalRelative(path string) bool {
	if path == "." || strings.ContainsAny(path, `\:<>"|?*`) || strings.IndexFunc(path, unicode.IsControl) >= 0 {
		return false
	}
	_, err := filepath.Localize(path)
	return err == nil
}

func localChanges(pending, next []string, full bool) ([]string, bool) {
	if full || len(next) == 0 || len(next) > maxIndexDeltaFiles {
		return nil, true
	}
	paths := append(slices.Clone(pending), next...)
	slices.Sort(paths)
	paths = slices.Compact(paths)
	if len(paths) > maxIndexDeltaFiles {
		return nil, true
	}
	return paths, false
}
