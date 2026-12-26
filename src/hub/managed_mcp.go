package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type mcpEnvelope struct {
	Method string
	Params struct {
		Name      string
		Arguments struct {
			File            string
			WorkspaceFolder string
		}
	}
}

type managedMCPKey struct{}

type evictedWorkspaceFolder struct {
	URI  string `json:"uri"`
	Name string `json:"name"`
}

type managedMCPScope struct {
	owner, route, project string
	projects              *string
	evictedFolders        []evictedWorkspaceFolder
	session               string
	isToolsList           bool
	injectDataTools       bool
	dataPrivacyMasked     bool
	redactToolCall        bool
}

func (a *managedAnalyzer) signSession(scope managedMCPScope, id string) string {
	mac := hmac.New(sha256.New, []byte(a.token))
	mac.Write([]byte(scope.owner))
	mac.Write([]byte{0})
	mac.Write([]byte(scope.route))
	mac.Write([]byte{0})
	mac.Write([]byte(id))
	return id + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (a *managedAnalyzer) openSession(scope managedMCPScope, signed string) (string, bool) {
	id, _, ok := strings.Cut(signed, ".")
	if !ok || id == "" || len(id) > 128 {
		return "", false
	}
	return id, hmac.Equal([]byte(signed), []byte(a.signSession(scope, id)))
}

func (a *managedAnalyzer) proxy(target *url.URL) *httputil.ReverseProxy {
	proxy := newAnalyzerProxy(target)
	rewrite := proxy.Rewrite
	proxy.Rewrite = func(request *httputil.ProxyRequest) {
		rewrite(request)
		scope := request.In.Context().Value(managedMCPKey{}).(managedMCPScope)
		request.Out.Header.Set("X-BSL-Hub-Token", a.token)
		request.Out.Header.Set("X-BSL-Hub-Owner", scope.owner)
		if scope.project != "" {
			request.Out.Header.Set("X-BSL-Hub-Project", scope.project)
		}
		if scope.projects != nil {
			request.Out.Header.Set("X-BSL-Hub-Projects", *scope.projects)
		}
		request.Out.Header.Del("Mcp-Session-Id")
		if scope.session != "" {
			request.Out.Header.Set("Mcp-Session-Id", scope.session)
		}
	}
	proxy.ModifyResponse = func(response *http.Response) error {
		if id := response.Header.Get("Mcp-Session-Id"); id != "" {
			if len(id) > 128 || strings.Contains(id, ".") {
				return errors.New("invalid upstream MCP session")
			}
			if response.Request == nil {
				return errors.New("missing upstream MCP request")
			}
			scope, ok := response.Request.Context().Value(managedMCPKey{}).(managedMCPScope)
			if !ok {
				return errors.New("missing authenticated MCP scope")
			}
			response.Header.Set("Mcp-Session-Id", a.signSession(scope, id))
		}
		if response.Request != nil {
			if scope, ok := response.Request.Context().Value(managedMCPKey{}).(managedMCPScope); ok {
				if scope.isToolsList {
					if scope.injectDataTools {
						if err := injectDataToolsResponse(response, scope.dataPrivacyMasked); err != nil {
							return err
						}
					}
					if a.redactor != nil && a.redactor.active() {
						if err := annotateCodeToolsListResponse(response); err != nil {
							return err
						}
					}
				}
				if len(scope.evictedFolders) > 0 {
					if err := injectEvictedFoldersResponse(response, scope.evictedFolders); err != nil {
						return err
					}
				}
				if scope.redactToolCall && a.redactor != nil && a.redactor.active() {
					if err := a.redactor.redactMCPResponse(response); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	return proxy
}

func (a *syncAPI) managedRead(ctx context.Context, w http.ResponseWriter, mcp mcpEnvelope, scope *managedMCPScope) (func(), bool) {
	if mcp.Method != "tools/call" {
		return func() {}, true
	}
	if mcp.Params.Name == "list_workspace_folders" {
		unlock := a.store.tryReadView(syncKey{owner: scope.owner})
		if unlock == nil {
			http.Error(w, "project publication in progress", http.StatusServiceUnavailable)
			return nil, false
		}
		names, err := a.store.workspaces.projects(scope.owner)
		if err != nil {
			unlock()
			http.Error(w, "project catalog unavailable", http.StatusServiceUnavailable)
			return nil, false
		}
		ready := make([]string, 0, len(names))
		evicted := make([]evictedWorkspaceFolder, 0)
		for _, name := range names {
			k := syncKey{scope.owner, name}
			state, err := a.store.load(k)
			if err != nil || state.IndexMode == platformHelpMode {
				continue
			}
			switch a.index.status(k, state).IndexState {
			case "ready":
				ready = append(ready, name)
			case "evicted":
				if state.Evicted == state.Revision && state.Revision > 0 &&
					len(state.Pending) == 0 && !state.Applying && !state.Deleting {
					evicted = append(evicted, evictedWorkspaceFolder{
						URI:  workspaceFolderURI(filepath.Join(a.store.workspaces.path, k.owner, k.project)),
						Name: name,
					})
				}
			}
		}
		joined := strings.Join(ready, ",")
		scope.projects = &joined
		scope.evictedFolders = evicted
		return unlock, true
	}
	args := mcp.Params.Arguments
	if (args.File == "") == (args.WorkspaceFolder == "") {
		http.Error(w, "an absolute file or workspace folder is required", http.StatusBadRequest)
		return nil, false
	}
	folder := args.File
	if args.WorkspaceFolder != "" {
		folder = args.WorkspaceFolder
		if strings.HasPrefix(folder, "file:") {
			folder = fileURLPath(folder)
		}
	}
	relative, err := filepath.Rel(a.store.workspaces.path, folder)
	if err != nil || !filepath.IsAbs(folder) {
		http.Error(w, "invalid workspace path", http.StatusBadRequest)
		return nil, false
	}
	owner, rest, ok := strings.Cut(filepath.ToSlash(relative), "/")
	name, _, _ := strings.Cut(rest, "/")
	k := syncKey{owner, name}
	if !ok || k.owner != scope.owner || !k.valid() {
		http.Error(w, "workspace outside the authorized scope", http.StatusForbidden)
		return nil, false
	}
	unlock := a.store.tryReadView(k)
	if unlock == nil {
		http.Error(w, "project index is in progress", http.StatusServiceUnavailable)
		return nil, false
	}
	state, err := a.store.load(k)
	if errors.Is(err, fs.ErrNotExist) {
		unlock()
		http.Error(w, "unknown sync project", http.StatusNotFound)
		return nil, false
	}
	if err != nil || !a.store.workspaces.hasProject(k.owner, k.project) ||
		state.IndexMode == platformHelpMode || a.index.status(k, state).IndexState != "ready" {
		if err == nil && state.Evicted == state.Revision && state.Revision > 0 &&
			len(state.Pending) == 0 && !state.Applying && !state.Deleting {
			unlock()
			if a.index.wakeEvicted(ctx, k, 15*time.Second) {
				if reUnlock := a.store.tryReadView(k); reUnlock != nil {
					reState, reErr := a.store.load(k)
					if reErr == nil && a.store.workspaces.hasProject(k.owner, k.project) &&
						a.index.status(k, reState).IndexState == "ready" {
						scope.project = k.project
						a.index.touch(k)
						return reUnlock, true
					}
					reUnlock()
				}
			}
			http.Error(w, "project index is unavailable", http.StatusServiceUnavailable)
			return nil, false
		}
		unlock()
		http.Error(w, "project index is unavailable", http.StatusServiceUnavailable)
		return nil, false
	}
	scope.project = k.project
	a.index.touch(k)
	return unlock, true
}

func withManagedScope(r *http.Request, scope managedMCPScope) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), managedMCPKey{}, scope))
}

// rejectStandaloneSSE tells Streamable HTTP MCP clients that this endpoint does
// not offer a standalone GET SSE stream (MCP spec §2.2.3, RFC 9110 §15.5.6).
// BSLLSmod's Spring WebMVC SSE handler holds GET /mcp without flushing response
// headers until an event is emitted, which hangs clients such as Go MCP SDK
// during Connect() because hub-managed mode emits no unsolicited notifications.
func rejectStandaloneSSE(w http.ResponseWriter) {
	w.Header().Set("Allow", "POST, DELETE")
	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

func workspaceFolderURI(dir string) string {
	p := filepath.ToSlash(filepath.Clean(dir))
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return (&url.URL{Scheme: "file", Path: p}).String()
}

// injectEvictedFoldersResponse appends dormant (evicted) workspaces to an upstream
// list_workspace_folders response without waking them into JVM memory.
func injectEvictedFoldersResponse(resp *http.Response, extra []evictedWorkspaceFolder) error {
	if resp == nil || resp.StatusCode != http.StatusOK || resp.Body == nil || len(extra) == 0 {
		return nil
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "application/json") && !strings.Contains(ct, "text/event-stream") {
		return nil
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	var updated []byte
	if strings.Contains(ct, "text/event-stream") {
		updated = injectEvictedFoldersSSE(raw, extra)
	} else {
		updated = injectEvictedFoldersJSON(raw, extra)
	}
	resp.Body = io.NopCloser(bytes.NewReader(updated))
	resp.ContentLength = int64(len(updated))
	resp.Header.Set("Content-Length", strconv.Itoa(len(updated)))
	return nil
}

func injectEvictedFoldersSSE(raw []byte, extra []evictedWorkspaceFolder) []byte {
	var out bytes.Buffer
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if strings.HasPrefix(payload, "{") {
				patched := injectEvictedFoldersJSON([]byte(payload), extra)
				out.WriteString("data: ")
				out.Write(patched)
				out.WriteByte('\n')
				continue
			}
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if scanner.Err() != nil {
		return raw
	}
	return out.Bytes()
}

func injectEvictedFoldersJSON(raw []byte, extra []evictedWorkspaceFolder) []byte {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw
	}
	result, ok := doc["result"].(map[string]any)
	if !ok {
		return raw
	}
	if isErr, ok := result["isError"].(bool); ok && isErr {
		return raw
	}
	changed := false
	if content, ok := result["content"].([]any); ok {
		for _, item := range content {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if typ, _ := entry["type"].(string); typ != "text" {
				continue
			}
			text, ok := entry["text"].(string)
			if !ok || !strings.HasPrefix(strings.TrimSpace(text), "{") {
				continue
			}
			var payload map[string]any
			if err := json.Unmarshal([]byte(text), &payload); err != nil {
				continue
			}
			if mergeEvictedFoldersPayload(payload, extra) {
				encoded, err := json.Marshal(payload)
				if err == nil {
					entry["text"] = string(encoded)
					changed = true
				}
			}
		}
	}
	if structured, ok := result["structuredContent"].(map[string]any); ok {
		if mergeEvictedFoldersPayload(structured, extra) {
			changed = true
		}
	}
	if !changed {
		return raw
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return raw
	}
	return out
}

func mergeEvictedFoldersPayload(payload map[string]any, extra []evictedWorkspaceFolder) bool {
	rawFolders, ok := payload["workspaceFolders"].([]any)
	if !ok {
		return false
	}
	existingNames := make(map[string]bool, len(rawFolders))
	existingURIs := make(map[string]bool, len(rawFolders))
	for _, item := range rawFolders {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if name, ok := m["name"].(string); ok && name != "" {
			existingNames[name] = true
		}
		if u, ok := m["uri"].(string); ok && u != "" {
			existingURIs[strings.TrimRight(u, "/")] = true
		}
	}
	added := false
	for _, folder := range extra {
		normURI := strings.TrimRight(folder.URI, "/")
		if existingNames[folder.Name] || existingURIs[normURI] {
			continue
		}
		rawFolders = append(rawFolders, map[string]any{
			"uri":  folder.URI,
			"name": folder.Name,
		})
		existingNames[folder.Name] = true
		existingURIs[normURI] = true
		added = true
	}
	if !added {
		return false
	}
	sort.Slice(rawFolders, func(i, j int) bool {
		mi, _ := rawFolders[i].(map[string]any)
		mj, _ := rawFolders[j].(map[string]any)
		ui, _ := mi["uri"].(string)
		uj, _ := mj["uri"].(string)
		return ui < uj
	})
	payload["workspaceFolders"] = rawFolders
	if hint, _ := payload["hint"].(string); hint == "" || hint == "No synchronized workspace is ready." {
		payload["hint"] = "Use the URI of a synchronized workspace."
	}
	return true
}
