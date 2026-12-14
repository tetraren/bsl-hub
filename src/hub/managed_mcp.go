package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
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

type managedMCPScope struct {
	owner, route, project string
	projects              *string
	session               string
	isToolsList           bool
	injectDataTools       bool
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
			if scope, ok := response.Request.Context().Value(managedMCPKey{}).(managedMCPScope); ok && scope.isToolsList && scope.injectDataTools {
				if err := injectDataToolsResponse(response); err != nil {
					return err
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
		for _, name := range names {
			k := syncKey{scope.owner, name}
			state, err := a.store.load(k)
			if err == nil && state.IndexMode != platformHelpMode && a.index.status(k, state).IndexState == "ready" {
				ready = append(ready, name)
			}
		}
		joined := strings.Join(ready, ",")
		scope.projects = &joined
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
