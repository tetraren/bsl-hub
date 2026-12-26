package main

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func (h *localHub) mcp(proxy http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			rejectStandaloneSSE(w)
			return
		}
		scope := managedMCPScope{owner: localOwner, route: localMCPRoute}
		if signed := r.Header.Get("Mcp-Session-Id"); signed != "" {
			session, ok := h.control.openSession(scope, signed)
			if !ok {
				http.Error(w, "MCP session unavailable", http.StatusNotFound)
				return
			}
			scope.session = session
		}
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
			if err != nil {
				http.Error(w, "invalid or oversized MCP request", http.StatusRequestEntityTooLarge)
				return
			}
			var envelope mcpEnvelope
			if err := json.Unmarshal(body, &envelope); err != nil || envelope.Method == "" {
				http.Error(w, "invalid MCP request", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			if envelope.Method == "tools/list" {
				scope.isToolsList = true
				if h.dataHub != nil {
					scope.injectDataTools = true
					scope.dataPrivacyMasked = h.dataHub.hasMaskedSources(localOwner)
				}
			}
			if envelope.Method == "tools/call" {
				if h.dataHub != nil && h.dataHub.handleMCPToolCall(w, r, localOwner, body) {
					return
				}
				if !h.scopeTool(w, envelope, &scope) {
					return
				}
				scope.redactToolCall = shouldRedactMCPToolCall(envelope.Params.Name)
			}
		}
		proxy.ServeHTTP(w, withManagedScope(r, scope))
	}
}

type localReadProject struct {
	id, root string
	ready    *localReceipt
}

func (h *localHub) scopeTool(w http.ResponseWriter, envelope mcpEnvelope, scope *managedMCPScope) bool {
	h.mu.RLock()
	projects := make([]localReadProject, 0, len(h.projects))
	for id, project := range h.projects {
		if project.binding.Kind == platformHelpKind {
			continue
		}
		var ready *localReceipt
		if project.state == "ready" {
			ready = project.ready
		}
		projects = append(projects, localReadProject{id, project.binding.Root, ready})
	}
	h.mu.RUnlock()
	if envelope.Params.Name == "list_workspace_folders" {
		available := make([]string, 0, len(projects))
		for _, project := range projects {
			if project.ready != nil && h.checkReadyRoot(project.id, project.root, project.ready) == nil {
				available = append(available, project.id)
			}
		}
		slices.Sort(available)
		joined := strings.Join(available, ",")
		scope.projects = &joined
		return true
	}
	args := envelope.Params.Arguments
	if (args.File == "") == (args.WorkspaceFolder == "") {
		http.Error(w, "an absolute file or workspace folder is required", http.StatusBadRequest)
		return false
	}
	folderTool := args.WorkspaceFolder != ""
	target := localToolPath(args.File)
	if folderTool {
		value := strings.TrimSpace(args.WorkspaceFolder)
		if strings.HasPrefix(value, "file:") {
			target = fileURLPath(value)
		} else {
			target = localToolPath(value)
		}
	}
	if target == "" {
		http.Error(w, "invalid workspace path", http.StatusBadRequest)
		return false
	}
	for _, project := range projects {
		relative, err := filepath.Rel(project.root, target)
		if err != nil || (folderTool && relative != ".") || (!folderTool && !validLocalRelative(filepath.ToSlash(relative))) {
			continue
		}
		if project.ready == nil || h.checkReadyRoot(project.id, project.root, project.ready) != nil {
			http.Error(w, "project index is unavailable", http.StatusServiceUnavailable)
			return false
		}
		if !folderTool {
			if err := h.checkToolFile(project, filepath.ToSlash(relative)); err != nil {
				http.Error(w, "file is unavailable in the registered project", http.StatusForbidden)
				return false
			}
		}
		scope.project = project.id
		return true
	}
	http.Error(w, "workspace outside the registered projects", http.StatusForbidden)
	return false
}

func localToolPath(value string) string {
	value = filepath.FromSlash(value)
	if !localFolder(value) || filepath.Clean(value) != value {
		return ""
	}
	return value
}

func (h *localHub) checkToolFile(project localReadProject, relative string) error {
	root, info, err := h.openFolder(project.root)
	if err != nil {
		return err
	}
	defer root.Close()
	if !os.SameFile(info, project.ready.rootInfo) {
		return errLocalRoot
	}
	file, err := openLocalFile(root, relative)
	if err != nil {
		return err
	}
	return file.Close()
}

func localRootInfo(root *os.Root, folder string) (fs.FileInfo, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || !directLocalHandle(dir, folder, info) {
		return nil, errLocalRoot
	}
	return info, nil
}

func openLocalFile(root *os.Root, name string) (*os.File, error) {
	relative, err := filepath.Localize(name)
	if err != nil || name == "." {
		return nil, fs.ErrInvalid
	}
	for parent := filepath.Dir(relative); parent != "."; parent = filepath.Dir(parent) {
		info, err := root.Lstat(parent)
		if err != nil || !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
			return nil, fs.ErrPermission
		}
	}
	before, err := root.Lstat(relative)
	if err != nil || !before.Mode().IsRegular() {
		return nil, fs.ErrPermission
	}
	file, err := root.Open(relative)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) ||
		!directLocalHandle(file, filepath.Join(root.Name(), relative), info) {
		file.Close()
		return nil, fs.ErrPermission
	}
	return file, nil
}
