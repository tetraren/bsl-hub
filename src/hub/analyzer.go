package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type symbolsInput struct {
	Project string `json:"project,omitempty" jsonschema:"Project returned by list_projects. May be omitted for a single project"`
	File    string `json:"file" jsonschema:"Slash-separated path to a BSL file relative to the project root"`
}

type position struct {
	StartLine      int `json:"startLine"`
	StartCharacter int `json:"startCharacter"`
	EndLine        int `json:"endLine"`
	EndCharacter   int `json:"endCharacter"`
}

type symbol struct {
	Name  string   `json:"name"`
	Kind  string   `json:"kind"`
	Range position `json:"range"`
	Depth int      `json:"depth"`
}

type treeNode struct {
	symbol
	Children []treeNode `json:"children"`
}

type symbolList struct {
	File    string   `json:"file"`
	Symbols []symbol `json:"symbols"`
}

type analyzer struct {
	budget    *memoryGate
	managed   *managedAnalyzer
	endpoint  string
	client    *http.Client
	exclusive chan struct{}
}

func (a *analyzer) acquire(ctx context.Context) error {
	select {
	case a.exclusive <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *analyzer) connect(ctx context.Context) (*mcp.ClientSession, error) {
	return a.connectWith(ctx, a.client)
}

func (a *analyzer) connectWith(ctx context.Context, httpClient *http.Client) (*mcp.ClientSession, error) {
	client := mcp.NewClient(&mcp.Implementation{Name: "bsl-hub", Version: hubVersion}, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
	transport := &mcp.StreamableClientTransport{
		Endpoint: a.endpoint, DisableStandaloneSSE: true, MaxRetries: -1,
		MaxEventSize: 2 << 20, HTTPClient: httpClient,
	}
	return client.Connect(ctx, transport, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
}

func analyzerTool(ctx context.Context, session *mcp.ClientSession, name string, args map[string]string, out any) error {
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		if name == "register_workspace_folder" && javaMemoryError(err.Error()) {
			return errIndexMemory
		}
		return fmt.Errorf("BSL LS %s: %w", name, err)
	}
	if result != nil && result.IsError && name == "register_workspace_folder" {
		for _, item := range result.Content {
			if part, ok := item.(*mcp.TextContent); ok && javaMemoryError(part.Text) {
				return errIndexMemory
			}
		}
	}
	if result == nil || result.IsError || len(result.Content) != 1 {
		return fmt.Errorf("BSL LS %s failed", name)
	}
	content, ok := result.Content[0].(*mcp.TextContent)
	if !ok || json.Unmarshal([]byte(content.Text), out) != nil {
		return fmt.Errorf("BSL LS %s returned an unexpected result", name)
	}
	return nil
}

func fileURLPath(raw string) string {
	uri, err := url.Parse(raw)
	if err != nil || uri.Scheme != "file" || uri.Host != "" || uri.User != nil || uri.RawQuery != "" ||
		uri.ForceQuery || uri.Opaque != "" || uri.Fragment != "" || uri.Path == "" {
		return ""
	}
	localPath := uri.Path
	if len(localPath) > 1 && localPath[0] == '/' && filepath.VolumeName(localPath[1:]) != "" {
		localPath = localPath[1:]
	}
	folder := filepath.Clean(filepath.FromSlash(localPath))
	if !filepath.IsAbs(folder) {
		return ""
	}
	return folder
}

func registerWorkspace(ctx context.Context, session *mcp.ClientSession, folder, project string) error {
	var result struct {
		WorkspaceFolder struct {
			URI string `json:"uri"`
		} `json:"workspaceFolder"`
		AlreadyRegistered bool `json:"alreadyRegistered"`
	}
	if err := analyzerTool(ctx, session, "register_workspace_folder", map[string]string{"path": folder, "name": project}, &result); err != nil {
		return err
	}
	if result.AlreadyRegistered || fileURLPath(result.WorkspaceFolder.URI) != folder {
		return errors.New("workspace unavailable")
	}
	return nil
}

func workspaceFolders(ctx context.Context, session *mcp.ClientSession) (map[string]string, error) {
	var list struct {
		WorkspaceFolders []struct {
			URI string `json:"uri"`
		} `json:"workspaceFolders"`
	}
	if err := analyzerTool(ctx, session, "list_workspace_folders", map[string]string{}, &list); err != nil {
		return nil, err
	}
	if list.WorkspaceFolders == nil {
		return nil, errors.New("BSL LS returned no workspace list")
	}
	folders := make(map[string]string, len(list.WorkspaceFolders))
	for _, folder := range list.WorkspaceFolders {
		name := fileURLPath(folder.URI)
		if name == "" || folders[name] != "" {
			return nil, errors.New("BSL LS returned an invalid workspace list")
		}
		folders[name] = folder.URI
	}
	return folders, nil
}

func (a *analyzer) registered(ctx context.Context) (map[string]string, error) {
	session, err := a.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	return workspaceFolders(ctx, session)
}

func removeWorkspaceIndex(ctx context.Context, session *mcp.ClientSession, uri string) error {
	if uri == "" {
		return nil
	}
	var removed struct {
		StillDeclaredByRoots bool `json:"stillDeclaredByRoots"`
	}
	if err := analyzerTool(ctx, session, "unregister_workspace_folder", map[string]string{"workspaceFolder": uri}, &removed); err != nil {
		return err
	}
	if removed.StillDeclaredByRoots {
		return errors.New("workspace also belongs to another analyzer client")
	}
	return nil
}

func (a *analyzer) unindex(ctx context.Context, folder string) error {
	session, err := a.connect(ctx)
	if err != nil {
		return err
	}
	defer session.Close()
	return confirmWorkspaceRelease(ctx, session, folder)
}

func confirmWorkspaceRelease(ctx context.Context, session *mcp.ClientSession, folder string) error {
	folders, err := workspaceFolders(ctx, session)
	if err != nil || folders[folder] == "" {
		return err
	}
	if err := removeWorkspaceIndex(ctx, session, folders[folder]); err != nil {
		return err
	}
	folders, err = workspaceFolders(ctx, session)
	if err == nil && folders[folder] != "" {
		return errors.New("BSL LS still has the removed workspace")
	}
	return err
}

func (a *analyzer) releaseWorkspace(ctx context.Context, k syncKey, state syncState, folder string, purge bool) error {
	if a.managed != nil {
		return a.managed.release(ctx, k, state, purge)
	}
	return a.unindex(ctx, folder)
}

var errIndexMemory = errors.New("BSL LS ran out of memory during registration")
var errIndexInterrupted = errors.New("BSL LS restarted during registration")

func javaMemoryError(message string) bool {
	return strings.Contains(message, "java.lang.OutOfMemoryError") || strings.HasPrefix(message, "OutOfMemoryError:")
}

const indexTimeout = time.Hour

func (a *analyzer) refresh(ctx context.Context, folder, project string, prepare func() error) error {
	if err := a.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-a.exclusive }()
	client := *a.client
	client.Timeout = indexTimeout
	session, err := a.connectWith(ctx, &client)
	if err != nil {
		return err
	}
	defer session.Close()
	if err := confirmWorkspaceRelease(ctx, session, folder); err != nil {
		return err
	}
	if err := prepare(); err != nil {
		return err
	}
	return registerWorkspace(ctx, session, folder, project)
}

func (a *analyzer) symbols(ctx context.Context, folder, project, absoluteFile, relativeFile string, indexed bool) (symbolList, error) {
	var result symbolList
	var session *mcp.ClientSession
	var err error
	if a.managed != nil {
		owner := filepath.Base(filepath.Dir(folder))
		if !indexed || !subjectPattern.MatchString(owner) || !projectPattern.MatchString(project) {
			return result, errors.New("managed workspace index unavailable")
		}
		client := a.managed.readClient(a.client, owner, project)
		session, err = a.connectWith(ctx, client)
	} else {
		session, err = a.connect(ctx)
	}
	if err != nil {
		return result, errors.New("BSL LS unavailable")
	}
	defer session.Close()
	if !indexed {
		if err := a.acquire(ctx); err != nil {
			return result, err
		}
		err := a.registerForRead(ctx, session, folder, project)
		<-a.exclusive
		if err != nil {
			return result, err
		}
	}
	var tree struct {
		File    string     `json:"file"`
		Symbols []treeNode `json:"symbols"`
	}
	if err := analyzerTool(ctx, session, "document_symbols", map[string]string{"file": absoluteFile}, &tree); err != nil {
		return result, err
	}
	if filepath.Clean(tree.File) != absoluteFile || tree.Symbols == nil {
		return result, errors.New("unexpected analysis result")
	}
	result = symbolList{File: relativeFile, Symbols: []symbol{}}
	var visit func([]treeNode, int)
	visit = func(nodes []treeNode, depth int) {
		for _, node := range nodes {
			node.Depth = depth
			result.Symbols = append(result.Symbols, node.symbol)
			visit(node.Children, depth+1)
		}
	}
	visit(tree.Symbols, 0)
	return result, nil
}

// Legacy administrator-provisioned projects have no Sync worker. Use the
// same admission policy inside the shared registration slot on their first read.
func (a *analyzer) registerForRead(ctx context.Context, session *mcp.ClientSession, folder, project string) error {
	folders, err := workspaceFolders(ctx, session)
	if err != nil {
		return err
	}
	if folders[folder] != "" {
		return nil
	}
	if a.budget != nil {
		sample, err := a.budget.read()
		if err != nil {
			return errors.New(budgetMessage("metrics_unavailable"))
		}
		if reason := a.budget.decision(sample); reason != "" {
			return errors.New(budgetMessage(reason))
		}
	}
	return registerWorkspace(ctx, session, folder, project)
}

// Use the analyzer's actual list, including projects surviving a Hub restart.
func (a *analyzer) prune(ctx context.Context, w *workspaces, active map[string]bool) (int, error) {
	if a.managed != nil {
		// Its registrations are reconciled by instance through the Sync journal.
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := a.acquire(ctx); err != nil {
		return 0, err
	}
	defer func() { <-a.exclusive }()
	session, err := a.connect(ctx)
	if err != nil {
		return 0, err
	}
	defer session.Close()
	folders, err := workspaceFolders(ctx, session)
	if err != nil {
		return 0, err
	}
	removed := 0
	for folder, uri := range folders {
		relative, err := filepath.Rel(w.path, folder)
		owner, project, hasProject := strings.Cut(filepath.ToSlash(relative), "/")
		if err != nil || !hasProject || !subjectPattern.MatchString(owner) || !projectPattern.MatchString(project) {
			continue
		}
		if active[owner] && w.hasProject(owner, project) {
			continue
		}
		var ignored json.RawMessage
		if err := analyzerTool(ctx, session, "unregister_workspace_folder", map[string]string{"workspaceFolder": uri}, &ignored); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}
