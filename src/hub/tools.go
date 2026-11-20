package main

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type toolsForWorkspace struct {
	auth      *guard
	directory *directory
	store     *workspaces
	analysis  *analyzer
	index     *syncIndexer
}

func (t *toolsForWorkspace) lockReadable(owner, project string, requireIndex bool) (func(), error) {
	if t.index == nil {
		return func() {}, nil
	}
	k := syncKey{owner, project}
	if !k.valid() {
		return nil, errUnknownProject
	}
	unlock := t.index.store.lock(k)
	state, err := t.index.store.load(k)
	if errors.Is(err, fs.ErrNotExist) {
		return unlock, nil
	}
	if err == nil && state.Deleting {
		unlock()
		return nil, errDeleting
	}
	if err == nil && !state.Applying &&
		(!requireIndex || state.Revision == 0 || t.index.status(k, state).IndexState == "ready") {
		return unlock, nil
	}
	unlock()
	return nil, errors.New("project publication or indexing is in progress, retry shortly")
}

func (t *toolsForWorkspace) list(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, projectList, error) {
	result := projectList{Projects: []projectInfo{}}
	user, ok := currentIdentity(ctx)
	if !ok {
		return nil, result, errAccessDenied
	}
	names, err := t.store.projects(user.subject)
	if err != nil {
		return nil, result, errors.New("project catalog unavailable")
	}
	previewCount := 0
	for _, name := range names {
		unlock, err := t.lockReadable(user.subject, name, false)
		if errors.Is(err, errDeleting) {
			continue
		}
		if err != nil {
			result.Projects = append(result.Projects, projectInfo{Project: name, Files: []string{}, FilesTruncated: true})
			continue
		}
		if !t.store.hasProject(user.subject, name) {
			unlock()
			continue
		}
		if previewCount >= 120 {
			unlock()
			result.Projects = append(result.Projects, projectInfo{Project: name, Files: []string{}, FilesTruncated: true})
			continue
		}
		project, err := t.store.preview(ctx, user.subject, name)
		unlock()
		if err != nil {
			return nil, result, errors.New("project catalog unavailable")
		}
		previewCount += len(project.Files)
		result.Projects = append(result.Projects, project)
	}
	if len(result.Projects) == 1 {
		result.Project = result.Projects[0].Project
		result.Files = result.Projects[0].Files
	}
	if t.auth.check(ctx, user) != nil {
		return nil, projectList{}, errAccessDenied
	}
	return nil, result, nil
}

func (t *toolsForWorkspace) symbols(ctx context.Context, _ *mcp.CallToolRequest, in symbolsInput) (*mcp.CallToolResult, symbolList, error) {
	var result symbolList
	user, ok := currentIdentity(ctx)
	if !ok {
		return nil, result, errAccessDenied
	}
	ctx, finish := t.directory.jobs.start(ctx, user.subject)
	defer finish()
	project := in.Project
	if project == "" {
		names, err := t.store.projects(user.subject)
		if err != nil || len(names) != 1 {
			return nil, result, errors.New("select a project from list_projects")
		}
		project = names[0]
	}
	unlock, err := t.lockReadable(user.subject, project, true)
	if err != nil {
		return nil, result, err
	}
	defer unlock()
	module, err := t.store.modulePath(user.subject, project, in.File)
	if err != nil {
		return nil, result, errUnknownProject
	}
	folder := filepath.Join(t.store.path, user.subject, project)
	result, err = t.analysis.symbols(ctx, folder, project, module, in.File)
	if ctx.Err() != nil {
		return nil, symbolList{}, errors.New("analysis was cancelled or timed out")
	}
	if err != nil {
		return nil, symbolList{}, err
	}
	if t.auth.check(ctx, user) != nil {
		return nil, symbolList{}, errAccessDenied
	}
	return nil, result, nil
}
