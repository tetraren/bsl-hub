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

func (t *toolsForWorkspace) lockReadable(owner, project string, requireIndex bool) (func(), syncState, error) {
	if t.index == nil {
		return func() {}, syncState{}, nil
	}
	k := syncKey{owner, project}
	if !k.valid() {
		return nil, syncState{}, errUnknownProject
	}
	unlock := t.index.store.tryReadView(k)
	if unlock == nil {
		return nil, syncState{}, errors.New("project index is being updated, retry shortly")
	}
	state, err := t.index.store.load(k)
	if errors.Is(err, fs.ErrNotExist) {
		return unlock, syncState{}, nil
	}
	if err == nil && state.Deleting {
		unlock()
		return nil, state, errDeleting
	}
	if err == nil && requireIndex && t.index.budget != nil && state.Revision > 0 {
		status := t.index.status(k, state).IndexState
		if status == "evicted" {
			t.index.requestEvicted(k)
		}
		if message := budgetMessage(status); message != "" {
			unlock()
			return nil, state, errors.New(message)
		}
		if status == "ready" {
			sample, err := t.index.budget.read()
			if err != nil || sample.Generation != state.IndexGeneration {
				unlock()
				return nil, state, errors.New("waiting for confirmation of the current analyzer index")
			}
		}
		t.index.touch(k)
		release := unlock
		unlock = func() { t.index.touch(k); release() }
	}
	if err == nil && !state.Applying && len(state.Pending) == 0 &&
		(!requireIndex || state.Revision == 0 || t.index.status(k, state).IndexState == "ready") {
		return unlock, state, nil
	}
	unlock()
	return nil, state, errors.New("project publication or indexing is in progress, retry shortly")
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
		unlock, _, err := t.lockReadable(user.subject, name, false)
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
	unlock, state, err := t.lockReadable(user.subject, project, true)
	if err != nil {
		return nil, result, err
	}
	defer unlock()
	module, err := t.store.modulePath(user.subject, project, in.File)
	if err != nil {
		return nil, result, errUnknownProject
	}
	folder := filepath.Join(t.store.path, user.subject, project)
	result, err = t.analysis.symbols(ctx, folder, project, module, in.File, state.Revision > 0)
	if ctx.Err() != nil {
		return nil, symbolList{}, errors.New("analysis was cancelled or timed out")
	}
	if err != nil {
		return nil, symbolList{}, err
	}
	if t.auth.check(ctx, user) != nil {
		return nil, symbolList{}, errAccessDenied
	}
	if state.Revision > 0 {
		current, err := t.index.store.load(syncKey{user.subject, project})
		if err != nil || current.Revision != state.Revision || current.Instance != state.Instance {
			return nil, symbolList{}, errors.New("project revision changed during analysis, retry shortly")
		}
	}
	return nil, result, nil
}
