package main

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

var subjectPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var projectPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
var errUnknownProject = errors.New("unknown project or file")

const (
	maxProjects       = 32
	maxPreviewFiles   = 40
	maxPreviewEntries = 1500
	maxModuleBytes    = 20_433_526 // Twice the largest BSL module in Enterprise 2.6.2.76 EDT.
)

type workspaces struct {
	root *os.Root
	path string
}

func (w *workspaces) ensureOwner(owner string) error {
	if !subjectPattern.MatchString(owner) {
		return errUnknownProject
	}
	if err := w.root.Mkdir(owner, 0750); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	info, err := w.root.Lstat(owner)
	if err != nil || !info.IsDir() {
		return errUnknownProject
	}
	return nil
}

func (w *workspaces) projects(owner string) ([]string, error) {
	if err := w.ensureOwner(owner); err != nil {
		return nil, err
	}
	dir, err := w.root.Open(owner)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(maxProjects + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > maxProjects {
		return nil, errors.New("project limit reached")
	}
	names := []string{}
	for _, entry := range entries {
		if entry.IsDir() && projectPattern.MatchString(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

func (w *workspaces) hasProject(owner, project string) bool {
	if !subjectPattern.MatchString(owner) || !projectPattern.MatchString(project) {
		return false
	}
	userDir, err := w.root.Lstat(owner)
	if err != nil || !userDir.IsDir() {
		return false
	}
	projectDir, err := w.root.Lstat(path.Join(owner, project))
	return err == nil && projectDir.IsDir()
}

func validFileName(name string) bool {
	if len(name) > 1024 || !fs.ValidPath(name) || strings.ContainsAny(name, "\\:") ||
		strings.IndexFunc(name, unicode.IsControl) != -1 || !strings.EqualFold(path.Ext(name), ".bsl") {
		return false
	}
	for _, entry := range strings.Split(name, "/") {
		if strings.HasPrefix(entry, ".") {
			return false
		}
	}
	return true
}

func safeFile(root *os.Root, name string, info fs.FileInfo, maxBytes int64) bool {
	return info.Mode().IsRegular() && info.Size() <= maxBytes && singleLink(root, name, info)
}

func (w *workspaces) modulePath(owner, project, file string) (string, error) {
	if !validFileName(file) || !w.hasProject(owner, project) {
		return "", errUnknownProject
	}
	relative := path.Join(owner, project)
	entries := strings.Split(file, "/")
	for i, entry := range entries {
		relative = path.Join(relative, entry)
		info, err := w.root.Lstat(relative)
		if err != nil {
			return "", errUnknownProject
		}
		if i < len(entries)-1 {
			if !info.IsDir() {
				return "", errUnknownProject
			}
		} else if !safeFile(w.root, relative, info, maxModuleBytes) {
			return "", errUnknownProject
		}
	}
	return filepath.Join(w.path, relative), nil
}

type projectInfo struct {
	Project        string   `json:"project"`
	Files          []string `json:"files"`
	FilesTruncated bool     `json:"filesTruncated,omitempty"`
}

type projectList struct {
	Projects []projectInfo `json:"projects"`
	// Preserve the original fields for clients connected to the single-project pilot.
	Project string   `json:"project,omitempty"`
	Files   []string `json:"files,omitempty"`
}

var errPreviewLimit = errors.New("file preview limit reached")

func (w *workspaces) preview(ctx context.Context, owner, project string) (projectInfo, error) {
	result := projectInfo{Project: project, Files: []string{}}
	if !w.hasProject(owner, project) {
		return result, errUnknownProject
	}
	repo, err := w.root.OpenRoot(path.Join(owner, project))
	if err != nil {
		return result, err
	}
	defer repo.Close()
	visited := 0
	var metadata []string
	err = fs.WalkDir(repo.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		visited++
		if visited > maxPreviewEntries {
			return errPreviewLimit
		}
		if name == "." {
			return nil
		}
		if entry.IsDir() {
			if strings.HasPrefix(path.Base(name), ".") {
				return fs.SkipDir
			}
			return nil
		}
		module := validFileName(name)
		limit := int64(maxModuleBytes)
		if !module {
			if !validSyncPath(name) {
				return nil
			}
			limit = syncFileLimit(name)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !safeFile(repo, name, info, limit) {
			return nil
		}
		if module {
			if len(result.Files) == maxPreviewFiles {
				return errPreviewLimit
			}
			result.Files = append(result.Files, name)
		} else if len(metadata) < maxPreviewFiles {
			metadata = append(metadata, name)
		} else {
			result.FilesTruncated = true
		}
		return nil
	})
	if errors.Is(err, errPreviewLimit) {
		result.FilesTruncated = true
		err = nil
	}
	// Keep the preview useful for analysis when there are many metadata files.
	remaining := maxPreviewFiles - len(result.Files)
	result.FilesTruncated = result.FilesTruncated || len(metadata) > remaining
	result.Files = append(result.Files, metadata[:min(remaining, len(metadata))]...)
	return result, err
}
