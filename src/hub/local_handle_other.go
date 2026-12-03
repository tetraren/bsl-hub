//go:build !windows

package main

import (
	"io/fs"
	"os"
	"path/filepath"
)

func directLocalHandle(file *os.File, path string, info fs.FileInfo) bool {
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) || actual.Mode()&fs.ModeSymlink != 0 {
		return false
	}
	pathInfo, err := os.Lstat(path)
	return err == nil && pathInfo.Mode()&fs.ModeSymlink == 0 && os.SameFile(actual, pathInfo)
}

func resolveCanonicalLocalPath(path string) (string, error) {
	return filepath.EvalSymlinks(path)
}
