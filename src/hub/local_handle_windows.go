//go:build windows

package main

import (
	"io/fs"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

func directLocalHandle(file *os.File, path string, info fs.FileInfo) bool {
	handle := windows.Handle(file.Fd())
	var data windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(handle, &data) != nil || data.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	if info.Mode().IsRegular() && data.NumberOfLinks != 1 {
		return false
	}
	var buffer [512]uint16
	pathBuffer := buffer[:]
	n, err := windows.GetFinalPathNameByHandle(handle, &pathBuffer[0], uint32(len(pathBuffer)), 0)
	if err == nil && n >= uint32(len(pathBuffer)) && n <= 32768 {
		pathBuffer = make([]uint16, n)
		n, err = windows.GetFinalPathNameByHandle(handle, &pathBuffer[0], uint32(len(pathBuffer)), 0)
	}
	if err != nil || n == 0 || n >= uint32(len(pathBuffer)) {
		return false
	}
	actual := strings.TrimPrefix(windows.UTF16ToString(pathBuffer[:n]), `\\?\`)
	return sameLocalPath(actual, path) && info.Mode()&fs.ModeSymlink == 0
}

func resolveCanonicalLocalPath(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	buffer := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(windows.Handle(file.Fd()), &buffer[0], uint32(len(buffer)), 0)
		if err != nil {
			return "", err
		}
		if n >= uint32(len(buffer)) {
			buffer = make([]uint16, n+1)
			continue
		}
		resolved := windows.UTF16ToString(buffer[:n])
		if tail, ok := strings.CutPrefix(resolved, `\\?\UNC\`); ok {
			return `\\` + tail, nil
		}
		return strings.TrimPrefix(resolved, `\\?\`), nil
	}
}
