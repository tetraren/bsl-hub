package main

import (
	"io/fs"
	"os"

	"golang.org/x/sys/windows"
)

func singleLink(root *os.Root, name string, _ fs.FileInfo) bool {
	file, err := root.Open(name)
	if err != nil {
		return false
	}
	defer file.Close()
	var data windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &data) == nil && data.NumberOfLinks == 1
}

// The Hub is deployed on Linux. Windows is supported for local integration tests.
func syncDirectory(_ *os.Root, _ string) error { return nil }
