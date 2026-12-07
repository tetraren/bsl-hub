package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	platformHelpKind = "platform_help"
	platformHelpMode = "platform-help"
)

var platformHelpFiles = []string{
	"shcntx_ru.hbk",
	"shcntx_root.hbk",
	"shlang_ru.hbk",
	"shlang_root.hbk",
	"shquery_ru.hbk",
	"shquery_root.hbk",
}

func isPlatformHelpFile(name string) bool {
	if strings.Contains(name, "/") || strings.Contains(name, `\`) {
		return false
	}
	return slices.Contains(platformHelpFiles, strings.ToLower(name))
}

// inspectPlatformHelpDir checks whether dir contains at least shcntx_ru.hbk and
// returns (true, count, fingerprint) covering all present HBK syntax-helper files.
func inspectPlatformHelpDir(dir string) (bool, int, string) {
	if dir == "" {
		return false, 0, ""
	}
	mainInfo, err := os.Stat(filepath.Join(dir, "shcntx_ru.hbk"))
	if err != nil || !mainInfo.Mode().IsRegular() {
		return false, 0, ""
	}
	h := sha256.New()
	count := 0
	for _, name := range platformHelpFiles {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() {
			h.Write([]byte{0})
			continue
		}
		count++
		h.Write([]byte{1})
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write([]byte(strconv.FormatInt(info.Size(), 10)))
		h.Write([]byte{0})
		h.Write([]byte(strconv.FormatInt(info.ModTime().UTC().UnixNano(), 10)))
		h.Write([]byte{0})
	}
	return true, count, hex.EncodeToString(h.Sum(nil))
}

// isPlatformHelpOnlyDir reports whether a synced workspace directory holds only
// 1C platform syntax-helper HBK files (including shcntx_ru.hbk).
func isPlatformHelpOnlyDir(dir string) (bool, int, string) {
	ok, count, fp := inspectPlatformHelpDir(dir)
	if !ok {
		return false, 0, ""
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, 0, ""
	}
	for _, entry := range entries {
		if entry.IsDir() || !isPlatformHelpFile(entry.Name()) {
			return false, 0, ""
		}
	}
	return true, count, fp
}
