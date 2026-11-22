package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	syncScope     = "sync:write"
	maxXMLBytes   = 87_789_534 // Twice the largest XML file in the Enterprise 2.6.2.76 XML export.
	maxPlanBytes  = 128 << 20
	maxChanges    = 128
	maxUploadBody = max(maxModuleBytes, maxXMLBytes) + 1<<20
	planLifetime  = 24 * time.Hour
)

var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var deviceName = regexp.MustCompile(`^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])$`)

type syncChange struct {
	Path           string `json:"path"`
	Action         string `json:"action"`
	Size           int64  `json:"size,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	PreviousSHA256 string `json:"previousSha256,omitempty"`
}

type planRequest struct {
	Project      string       `json:"project"`
	BaseRevision *int64       `json:"baseRevision"`
	Changes      []syncChange `json:"changes"`
}

type syncPlan struct {
	ID        string       `json:"id"`
	Changes   []syncChange `json:"changes"`
	ExpiresAt time.Time    `json:"expiresAt"`
}

type planResult struct {
	PlanID            string   `json:"planId"`
	Upload            []string `json:"upload"`
	BatchUpload       bool     `json:"batchUpload,omitempty"`
	BatchMaxFileBytes int64    `json:"batchMaxFileBytes,omitempty"`
}

type syncStatus struct {
	Project                  string     `json:"project"`
	Owner                    string     `json:"owner"`
	Version                  string     `json:"version"`
	Revision                 int64      `json:"revision"`
	LastPlanID               string     `json:"lastPlanId,omitempty"`
	SyncState                string     `json:"syncState"`
	IndexState               string     `json:"indexState"`
	IndexedRevision          int64      `json:"indexedRevision"`
	IndexedAt                *time.Time `json:"indexedAt,omitempty"`
	AnalyzerMemoryLimitBytes int64      `json:"analyzerMemoryLimitBytes,omitempty"`
}

type syncState struct {
	MeasuredSize    indexCost     `json:"measuredIndexSize,omitzero"`
	IndexGeneration string        `json:"indexGeneration,omitempty"`
	Measured        indexCost     `json:"measuredIndexCost,omitzero"`
	Attempt         *indexAttempt `json:"indexAttempt,omitempty"`
	Evicted         int64         `json:"evictedRevision,omitempty"`
	Instance        string        `json:"instance,omitempty"`
	Deleting        bool          `json:"deleting,omitempty"`
	Revision        int64         `json:"revision"`
	LastPlanID      string        `json:"lastPlanId,omitempty"`
	Plan            *syncPlan     `json:"plan,omitempty"`
	Applying        bool          `json:"applying,omitempty"`
	IndexAfter      time.Time     `json:"indexAfter,omitzero"`
	// Pending contains durable plan IDs in commit order. Older states have a fully materialized workspace.
	Pending                  []string   `json:"pendingPublications,omitempty"`
	IndexedRevision          int64      `json:"indexedRevision,omitempty"`
	IndexedAt                *time.Time `json:"indexedAt,omitempty"`
	AnalyzerMemoryLimitBytes int64      `json:"analyzerMemoryLimitBytes,omitempty"`
}

func (s syncState) version(k syncKey) string {
	value := k.dir() + "/" + s.Instance + "/" + strconv.FormatInt(s.Revision, 10)
	return hexDigest(sha256.Sum256([]byte(value)))
}

type syncKey struct{ owner, project string }

func (k syncKey) dir() string { return path.Join(k.owner, k.project) }
func (k syncKey) valid() bool {
	return subjectPattern.MatchString(k.owner) && projectPattern.MatchString(k.project)
}

func syncFileLimit(name string) int64 {
	base := strings.ToLower(path.Base(name))
	extension := path.Ext(base)
	if strings.HasSuffix(strings.TrimSuffix(base, extension), ".dt") {
		return 0
	}
	switch extension {
	case ".bsl":
		return maxModuleBytes
	case ".xml":
		return maxXMLBytes
	default:
		return 0
	}
}

func validSyncPath(name string) bool {
	if len(name) > 800 || !fs.ValidPath(name) || syncFileLimit(name) == 0 ||
		strings.ContainsAny(name, `\:<>"|?*`) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return false
	}
	parts := strings.Split(name, "/")
	if len(parts) > 40 {
		return false
	}
	for _, part := range parts {
		stem, _, _ := strings.Cut(part, ".")
		if len(part) > 240 || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".") ||
			strings.HasSuffix(part, " ") || deviceName.MatchString(strings.ToUpper(strings.TrimSpace(stem))) {
			return false
		}
	}
	return true
}

func validateChanges(changes []syncChange) error {
	if len(changes) == 0 || len(changes) > maxChanges {
		return fmt.Errorf("expected between 1 and %d changes", maxChanges)
	}
	paths := make(map[string]string)
	files := make(map[string]bool)
	var total int64
	for _, change := range changes {
		if !validSyncPath(change.Path) || files[change.Path] {
			return errors.New("invalid or duplicate file path")
		}
		files[change.Path] = true
		for name := change.Path; name != "."; name = path.Dir(name) {
			folded := strings.ToUpper(name)
			if existing, ok := paths[folded]; ok && existing != name {
				return errors.New("case-insensitive path collision")
			}
			paths[folded] = name
		}
		switch change.Action {
		case "add", "modify":
			if change.Size < 0 || change.Size > syncFileLimit(change.Path) ||
				!digestPattern.MatchString(change.SHA256) || change.PreviousSHA256 != "" {
				return errors.New("invalid file size or SHA-256")
			}
			total += change.Size
		case "delete":
			if change.Size != 0 || change.SHA256 != "" || !digestPattern.MatchString(change.PreviousSHA256) {
				return errors.New("delete requires the acknowledged previous SHA-256")
			}
		default:
			return errors.New("unsupported action")
		}
	}
	for file := range files {
		for dir := path.Dir(file); dir != "."; dir = path.Dir(dir) {
			if files[dir] {
				return errors.New("file conflicts with a directory")
			}
		}
	}
	if total > maxPlanBytes {
		return errors.New("batch exceeds the size limit")
	}
	return nil
}

func hexDigest(value [32]byte) string { return hex.EncodeToString(value[:]) }
