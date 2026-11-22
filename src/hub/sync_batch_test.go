package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestBatchUploadStagesOnlyVerifiedFilesAndResumes(t *testing.T) {
	k := syncKey{"4eea0e98-3532-4d5a-952f-4ac71b16ca02", "sample"}
	store := openTestStore(t, t.TempDir(), t.TempDir())
	if _, _, err := store.create(k); err != nil {
		t.Fatal(err)
	}
	api := &syncAPI{store: store, dir: &directory{}, upload: make(chan struct{}, 4)}
	changes := []syncChange{
		{Path: "src/Продажи.bsl", Action: "add", Size: 3, SHA256: hexDigest(sha256.Sum256([]byte("BSL")))},
		{Path: "src/meta.xml", Action: "add", Size: 4, SHA256: hexDigest(sha256.Sum256([]byte("<a/>")))},
	}
	base := int64(0)
	rawPlan, err := json.Marshal(planRequest{Project: k.project, BaseRevision: &base, Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, encoding string, body []byte, want int, handler http.HandlerFunc) []byte {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r = r.WithContext(context.WithValue(t.Context(), identityKey{}, identity{k.owner, "test"}))
		r.Header.Set("Content-Encoding", encoding)
		w := httptest.NewRecorder()
		handler(w, r)
		if w.Code != want {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	plan := func() planResult {
		t.Helper()
		var reply planResult
		body := request(http.MethodPost, "/sync/v1/plan", "", rawPlan, 200, api.plan)
		if err := json.Unmarshal(body, &reply); err != nil || !reply.BatchUpload || reply.BatchMaxFileBytes != maxBatchFileSize {
			t.Fatalf("batch capability missing: %s (%v)", body, err)
		}
		return reply
	}
	p := plan()
	if len(p.Upload) != 2 {
		t.Fatalf("expected two missing uploads, got %v", p.Upload)
	}
	target := "/sync/v1/batch?" + url.Values{"project": {k.project}, "planId": {p.PlanID}}.Encode()
	start := func(count uint16) []byte {
		return binary.BigEndian.AppendUint16([]byte("BSL1"), count)
	}
	entry := func(to []byte, path string, size uint32, data string) []byte {
		to = binary.BigEndian.AppendUint16(to, uint16(len(path)))
		to = binary.BigEndian.AppendUint32(to, size)
		return append(append(to, path...), data...)
	}
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	defer encoder.Close()
	put := func(raw []byte, code int) {
		t.Helper()
		request(http.MethodPut, target, "zstd", encoder.EncodeAll(raw, nil), code, api.batch)
	}
	put(start(129), http.StatusRequestEntityTooLarge)
	put(entry(start(1), changes[0].Path, maxBatchFileSize+1, ""), http.StatusRequestEntityTooLarge)
	put(entry(start(1), "data.dt", 0, ""), http.StatusBadRequest)
	put(entry(start(1), "other.xml", 0, ""), http.StatusConflict)
	put(entry(start(1), changes[1].Path, 4, "evil"), http.StatusUnprocessableEntity)
	request(http.MethodPut, target, "zstd", make([]byte, maxBatchBody+1), http.StatusRequestEntityTooLarge, api.batch)

	// Cut the compressed stream after one flushed record, before frame close.
	raw := entry(start(2), changes[0].Path, 3, "BSL")
	var wire bytes.Buffer
	writer, err := zstd.NewWriter(&wire, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	cut := bytes.Clone(wire.Bytes())
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request(http.MethodPut, target, "zstd", cut, http.StatusBadRequest, api.batch)
	retry := plan()
	if retry.PlanID != p.PlanID || !reflect.DeepEqual(retry.Upload, []string{changes[1].Path}) {
		t.Fatalf("expected only the missing file in the same plan, got %+v", retry)
	}
	state, err := store.load(k)
	if err != nil {
		t.Fatal(err)
	}
	if state.Revision != 0 {
		t.Fatal("a batch upload published a revision")
	}
	if err := store.prepareCommit(t.Context(), k, state); err != errNeedsBytes {
		t.Fatalf("incomplete plan can be committed: %v", err)
	}
	last := entry(start(1), changes[1].Path, 4, "<a/>")
	put(append(bytes.Clone(last), 'x'), http.StatusBadRequest)
	// Replaying after a lost response overwrites only the same verified slot.
	put(last, http.StatusNoContent)
	if err := store.prepareCommit(t.Context(), k, state); err != nil {
		t.Fatal(err)
	}
	next, err := store.accept(k, state)
	if err != nil || next.Revision != 1 || next.LastPlanID != p.PlanID {
		t.Fatalf("verified plan did not commit: %+v, %v", next, err)
	}

	// A full plan of small files fits into one request at the exact count
	// and uncompressed byte limits.
	changes = make([]syncChange, maxBatchFiles)
	raw = start(uint16(len(changes)))
	remaining := maxBatchBytes
	for i := range changes {
		path := fmt.Sprintf("modules/%03d.bsl", i)
		size := min(remaining, 32<<10)
		if i == 0 {
			size = maxBatchFileSize
		}
		remaining -= size
		payload := string(bytes.Repeat([]byte("X"), size))
		changes[i] = syncChange{Path: path, Action: "add", Size: int64(size), SHA256: hexDigest(sha256.Sum256([]byte(payload)))}
		raw = entry(raw, path, uint32(size), payload)
	}
	base = 1
	rawPlan, err = json.Marshal(planRequest{Project: k.project, BaseRevision: &base, Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	p = plan()
	target = "/sync/v1/batch?" + url.Values{"project": {k.project}, "planId": {p.PlanID}}.Encode()
	if len(p.Upload) != len(changes) {
		t.Fatalf("expected a full missing plan, got %d files", len(p.Upload))
	}
	put(raw, http.StatusNoContent)
	lastPath := changes[len(changes)-1].Path
	over := entry(bytes.Clone(raw[:len(raw)-6-len(lastPath)]), lastPath, 1, "X")
	put(over, http.StatusRequestEntityTooLarge)
	if retry := plan(); retry.PlanID != p.PlanID || len(retry.Upload) != 0 {
		t.Fatalf("full batch left uploads outstanding: %+v", retry)
	}
}
