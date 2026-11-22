package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
)

const (
	batchMagic       = "BSL1"
	maxBatchFiles    = 128
	maxBatchFileSize = 1 << 20
	maxBatchBytes    = 4 << 20
	maxBatchBody     = 5 << 20
)

var (
	errBatchFormat   = errors.New("invalid batch upload")
	errBatchTooLarge = errors.New("batch exceeds upload limits")
)

func (a *syncAPI) batch(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	k, ok := requestProject(w, r, query.Get("project"))
	if !ok {
		return
	}
	id := query.Get("planId")
	if !digestPattern.MatchString(id) {
		http.Error(w, "invalid plan ID", http.StatusBadRequest)
		return
	}
	if r.Header.Get("Content-Encoding") != "zstd" {
		http.Error(w, "batch requires zstd Content-Encoding", http.StatusUnsupportedMediaType)
		return
	}
	a.readUpload(w, r, k, id, maxBatchBody, "zstd", func(ctx context.Context, input io.Reader) error {
		return a.store.receiveBatch(ctx, k, id, input)
	})
}

// The zstd stream starts with BSL1 and a uint16 count. Each record contains
// a uint16 path length, uint32 size, UTF-8 path and file bytes. All integers
// are big endian. Each verified record is staged before the next is read.
func (s *syncStore) receiveBatch(ctx context.Context, k syncKey, id string, input io.Reader) error {
	var header [6]byte
	if _, err := io.ReadFull(input, header[:]); err != nil {
		return errors.Join(errBatchFormat, err)
	}
	count := int(binary.BigEndian.Uint16(header[4:]))
	if string(header[:4]) != batchMagic || count == 0 {
		return errBatchFormat
	}
	if count > maxBatchFiles {
		return errBatchTooLarge
	}
	seen := make(map[string]bool, count)
	var name [800]byte
	var total int64
	for range count {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := io.ReadFull(input, header[:]); err != nil {
			return errors.Join(errBatchFormat, err)
		}
		length := int(binary.BigEndian.Uint16(header[:2]))
		size := int64(binary.BigEndian.Uint32(header[2:]))
		total += size
		if size > maxBatchFileSize || total > maxBatchBytes {
			return errBatchTooLarge
		}
		if length == 0 || length > len(name) {
			return errBatchFormat
		}
		if _, err := io.ReadFull(input, name[:length]); err != nil {
			return errors.Join(errBatchFormat, err)
		}
		file := string(name[:length])
		if !validSyncPath(file) || seen[file] {
			return errBatchFormat
		}
		seen[file] = true
		if err := s.receiveUpload(ctx, k, id, file, size, io.LimitReader(input, size)); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}
	// Force decoding the frame footer and checking for unexpected input.
	if _, err := io.ReadFull(input, header[:1]); err != io.EOF {
		return errors.Join(errBatchFormat, err)
	}
	return nil
}
