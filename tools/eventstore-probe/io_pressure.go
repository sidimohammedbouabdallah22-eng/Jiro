package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"time"
)

type pressureSample struct {
	Seconds float64 `json:"seconds"`
	WriteMS float64 `json:"write_ms"`
	SyncMS  float64 `json:"sync_ms"`
}

type pressureResult struct {
	Samples   []pressureSample `json:"samples"`
	Written   int64            `json:"written_bytes"`
	FileBytes int64            `json:"file_bytes"`
	Verified  bool             `json:"file_verified"`
	SHA256    string           `json:"file_sha256,omitempty"`
	Failure   string           `json:"failure,omitempty"`
}

// One new private file, at most 16 MiB on disk and 240 MiB written. The
// 250 ms pace caps offered traffic at 4 MiB/s; slow fsync reduces that rate.
// The owning diagnostic systemd unit supplies the hard wall-clock limit.
func runIOPressure(root string, stop <-chan struct{}, epoch time.Time) (result pressureResult) {
	result.Samples = []pressureSample{}
	payload := make([]byte, 1<<20)
	if _, err := rand.Read(payload); err != nil {
		result.Failure = "payload"
		return
	}
	file, err := os.OpenFile(filepath.Join(root, "io-pressure.bin"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		result.Failure = "new_file"
		return
	}
	defer file.Close()
	due := epoch
	for index := 0; index < 240; index++ {
		timer := time.NewTimer(max(0, time.Until(due)))
		select {
		case <-stop:
			timer.Stop()
			goto verify
		case <-timer.C:
		}
		begin := time.Now()
		n, writeErr := file.WriteAt(payload, int64(index%16)*int64(len(payload)))
		written := time.Now()
		if writeErr != nil || n != len(payload) {
			result.Failure = "write"
			return
		}
		if err = file.Sync(); err != nil {
			result.Failure = "sync"
			return
		}
		result.Written += int64(n)
		result.Samples = append(result.Samples, pressureSample{Seconds: begin.Sub(epoch).Seconds(), WriteMS: float64(written.Sub(begin).Microseconds()) / 1000, SyncMS: float64(time.Since(written).Microseconds()) / 1000})
		// Do not replay missed slots in a burst after a slow sync.
		due = time.Now().Add(250 * time.Millisecond)
	}
verify:
	stat, err := file.Stat()
	if err != nil {
		result.Failure = "stat"
		return
	}
	result.FileBytes = stat.Size()
	if result.FileBytes != min(int64(16<<20), result.Written) {
		result.Failure = "size"
		return
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		result.Failure = "seek"
		return
	}
	actual, expected := sha256.New(), sha256.New()
	if _, err = io.Copy(actual, file); err != nil {
		result.Failure = "read"
		return
	}
	for offset := int64(0); offset < result.FileBytes; offset += int64(len(payload)) {
		expected.Write(payload)
	}
	result.Verified = bytes.Equal(actual.Sum(nil), expected.Sum(nil))
	if !result.Verified {
		result.Failure = "payload_changed"
		return
	}
	result.SHA256 = hex.EncodeToString(actual.Sum(nil))
	return
}
