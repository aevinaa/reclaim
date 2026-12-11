// Package wal is the crash-safe state store of every component (ARCHITECTURE_V2 §12.1).
//
// Layout: <dir>/snapshot.json, <dir>/wal.log, <dir>/LOCK.
// Record: len(uint32 BE) | sha256(record) | canonical JSON record.
// Commit: append, fsync, then the caller may act on the record.
// Recovery: torn tail (incomplete or bad-checksum final record) is truncated and
// reported; a checksum mismatch before the tail is STATE_CORRUPTED and refuses to open.
package wal

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/phoenixmesh/phoenixmesh/internal/canon"
)

var ErrCorrupted = errors.New("STATE_CORRUPTED")

const maxRecord = 16 << 20

type Log struct {
	dir  string
	mu   sync.Mutex
	f    *os.File
	lock *fileLock
	n    int // records since last snapshot
}

type snapshotFile struct {
	SHA256 string          `json:"sha256"`
	Data   json.RawMessage `json:"data"`
}

// Recovered describes what Open found on disk.
type Recovered struct {
	Snapshot      json.RawMessage
	Records       []json.RawMessage
	TailTruncated bool
}

// Open locks dir (single writer), loads the snapshot and replays the log.
func Open(dir string) (*Log, *Recovered, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	lk, err := acquire(filepath.Join(dir, "LOCK"))
	if err != nil {
		return nil, nil, fmt.Errorf("wal: %s is in use by another process: %w", dir, err)
	}
	rec := &Recovered{}
	if b, err := os.ReadFile(filepath.Join(dir, "snapshot.json")); err == nil {
		var sf snapshotFile
		if err := json.Unmarshal(b, &sf); err != nil {
			lk.release()
			return nil, nil, fmt.Errorf("%w: snapshot unreadable", ErrCorrupted)
		}
		sum := sha256.Sum256(sf.Data)
		if fmt.Sprintf("%x", sum[:]) != sf.SHA256 {
			lk.release()
			return nil, nil, fmt.Errorf("%w: snapshot checksum mismatch", ErrCorrupted)
		}
		rec.Snapshot = sf.Data
	} else if !errors.Is(err, os.ErrNotExist) {
		lk.release()
		return nil, nil, err
	}
	path := filepath.Join(dir, "wal.log")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		lk.release()
		return nil, nil, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		f.Close()
		lk.release()
		return nil, nil, err
	}
	good, records, torn, err := parse(data)
	if err != nil {
		f.Close()
		lk.release()
		return nil, nil, err
	}
	if torn {
		if err := f.Truncate(int64(good)); err != nil {
			f.Close()
			lk.release()
			return nil, nil, err
		}
		_ = f.Sync()
		rec.TailTruncated = true
	}
	if _, err := f.Seek(int64(good), io.SeekStart); err != nil {
		f.Close()
		lk.release()
		return nil, nil, err
	}
	rec.Records = records
	return &Log{dir: dir, f: f, lock: lk, n: len(records)}, rec, nil
}

func parse(data []byte) (good int, records []json.RawMessage, torn bool, err error) {
	off := 0
	for off < len(data) {
		if len(data)-off < 36 {
			return off, records, true, nil
		}
		n := int(binary.BigEndian.Uint32(data[off:]))
		if n > maxRecord {
			if off+36+n >= len(data) {
				return off, records, true, nil
			}
			return 0, nil, false, fmt.Errorf("%w: record length %d at offset %d", ErrCorrupted, n, off)
		}
		end := off + 36 + n
		if end > len(data) {
			return off, records, true, nil
		}
		body := data[off+36 : end]
		sum := sha256.Sum256(body)
		if !bytes.Equal(sum[:], data[off+4:off+36]) {
			if end == len(data) {
				return off, records, true, nil // torn final record
			}
			return 0, nil, false, fmt.Errorf("%w: checksum mismatch at offset %d", ErrCorrupted, off)
		}
		records = append(records, append(json.RawMessage(nil), body...))
		off = end
	}
	return off, records, false, nil
}

// Append writes v canonically and fsyncs before returning.
func (l *Log) Append(v any) error {
	body, err := canon.Marshal(v)
	if err != nil {
		return err
	}
	if len(body) > maxRecord {
		return errors.New("wal: record too large")
	}
	sum := sha256.Sum256(body)
	buf := make([]byte, 36+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)))
	copy(buf[4:], sum[:])
	copy(buf[36:], body)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return errors.New("wal: closed")
	}
	if _, err := l.f.Write(buf); err != nil {
		return err
	}
	if err := l.f.Sync(); err != nil {
		return err
	}
	l.n++
	return nil
}

// Pending returns the number of records since the last snapshot.
func (l *Log) Pending() int { l.mu.Lock(); defer l.mu.Unlock(); return l.n }

// Snapshot atomically replaces the snapshot with state and truncates the log.
func (l *Log) Snapshot(state any) error {
	data, err := canon.Marshal(state)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	b, err := json.Marshal(snapshotFile{SHA256: fmt.Sprintf("%x", sum[:]), Data: data})
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	tmp := filepath.Join(l.dir, "snapshot.tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if err := os.Rename(tmp, filepath.Join(l.dir, "snapshot.json")); err != nil {
		return err
	}
	syncDir(l.dir)
	if err := l.f.Truncate(0); err != nil {
		return err
	}
	if _, err := l.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	l.n = 0
	return l.f.Sync()
}

func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var err error
	if l.f != nil {
		err = l.f.Close()
		l.f = nil
	}
	if l.lock != nil {
		l.lock.release()
		l.lock = nil
	}
	return err
}
