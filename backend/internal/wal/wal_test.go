package wal

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAppendReplaySnapshot(t *testing.T) {
	d := t.TempDir()
	l, _, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := l.Append(map[string]any{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Snapshot(map[string]any{"n": 3}); err != nil {
		t.Fatal(err)
	}
	_ = l.Append(map[string]any{"i": 3})
	l.Close()
	l, rec, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if string(rec.Snapshot) != `{"n":3}` || len(rec.Records) != 1 {
		t.Fatalf("snapshot %s records %d", rec.Snapshot, len(rec.Records))
	}
}

func TestTornTailTruncated(t *testing.T) {
	d := t.TempDir()
	l, _, _ := Open(d)
	_ = l.Append(map[string]any{"a": 1})
	_ = l.Append(map[string]any{"a": 2})
	l.Close()
	p := filepath.Join(d, "wal.log")
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, b[:len(b)-3], 0o600) // crash mid-write of the last record
	l, rec, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if !rec.TailTruncated || len(rec.Records) != 1 {
		t.Fatalf("torn tail not handled: truncated=%v records=%d", rec.TailTruncated, len(rec.Records))
	}
}

func TestCorruptionBeforeTailRefuses(t *testing.T) {
	d := t.TempDir()
	l, _, _ := Open(d)
	_ = l.Append(map[string]any{"a": 1})
	_ = l.Append(map[string]any{"a": 2})
	l.Close()
	p := filepath.Join(d, "wal.log")
	b, _ := os.ReadFile(p)
	b[40] ^= 0xff // flip a byte inside the first record body
	_ = os.WriteFile(p, b, 0o600)
	if _, _, err := Open(d); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("want STATE_CORRUPTED, got %v", err)
	}
}

func TestSingleWriterLock(t *testing.T) {
	d := t.TempDir()
	l, _, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, _, err := Open(d); err == nil {
		t.Fatal("second writer must be refused")
	}
}
