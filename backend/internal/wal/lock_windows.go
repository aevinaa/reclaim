//go:build windows

package wal

import (
	"syscall"
)

// fileLock holds LOCK open with share mode 0: no other process can open it
// while this handle exists, which gives single-writer semantics on Windows.
type fileLock struct{ h syscall.Handle }

func acquire(path string) (*fileLock, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return &fileLock{h: h}, nil
}

func (l *fileLock) release() { _ = syscall.CloseHandle(l.h) }

// syncDir is best effort on Windows (directories cannot be fsynced portably).
func syncDir(string) {}
