//go:build windows

package main

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32.NewProc("SetConsoleMode")
)

const enableEchoInput = 0x0004

// echoOff clears ENABLE_ECHO_INPUT on the console input handle.
func echoOff() func() {
	h := syscall.Handle(os.Stdin.Fd())
	var mode uint32
	if r, _, _ := procGetConsoleMode.Call(uintptr(h), uintptr(unsafe.Pointer(&mode))); r == 0 {
		return func() {}
	}
	procSetConsoleMode.Call(uintptr(h), uintptr(mode&^enableEchoInput))
	return func() { procSetConsoleMode.Call(uintptr(h), uintptr(mode)) }
}

// isTerminal reports whether f is a console (GetConsoleMode succeeds only for
// console handles, not for files, pipes or NUL).
func isTerminal(f *os.File) bool {
	var mode uint32
	r, _, _ := procGetConsoleMode.Call(uintptr(syscall.Handle(f.Fd())), uintptr(unsafe.Pointer(&mode)))
	return r != 0
}
