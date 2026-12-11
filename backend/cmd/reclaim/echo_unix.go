//go:build !windows

package main

import (
	"os"
	"os/exec"
)

// echoOff disables terminal echo with stty (POSIX) and returns a restore function.
func echoOff() func() {
	cmd := exec.Command("stty", "-echo")
	cmd.Stdin = os.Stdin
	if cmd.Run() != nil {
		return func() {}
	}
	return func() {
		r := exec.Command("stty", "echo")
		r.Stdin = os.Stdin
		_ = r.Run()
	}
}

// isTerminal reports whether f is an interactive terminal. A character device is
// not enough (/dev/null is one): the terminal-attributes query must succeed.
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	cmd := exec.Command("stty", "-g")
	cmd.Stdin = f
	return cmd.Run() == nil
}
