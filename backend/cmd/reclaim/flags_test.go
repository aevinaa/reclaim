package main

import (
	"flag"
	"reflect"
	"testing"
)

func TestParseInterspersed(t *testing.T) {
	for _, tc := range []struct {
		args []string
		dir  string
		pos  []string
	}{
		{[]string{"peer-3", "--dir", "x"}, "x", []string{"peer-3"}},
		{[]string{"--dir", "x", "peer-3"}, "x", []string{"peer-3"}},
		{[]string{"a", "--dir=y", "b"}, "y", []string{"a", "b"}},
		{[]string{"--dir", "z", "--", "--dir"}, "z", []string{"--dir"}},
		{nil, "deploy", nil},
	} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		dir := fs.String("dir", "deploy", "")
		pos := parseInterspersed(fs, tc.args)
		if *dir != tc.dir || !reflect.DeepEqual(pos, tc.pos) {
			t.Errorf("%v: dir=%q pos=%q", tc.args, *dir, pos)
		}
	}
}
