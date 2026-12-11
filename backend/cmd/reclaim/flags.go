package main

import "flag"

// parseInterspersed parses flags that may appear before or after positional
// arguments (`reclaim fault kill peer-3 --dir deploy` and
// `reclaim fault kill --dir deploy peer-3` are equivalent). The standard flag
// package stops at the first positional argument; this re-parses the remainder.
// "--" ends flag parsing.
func parseInterspersed(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		_ = fs.Parse(args)
		rest := fs.Args()
		if len(rest) == 0 {
			return pos
		}
		if len(args) > 0 && len(rest) < len(args) && args[len(args)-len(rest)-1] == "--" {
			return append(pos, rest...)
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}
