package lifecycle

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestEveryEdge(t *testing.T) {
	legal := 0
	for _, a := range All() {
		for _, b := range All() {
			_, err := Transition(a, b)
			if Allowed(a, b) != (err == nil) {
				t.Fatalf("%s→%s inconsistent", a, b)
			}
			if err == nil {
				legal++
			}
		}
		if Terminal(a) {
			for _, b := range All() {
				if Allowed(a, b) {
					t.Fatalf("terminal %s has edge to %s", a, b)
				}
			}
		}
	}
	if legal != 23 {
		t.Fatalf("expected 23 legal edges, got %d", legal)
	}
	if Allowed(Declared, Active) || Allowed(Voting, Active) || Allowed(Revoked, Active) || Allowed(Expired, Active) {
		t.Fatal("shortcut edge allowed")
	}
}

// No code outside transitionLocked may assign an incident status (J3).
func TestNoDirectStatusAssignment(t *testing.T) {
	root := filepath.Join("..", "..", "services", "coordinator")
	re := regexp.MustCompile(`\b(in|x|inc|incident|target)\.Status\s*=[^=]`)
	files, _ := filepath.Glob(filepath.Join(root, "*.go"))
	if len(files) == 0 {
		t.Fatal("coordinator sources not found")
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		for i, line := range strings.Split(string(b), "\n") {
			if re.MatchString(line) && !strings.Contains(line, "in.Status = next") && !strings.Contains(line, "Status = lifecycle.Recorded") {
				t.Errorf("%s:%d direct status assignment: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}
