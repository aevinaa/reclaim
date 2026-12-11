package canon

import "testing"

func TestCanonicalOrderingAndIntegers(t *testing.T) {
	a, err := Marshal(map[string]any{"b": 1, "a": []any{"x", true, nil}, "c": map[string]any{"z": "<&>", "y": int64(-5)}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(a), `{"a":["x",true,null],"b":1,"c":{"y":-5,"z":"<&>"}}`; got != want {
		t.Fatalf("got %s want %s", got, want)
	}
	if _, err := Marshal(map[string]any{"f": 1.5}); err == nil {
		t.Fatal("floats must be rejected")
	}
	if _, err := Canonicalize([]byte(`{"a":1} {"b":2}`)); err == nil {
		t.Fatal("trailing data must be rejected")
	}
	x, _ := Canonicalize([]byte(`{ "b" : 2, "a":1 }`))
	y, _ := Canonicalize([]byte(`{"a":1,"b":2}`))
	if string(x) != string(y) {
		t.Fatal("whitespace and key order must not change the encoding")
	}
}
