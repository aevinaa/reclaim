// Package canon implements the canonical JSON encoding used for every hash and
// signature in RECLAIM v2 (ARCHITECTURE_V2 §11, §16.5).
//
// Rules: object keys sorted, no insignificant whitespace, no HTML escaping,
// integers only (any fractional or exponent number is rejected), strings must
// be valid UTF-8. Strings are compared byte-for-byte: every signer and verifier
// runs this same encoder over the same bytes, so no Unicode normalisation is
// applied (documented deviation from "NFC" in §11).
package canon

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// Marshal returns the canonical encoding of v.
func Marshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return Canonicalize(raw)
}

// Canonicalize re-encodes arbitrary JSON canonically.
func Canonicalize(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var x any
	if err := dec.Decode(&x); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("canon: trailing data")
	}
	var b bytes.Buffer
	if err := write(&b, x); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func write(b *bytes.Buffer, x any) error {
	switch v := x.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if v {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		s := v.String()
		if strings.ContainsAny(s, ".eE") {
			return fmt.Errorf("canon: non-integer number %q", s)
		}
		if _, err := v.Int64(); err != nil {
			return fmt.Errorf("canon: integer out of int64 range %q", s)
		}
		b.WriteString(s)
	case string:
		if !utf8.ValidString(v) {
			return errors.New("canon: invalid UTF-8")
		}
		enc := json.NewEncoder(b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return err
		}
		b.Truncate(b.Len() - 1) // drop the encoder's newline
	case []any:
		b.WriteByte('[')
		for i, e := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := write(b, v[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("canon: unsupported type %T", x)
	}
	return nil
}

// Hash returns SHA-256 of the canonical encoding of v.
func Hash(v any) ([32]byte, error) {
	c, err := Marshal(v)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(c), nil
}

// HashHex is Hash encoded as lowercase hex.
func HashHex(v any) (string, error) {
	h, err := Hash(v)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h[:]), nil
}

// MustHashHex panics on encoding errors; only for values built by this program.
func MustHashHex(v any) string {
	h, err := HashHex(v)
	if err != nil {
		panic(err)
	}
	return h
}
