package ledger

import "encoding/base64"

func base64RawDecode(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
