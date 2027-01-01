// Package safejson decodes bounded configuration objects without duplicate keys.
package safejson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

var ErrInvalid = errors.New("invalid configuration document")

func Decode(r io.Reader, maxBytes int64, out any) error {
	data, err := document(r, maxBytes, true)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return ErrInvalid
	}
	return nil
}

// DecodeObject retains case-sensitive keys, such as filenames in a manifest,
// while rejecting duplicates at every level. Callers validate the object schema.
func DecodeObject(r io.Reader, maxBytes int64) (map[string]json.RawMessage, error) {
	data, err := document(r, maxBytes, false)
	if err != nil {
		return nil, err
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(data, &object) != nil || object == nil {
		return nil, ErrInvalid
	}
	return object, nil
}

func document(r io.Reader, maxBytes int64, lowercase bool) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes || !utf8.Valid(data) {
		return nil, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if !uniqueValue(d, 0, lowercase, true) {
		return nil, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	return data, nil
}

// isLowerASCIIKey rejects uppercase ASCII and any non-ASCII rune (such as
// U+017F 'ſ' which Go's encoding/json SimpleFold maps onto ASCII 's'/'S').
func isLowerASCIIKey(key string) bool {
	for i := 0; i < len(key); i++ {
		b := key[i]
		if b < 0x20 || b >= 0x7f || (b >= 'A' && b <= 'Z') {
			return false
		}
	}
	return true
}

// Reject duplicate keys and case aliases, including in nested node objects.
func uniqueValue(d *json.Decoder, depth int, lowercase, requireObject bool) bool {
	if depth > 8 {
		return false
	}
	t, err := d.Token()
	if err != nil {
		return false
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return !requireObject
	}
	if requireObject && delim != '{' {
		return false
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for d.More() {
			t, err := d.Token()
			key, ok := t.(string)
			if err != nil || !ok || (lowercase && !isLowerASCIIKey(key)) || seen[key] {
				return false
			}
			seen[key] = true
			if !uniqueValue(d, depth+1, lowercase, false) {
				return false
			}
		}
	case '[':
		for d.More() {
			if !uniqueValue(d, depth+1, lowercase, false) {
				return false
			}
		}
	default:
		return false
	}
	end, err := d.Token()
	return err == nil && ((delim == '{' && end == json.Delim('}')) || (delim == '[' && end == json.Delim(']')))
}
