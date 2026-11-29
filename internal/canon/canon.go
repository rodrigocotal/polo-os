// Package canon defines the one canonical JSON encoding that the record
// hashes and signs.
//
// The rules are small enough to re-implement anywhere:
//
//   - UTF-8, no whitespace between tokens.
//   - Object members are sorted by the bytes of their keys. A key appears once.
//   - Strings escape only `"` as \", `\` as \\ and the control characters
//     U+0000 to U+001F as \u00xx with lower-case hex. Everything else is
//     written as it is.
//   - Numbers are integers in the range of a signed 64-bit integer, in
//     decimal, with no leading zeros and no negative zero. There are no
//     fractions and no exponents.
//   - true, false and null are written as such.
package canon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"unicode/utf8"
)

// Marshal encodes a Go value canonically. The value goes through
// encoding/json first, so struct tags apply; the result must only contain
// integers, strings, booleans, nulls, arrays and objects.
func Marshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return Reencode(raw)
}

// Reencode parses JSON and writes it back canonically.
func Reencode(data []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	// Exactly one value: nothing but white space may follow.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("canon: more than one JSON value")
	}
	var buf bytes.Buffer
	if err := encode(&buf, v, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// IsCanonical reports whether data is exactly the canonical encoding of the
// value it holds.
func IsCanonical(data []byte) bool {
	out, err := Reencode(data)
	return err == nil && bytes.Equal(out, data)
}

const maxDepth = 64

func encode(buf *bytes.Buffer, v any, depth int) error {
	if depth > maxDepth {
		return errors.New("canon: value is nested too deeply")
	}
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		return encodeString(buf, x)
	case json.Number:
		n, err := strconv.ParseInt(string(x), 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != string(x) {
			return fmt.Errorf("canon: %q is not a canonical 64-bit integer", string(x))
		}
		buf.WriteString(string(x))
	case []any:
		buf.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encode(buf, e, depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := encode(buf, x[k], depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("canon: unsupported value of type %T", v)
	}
	return nil
}

const hexDigits = "0123456789abcdef"

func encodeString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("canon: string is not valid UTF-8")
	}
	buf.WriteByte('"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' {
			continue
		}
		buf.WriteString(s[start:i])
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		default:
			buf.WriteString(`\u00`)
			buf.WriteByte(hexDigits[c>>4])
			buf.WriteByte(hexDigits[c&0xf])
		}
		start = i + 1
	}
	buf.WriteString(s[start:])
	buf.WriteByte('"')
	return nil
}

// String returns the canonical encoding of one string, with its quotes.
func String(s string) (string, error) {
	var buf bytes.Buffer
	if err := encodeString(&buf, s); err != nil {
		return "", err
	}
	return buf.String(), nil
}
