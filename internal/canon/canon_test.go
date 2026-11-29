package canon

import (
	"strings"
	"testing"
)

func TestMarshalCanonicalForm(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want string
	}{
		{"sorted keys", map[string]any{"b": 1, "a": 2, "aa": 3, "B": 4}, `{"B":4,"a":2,"aa":3,"b":1}`},
		{"nested", map[string]any{"x": []any{true, false, nil, "s"}, "y": map[string]any{}}, `{"x":[true,false,null,"s"],"y":{}}`},
		{"escapes", "quote\" backslash\\ newline\n tab\t nul\x00 del\x7f", `"quote\" backslash\\ newline\u000a tab\u0009 nul\u0000 del` + "\x7f" + `"`},
		{"unicode literal", "é ✓ <>& \u2028", "\"é ✓ <>& \u2028\""},
		{"integers", []any{0, -1, 9223372036854775807, int64(-9223372036854775808)}, `[0,-1,9223372036854775807,-9223372036854775808]`},
		{"struct tags", struct {
			Z string `json:"z"`
			A int    `json:"a"`
		}{"v", 7}, `{"a":7,"z":"v"}`},
	}
	for _, c := range cases {
		got, err := Marshal(c.in)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if string(got) != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
		if !IsCanonical(got) {
			t.Errorf("%s: output is not canonical by its own rules", c.name)
		}
	}
}

func TestRejectsNonIntegersAndGarbage(t *testing.T) {
	for _, bad := range []string{
		`1.5`, `1e3`, `-0`, `01`, `9223372036854775808`, `{"a":1.0}`, `[1,]`, `{"a":1} {"b":2}`, `{"a":1}x`, ``,
	} {
		if _, err := Reencode([]byte(bad)); err == nil {
			t.Errorf("Reencode(%q) succeeded", bad)
		}
	}
	if _, err := Marshal(1.25); err == nil {
		t.Error("Marshal(1.25) succeeded")
	}
	if _, err := Marshal("bad \xff utf8"); err != nil {
		// encoding/json replaces invalid bytes before canon sees them.
		t.Errorf("Marshal of invalid UTF-8: %v", err)
	}
	deep := strings.Repeat("[", 200) + strings.Repeat("]", 200)
	if _, err := Reencode([]byte(deep)); err == nil {
		t.Error("deeply nested value was accepted")
	}
}

func TestIsCanonicalDetectsVariants(t *testing.T) {
	canonical := `{"a":1,"b":"x"}`
	if !IsCanonical([]byte(canonical)) {
		t.Fatal("canonical form rejected")
	}
	for _, variant := range []string{
		`{"b":"x","a":1}`,       // order
		`{"a":1, "b":"x"}`,      // white space
		`{"a":1,"b":"x"} `,      // trailing space
		`{"a":1,"b":"\u0078"}`,  // needless escape
		`{"a":1,"a":1,"b":"x"}`, // duplicate key
		`{"a":1,"b":"x","b":"x"}`,
		`{"a":01,"b":"x"}`,
	} {
		if IsCanonical([]byte(variant)) {
			t.Errorf("%s was accepted as canonical", variant)
		}
	}
}
