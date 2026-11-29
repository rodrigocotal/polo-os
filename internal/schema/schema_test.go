package schema

import (
	"strings"
	"testing"
)

const typed = `{"type":"object","properties":{
  "ok":{"type":"boolean"},
  "count":{"type":"integer","minimum":0,"maximum":1000},
  "ratio":{"type":"number","minimum":0,"maximum":1},
  "kind":{"enum":["a","b",3,true]},
  "scores":{"type":"array","maxItems":3,"items":{"type":"integer","minimum":-5,"maximum":5}},
  "nested":{"type":"object","properties":{"flag":{"type":"boolean"}},"required":["flag"]}
},"required":["ok","count"]}`

func TestTypedSchemaAcceptsAndRejects(t *testing.T) {
	s, err := Parse([]byte(typed))
	if err != nil {
		t.Fatal(err)
	}
	if s.FreeText() || !s.Typed() {
		t.Fatalf("a schema without strings is not typed: free text %v, bits %v", s.FreeText(), s.Bits())
	}
	good := []string{
		`{"ok":true,"count":0}`,
		`{"ok":false,"count":1000,"ratio":0.5,"kind":"a","scores":[1,-5,5],"nested":{"flag":true}}`,
		`{"count":7,"ok":true,"kind":3}`,
		`{"count":7,"ok":true,"kind":true,"scores":[]}`,
	}
	for _, g := range good {
		if err := s.Validate([]byte(g)); err != nil {
			t.Errorf("Validate(%s): %v", g, err)
		}
	}
	bad := []string{
		`{"ok":true}`,                      // missing required
		`{"ok":true,"count":1001}`,         // above maximum
		`{"ok":true,"count":-1}`,           // below minimum
		`{"ok":true,"count":1.5}`,          // not an integer
		`{"ok":true,"count":1e2}`,          // exponent form is not an integer literal
		`{"ok":true,"count":"1"}`,          // string for integer
		`{"ok":"true","count":1}`,          // string for boolean
		`{"ok":true,"count":1,"extra":1}`,  // unknown property
		`{"ok":true,"count":1,"kind":"c"}`, // not in the enum
		`{"ok":true,"count":1,"kind":"3"}`, // "3" is not 3
		`{"ok":true,"count":1,"kind":null}`,
		`{"ok":true,"count":1,"ratio":2}`,
		`{"ok":true,"count":1,"scores":[1,2,3,4]}`,
		`{"ok":true,"count":1,"scores":[1,"2"]}`,
		`{"ok":true,"count":1,"scores":"1,2"}`,
		`{"ok":true,"count":1,"nested":{}}`,
		`{"ok":true,"count":1,"nested":{"flag":true,"more":"text"}}`,
		`[true,1]`, `"text"`, `null`, `{"ok":true,"count":1} {"ok":true,"count":2}`, `not json`, ``,
	}
	for _, b := range bad {
		if err := s.Validate([]byte(b)); err == nil {
			t.Errorf("Validate(%s) accepted it", b)
		}
	}
}

func TestFreeTextAndSizeDecideWhetherAResultIsTyped(t *testing.T) {
	cases := []struct {
		schema string
		typed  bool
	}{
		{`{"type":"boolean"}`, true},
		{`{"type":"integer","minimum":0,"maximum":9}`, true},
		{`{"enum":["x","y"]}`, true},
		{`{"type":"array","maxItems":10,"items":{"type":"integer","minimum":0,"maximum":255}}`, true},
		// Any free-text field, however deep or short.
		{`{"type":"string","maxLength":1}`, false},
		{`{"type":"object","properties":{"n":{"type":"integer","minimum":0,"maximum":9},"note":{"type":"string","maxLength":10}}}`, false},
		{`{"type":"array","maxItems":2,"items":{"type":"object","properties":{"t":{"type":"string","maxLength":5}}}}`, false},
		// No free text, but room for a message: 256 bytes fit under the bound, 1 KiB does not.
		{`{"type":"array","maxItems":256,"items":{"type":"integer","minimum":0,"maximum":255}}`, true},
		{`{"type":"array","maxItems":256,"items":{"type":"array","maxItems":8,"items":{"type":"integer","minimum":0,"maximum":255}}}`, false},
		{`{"type":"array","maxItems":100,"items":{"type":"number","minimum":0,"maximum":1}}`, false},
	}
	for _, c := range cases {
		s, err := Parse([]byte(c.schema))
		if err != nil {
			t.Errorf("Parse(%s): %v", c.schema, err)
			continue
		}
		if got := s.Typed(); got != c.typed {
			t.Errorf("%s: Typed() = %v (free text %v, %.0f bits), want %v", c.schema, got, s.FreeText(), s.Bits(), c.typed)
		}
	}
	free, _ := Parse([]byte(`{"type":"object","properties":{"summary":{"type":"string","maxLength":20}},"required":["summary"]}`))
	if err := free.Validate([]byte(`{"summary":"short enough"}`)); err != nil {
		t.Error(err)
	}
	if err := free.Validate([]byte(`{"summary":"` + strings.Repeat("x", 21) + `"}`)); err == nil {
		t.Error("a string longer than maxLength was accepted")
	}
}

func TestParseRejectsLooseSchemas(t *testing.T) {
	bad := []string{
		``, `{}`, `[]`, `"string"`, `{"type":"anything"}`, `{"type":"null"}`,
		`{"type":"string"}`, `{"type":"string","maxLength":0}`, `{"type":"string","maxLength":100000000}`,
		`{"type":"integer"}`, `{"type":"integer","minimum":0}`, `{"type":"integer","minimum":5,"maximum":1}`,
		`{"type":"integer","minimum":0.5,"maximum":1}`, `{"type":"number","minimum":0}`,
		`{"type":"array","items":{"type":"boolean"}}`, `{"type":"array","maxItems":5}`, `{"type":"array","maxItems":100000,"items":{"type":"boolean"}}`,
		`{"type":"object"}`, `{"type":"object","properties":{}}`, `{"type":"object","properties":{"a":{"type":"boolean"}},"required":["b"]}`,
		`{"type":"object","properties":{"a":{"type":"boolean"}},"additionalProperties":true}`,
		`{"type":"boolean","pattern":".*"}`, `{"type":"boolean","minimum":0}`, `{"type":"string","maxLength":5,"format":"uri"}`,
		`{"enum":[]}`, `{"enum":[1.5]}`, `{"enum":[{"a":1}]}`, `{"enum":["a"],"type":"string"}`,
		`{"type":"boolean"} {"type":"boolean"}`,
	}
	for _, b := range bad {
		if _, err := Parse([]byte(b)); err == nil {
			t.Errorf("Parse(%s) accepted it", b)
		}
	}
	deep := strings.Repeat(`{"type":"array","maxItems":1,"items":`, 20) + `{"type":"boolean"}` + strings.Repeat(`}`, 20)
	if _, err := Parse([]byte(deep)); err == nil {
		t.Error("a deeply nested schema was accepted")
	}
}
