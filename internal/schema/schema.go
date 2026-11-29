// Package schema checks the result a quarantine fork hands back to its
// parent.
//
// The parent supplies the schema when it asks for the fork. The fork has
// read untrusted content and may have been turned by it, so its result is
// the one channel through which that content could reach the parent. A
// schema whose fields are all typed and bounded (booleans, integers and
// numbers with limits, choices from a list the parent wrote) leaves no room
// for instructions; a schema with a free-text field does. Typed reports
// which of the two a schema is.
//
// The schema language is a small, strict subset of JSON Schema:
//
//	{"type": "boolean"}
//	{"type": "integer", "minimum": 0, "maximum": 100}
//	{"type": "number", "minimum": 0, "maximum": 1}
//	{"enum": ["red", "green", 3]}
//	{"type": "string", "maxLength": 200}              free text
//	{"type": "array", "maxItems": 5, "items": {...}}
//	{"type": "object", "properties": {...}, "required": [...]}
//
// Every limit is mandatory. An object never has properties the schema does
// not name. Unknown keywords are errors.
package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"unicode/utf8"
)

// Limits on a schema and on a result.
const (
	MaxDepth      = 8
	MaxProperties = 64
	MaxEnum       = 64
	MaxItems      = 256
	MaxString     = 16 << 10
	MaxResult     = 64 << 10
	// MaxTypedBits is how much a result of typed, bounded fields may carry
	// at most and still count as such. A result is chosen by the fork;
	// this is the size of the channel that remains.
	MaxTypedBits = 4096
)

// Schema is one node of a parsed schema.
type Schema struct {
	Type       string
	Minimum    float64
	Maximum    float64
	MaxLength  int
	Enum       []string // each value in its canonical JSON form
	Items      *Schema
	MaxItems   int
	Properties map[string]*Schema
	Required   map[string]bool
}

type rawSchema struct {
	Type       *string                    `json:"type"`
	Minimum    *json.Number               `json:"minimum"`
	Maximum    *json.Number               `json:"maximum"`
	MaxLength  *int                       `json:"maxLength"`
	Enum       []json.RawMessage          `json:"enum"`
	Items      json.RawMessage            `json:"items"`
	MaxItems   *int                       `json:"maxItems"`
	Properties map[string]json.RawMessage `json:"properties"`
	Required   []string                   `json:"required"`
}

// Parse reads and validates a schema.
func Parse(data []byte) (*Schema, error) {
	if len(data) > MaxResult {
		return nil, errors.New("schema: too large")
	}
	return parse(data, 0)
}

func parse(data []byte, depth int) (*Schema, error) {
	if depth > MaxDepth {
		return nil, errors.New("schema: nested too deeply")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	var raw rawSchema
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	if dec.More() {
		return nil, errors.New("schema: more than one JSON value")
	}
	s := &Schema{}

	if raw.Enum != nil {
		if raw.Type != nil || raw.Minimum != nil || raw.Maximum != nil || raw.MaxLength != nil || raw.Items != nil || raw.Properties != nil {
			return nil, errors.New("schema: \"enum\" stands alone")
		}
		if len(raw.Enum) == 0 || len(raw.Enum) > MaxEnum {
			return nil, fmt.Errorf("schema: an enum has 1 to %d values", MaxEnum)
		}
		s.Type = "enum"
		for _, v := range raw.Enum {
			canonical, err := scalar(v)
			if err != nil {
				return nil, err
			}
			s.Enum = append(s.Enum, canonical)
		}
		return s, nil
	}
	if raw.Type == nil {
		return nil, errors.New("schema: \"type\" or \"enum\" is required")
	}
	s.Type = *raw.Type
	only := func(allowed ...string) error {
		used := map[string]bool{
			"minimum": raw.Minimum != nil, "maximum": raw.Maximum != nil, "maxLength": raw.MaxLength != nil,
			"items": raw.Items != nil, "maxItems": raw.MaxItems != nil, "properties": raw.Properties != nil, "required": raw.Required != nil,
		}
		for _, a := range allowed {
			delete(used, a)
		}
		for k, v := range used {
			if v {
				return fmt.Errorf("schema: %q does not apply to type %q", k, s.Type)
			}
		}
		return nil
	}
	switch s.Type {
	case "boolean":
		return s, only()
	case "integer", "number":
		if err := only("minimum", "maximum"); err != nil {
			return nil, err
		}
		if raw.Minimum == nil || raw.Maximum == nil {
			return nil, fmt.Errorf("schema: type %q needs \"minimum\" and \"maximum\"", s.Type)
		}
		var err1, err2 error
		s.Minimum, err1 = raw.Minimum.Float64()
		s.Maximum, err2 = raw.Maximum.Float64()
		if err1 != nil || err2 != nil || math.IsInf(s.Minimum, 0) || math.IsInf(s.Maximum, 0) || s.Minimum > s.Maximum {
			return nil, errors.New("schema: bad \"minimum\" or \"maximum\"")
		}
		if s.Type == "integer" && (s.Minimum != math.Trunc(s.Minimum) || s.Maximum != math.Trunc(s.Maximum) ||
			math.Abs(s.Minimum) > 1<<53 || math.Abs(s.Maximum) > 1<<53) {
			return nil, errors.New("schema: integer limits must be whole numbers of at most 2^53")
		}
		return s, nil
	case "string":
		if err := only("maxLength"); err != nil {
			return nil, err
		}
		if raw.MaxLength == nil || *raw.MaxLength < 1 || *raw.MaxLength > MaxString {
			return nil, fmt.Errorf("schema: type \"string\" needs \"maxLength\" between 1 and %d", MaxString)
		}
		s.MaxLength = *raw.MaxLength
		return s, nil
	case "array":
		if err := only("items", "maxItems"); err != nil {
			return nil, err
		}
		if raw.Items == nil || raw.MaxItems == nil || *raw.MaxItems < 1 || *raw.MaxItems > MaxItems {
			return nil, fmt.Errorf("schema: type \"array\" needs \"items\" and \"maxItems\" between 1 and %d", MaxItems)
		}
		s.MaxItems = *raw.MaxItems
		items, err := parse(raw.Items, depth+1)
		if err != nil {
			return nil, err
		}
		s.Items = items
		return s, nil
	case "object":
		if err := only("properties", "required"); err != nil {
			return nil, err
		}
		if len(raw.Properties) == 0 || len(raw.Properties) > MaxProperties {
			return nil, fmt.Errorf("schema: type \"object\" needs 1 to %d \"properties\"", MaxProperties)
		}
		s.Properties = map[string]*Schema{}
		for name, sub := range raw.Properties {
			if name == "" || len(name) > 64 {
				return nil, errors.New("schema: a property name is 1 to 64 bytes long")
			}
			child, err := parse(sub, depth+1)
			if err != nil {
				return nil, fmt.Errorf("%w (in property %q)", err, name)
			}
			s.Properties[name] = child
		}
		s.Required = map[string]bool{}
		for _, name := range raw.Required {
			if s.Properties[name] == nil {
				return nil, fmt.Errorf("schema: required property %q is not defined", name)
			}
			s.Required[name] = true
		}
		return s, nil
	}
	return nil, fmt.Errorf("schema: unknown type %q", s.Type)
}

// scalar returns the canonical form of an enum value: a string, an integer
// or a boolean.
func scalar(raw json.RawMessage) (string, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return "", fmt.Errorf("schema: bad enum value: %w", err)
	}
	switch x := v.(type) {
	case string:
		if len(x) > 256 {
			return "", errors.New("schema: an enum value is at most 256 bytes long")
		}
		return strconv.Quote(x), nil
	case bool:
		return strconv.FormatBool(x), nil
	case json.Number:
		if n, err := strconv.ParseInt(string(x), 10, 64); err == nil {
			return strconv.FormatInt(n, 10), nil
		}
	}
	return "", errors.New("schema: an enum value is a string, an integer or a boolean")
}

// FreeText reports whether the schema has a free-text field anywhere.
func (s *Schema) FreeText() bool {
	switch s.Type {
	case "string":
		return true
	case "array":
		return s.Items.FreeText()
	case "object":
		for _, p := range s.Properties {
			if p.FreeText() {
				return true
			}
		}
	}
	return false
}

// Bits is an upper bound on what a result that fits the schema can carry.
// It is infinite for a schema with free text.
func (s *Schema) Bits() float64 {
	switch s.Type {
	case "boolean":
		return 1
	case "integer":
		return math.Log2(s.Maximum - s.Minimum + 1)
	case "number":
		return 64
	case "enum":
		return math.Log2(float64(len(s.Enum)))
	case "string":
		return math.Inf(1)
	case "array":
		return float64(s.MaxItems)*s.Items.Bits() + math.Log2(float64(s.MaxItems)+1)
	case "object":
		total := 0.0
		for name, p := range s.Properties {
			total += p.Bits()
			if !s.Required[name] {
				total++ // present or not
			}
		}
		return total
	}
	return math.Inf(1)
}

// Typed reports whether a result that fits the schema is made only of
// typed, bounded fields: no free text, and no more than MaxTypedBits of
// content in total.
func (s *Schema) Typed() bool {
	return !s.FreeText() && s.Bits() <= MaxTypedBits
}

// Validate checks a JSON document against the schema.
func (s *Schema) Validate(data []byte) error {
	if len(data) > MaxResult {
		return fmt.Errorf("the result is larger than %d bytes", MaxResult)
	}
	if !utf8.Valid(data) {
		return errors.New("the result is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("the result is not JSON: %w", err)
	}
	if dec.More() {
		return errors.New("the result is more than one JSON value")
	}
	return s.check(v, "result")
}

func (s *Schema) check(v any, where string) error {
	switch s.Type {
	case "boolean":
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("%s must be a boolean", where)
		}
	case "integer":
		n, ok := v.(json.Number)
		if !ok {
			return fmt.Errorf("%s must be an integer", where)
		}
		i, err := strconv.ParseInt(string(n), 10, 64)
		if err != nil {
			return fmt.Errorf("%s must be an integer", where)
		}
		if float64(i) < s.Minimum || float64(i) > s.Maximum {
			return fmt.Errorf("%s must be between %v and %v", where, s.Minimum, s.Maximum)
		}
	case "number":
		n, ok := v.(json.Number)
		if !ok {
			return fmt.Errorf("%s must be a number", where)
		}
		f, err := n.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < s.Minimum || f > s.Maximum {
			return fmt.Errorf("%s must be a number between %v and %v", where, s.Minimum, s.Maximum)
		}
	case "enum":
		canonical := ""
		switch x := v.(type) {
		case string:
			canonical = strconv.Quote(x)
		case bool:
			canonical = strconv.FormatBool(x)
		case json.Number:
			if n, err := strconv.ParseInt(string(x), 10, 64); err == nil {
				canonical = strconv.FormatInt(n, 10)
			}
		}
		for _, e := range s.Enum {
			if canonical != "" && e == canonical {
				return nil
			}
		}
		return fmt.Errorf("%s must be one of the listed values", where)
	case "string":
		str, ok := v.(string)
		if !ok {
			return fmt.Errorf("%s must be a string", where)
		}
		if len(str) > s.MaxLength {
			return fmt.Errorf("%s must be at most %d bytes long", where, s.MaxLength)
		}
	case "array":
		arr, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s must be an array", where)
		}
		if len(arr) > s.MaxItems {
			return fmt.Errorf("%s must have at most %d items", where, s.MaxItems)
		}
		for i, item := range arr {
			if err := s.Items.check(item, fmt.Sprintf("%s[%d]", where, i)); err != nil {
				return err
			}
		}
	case "object":
		obj, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%s must be an object", where)
		}
		names := make([]string, 0, len(obj))
		for name := range obj {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			p := s.Properties[name]
			if p == nil {
				return fmt.Errorf("%s has a property the schema does not name", where)
			}
			if err := p.check(obj[name], where+"."+name); err != nil {
				return err
			}
		}
		for name := range s.Required {
			if _, ok := obj[name]; !ok {
				return fmt.Errorf("%s lacks the required property %q", where, name)
			}
		}
	default:
		return errors.New("bad schema")
	}
	return nil
}
