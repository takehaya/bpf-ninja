package injectcheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// strictJSON rejects ambiguous objects before encoding/json can merge them.
// Canonical field validation also removes encoding/json's case folding.
func strictJSON(data []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if err := uniqueValue(d); err != nil {
		return inputError(InputJSON, "%v", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return inputError(InputJSON, "expected one JSON value")
	}
	if err := canonicalFields(data, reflect.TypeOf(dst).Elem()); err != nil {
		return inputError(InputJSON, "%v", err)
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return inputError(InputJSON, "%v", err)
	}
	return nil
}

func uniqueValue(d *json.Decoder) error {
	token, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			token, err := d.Token()
			if err != nil {
				return err
			}
			key, ok := token.(string)
			if !ok {
				return fmt.Errorf("expected object key")
			}
			folded := strings.ToLower(key)
			if seen[folded] {
				return fmt.Errorf("duplicate key %q", key)
			}
			seen[folded] = true
			if err := uniqueValue(d); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
		}
	case '[':
		for i := 0; d.More(); i++ {
			if err := uniqueValue(d); err != nil {
				return fmt.Errorf("[%d]: %w", i, err)
			}
		}
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
	_, err = d.Token()
	return err
}

func canonicalFields(data []byte, typ reflect.Type) error {
	for typ.Kind() == reflect.Pointer {
		if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
			return nil
		}
		typ = typ.Elem()
	}
	if typ == reflect.TypeFor[json.RawMessage]() || typ == reflect.TypeFor[Instructions]() {
		return nil
	}
	switch typ.Kind() {
	case reflect.Struct:
		return canonicalStruct(data, typ)
	case reflect.Slice:
		return canonicalSlice(data, typ.Elem())
	}
	return nil
}

// canonicalStruct checks the object data against the struct typ: every key
// is the JSON name of a field, and its value is canonical for that field.
func canonicalStruct(data []byte, typ reflect.Type) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	allowed := jsonFieldTypes(typ)
	// By name, so that the field an error names does not vary by run.
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		t, ok := allowed[key]
		if !ok {
			return fmt.Errorf("unknown field %q", key)
		}
		if err := canonicalFields(fields[key], t); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	return nil
}

// jsonFieldTypes maps the JSON name of each field of the struct typ, its
// tag's or else its own, to the field's type.
func jsonFieldTypes(typ reflect.Type) map[string]reflect.Type {
	allowed := map[string]reflect.Type{}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "" {
			name = f.Name
		}
		allowed[name] = f.Type
	}
	return allowed
}

// canonicalSlice checks each element of the array data against elem.
func canonicalSlice(data []byte, elem reflect.Type) error {
	var values []json.RawMessage
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}
	for i, value := range values {
		if err := canonicalFields(value, elem); err != nil {
			return fmt.Errorf("[%d]: %w", i, err)
		}
	}
	return nil
}

func requiredFields(data []byte, names ...string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return inputError(InputJSON, "%v", err)
	}
	for _, name := range names {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return inputError(InputMissing, "required field %q is missing or null", name)
		}
	}
	return nil
}
