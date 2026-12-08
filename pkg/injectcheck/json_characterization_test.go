package injectcheck

// Characterization of the pair decoder, Pair.UnmarshalJSON, called directly:
// which documents it accepts, and the exact kind and reason of each it
// refuses, so the table also pins the order of its checks. A reason that
// ends in "…" is one encoding/json words: only its start is compared.

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// libraryWorded reports whether want ends in "…" and got starts with the
// rest of it.
func libraryWorded(got, want string) bool {
	prefix, ok := strings.CutSuffix(want, "…")
	return ok && strings.HasPrefix(got, prefix)
}

func TestCharacterizationPairJSON(t *testing.T) {
	const certificate, premises = `{"original":[]}`, `{"lowest_offset":-8,"targets":[]}`
	// pair is a document of the given format with the given certificate and
	// premises objects, and extra top-level fields after them.
	pair := func(format int, certificate, premises string, extra ...string) string {
		fields := append([]string{fmt.Sprintf(`"format":%d,"original":[],"transformed":[],"certificate":%s,"premises":%s`, format, certificate, premises)}, extra...)
		return "{" + strings.Join(fields, ",") + "}"
	}
	targets := func(targets string) string { return `{"lowest_offset":-8,"targets":[` + targets + `]}` }
	const (
		plain    = `{"site":0,"when":"any","hook":1}`
		slotCtx  = `{"site":0,"when":"any","hook":1,"ctx":{"slot":-8}}`
		callback = `{"site":0,"when":"any","hook":1,"ctx":{"param":2,"arg":-8}}`
		passed   = `{"site":0,"when":"any","hook":1,"ctx":{"pass":[{"start":1,"reg":5}]}}`
		planned  = `{"site":0,"when":"hit","hook":1,"args":["ctx","key"]}`
		frames   = `{"lowest_offset":-8,"frames":[{"start":0,"lowest_offset":-8}],"targets":[]}`
		wrappers = `{"original":[],"wrappers":[{"start":1,"end":2}]}`
	)
	framed := func(frames string) string { return `{"lowest_offset":-8,"frames":` + frames + `,"targets":[]}` }
	for _, tc := range []struct{ name, data, want string }{
		{"minimal", pair(7, certificate, premises), "accepted"},
		{"format-2", pair(2, certificate, targets(plain)), "accepted"},
		{"every-field", pair(7, `{"original":[],"hooks":[{"start":1,"end":2}],"wrappers":[]}`,
			`{"lowest_offset":-8,"frames":[{"start":0,"lowest_offset":-8}],"targets":[`+slotCtx+`,`+callback+`,`+passed+`,`+planned+`]}`,
			`"request":{"a":[1,{"b":null}]}`, `"result":7`, `"reason":"ok"`), "accepted"},
		{"null-optional-fields", pair(7, `{"original":[],"hooks":null}`, framed(`null`), `"request":null`, `"reason":null`), "accepted"},

		// One value, with no key twice in any object, whatever its case.
		{"not-json", `{`, "input.json: …"},
		{"not-an-object", `[]`, "input.json: json: …"},
		{"two-values", pair(7, certificate, premises) + `{}`, "input.json: expected one JSON value"},
		{"duplicate-key", pair(7, certificate, premises, `"format":7`), `input.json: duplicate key "format"`},
		{"duplicate-key-other-case", pair(7, certificate, premises, `"Format":7`), `input.json: duplicate key "Format"`},
		{"duplicate-key-nested", pair(7, certificate, `{"lowest_offset":-8,"targets":[],"targets":[]}`), `input.json: premises: duplicate key "targets"`},
		{"duplicate-key-in-request", pair(7, certificate, premises, `"request":{"a":[{"b":1,"B":2}]}`), `input.json: request: a: [0]: duplicate key "B"`},
		// Only the format's fields, under their own names.
		{"unknown-field", pair(7, certificate, premises, `"extra":1`), `input.json: unknown field "extra"`},
		{"field-in-other-case", strings.Replace(pair(7, certificate, premises), `"format"`, `"Format"`, 1), `input.json: unknown field "Format"`},
		{"unknown-field-in-certificate", pair(7, `{"original":[],"extra":1}`, premises), `input.json: certificate: unknown field "extra"`},
		{"unknown-field-in-target", pair(7, certificate, targets(plain+`,{"site":0,"when":"any","hook":1,"extra":1}`)), `input.json: premises: targets: [1]: unknown field "extra"`},
		{"null-ctx-in-target", pair(7, certificate, targets(`{"site":0,"when":"any","hook":1,"ctx":null}`)), "accepted"},
		{"ctx-field-in-other-case", pair(7, certificate, targets(`{"site":0,"when":"any","hook":1,"ctx":{"Slot":-8}}`)), `input.json: premises: targets: [0]: ctx: unknown field "Slot"`},
		{"ctx-pass-field-in-other-case", pair(7, certificate, targets(`{"site":0,"when":"any","hook":1,"ctx":{"pass":[{"Start":0,"reg":1}]}}`)), `input.json: premises: targets: [0]: ctx: pass: [0]: unknown field "Start"`},
		{"unknown-field-in-frame", pair(7, certificate, framed(`[{"Start":0,"lowest_offset":-8}]`)), `input.json: premises: frames: [0]: unknown field "Start"`},
		{"unknown-fields-by-name", pair(7, `{"original":[],"zeta":1}`, `{"lowest_offset":-8,"targets":[],"alpha":1}`), `input.json: certificate: unknown field "zeta"`},
		{"certificate-not-an-object", pair(7, `5`, premises), "input.json: certificate: json: …"},
		{"targets-not-an-array", pair(7, certificate, `{"lowest_offset":-8,"targets":5}`), "input.json: premises: targets: json: …"},
		{"frames-not-an-array", pair(7, certificate, framed(`{}`)), "input.json: premises: frames: json: …"},
		{"unknown-field-before-missing-field", `{"extra":1}`, `input.json: unknown field "extra"`},

		// The five top-level fields, in this order.
		{"empty-object", `{}`, `input.missing: required field "original" is missing or null`},
		{"null", `null`, `input.missing: required field "original" is missing or null`},
		{"without-transformed", `{"format":7,"original":[],"certificate":` + certificate + `,"premises":` + premises + `}`, `input.missing: required field "transformed" is missing or null`},
		{"transformed-null", `{"format":7,"original":[],"transformed":null,"certificate":` + certificate + `,"premises":` + premises + `}`, `input.missing: required field "transformed" is missing or null`},
		{"without-certificate-and-format", `{"original":[],"transformed":[],"premises":` + premises + `}`, `input.missing: required field "certificate" is missing or null`},
		{"certificate-null", pair(7, `null`, premises), `input.missing: required field "certificate" is missing or null`},
		{"without-premises-and-format", `{"original":[],"transformed":[],"certificate":` + certificate + `}`, `input.missing: required field "premises" is missing or null`},
		{"without-format", `{"original":[],"transformed":[],"certificate":` + certificate + `,"premises":` + premises + `}`, `input.missing: required field "format" is missing or null`},
		{"format-null", strings.Replace(pair(7, certificate, premises), `"format":7`, `"format":null`, 1), `input.missing: required field "format" is missing or null`},
		{"missing-field-before-format", `{"format":1}`, `input.missing: required field "original" is missing or null`},

		// The format, and what each format added, in this order.
		{"format-1", pair(1, certificate, premises), "input.version: format must be 2 through 7, got 1"},
		{"format-8", pair(8, certificate, premises), "input.version: format must be 2 through 7, got 8"},
		{"format-2-context", pair(2, certificate, targets(slotCtx)), "input.version: format 2 does not support target context provenance"},
		{"format-3-context", pair(3, certificate, targets(slotCtx)), "accepted"},
		{"format-4-callback", pair(4, certificate, targets(callback)), "input.version: format 4 does not support callback context sources"},
		{"format-5-callback", pair(5, certificate, targets(callback)), "accepted"},
		{"format-6-passed", pair(6, certificate, targets(passed)), "input.version: format 6 does not support passed context sources"},
		{"format-3-frames", pair(3, certificate, frames), "input.version: format 3 does not support per-frame stack floors"},
		{"format-4-frames", pair(4, certificate, frames), "accepted"},
		{"format-5-wrappers", pair(5, wrappers, premises), "input.version: format 5 does not support wrappers or planned lookup arguments"},
		{"format-5-arguments", pair(5, certificate, targets(planned)), "input.version: format 5 does not support wrappers or planned lookup arguments"},
		{"format-6-arguments", pair(6, certificate, targets(planned)), "accepted"},
		{"format-2-everything", pair(2, wrappers, `{"lowest_offset":-8,"frames":[{"start":0,"lowest_offset":-8}],"targets":[`+passed+`,`+callback+`,`+planned+`]}`), "input.version: format 2 does not support target context provenance"},
		{"format-3-callback-first", pair(3, wrappers, `{"lowest_offset":-8,"frames":[{"start":0,"lowest_offset":-8}],"targets":[`+passed+`,`+callback+`,`+planned+`]}`), "input.version: format 3 does not support callback context sources"},
		{"format-3-passed-before-frames", pair(3, wrappers, `{"lowest_offset":-8,"frames":[{"start":0,"lowest_offset":-8}],"targets":[`+passed+`,`+planned+`]}`), "input.version: format 3 does not support passed context sources"},
		{"format-3-frames-before-wrappers", pair(3, wrappers, frames), "input.version: format 3 does not support per-frame stack floors"},
		{"format-before-nested-fields", pair(3, `{}`, framed(`[{}]`)), "input.version: format 3 does not support per-frame stack floors"},

		// The fields of the certificate, the premises and each frame floor.
		{"certificate-empty", pair(7, `{}`, `{}`), `input.missing: certificate: required field "original" is missing or null`},
		{"certificate-original-null", pair(7, `{"original":null}`, premises), `input.missing: certificate: required field "original" is missing or null`},
		{"premises-empty", pair(7, certificate, `{}`), `input.missing: premises: required field "lowest_offset" is missing or null`},
		{"premises-without-targets", pair(7, certificate, `{"lowest_offset":-8}`), `input.missing: premises: required field "targets" is missing or null`},
		{"premises-targets-null", pair(7, certificate, `{"lowest_offset":-8,"targets":null}`), `input.missing: premises: required field "targets" is missing or null`},
		{"premises-before-frames", pair(7, certificate, `{"lowest_offset":-8,"frames":[{}]}`), `input.missing: premises: required field "targets" is missing or null`},
		{"frames-empty", pair(7, certificate, framed(`[]`)), "accepted"},
		{"frame-empty", pair(7, certificate, framed(`[{}]`)), `input.missing: premises.frames[0]: required field "start" is missing or null`},
		{"frame-null", pair(7, certificate, framed(`[null]`)), `input.missing: premises.frames[0]: required field "start" is missing or null`},
		{"second-frame-without-floor", pair(7, certificate, framed(`[{"start":0,"lowest_offset":-8},{"start":1}]`)), `input.missing: premises.frames[1]: required field "lowest_offset" is missing or null`},
		{"frame-start-null", pair(7, certificate, framed(`[{"start":null,"lowest_offset":-8}]`)), `input.missing: premises.frames[0]: required field "start" is missing or null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := Pair{Format: 99, Reason: "kept"}
			p := before
			err := p.UnmarshalJSON([]byte(tc.data))
			var input *InputError
			got := "accepted"
			switch {
			case errors.As(err, &input):
				got = fmt.Sprintf("%s: %v", input.Kind, err)
			case err != nil:
				got = fmt.Sprintf("error: %v", err)
			}
			if got != tc.want && !libraryWorded(got, tc.want) {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
			// A refused document leaves the pair as it was.
			if changed := !reflect.DeepEqual(p, before); changed != (err == nil) {
				t.Errorf("pair changed: %v, with error %v", changed, err)
			}
		})
	}
}

// canonicalFields takes a field without a json tag by its Go name, and
// checks the elements of slices and the fields of structs under it.
func TestCharacterizationCanonicalFields(t *testing.T) {
	type inner struct {
		Named int `json:"named,omitempty"`
		Plain int
	}
	type outer struct {
		Plain  inner
		Ptr    *inner
		List   []inner `json:"list"`
		Nested [][]inner
	}
	for _, tc := range []struct{ name, data, want string }{
		{"go-name", `{"Plain":{"Plain":1,"named":2},"list":[{"Plain":1}],"Nested":[[{"named":1}]]}`, "accepted"},
		{"null", `null`, "accepted"},
		{"null-pointer", `{"Ptr":null}`, "accepted"},
		{"lower-case-go-name", `{"plain":{}}`, `unknown field "plain"`},
		{"go-name-of-tagged-field", `{"List":[]}`, `unknown field "List"`},
		{"in-struct", `{"Plain":{"Named":1}}`, `Plain: unknown field "Named"`},
		{"in-pointer", `{"Ptr":{"Named":1}}`, `Ptr: unknown field "Named"`},
		{"in-slice", `{"list":[{},{"plain":1}]}`, `list: [1]: unknown field "plain"`},
		{"in-nested-slice", `{"Nested":[[],[{},{"x":1}]]}`, `Nested: [1]: [1]: unknown field "x"`},
		{"first-by-name", `{"list":[{"x":1}],"Plain":{"y":1}}`, `Plain: unknown field "y"`},
		{"struct-not-an-object", `{"Plain":[]}`, "Plain: json: …"},
		{"slice-not-an-array", `{"Nested":[{}]}`, "Nested: [0]: json: …"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := "accepted"
			if err := canonicalFields([]byte(tc.data), reflect.TypeFor[outer]()); err != nil {
				got = err.Error()
			}
			if got != tc.want && !libraryWorded(got, tc.want) {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}
