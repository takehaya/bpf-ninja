package injectcheck

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestPairFormatGatesMatchBetweenUnmarshalAndValidate(t *testing.T) {
	base := func(format int, wrappers []Span, frames []FrameFloor, targets ...SiteTarget) Pair {
		if targets == nil {
			targets = []SiteTarget{}
		}
		return Pair{
			Format:      format,
			Original:    Instructions{},
			Transformed: Instructions{},
			Certificate: Certificate{
				Original: []int{},
				Wrappers: wrappers,
			},
			Premises: Premises{
				LowestOffset: -8,
				Frames:       frames,
				Targets:      targets,
			},
		}
	}

	callback := SiteTarget{Site: 0, When: TargetAny, Hook: 1, Ctx: &CtxSource{Param: 2, Arg: -8}}
	passed := SiteTarget{Site: 0, When: TargetAny, Hook: 1, Ctx: &CtxSource{Pass: []PassFrame{{Start: 1, Reg: 5}}}}
	planned := SiteTarget{Site: 0, When: TargetHit, Hook: 1, Args: []ArgRole{ArgCtx, ArgKey}}
	frames := []FrameFloor{{Start: 0, LowestOffset: -8}}
	wrappers := []Span{{Start: 1, End: 2}}

	for _, tc := range []struct {
		name string
		pair Pair
		want string
	}{
		{
			name: "format-1",
			pair: base(1, nil, nil),
			want: "format must be 2 through 7, got 1",
		},
		{
			name: "format-8",
			pair: base(8, nil, nil),
			want: "format must be 2 through 7, got 8",
		},
		{
			name: "format-2-all-violations",
			pair: base(2, wrappers, frames, passed, callback, planned),
			want: "format 2 does not support target context provenance",
		},
		{
			name: "format-3-callback-before-passed-frames-wrappers",
			pair: base(3, wrappers, frames, passed, callback, planned),
			want: "format 3 does not support callback context sources",
		},
		{
			name: "format-3-passed-before-frames-and-wrappers",
			pair: base(3, wrappers, frames, passed, planned),
			want: "format 3 does not support passed context sources",
		},
		{
			name: "format-3-frames-before-wrappers",
			pair: base(3, wrappers, frames, planned),
			want: "format 3 does not support per-frame stack floors",
		},
		{
			name: "format-4-callback-before-passed-and-wrappers",
			pair: base(4, wrappers, frames, passed, callback, planned),
			want: "format 4 does not support callback context sources",
		},
		{
			name: "format-4-passed-before-wrappers",
			pair: base(4, wrappers, frames, passed, planned),
			want: "format 4 does not support passed context sources",
		},
		{
			name: "format-5-passed-before-wrappers",
			pair: base(5, wrappers, frames, passed, planned),
			want: "format 5 does not support passed context sources",
		},
		{
			name: "format-5-wrappers",
			pair: base(5, wrappers, frames, planned),
			want: "format 5 does not support wrappers or planned lookup arguments",
		},
		{
			name: "format-6-passed",
			pair: base(6, wrappers, frames, passed),
			want: "format 6 does not support passed context sources",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, valErr := tc.pair.Validate()
			if valErr == nil {
				t.Fatalf("Validate() unexpectedly succeeded; want %q", tc.want)
			}
			var valInput *InputError
			if !errors.As(valErr, &valInput) || valInput.Kind != InputVersion {
				t.Fatalf("Validate() error = %T (%v), want *InputError with Kind=%s", valErr, valErr, InputVersion)
			}
			if v.Accepted || v.Kind != InputVersion || v.Reason != valErr.Error() {
				t.Fatalf("Validate() verdict = {Accepted:%v Kind:%s Reason:%q}, want {false %s %q}", v.Accepted, v.Kind, v.Reason, InputVersion, valErr.Error())
			}
			if valErr.Error() != tc.want {
				t.Fatalf("Validate() error = %q, want %q", valErr.Error(), tc.want)
			}

			raw, err := json.Marshal(tc.pair)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			var decoded Pair
			unmarshalErr := decoded.UnmarshalJSON(raw)
			if unmarshalErr == nil {
				t.Fatalf("UnmarshalJSON() unexpectedly succeeded; want %q", tc.want)
			}
			var unmarshalInput *InputError
			if !errors.As(unmarshalErr, &unmarshalInput) || unmarshalInput.Kind != InputVersion {
				t.Fatalf("UnmarshalJSON() error = %T (%v), want *InputError with Kind=%s", unmarshalErr, unmarshalErr, InputVersion)
			}
			if unmarshalErr.Error() != valErr.Error() {
				t.Fatalf("UnmarshalJSON() error = %q, Validate() error = %q; want identical messages", unmarshalErr.Error(), valErr.Error())
			}
		})
	}
}
