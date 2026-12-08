package injectcheck

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/cilium/ebpf/asm"
)

// FormatVersion adds passed context sources. Readers continue to accept v2
// through v6 pairs.
const FormatVersion = 7

func supportedFormat(format int) bool { return format >= 2 && format <= FormatVersion }

func wrapperPremise(c Certificate, targets []SiteTarget) bool {
	return len(c.Wrappers) != 0 || slices.ContainsFunc(targets, func(t SiteTarget) bool { return len(t.Args) != 0 || t.SitePC != 0 })
}

func callbackPremise(targets []SiteTarget) bool {
	return slices.ContainsFunc(targets, func(t SiteTarget) bool { return t.Ctx != nil && t.Ctx.Param != 0 })
}

func hasPassPremise(targets []SiteTarget) bool {
	return slices.ContainsFunc(targets, func(t SiteTarget) bool { return t.Ctx != nil && len(t.Ctx.Pass) != 0 })
}

// Pair is the shared, versioned input for the offline checker and its CLI.
// Request, Result and Reason carry optional census evidence and are not premises.
type Pair struct {
	Format      int             `json:"format"`
	Original    Instructions    `json:"original"`
	Transformed Instructions    `json:"transformed"`
	Certificate Certificate     `json:"certificate"`
	Premises    Premises        `json:"premises"`
	Request     json.RawMessage `json:"request,omitempty"`
	Result      json.RawMessage `json:"result,omitempty"`
	Reason      string          `json:"reason,omitempty"`
}

func (p *Pair) UnmarshalJSON(data []byte) error {
	type wire Pair
	var next wire
	if err := strictJSON(data, &next); err != nil {
		return err
	}
	if err := requiredFields(data, "original", "transformed", "certificate", "premises", "format"); err != nil {
		return err
	}
	if err := formatAllows(next.Format, next.Certificate, next.Premises); err != nil {
		return err
	}
	if err := requiredNestedFields(data); err != nil {
		return err
	}
	*p = Pair(next)
	return nil
}

// formatAllows refuses a decoded pair whose format is unsupported, or older
// than something its certificate or premises use.
func formatAllows(format int, c Certificate, premises Premises) error {
	if !supportedFormat(format) {
		return inputError(InputVersion, "format must be 2 through %d, got %d", FormatVersion, format)
	}
	if format < 3 {
		for _, target := range premises.Targets {
			if target.Ctx != nil {
				return inputError(InputVersion, "format 2 does not support target context provenance")
			}
		}
	}
	if format < 5 && callbackPremise(premises.Targets) {
		return inputError(InputVersion, "format %d does not support callback context sources", format)
	}
	if format < 7 && hasPassPremise(premises.Targets) {
		return inputError(InputVersion, "format %d does not support passed context sources", format)
	}
	if format < 4 && len(premises.Frames) != 0 {
		return inputError(InputVersion, "format %d does not support per-frame stack floors", format)
	}
	if format < 6 && wrapperPremise(c, premises.Targets) {
		return inputError(InputVersion, "format %d does not support wrappers or planned lookup arguments", format)
	}
	return nil
}

// requiredNestedFields checks that data, a pair with its top-level fields,
// has the required fields of its certificate, of its premises and of each
// frame floor.
func requiredNestedFields(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return inputError(InputJSON, "%v", err)
	}
	if err := requiredFields(fields["certificate"], "original"); err != nil {
		return inputError(InputMissing, "certificate: %v", err)
	}
	if err := requiredFields(fields["premises"], "lowest_offset", "targets"); err != nil {
		return inputError(InputMissing, "premises: %v", err)
	}
	return requiredFrameFields(fields["premises"])
}

// requiredFrameFields checks that each frame floor of the premises object
// has both of its fields; the list itself may be absent or null.
func requiredFrameFields(premises json.RawMessage) error {
	var premiseFields map[string]json.RawMessage
	if err := json.Unmarshal(premises, &premiseFields); err != nil {
		return inputError(InputJSON, "premises: %v", err)
	}
	rawFrames, ok := premiseFields["frames"]
	if !ok || string(rawFrames) == "null" {
		return nil
	}
	var frames []json.RawMessage
	if err := json.Unmarshal(rawFrames, &frames); err != nil {
		return inputError(InputJSON, "premises.frames: %v", err)
	}
	for i, frame := range frames {
		if err := requiredFields(frame, "start", "lowest_offset"); err != nil {
			return inputError(InputMissing, "premises.frames[%d]: %v", i, err)
		}
	}
	return nil
}

// MarshalJSON keeps an empty trusted target plan representable as an array.
func (p Premises) MarshalJSON() ([]byte, error) {
	type wire Premises
	if p.Targets == nil {
		p.Targets = []SiteTarget{}
	}
	return json.Marshal(wire(p))
}

// Verdict binds a decision to its trusted stack audit and plan-derived targets.
type Verdict struct {
	Accepted bool     `json:"accepted"`
	Kind     Kind     `json:"kind"`
	Counts   Counts   `json:"counts"`
	Premises Premises `json:"premises"`
	Reason   string   `json:"reason"`
}

// Validate runs the API check on the same projection decoded by the CLI.
func (p Pair) Validate() (Verdict, error) {
	v := Verdict{Premises: p.Premises}
	if !supportedFormat(p.Format) {
		err := inputError(InputVersion, "format must be 2 through %d, got %d", FormatVersion, p.Format)
		v.Kind = InputVersion
		v.Reason = err.Error()
		return v, err
	}
	if p.Format < 3 {
		for _, target := range p.Premises.Targets {
			if target.Ctx != nil {
				err := inputError(InputVersion, "format 2 does not support target context provenance")
				v.Kind, v.Reason = InputVersion, err.Error()
				return v, err
			}
		}
	}
	if p.Format < 5 && callbackPremise(p.Premises.Targets) {
		err := inputError(InputVersion, "format %d does not support callback context sources", p.Format)
		v.Kind, v.Reason = InputVersion, err.Error()
		return v, err
	}
	if p.Format < 4 && len(p.Premises.Frames) != 0 {
		err := inputError(InputVersion, "format %d does not support per-frame stack floors", p.Format)
		v.Kind, v.Reason = InputVersion, err.Error()
		return v, err
	}
	if p.Format < 6 && wrapperPremise(p.Certificate, p.Premises.Targets) {
		err := inputError(InputVersion, "format %d does not support wrappers or planned lookup arguments", p.Format)
		v.Kind, v.Reason = InputVersion, err.Error()
		return v, err
	}
	if p.Format < 7 && hasPassPremise(p.Premises.Targets) {
		err := inputError(InputVersion, "format %d does not support passed context sources", p.Format)
		v.Kind, v.Reason = InputVersion, err.Error()
		return v, err
	}
	counts, err := Check(asm.Instructions(p.Original), asm.Instructions(p.Transformed), p.Certificate, p.Premises)
	v.Counts = counts
	v.Accepted = err == nil
	if err != nil {
		v.Reason = err.Error()
		var rejection *Rejection
		var input *InputError
		if errors.As(err, &rejection) {
			v.Kind = rejection.Kind
		}
		if errors.As(err, &input) {
			v.Kind = input.Kind
		}
	}
	return v, err
}
