//go:build linux && amd64

// JSON shape of inject-run --hooks-json: the hooks each injected program
// calls, so a tracer can find what to attach to without scraping the log.
package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
)

// hooksJSONVersion changes only when a field changes meaning or goes away.
const hooksJSONVersion = 3

type hooksFileJSON struct {
	Version  int                `json:"version"`
	Programs []injectedProgJSON `json:"programs"`
	// Refused lists the matched loads that ended without hooks: the original
	// program loaded in their place or, with --fail-closed, they were refused.
	Refused []refusedJSON `json:"refused,omitempty"`
}

// refusedJSON is one matched load that ended without hooks, why, what ended
// it and how it ended (syscallhook.Refusal).
type refusedJSON struct {
	Program string `json:"program"`
	Func    string `json:"func"`
	Reason  string `json:"reason"`
	Cause   string `json:"cause"`
	Outcome string `json:"outcome"`
}

// injectedProgJSON is one successful injected load. ProgID is zero when the
// tracee could not query it. OutsidePremise, "calls NAME, ...", marks a load
// whose original program calls a denied callee: the theorem is not claimed
// for it. Build is the listing fingerprint of the original program, as the
// lookups file gives it; every site then carries its label. Tag is the
// loaded program's kernel tag, which capture --site compares.
type injectedProgJSON struct {
	Program  string               `json:"program"`
	Func     string               `json:"func"`
	Type     string               `json:"type"`
	ProgID   uint32               `json:"prog_id"`
	Build    string               `json:"build,omitempty"`
	Tag      string               `json:"tag,omitempty"`
	CtxType  string               `json:"ctx_type"`
	HookForm syscallhook.HookForm `json:"hook_form"`
	Hooks    []hookJSON           `json:"hooks"`
	Skipped  []hookSiteJSON       `json:"skipped"`
	// SkippedMaps lists the maps names of a hook_prefix rule that match no
	// site: they have no pc, so they are not in Skipped.
	SkippedMaps []skippedMapJSON `json:"skipped_maps,omitempty"`
	// SkippedCalls lists the calls names of a rule that are neither a helper
	// nor a kernel function of the load: they have no pc either.
	SkippedCalls []skippedCallJSON `json:"skipped_calls,omitempty"`
	// KernelAddedCalls lists the calls names of a rule that the kernel may
	// also call from instructions it adds at load, where no hook can follow.
	KernelAddedCalls []skippedCallJSON `json:"kernel_added_calls,omitempty"`
	OutsidePremise   string            `json:"outside_premise,omitempty"`
	// NotReviewed, "calls NAME, ...", names the kernel functions the
	// original program calls that have no review record.
	NotReviewed string              `json:"not_reviewed,omitempty"`
	Stack       *inject.StackReport `json:"stack,omitempty"`
	// DeadCheckError names hook comparisons that failed. Those hooks and any
	// site they may report stay unmarked; independent known results remain.
	DeadCheckError string `json:"dead_check_error,omitempty"`
}

// hookJSON is one hook function. A dispatch hook is one entry carrying every
// site it reports; the entry call is the site inject.DispatchEntrySite. When
// is the results that call the hook: hit, miss or any for lookups, error or
// any for updates, deletes, pushes, pops and peeks. A dispatch hook's When is
// its lookups'; its other map call sites carry their own. A call hook runs
// after every call of Call: ArgReg, ArgType and ArgSize describe its arg
// parameter (absent without one; ArgType absent for plain bytes), Ret is
// "scalar" or "pointer", and RetSize is the byte width of a kernel function's
// integer result narrower than 8 bytes, whose upper bytes in ret are not part
// of the result. RetSigned also applies to full-width helper results.
// RetType names the kernel struct or union a pointer ret
// points to, absent when it is untyped. ArgReason says why the hook of a callee that has an arg
// parameter elsewhere (a call-table row) takes none in this program.
type hookJSON struct {
	Name           string         `json:"name"`
	Kind           string         `json:"kind"`
	When           string         `json:"when,omitempty"`
	Map            string         `json:"map,omitempty"`
	Call           string         `json:"call,omitempty"`
	ArgReg         int            `json:"arg_reg,omitempty"`
	ArgType        string         `json:"arg_type,omitempty"`
	ArgSize        uint32         `json:"arg_size,omitempty"`
	Ret            string         `json:"ret,omitempty"`
	RetSize        uint32         `json:"ret_size,omitempty"`
	RetSigned      bool           `json:"ret_signed,omitempty"`
	RetType        string         `json:"ret_type,omitempty"`
	ArgReason      string         `json:"arg_reason,omitempty"`
	Sites          []hookSiteJSON `json:"sites"`
	Untrusted      bool           `json:"untrusted"`
	Copied         bool           `json:"copied"`
	Static         bool           `json:"static"`
	ReadOnly       bool           `json:"read_only"`
	SiteParam      bool           `json:"site_param,omitempty"`
	DeadInThisLoad bool           `json:"dead_in_this_load,omitempty"`
	DeadCause      string         `json:"dead_cause,omitempty"`
}

// skippedMapJSON is a maps name that matches no site, and why.
type skippedMapJSON struct {
	Map    string `json:"map"`
	Reason string `json:"reason"`
}

type skippedCallJSON struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// hookSiteJSON is one instrumented (or, with Reason, skipped) helper call.
type hookSiteJSON struct {
	Kind      string `json:"kind"`
	PC        uint32 `json:"pc"`
	Map       string `json:"map,omitempty"`
	Call      string `json:"call,omitempty"`
	Func      string `json:"func,omitempty"`
	File      string `json:"file,omitempty"`
	Line      uint32 `json:"line,omitempty"`
	Label     string `json:"label,omitempty"` // the site's label (inject.SiteLabels)
	CtxSource string `json:"ctx_source,omitempty"`
	Frame     string `json:"frame,omitempty"`
	Floor     *int16 `json:"floor,omitempty"`
	Wrapper   string `json:"wrapper,omitempty"`
	Reason    string `json:"reason,omitempty"`
	When      string `json:"when,omitempty"`
	// Generic is set only in the lookups file: auto instruments the lookup
	// through the generic hook despite Reason.
	Generic        bool   `json:"generic,omitempty"`
	DeadInThisLoad bool   `json:"dead_in_this_load,omitempty"`
	DeadCause      string `json:"dead_cause,omitempty"`
}

const deadHookCause = "the verifier removed this generated hook as unreachable in this load"

func markDeadHooks(out *injectedProgJSON, availability map[string]attach.FuncAvailability) []hookSiteJSON {
	type siteKey struct {
		kind, mapName, funcName string
		pc                      uint32
	}
	type siteState struct {
		refs        []*hookSiteJSON
		hooks, dead int
	}
	sites := map[siteKey]*siteState{}
	for i := range out.Hooks {
		hook := &out.Hooks[i]
		dead := availability[hook.Name].Reason == attach.FuncAbsent
		if dead {
			hook.DeadInThisLoad = true
			hook.DeadCause = deadHookCause
		}
		for j := range hook.Sites {
			site := &hook.Sites[j]
			key := siteKey{kind: site.Kind, pc: site.PC, mapName: site.Map, funcName: site.Func}
			state := sites[key]
			if state == nil {
				state = &siteState{}
				sites[key] = state
			}
			state.refs = append(state.refs, site)
			state.hooks++
			if dead {
				state.dead++
			}
		}
	}
	var notices []hookSiteJSON
	for _, state := range sites {
		if state.hooks == 0 || state.dead != state.hooks {
			continue
		}
		for _, site := range state.refs {
			site.DeadInThisLoad = true
			site.DeadCause = deadHookCause
		}
		notices = append(notices, *state.refs[0])
	}
	slices.SortFunc(notices, func(a, b hookSiteJSON) int {
		return cmp.Or(cmp.Compare(a.PC, b.PC), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Map, b.Map), cmp.Compare(a.Func, b.Func))
	})
	return notices
}

func applyDeadHookAvailability(out *injectedProgJSON, availability map[string]attach.FuncAvailability, err error) []hookSiteJSON {
	if err != nil {
		out.DeadCheckError = err.Error()
	}
	return markDeadHooks(out, availability)
}

func loadedHookAvailabilities(progID uint32, names []string) (map[string]attach.FuncAvailability, error) {
	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(progID))
	if err != nil {
		return nil, err
	}
	defer func() { _ = prog.Close() }()
	info := attach.ProgInfo{ProgID: progID, Program: prog}
	out := make(map[string]attach.FuncAvailability, len(names))
	var errs []error
	for _, name := range names {
		if _, ok := out[name]; ok {
			continue
		}
		a := info.FuncAvailability(name)
		out[name] = a
		if a.Reason == attach.FuncUnknown || a.Reason == attach.FuncMissing || a.Reason == attach.FuncNotInTarget {
			errs = append(errs, fmt.Errorf("hook %s: %s", name, a.Explain()))
		}
	}
	return out, errors.Join(errs...)
}

func siteJSON(kind inject.HookKind, site inject.LookupSite) hookSiteJSON {
	return hookSiteJSON{Kind: string(kind), PC: site.SitePC, Map: site.MapName, Call: site.Call, Func: site.FuncName, File: site.File, Line: site.Line, CtxSource: site.CtxSource, Reason: site.Reason, Wrapper: site.Wrapper}
}

// hookKind is typed, generic, entry, tail_call, call or dispatch. The sites
// of a typed or generic hook say which map helper it observes.
func hookKind(hook inject.LookupHook) string {
	switch {
	case hook.Dispatch:
		return "dispatch"
	case hook.Generic:
		return "generic"
	case hook.Kind != inject.HookEntry && hook.Kind != inject.HookTailCall && hook.Kind != inject.HookCall:
		return "typed"
	}
	return string(hook.Kind)
}

// siteParam says whether hook takes a u32 site parameter, which capture
// --site filters on: a call or tail-call hook, and a typed hook of auto. A
// generic or dispatch hook passes the site in info instead. A typed update,
// delete, push, pop or peek hook exists only under auto and always takes the
// site, though the plan does not set its SiteArg; for a typed lookup hook
// SiteArg decides.
func siteParam(hook inject.LookupHook) bool {
	switch {
	case hook.Dispatch, hook.Generic, hook.Kind == inject.HookEntry:
		return false
	case hook.Kind == inject.HookCall, hook.Kind == inject.HookTailCall:
		return true
	case hook.Kind != inject.HookLookup:
		return true
	}
	return hook.SiteArg
}

// siteNotes adds to a site what the load's listing and stack report say of
// it: its label and, when the report has a source and lists the site's
// function, that frame and its floor.
type siteNotes struct {
	labels map[uint32]string // by pc
	floors map[string]int16  // by function
	framed bool              // the stack report has a source
}

func newSiteNotes(labels map[uint32]string, stack inject.StackReport) siteNotes {
	floors := make(map[string]int16, len(stack.Functions))
	for _, frame := range stack.Functions {
		floors[frame.Name] = frame.Floor
	}
	return siteNotes{labels: labels, floors: floors, framed: stack.Source != ""}
}

// setFrame sets the frame and floor of site, a site of function name.
func (n siteNotes) setFrame(site *hookSiteJSON, name string) {
	if !n.framed || name == "" {
		return
	}
	floor, ok := n.floors[name]
	if !ok {
		return
	}
	site.Frame, site.Floor = name, &floor
}

// annotate sets the label of site, by its pc, and its frame and floor.
func (n siteNotes) annotate(site *hookSiteJSON, name string) {
	site.Label = n.labels[site.PC]
	n.setFrame(site, name)
}

func injectionJSON(inj syscallhook.Injection) injectedProgJSON {
	out := injectedProgJSON{HookForm: inj.HookForm, Program: inj.Program, Func: inj.Func, Type: inj.Type.String(), ProgID: inj.ProgID,
		Build: inj.Build, Tag: inj.Tag, CtxType: inject.ContextType(inj.Type), Hooks: []hookJSON{}, Skipped: []hookSiteJSON{}}
	if len(inj.OutsidePremise) != 0 {
		out.OutsidePremise = "calls " + strings.Join(inj.OutsidePremise, ", ")
	}
	if len(inj.NotReviewed) != 0 {
		out.NotReviewed = "calls " + strings.Join(inj.NotReviewed, ", ")
	}
	if inj.Stack.Source != "" {
		out.Stack = &inj.Stack
	}
	notes := newSiteNotes(inj.Labels, inj.Stack)
	dispatch := -1
	for _, hook := range inj.Hooks {
		sites := hookSitesJSON(hook, inj.Func, notes)
		when := hook.When
		if hook.Dispatch && hook.Kind != inject.HookLookup {
			when = ""
		}
		// Dispatch hooks share one name; merge them into one function.
		if hook.Dispatch && dispatch >= 0 {
			out.Hooks[dispatch].Sites = append(out.Hooks[dispatch].Sites, sites...)
			if when != "" {
				out.Hooks[dispatch].When = when
			}
			continue
		}
		if hook.Dispatch {
			dispatch = len(out.Hooks)
		}
		out.Hooks = append(out.Hooks, newHookJSON(hook, when, sites))
	}
	// The merged groups are per map and kind; order them as the program runs:
	// the entry call first, then by PC.
	if dispatch >= 0 {
		rank := func(site hookSiteJSON) int64 {
			if site.Kind == string(inject.HookEntry) {
				return -1
			}
			return int64(site.PC)
		}
		slices.SortStableFunc(out.Hooks[dispatch].Sites, func(a, b hookSiteJSON) int { return cmp.Compare(rank(a), rank(b)) })
	}
	for _, site := range inj.Skipped {
		out.addSkipped(site, notes)
	}
	return out
}

// hookSitesJSON lists the sites hook reports: for an entry hook the entry
// call, a site of entryFunc, then the hook's own. A map call site of a
// dispatch hook carries the hook's when.
func hookSitesJSON(hook inject.LookupHook, entryFunc string, notes siteNotes) []hookSiteJSON {
	var sites []hookSiteJSON
	if hook.Kind == inject.HookEntry {
		site := hookSiteJSON{Kind: string(inject.HookEntry), PC: inject.DispatchEntrySite}
		notes.setFrame(&site, entryFunc)
		sites = append(sites, site)
	}
	for _, site := range hook.Sites {
		s := siteJSON(hook.Kind, site)
		notes.annotate(&s, site.FuncName)
		if hook.Dispatch && hook.Kind.MapCall() {
			s.When = hook.When
		}
		sites = append(sites, s)
	}
	return sites
}

// newHookJSON is the entry of hook as a function of its own, with the when
// and the sites it is listed with.
func newHookJSON(hook inject.LookupHook, when string, sites []hookSiteJSON) hookJSON {
	h := hookJSON{Name: hook.Name, Kind: hookKind(hook), When: when, Sites: sites, Untrusted: hook.Untrusted, Copied: hook.Copied, Static: hook.Static, ReadOnly: hook.ReadOnly,
		SiteParam: siteParam(hook)}
	if !hook.Dispatch {
		h.Map = hook.MapName
	}
	if hook.Kind == inject.HookCall {
		h.Call, h.ArgReg, h.ArgType, h.ArgSize, h.Ret, h.RetSize, h.RetSigned = hook.Call, hook.ArgReg, hook.ArgType, hook.ArgSize, "scalar", hook.RetSize, hook.RetSigned
		h.ArgReason, h.RetType = hook.ArgReason, hook.RetType
		if hook.RetPtr {
			h.Ret = "pointer"
		}
	}
	if h.Sites == nil {
		h.Sites = []hookSiteJSON{}
	}
	return h
}

// addSkipped lists one entry of the transform's Skipped: a maps or calls
// name, which has no pc, in the list of its kind, and a site in Skipped.
func (out *injectedProgJSON) addSkipped(site inject.LookupSite, notes siteNotes) {
	if site.Op == "" && site.SitePC == 0 && site.MapName != "" { // see syscallhook's unmatchedMapsName
		out.SkippedMaps = append(out.SkippedMaps, skippedMapJSON{Map: site.MapName, Reason: site.Reason})
		return
	}
	if inject.UnknownCallsName(site) {
		out.SkippedCalls = append(out.SkippedCalls, skippedCallJSON{Name: site.Call, Reason: site.Reason})
		return
	}
	if site.KernelAdded {
		out.KernelAddedCalls = append(out.KernelAddedCalls, skippedCallJSON{Name: site.Call, Reason: site.Reason})
		return
	}
	kind := site.Op
	if kind == "" {
		kind = inject.HookLookup
	}
	s := siteJSON(kind, site)
	notes.annotate(&s, site.FuncName)
	out.Skipped = append(out.Skipped, s)
}

// hooksWriter rewrites path with every injection so far.
type hooksWriter struct {
	path     string
	file     hooksFileJSON
	lastDead []hookSiteJSON
}

func newHooksWriter(path string) (*hooksWriter, error) {
	w := &hooksWriter{path: path, file: hooksFileJSON{Version: hooksJSONVersion, Programs: []injectedProgJSON{}}}
	return w, w.write()
}

func (w *hooksWriter) add(inj syscallhook.Injection) error {
	out := injectionJSON(inj)
	w.lastDead = nil
	if inj.ProgID == 0 {
		out.DeadCheckError = "program ID unavailable; func_info was not checked"
	} else {
		names := make([]string, len(out.Hooks))
		for i := range out.Hooks {
			names[i] = out.Hooks[i].Name
		}
		availability, err := loadedHookAvailabilities(inj.ProgID, names)
		w.lastDead = applyDeadHookAvailability(&out, availability, err)
	}
	w.file.Programs = append(w.file.Programs, out)
	return w.write()
}

// refuse records a matched load that ended without hooks.
func (w *hooksWriter) refuse(r syscallhook.Refusal) error {
	w.file.Refused = append(w.file.Refused, refusedJSON{Program: r.Program, Func: r.Func, Reason: r.Reason, Cause: r.Cause, Outcome: r.Outcome})
	return w.write()
}

func (w *hooksWriter) write() error { return writeJSONFile(w.path, w.file) }

// writeJSONFile replaces path with v as indented JSON. The rename makes each
// version appear whole to a reader polling the file.
func writeJSONFile(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding JSON: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	// CreateTemp's 0600 would hide the file from an unprivileged reader.
	err = tmp.Chmod(0o644)
	if err == nil {
		_, err = tmp.Write(append(data, '\n'))
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}
