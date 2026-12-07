package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestResolveSite(t *testing.T) {
	const file = `{"version":3,"programs":[{"program":"p","prog_id":7,"tag":"0123456789abcdef","hooks":[
		{"name":"ninja_entry","kind":"entry","sites":[{"kind":"entry","pc":4294967295}]},
		{"name":"ninja_sessions","kind":"typed","site_param":true,"sites":[{"kind":"lookup","pc":12,"label":"sessions@p+12"}]},
		{"name":"ninja_sessions_miss","kind":"typed","site_param":true,"sites":[{"kind":"lookup","pc":12,"label":"sessions@p+12"}]},
		{"name":"ninja_bpf_ktime_get_ns","kind":"call","site_param":true,"sites":[{"kind":"call","pc":2,"label":"bpf_ktime_get_ns@p:9#1"},
			{"kind":"call","pc":6,"label":"bpf_ktime_get_ns@p:9#2"}]},
		{"name":"ninja_any","kind":"generic","sites":[{"kind":"lookup","pc":20,"label":"inner@p+20"}]},
		{"name":"ninja","kind":"dispatch","sites":[{"kind":"lookup","pc":30,"label":"other@p+30"}]},
		{"name":"ninja_flows","kind":"typed","sites":[{"kind":"lookup","pc":40,"label":"flows@p+40"}]},
		{"name":"ninja_bpf_jiffies64","kind":"call","site_param":true,"sites":[{"kind":"call","pc":50,"label":"bpf_jiffies64@p:12#2"}]}]}]}`
	for _, c := range []struct {
		site  string
		hooks []string
		pc    uint32
	}{
		{"bpf_ktime_get_ns@p:9#2", []string{"ninja_bpf_ktime_get_ns"}, 6},
		{"2", []string{"ninja_bpf_ktime_get_ns"}, 2},
		{"sessions@p+12", []string{"ninja_sessions", "ninja_sessions_miss"}, 12},
	} {
		hooks, pc, err := resolveSite([]byte(file), "hooks.json", 7, "0123456789abcdef", c.site)
		if err != nil || pc != c.pc || !slices.Equal(hooks, c.hooks) {
			t.Errorf("%s: %v pc %d (%v), want %v pc %d", c.site, hooks, pc, err, c.hooks, c.pc)
		}
	}
	for _, c := range []struct {
		progID    uint32
		tag, site string
		want      string
	}{
		{8, "0123456789abcdef", "2", "--site: hooks.json has no program with prog_id 8"},
		{7, "fedcba9876543210", "2", "--site: hooks.json lists prog_id 7 with tag 0123456789abcdef but the loaded program has tag fedcba9876543210; the file is from another load"},
		{7, "0123456789abcdef", "bpf_ktime_get_ns@p:9", `--site: "bpf_ktime_get_ns@p:9" names 2 sites; give one of bpf_ktime_get_ns@p:9#1 bpf_ktime_get_ns@p:9#2`},
		{7, "0123456789abcdef", "bpf_ktime_get_ns@p:", `--site: no site "bpf_ktime_get_ns@p:" in program 7`},
		{7, "0123456789abcdef", "3", `--site: no site "3" in program 7`},
		{7, "0123456789abcdef", "4294967295", `--site: no site "4294967295" in program 7`},
		{7, "0123456789abcdef", "bpf_jiffies64@p:12", `--site: "bpf_jiffies64@p:12" names one site; give bpf_jiffies64@p:12#2`},
		// A hook without a site parameter cannot be narrowed to one site.
		{7, "0123456789abcdef", "inner@p+20", `--site: hook "ninja_any" is a generic hook, which has no site parameter; capture it with --func ninja_any`},
		{7, "0123456789abcdef", "30", `--site: hook "ninja" is a dispatch hook, which has no site parameter; capture it with --func ninja`},
		{7, "0123456789abcdef", "flows@p+40", `--site: hook "ninja_flows" is a typed hook, which has no site parameter; capture it with --func ninja_flows`},
	} {
		if _, _, err := resolveSite([]byte(file), "hooks.json", c.progID, c.tag, c.site); err == nil || err.Error() != c.want {
			t.Errorf("%d %s %s: %v, want %q", c.progID, c.tag, c.site, err, c.want)
		}
	}
	// An older file (version 2, 1, or none, read as 0) has no site_param:
	// --site asks for a new one.
	for version, field := range map[int]string{2: `"version":2`, 1: `"version":1`, 0: `"version":0`} {
		old := strings.Replace(file, `"version":3`, field, 1)
		if version == 0 {
			old = strings.Replace(file, `"version":3,`, "", 1)
		}
		want := fmt.Sprintf("--site: hooks.json is a version %d hooks file, written by an older build without site_param; write it again with this build's inject-run --hooks-json", version)
		if _, _, err := resolveSite([]byte(old), "hooks.json", 7, "0123456789abcdef", "2"); err == nil || err.Error() != want {
			t.Errorf("version %d: %v", version, err)
		}
	}
	newer := strings.Replace(file, `"version":3`, `"version":4`, 1)
	if _, _, err := resolveSite([]byte(newer), "hooks.json", 7, "0123456789abcdef", "2"); err == nil || err.Error() != "--site: hooks.json: unsupported version 4" {
		t.Errorf("version 4: %v", err)
	}
}

// TestResolveSiteEdges pins what TestResolveSite leaves open: an unreadable
// file, which of two refusals wins, and how a label's copies are found.
func TestResolveSiteEdges(t *testing.T) {
	// The JSON error is wrapped, and it comes before the version check.
	_, _, err := resolveSite([]byte(`{"version":2,"programs":[`), "hooks.json", 7, "aa", "2")
	var syntax *json.SyntaxError
	if err == nil || err.Error() != "--site: hooks.json: unexpected end of JSON input" || !errors.As(err, &syntax) {
		t.Errorf("truncated file: %v", err)
	}
	const file = `{"version":3,"programs":[
		{"prog_id":7,"tag":"aa","hooks":[
			{"name":"h_entry","kind":"entry","site_param":true,"sites":[{"kind":"entry","pc":4,"label":"start"},{"kind":"entry","pc":4,"label":"twice#9"}]},
			{"name":"h_generic","kind":"generic","sites":[{"kind":"lookup","pc":9,"label":"only_generic"}]},
			{"name":"h_a","kind":"typed","site_param":true,"sites":[{"kind":"lookup","pc":30,"label":"twice#2"},{"kind":"lookup","pc":10,"label":"twice#1"},{"kind":"lookup","pc":11,"label":"shared"}]},
			{"name":"h_b","kind":"call","site_param":true,"sites":[{"kind":"call","pc":12,"label":"shared"},{"kind":"call","pc":13,"label":"shared"},{"kind":"call","pc":14,"label":"twice#x"},{"kind":"call","pc":15,"label":"12"}]},
			{"name":"h_c","kind":"generic","sites":[{"kind":"lookup","pc":16,"label":"plain#1"},{"kind":"lookup","pc":30,"label":"twice#02"}]}]},
		{"prog_id":7,"tag":"bb","hooks":[{"name":"h_second","kind":"typed","site_param":true,"sites":[{"kind":"lookup","pc":4,"label":"start"}]}]},
		{"prog_id":8,"tag":"aa","hooks":[]}]}`
	for _, c := range []struct {
		site  string
		hooks []string
		pc    uint32
	}{
		// A label on several hooks: each hook's first site with it, and the
		// pc of the last hook's.
		{"shared", []string{"h_a", "h_b"}, 12},
		// A value that reads as a pc is one, even when a label spells it.
		{"12", []string{"h_b"}, 12},
		{"15", []string{"h_b"}, 15},
		{"twice#1", []string{"h_a"}, 10},
	} {
		hooks, pc, err := resolveSite([]byte(file), "hooks.json", 7, "aa", c.site)
		if err != nil || pc != c.pc || !slices.Equal(hooks, c.hooks) {
			t.Errorf("%s: %v pc %d (%v), want %v pc %d", c.site, hooks, pc, err, c.hooks, c.pc)
		}
	}
	for _, c := range []struct {
		progID    uint32
		tag, site string
		want      string
	}{
		// Only the first program with the id is read.
		{7, "bb", "start", "--site: hooks.json lists prog_id 7 with tag aa but the loaded program has tag bb; the file is from another load"},
		// The entry is not a site, by label or by pc.
		{7, "aa", "start", `--site: no site "start" in program 7`},
		{7, "aa", "4", `--site: no site "4" in program 7`},
		// The copies are listed in pc order, one per pc; a copy at the entry
		// or with a suffix that is not a number is none.
		{7, "aa", "twice", `--site: "twice" names 2 sites; give one of twice#1 twice#02`},
		// A copy is offered even on a hook without a site parameter.
		{7, "aa", "plain", `--site: "plain" names one site; give plain#1`},
		{7, "aa", "plain#1", `--site: hook "h_c" is a generic hook, which has no site parameter; capture it with --func h_c`},
		// A hook without a site parameter refuses even after another matched.
		{7, "aa", "30", `--site: hook "h_c" is a generic hook, which has no site parameter; capture it with --func h_c`},
		{7, "aa", "", `--site: no site "" in program 7`},
		{8, "aa", "start", `--site: no site "start" in program 8`},
		// Out of the u32 range, so a label.
		{7, "aa", "4294967296", `--site: no site "4294967296" in program 7`},
	} {
		if _, _, err := resolveSite([]byte(file), "hooks.json", c.progID, c.tag, c.site); err == nil || err.Error() != c.want {
			t.Errorf("%d %s %s: %v, want %q", c.progID, c.tag, c.site, err, c.want)
		}
	}
}
