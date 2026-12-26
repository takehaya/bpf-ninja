package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/urfave/cli/v3"
)

// siteHooksFile is the part of an inject-run --hooks-json file that --site
// reads.
type siteHooksFile struct {
	Version  int             `json:"version"`
	Programs []siteHooksProg `json:"programs"`
}

type siteHooksProg struct {
	ProgID uint32 `json:"prog_id"`
	Tag    string `json:"tag"`
	Hooks  []struct {
		Name      string `json:"name"`
		Kind      string `json:"kind"`
		Map       string `json:"map"`
		When      string `json:"when"`
		SiteParam bool   `json:"site_param"`
		Sites     []struct {
			Map   string `json:"map"`
			PC    uint32 `json:"pc"`
			Label string `json:"label"`
			Kind  string `json:"kind"`
		} `json:"sites"`
	} `json:"hooks"`
}

// resolveSite finds site, a label or a pc, of program progID with kernel tag
// tag in the hooks file data read from path: the hooks that report it and
// its pc. A hook that reports it without a site parameter is refused: the
// capture filters on site.
func resolveSite(data []byte, path string, progID uint32, tag, site string) ([]string, uint32, error) {
	prog, err := siteHooksProgram(data, path, progID, tag)
	if err != nil {
		return nil, 0, fmt.Errorf("--site: %w", err)
	}
	ref := parseSiteRef(site)
	hooks, pc, err := ref.hooks(prog)
	if err != nil {
		return nil, 0, err
	}
	if len(hooks) != 0 {
		return hooks, pc, nil
	}
	if !ref.byPC {
		// A base label names every copy that carries it with a #N suffix.
		// The argument filters are ANDed and have no or, so one capture
		// cannot take several sites: name the copies to choose from.
		labels := siteCopies(prog, site)
		if len(labels) == 1 {
			return nil, 0, fmt.Errorf("--site: %q names one site; give %s", site, labels[0])
		}
		if len(labels) > 1 {
			return nil, 0, fmt.Errorf("--site: %q names %d sites; give one of %s", site, len(labels), strings.Join(labels, " "))
		}
	}
	return nil, 0, fmt.Errorf("--site: no site %q in program %d", site, progID)
}

// siteHooksProgram reads the hooks file data and returns its entry for
// program progID, which must carry the kernel tag tag.
func siteHooksProgram(data []byte, path string, progID uint32, tag string) (siteHooksProg, error) {
	var file siteHooksFile
	if err := json.Unmarshal(data, &file); err != nil {
		return siteHooksProg{}, fmt.Errorf("%s: %w", path, err)
	}
	// Version 3 records site_param; an older file has no such field, so it
	// would refuse every hook as one without a site parameter.
	if file.Version < hooksJSONVersion {
		return siteHooksProg{}, fmt.Errorf("%s is a version %d hooks file, written by an older build without site_param; write it again with this build's inject-run --hooks-json", path, file.Version)
	}
	if file.Version > hooksJSONVersion {
		return siteHooksProg{}, fmt.Errorf("%s: unsupported version %d", path, file.Version)
	}
	i := slices.IndexFunc(file.Programs, func(p siteHooksProg) bool {
		return p.ProgID == progID
	})
	if i < 0 {
		return siteHooksProg{}, fmt.Errorf("%s has no program with prog_id %d", path, progID)
	}
	prog := file.Programs[i]
	if prog.Tag != tag {
		return siteHooksProg{}, fmt.Errorf("%s lists prog_id %d with tag %s but the loaded program has tag %s; the file is from another load", path, progID, prog.Tag, tag)
	}
	return prog, nil
}

// siteRef is a --site value: a pc when it reads as one, a label otherwise.
type siteRef struct {
	label string
	pc    uint32
	byPC  bool
}

func parseSiteRef(site string) siteRef {
	ref := siteRef{label: site}
	if n, err := strconv.ParseUint(site, 10, 32); err == nil {
		ref.pc, ref.byPC = uint32(n), true
	}
	return ref
}

// names reports whether r names the site with this pc and label.
func (r siteRef) names(pc uint32, label string) bool {
	if r.byPC {
		return pc == r.pc
	}
	return label == r.label
}

// hooks returns the hooks of prog that report the site r names, and the
// site's pc. The entry is not a site. A hook that reports the site without a
// site parameter is an error.
func (r siteRef) hooks(prog siteHooksProg) ([]string, uint32, error) {
	var hooks []string
	pc := r.pc
	for _, hook := range prog.Hooks {
		for _, s := range hook.Sites {
			if s.Kind == "entry" || !r.names(s.PC, s.Label) {
				continue
			}
			if !hook.SiteParam {
				return nil, 0, fmt.Errorf("--site: hook %q is a %s hook, which has no site parameter; capture it with --func %s", hook.Name, hook.Kind, hook.Name)
			}
			hooks, pc = append(hooks, hook.Name), s.PC
			break
		}
	}
	return hooks, pc, nil
}

// siteCopies returns the labels of the copies of the base label site in
// prog, those that carry it with a #N suffix, in pc order.
func siteCopies(prog siteHooksProg, site string) []string {
	copies := map[uint32]string{}
	for _, hook := range prog.Hooks {
		for _, s := range hook.Sites {
			if n, ok := strings.CutPrefix(s.Label, site+"#"); ok && s.Kind != "entry" {
				if _, err := strconv.ParseUint(n, 10, 32); err == nil {
					copies[s.PC] = s.Label
				}
			}
		}
	}
	labels := make([]string, 0, len(copies))
	for _, pc := range slices.Sorted(maps.Keys(copies)) {
		labels = append(labels, copies[pc])
	}
	return labels
}

// expandSite turns --site and --hooks-json into --func for the hooks that
// report the site and --arg-filter site==PC, ANDed with the user's filters,
// and --no-follow.
func expandSite(cmd *cli.Command, infos []*attach.ProgInfo, stat *statRequest) error {
	site, path := cmd.String("site"), cmd.String("hooks-json")
	switch {
	case cmd.IsSet("lookup-stats"), site == "" && path == "", site == "" && stat != nil && stat.hasKey("arg:site"):
		return nil
	case site == "":
		return fmt.Errorf("--hooks-json needs --site or --lookup-stats or by arg:site")
	case path == "":
		return fmt.Errorf("--site needs --hooks-json, the file inject-run --hooks-json wrote")
	case len(cmd.IntSlice("prog-id")) != 1 || len(infos) != 1:
		return fmt.Errorf("--site needs exactly one -p")
	case len(cmd.StringSlice("func")) != 0:
		return fmt.Errorf("--site selects the hook itself; do not combine it with --func")
	}
	info, err := infos[0].Program.Info()
	if err != nil {
		return fmt.Errorf("--site: program %d: %w", infos[0].ProgID, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("--site: %w", err)
	}
	hooks, pc, err := resolveSite(data, path, infos[0].ProgID, info.Tag, site)
	if err != nil {
		return err
	}
	for _, hook := range hooks {
		if err := cmd.Set("func", hook); err != nil {
			return err
		}
	}
	// The pc names the site in this load only; a reload may put another
	// call there, so the capture does not follow the hook.
	if err := cmd.Set("no-follow", "true"); err != nil {
		return err
	}
	return cmd.Set("arg-filter", fmt.Sprintf("site==%d", pc))
}

// statSites binds the PCs to each selected hook, including when several
// programs have a hook with the same name.
func statSites(path string, targets []attach.Target) ([][]uint32, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sites := make([][]uint32, len(targets))
	programs := map[uint32]siteHooksProg{}
	for i, t := range targets {
		prog, ok := programs[t.ProgID]
		if !ok {
			info, err := t.Program.Info()
			if err != nil {
				return nil, err
			}
			prog, err = siteHooksProgram(data, path, t.ProgID, info.Tag)
			if err != nil {
				return nil, err
			}
			programs[t.ProgID] = prog
		}
		for _, h := range prog.Hooks {
			if h.Name != t.FuncName || !h.SiteParam {
				continue
			}
			for _, s := range h.Sites {
				if s.Kind != "entry" {
					sites[i] = append(sites[i], s.PC)
				}
			}
		}
		if len(sites[i]) == 0 {
			return nil, fmt.Errorf("%s has no call sites with a site parameter for prog %d func %s", path, t.ProgID, t.FuncName)
		}
	}
	return sites, nil
}
