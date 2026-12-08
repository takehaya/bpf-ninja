package main

import (
	"fmt"
	"os"

	"github.com/urfave/cli/v3"

	"github.com/takehaya/bpf-ninja/internal/attach"
)

// listProgs handles --list-progs: it prints each target's reachable
// program tree, as text on stderr or with --json on stdout. --list-funcs
// and --list-maps add each node's functions and maps.
func listProgs(cmd *cli.Command, infos []*attach.ProgInfo) error {
	asJSON := cmd.Bool("json")
	withFuncs := cmd.Bool("list-funcs")
	var maps *mapsLister
	if cmd.Bool("list-maps") {
		var err error
		if maps, err = newMapsLister(cmd.String("lookups-json")); err != nil {
			return err
		}
	}
	var jsonOut []progsTargetJSON
	for _, info := range infos {
		progs, err := attach.WalkReachablePrograms(info.Program, info.ProgID)
		if err != nil {
			return err
		}
		if asJSON {
			jsonOut = append(jsonOut, progsTargetToJSON(info, progs, withFuncs, maps))
			continue
		}
		printProgsTarget(info, progs, withFuncs, maps)
	}
	if asJSON {
		return emitJSON(jsonOut)
	}
	return nil
}

// progsTargetToJSON builds the --list-progs --json entry of one target:
// its root and reachable tree, with each node's functions when withFuncs
// is set and its maps when maps is non-nil.
func progsTargetToJSON(info *attach.ProgInfo, progs []attach.ReachableProgram, withFuncs bool, maps *mapsLister) progsTargetJSON {
	jt := progsTargetJSON{ID: info.ProgID, Func: info.FuncName, Reachable: []progNodeJSON{}}
	if withFuncs {
		f := funcsToJSON(fetchNodeFuncs(info.ProgID, info))
		jt.Funcs = &f
	}
	if maps != nil {
		m := maps.list(info.ProgID, info.Program)
		jt.Maps, jt.MapsNote = mapsToJSON(m), m.maps.Note
	}
	for _, p := range progs {
		n := progNodeJSON{ID: p.ProgID, Name: p.ProgName, Via: p.Via, Keys: p.Keys, Depth: p.Depth, Parent: p.ParentID}
		if withFuncs {
			f := funcsToJSON(fetchNodeFuncs(p.ProgID, nil))
			n.Funcs = &f
		}
		if maps != nil {
			m := maps.list(p.ProgID, nil)
			n.Maps, n.MapsNote = mapsToJSON(m), m.maps.Note
		}
		jt.Reachable = append(jt.Reachable, n)
	}
	return jt
}

// printProgsTarget prints the --list-progs text view of one target on
// stderr: the map tree when maps is non-nil, otherwise the indented
// program tree, with each node's functions when withFuncs is set.
func printProgsTarget(info *attach.ProgInfo, progs []attach.ReachableProgram, withFuncs bool, maps *mapsLister) {
	byParent := map[uint32][]attach.ReachableProgram{}
	for _, p := range progs {
		byParent[p.ParentID] = append(byParent[p.ParentID], p)
	}
	if maps != nil {
		printTree(os.Stderr, maps.progTree(info.ProgID, info.FuncName, "", info.Program, byParent))
		return
	}
	fmt.Fprintf(os.Stderr, "id=%-6d %s\n", info.ProgID, info.FuncName)
	if withFuncs {
		printNodeFuncs(info.ProgID, info, "    ")
	}
	var printProgs func(parent uint32, indent string)
	printProgs = func(parent uint32, indent string) {
		for _, c := range byParent[parent] {
			fmt.Fprintf(os.Stderr, "%sid=%-6d %s (%s[%s])\n",
				indent, c.ProgID, c.ProgName, c.Via, formatKeyRanges(c.Keys))
			if withFuncs {
				printNodeFuncs(c.ProgID, nil, indent+"    ")
			}
			printProgs(c.ProgID, indent+"  ")
		}
	}
	printProgs(info.ProgID, "  ")
}

// listFuncs handles --list-funcs on its own: it prints each target's BTF
// functions with their loaded availability.
func listFuncs(cmd *cli.Command, infos []*attach.ProgInfo) error {
	asJSON := cmd.Bool("json")
	var jsonOut []funcsTargetJSON
	for _, info := range infos {
		funcs, err := info.ListFuncs()
		if err != nil {
			return fmt.Errorf("program (id=%d): %w", info.ProgID, err)
		}
		if asJSON {
			jsonOut = append(jsonOut, funcsTargetJSON{ID: info.ProgID, Funcs: funcsToJSON(funcs)})
			continue
		}
		fmt.Fprintf(os.Stderr, "BTF functions in program (id=%d):\n", info.ProgID)
		printFuncRows(os.Stderr, funcs, "  ")
	}
	if asJSON {
		return emitJSON(jsonOut)
	}
	return nil
}

// listParams handles --list-params: it prints the filterable parameters
// of each attach pair.
func listParams(cmd *cli.Command, targets []attach.Target) error {
	asJSON := cmd.Bool("json")
	var jsonOut []paramsTargetJSON
	for _, t := range targets {
		jt := paramsToJSON(t, cmd.Bool("members"), cmd.Int("members-depth"))
		if asJSON {
			jsonOut = append(jsonOut, jt)
			continue
		}
		printParams(os.Stderr, jt)
	}
	if asJSON {
		return emitJSON(jsonOut)
	}
	return nil
}
