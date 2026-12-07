package inject

import (
	"errors"
	"reflect"
	"testing"
)

// A Maps name that matches no site is refused, or with SkipUnmatchedMaps
// listed as skipped; the wording follows whether req observes other map calls.
func TestSelectLookupsUnmatchedMaps(t *testing.T) {
	sites := []discoveredLookup{{LookupSite: LookupSite{Op: HookLookup, MapName: "sessions", SitePC: 11}, mapID: "sessions"}}
	for _, test := range []struct {
		updates CallWhen
		what    string
	}{{"", "lookup"}, {CallAny, "map call"}} {
		req := autoReq()
		req.Maps, req.Updates = []string{"sessions", "gone", "lost"}, test.updates

		groups, skipped, err := selectLookups(sites, req, nil)
		if want := `Maps name "gone" matches no ` + test.what; !errors.Is(err, ErrRefused) || err.Error() != ErrRefused.Error()+": "+want || groups != nil || skipped != nil {
			t.Fatalf("%s: groups=%+v skipped=%+v err=%v", test.what, groups, skipped, err)
		}

		req.SkipUnmatchedMaps = true
		groups, skipped, err = selectLookups(sites, req, nil)
		wantSkipped := []LookupSite{
			{MapName: "gone", Reason: `Maps name "gone" matches no ` + test.what},
			{MapName: "lost", Reason: `Maps name "lost" matches no ` + test.what},
		}
		if err != nil || len(groups) != 1 || groups[0].name != "lookup_hook_sessions" || len(groups[0].sites) != 1 || !reflect.DeepEqual(skipped, wantSkipped) {
			t.Fatalf("%s: groups=%+v skipped=%+v err=%v", test.what, groups, skipped, err)
		}
	}
}

// A map's typed groups and the generic groups are told apart by their kind,
// not by the map's identity: a map called "generic" is grouped, ordered and
// named as a map of any other name is, whichever site comes first.
func TestSelectLookupsMapNamedGeneric(t *testing.T) {
	type group struct {
		name    string
		op      HookKind
		generic bool
		pcs     []uint32
	}
	for _, mapName := range []string{"generic2", "generic"} {
		typed := func(op HookKind, pc uint32) discoveredLookup {
			return discoveredLookup{LookupSite: LookupSite{Op: op, MapName: mapName, SitePC: pc}, mapID: mapName}
		}
		anyMap := func(op HookKind, pc uint32) discoveredLookup {
			return discoveredLookup{LookupSite: LookupSite{Op: op, SitePC: pc, Reason: "R1 is not a direct map reference in this basic block", Generic: true}, generic: true}
		}
		sessions := discoveredLookup{LookupSite: LookupSite{Op: HookLookup, MapName: "sessions", SitePC: 10}, mapID: "sessions"}
		hook := "lookup_hook_" + mapName
		for _, test := range []struct {
			name  string
			sites []discoveredLookup
			want  []group
		}{
			{"typed first", []discoveredLookup{typed(HookLookup, 11), anyMap(HookLookup, 12), typed(HookLookup, 13), anyMap(HookLookup, 14)},
				[]group{{hook, HookLookup, false, []uint32{11, 13}}, {"lookup_hook_any", HookLookup, true, []uint32{12, 14}}}},
			{"generic first", []discoveredLookup{anyMap(HookLookup, 11), typed(HookLookup, 12), anyMap(HookLookup, 13), typed(HookLookup, 14)},
				[]group{{hook, HookLookup, false, []uint32{12, 14}}, {"lookup_hook_any", HookLookup, true, []uint32{11, 13}}}},
			{"after another map", []discoveredLookup{sessions, anyMap(HookLookup, 11), typed(HookLookup, 12)},
				[]group{{"lookup_hook_sessions", HookLookup, false, []uint32{10}}, {hook, HookLookup, false, []uint32{12}}, {"lookup_hook_any", HookLookup, true, []uint32{11}}}},
			{"two ops", []discoveredLookup{typed(HookLookup, 11), anyMap(HookUpdate, 12), typed(HookUpdate, 13), anyMap(HookLookup, 14)},
				[]group{{hook, HookLookup, false, []uint32{11}}, {hook + "_update", HookUpdate, false, []uint32{13}},
					{"lookup_hook_any_update", HookUpdate, true, []uint32{12}}, {"lookup_hook_any", HookLookup, true, []uint32{14}}}},
		} {
			t.Run(mapName+"/"+test.name, func(t *testing.T) {
				groups, skipped, err := selectLookups(test.sites, autoReq(), nil)
				if err != nil || len(skipped) != 0 {
					t.Fatalf("skipped=%+v err=%v", skipped, err)
				}
				var got []group
				for _, g := range groups {
					var pcs []uint32
					for _, site := range g.sites {
						pcs = append(pcs, site.SitePC)
					}
					got = append(got, group{g.name, g.op, g.generic, pcs})
				}
				if !reflect.DeepEqual(got, test.want) {
					t.Fatalf("groups:\n got %+v\nwant %+v", got, test.want)
				}
			})
		}
	}
}
