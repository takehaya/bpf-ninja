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
