package inject

import (
	"fmt"
	"slices"
)

// selectAutoLookups is selectLookups with Auto: every map call a hook can
// take, or with Maps those of the maps it names, grouped by hook; the rest is
// returned as skipped.
func selectAutoLookups(sites []discoveredLookup, req LookupRequest, reserved []string) ([]lookupGroup, []LookupSite, error) {
	if !req.Site.empty() {
		return nil, nil, refuse("Auto selects every supported lookup; Site must be empty")
	}
	selected := make(map[string]bool, len(req.Maps))
	for _, name := range req.Maps {
		if _, dup := selected[name]; name == "" || dup {
			return nil, nil, refuse("Maps names must be non-empty and unique; got %q", name)
		}
		selected[name] = false
	}
	sel := autoLookupSelection{req: req, selected: selected, index: map[autoGroupKey]int{}}
	for _, site := range sites {
		sel.place(site)
	}
	if err := sel.skipUnmatchedMaps(); err != nil {
		return nil, nil, err
	}
	sel.skipReadOnlyCallbacks()
	named := sel.nameGroups(reserved)
	skipped := sel.skipped
	if len(named) == 0 && !req.Entry && !req.TailCalls && len(req.Calls) == 0 {
		if n := len(skipped); n != 0 && !slices.ContainsFunc(skipped, func(s LookupSite) bool { _, ok := req.Drop[s.SitePC]; return !ok }) {
			return nil, skipped, refuse("no supported lookup sites: Drop removes all %d", n)
		}
		return nil, skipped, refuse("no supported lookup sites (%d skipped)", len(skipped))
	}
	return named, skipped, nil
}

// autoLookupSelection is what selectAutoLookups builds up: the typed groups,
// one per map and op, the generic groups, one per op, and the sites Auto
// skips.
type autoLookupSelection struct {
	req LookupRequest
	// selected holds the Maps names, true once a site matched the name.
	// Empty selects every map.
	selected        map[string]bool
	groups, generic []lookupGroup
	// index finds a group's place in groups, or with a generic key in
	// generic.
	index   map[autoGroupKey]int
	skipped []LookupSite
}

// autoGroupKey identifies a group of an autoLookupSelection: the typed group
// of op and the map of identity mapID, or with generic, where mapID is empty,
// the generic group of op. A map's identity is thus never taken for a generic
// group, whatever the map is called.
type autoGroupKey struct {
	generic bool
	mapID   string
	op      HookKind
}

// add appends site to the group of mapID and site's op in groups, which is
// s.groups, or with isGeneric and no mapID s.generic, starting the group with
// the first site.
func (s *autoLookupSelection) add(groups []lookupGroup, mapID string, site discoveredLookup, isGeneric bool) []lookupGroup {
	op := site.Op
	if op == "" {
		op = HookLookup
	}
	key := autoGroupKey{generic: isGeneric, mapID: mapID, op: op}
	i, ok := s.index[key]
	if !ok {
		i = len(groups)
		s.index[key] = i
		groups = append(groups, lookupGroup{op: op, generic: isGeneric})
	}
	groups[i].sites = append(groups[i].sites, site)
	return groups
}

// matchMaps reports whether Maps names site's map, by its name or by the name
// the kernel keeps for it, and marks the names it matches.
func (s *autoLookupSelection) matchMaps(site discoveredLookup) bool {
	match := false
	for _, name := range []string{site.MapName, KernelObjName(site.MapName)} {
		if _, ok := s.selected[name]; ok {
			s.selected[name] = true
			match = true
		}
	}
	return match
}

// place puts site in its map's typed group or its op's generic group, or
// lists it as skipped: Maps does not select its map, its frame has no floor,
// or no hook can take it.
func (s *autoLookupSelection) place(site discoveredLookup) {
	if len(s.selected) != 0 && !s.matchMaps(site) {
		site.Reason = "map not selected by Maps"
		s.skipped = append(s.skipped, site.LookupSite)
		return
	}
	if site.noFloor {
		s.skipped = append(s.skipped, site.LookupSite)
		return
	}
	if site.generic || site.typedOnly {
		site.Reason = ""
		s.generic = s.add(s.generic, "", site, true)
		return
	}
	if site.Reason != "" {
		s.skipped = append(s.skipped, site.LookupSite)
		return
	}
	s.groups = s.add(s.groups, site.mapID, site, false)
}

// skipUnmatchedMaps refuses a Maps name no site matched, or with
// SkipUnmatchedMaps lists it as skipped.
func (s *autoLookupSelection) skipUnmatchedMaps() error {
	for _, name := range s.req.Maps {
		if s.selected[name] {
			continue
		}
		what := "lookup"
		if s.req.mapCalls() {
			what = "map call"
		}
		if s.req.SkipUnmatchedMaps {
			s.skipped = append(s.skipped, LookupSite{MapName: name, Reason: fmt.Sprintf("Maps name %q matches no %s", name, what)})
			continue
		}
		return refuse("Maps name %q matches no %s", name, what)
	}
	return nil
}

// skipReadOnlyCallbacks drops from the typed groups the callback sites that
// would cost the group's other sites their trusted hook.
func (s *autoLookupSelection) skipReadOnlyCallbacks() {
	// A callback site that may pass read-only memory would make the typed
	// hook it shares with sites outside callbacks untrusted; it is
	// skipped instead. Every Dispatch hook is untrusted or static already.
	for i, group := range s.groups {
		callback := func(site discoveredLookup) bool { return site.callback != nil }
		others := slices.DeleteFunc(slices.Clone(group.sites), callback)
		if s.req.Dispatch || len(others) == 0 || (lookupGroup{sites: others}).readOnlyArg() || !group.readOnlyArg() {
			continue
		}
		for _, site := range group.sites {
			if site.callback != nil && site.readOnlyArg {
				site.Reason = "callback: the key or value may be read-only memory, which would make the typed hook it shares untrusted"
				s.skipped = append(s.skipped, site.LookupSite)
			}
		}
		s.groups[i].sites = slices.DeleteFunc(group.sites, func(site discoveredLookup) bool { return site.callback != nil && site.readOnlyArg })
	}
}

// nameGroups names the hooks of every group, the typed groups first, avoiding
// the reserved names, and returns the groups it named.
func (s *autoLookupSelection) nameGroups(reserved []string) []lookupGroup {
	s.groups = append(s.groups, s.generic...)
	used := map[string]bool{}
	for _, name := range reserved {
		used[name] = true
	}
	// Every op of a map shares its PREFIX_MAP name: the lookup hook is
	// PREFIX_MAP itself, the others add a suffix. A group whose hook name
	// cannot be formed is skipped like any other site Auto cannot
	// instrument. With Dispatch every group is HookName.
	names := autoHookNames{req: s.req, used: used, bases: map[string]string{}}
	var named []lookupGroup
	for _, group := range s.groups {
		if s.req.Dispatch {
			group.name = s.req.HookName
			named = append(named, group)
			continue
		}
		hooks := names.assign(&group)
		if i := slices.IndexFunc(hooks, func(name string) bool { return !validIdent(name) }); i >= 0 {
			s.skipped = skipGroup(s.skipped, group, fmt.Sprintf("hook name %q is longer than %d bytes", hooks[i], MaxHookName))
			continue
		}
		named = append(named, group)
	}
	return named
}

// autoHookNames gives Auto's groups their hook names without Dispatch: used
// holds the names taken, and bases each map's PREFIX_MAP name by map identity.
type autoHookNames struct {
	req   LookupRequest
	used  map[string]bool
	bases map[string]string
}

// assign sets group's hook name, and its miss hook's when it has one, from
// its map's PREFIX_MAP name, and returns the names set. They may not be valid
// identifiers.
func (n *autoHookNames) assign(group *lookupGroup) []string {
	id, mapName := group.sites[0].mapID, group.sites[0].MapName
	if group.generic {
		id, mapName = "\x00generic", "any"
	}
	base, ok := n.bases[id]
	if !ok {
		base = autoHookName(n.req.HookName, mapName, len(n.bases), n.used)
		n.bases[id] = base
	}
	switch {
	case group.op != HookLookup:
		group.name = suffixedHookName(base, "_"+string(group.op), n.used)
	case !group.generic && n.req.Lookups.miss():
		group.name, group.missName = base, suffixedHookName(base, "_miss", n.used)
		return []string{group.name, group.missName}
	default:
		group.name = base
	}
	return []string{group.name}
}

// selectSiteLookups is selectLookups without Auto: the lookups req.Site
// selects, as one group whose hook is HookName.
func selectSiteLookups(sites []discoveredLookup, req LookupRequest) ([]lookupGroup, []LookupSite, error) {
	if len(req.Maps) != 0 {
		return nil, nil, refuse("Maps filters Auto and needs it")
	}
	if req.Site.MapName == "" {
		if (req.Entry || req.TailCalls || len(req.Calls) != 0) && req.Site.empty() {
			return nil, nil, nil
		}
		return nil, nil, refuse("lookup MapName is required")
	}
	if req.Site.AllMatches && len(req.Site.SitePCs) != 0 {
		return nil, nil, refuse("SitePCs and AllMatches are mutually exclusive")
	}
	pcs, err := selectorSitePCs(req.Site)
	if err != nil {
		return nil, nil, err
	}
	var selected []discoveredLookup
	for _, site := range sites {
		if selectorMatchesSite(req.Site, pcs, site) {
			selected = append(selected, site)
		}
	}
	if err := checkSelectedSites(selected, req.Site, pcs); err != nil {
		return nil, nil, err
	}
	group := lookupGroup{name: req.HookName, op: HookLookup, sites: selected}
	if req.Lookups.miss() && !req.Dispatch {
		group.missName = req.HookName + "_miss"
	}
	return []lookupGroup{group}, nil, nil
}

// selectorSitePCs is the set of sel's SitePCs, which must not repeat.
func selectorSitePCs(sel LookupSelector) (map[uint32]bool, error) {
	pcs := make(map[uint32]bool, len(sel.SitePCs))
	for _, pc := range sel.SitePCs {
		if pcs[pc] {
			return nil, refuse("duplicate SitePC %d", pc)
		}
		pcs[pc] = true
	}
	return pcs, nil
}

// selectorMatchesSite reports whether site passes every filter sel sets; pcs
// are sel's SitePCs.
func selectorMatchesSite(sel LookupSelector, pcs map[uint32]bool, site discoveredLookup) bool {
	return site.MapName == sel.MapName && (sel.FuncName == "" || site.FuncName == sel.FuncName) &&
		(sel.Line == 0 || site.Line == sel.Line) && (len(pcs) == 0 || pcs[site.SitePC])
}

// checkSelectedSites refuses the sites sel selected unless they are the ones
// it asks for, by SitePCs, AllMatches or as its single match, and one typed
// hook can take them all.
func checkSelectedSites(selected []discoveredLookup, sel LookupSelector, pcs map[uint32]bool) error {
	if len(pcs) != 0 && len(selected) != len(pcs) {
		return refuse("every SitePC must identify a lookup matching MapName/FuncName/Line")
	}
	if len(selected) == 0 || (!sel.AllMatches && len(pcs) == 0 && len(selected) != 1) {
		return refuse("lookup selector matches %d sites, need exactly one unless SitePCs or AllMatches is set", len(selected))
	}
	for _, site := range selected {
		if site.Reason != "" {
			return refuse("lookup at %d: %s", site.SitePC, site.Reason)
		}
		if site.mapID != selected[0].mapID {
			return refuse("selected lookups refer to different map identities")
		}
	}
	return nil
}
