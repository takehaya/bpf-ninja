import Kunai.Vectors.Where

/-!
# Aux headers (Phase 5): TCP options, IPv6 extension headers, SRv6, GTP, IPv4 options
-/
namespace Kunai
open Pkt

-- Longer parser runs (SRv6 segments, GTP, IPv4 options) need more
-- elaboration depth than the default for `decide`.
set_option maxRecDepth 16384

/-- eth/ipv4/tcp with `opts` as TCP options (length a multiple of 4). -/
def tcpOpts (opts : Packet) : Packet :=
  eth 0x0800 ++ ipv4 6 ++ tcp 12345 80 (dataOffset := 5 + opts.length / 4) (options := opts) ++ payload 5

def mssOpt (v : Nat) : Packet := [2, 4] ++ be 2 v
def ipv6Ext (next : Nat) (len : Nat := 0) : Packet := [UInt8.ofNat next, UInt8.ofNat len] ++ List.replicate (6 + 8 * len) 0
def ipv6With (nh : Nat) (exts : Packet) (sport : Nat := 12345) : Packet := eth 0x86DD ++ ipv6 nh ++ exts ++ tcp sport 80 ++ payload 5
def srv6Hdr (next lastEntry : Nat) (segsLeft : Nat := 0) : Packet :=
  [UInt8.ofNat next, UInt8.ofNat (2 * (lastEntry + 1)), 4, UInt8.ofNat segsLeft, UInt8.ofNat lastEntry, 0, 0, 0]
def srv6Pkt (lastEntry : Nat) (segs : List Nat) (segsLeft : Nat := 0) : Packet :=
  eth 0x86DD ++ ipv6 43 ++ srv6Hdr 6 lastEntry segsLeft ++ (segs.map (be 16)).flatten ++ tcp 12345 80 ++ payload 5
def gtpHdr (flags : Nat) (msgType : Nat := 0xff) : Packet := [UInt8.ofNat (0x30 + flags), UInt8.ofNat msgType] ++ be 2 28 ++ be 4 1
def gtpOpt (nextExt : Nat) : Packet := be 2 7 ++ [0, UInt8.ofNat nextExt]
def gtpExt (extType nextExt : Nat) (extLength : Nat := 1) : Packet :=
  [UInt8.ofNat extLength] ++ be 2 extType ++ [UInt8.ofNat nextExt] ++ List.replicate (4 * (extLength - 1)) 0
def gtpPkt (gtp : Packet) : Packet :=
  eth 0x0800 ++ ipv4 17 ++ udp 2152 2152 ++ gtp ++ ipv4 6 ++ tcp 12345 80 ++ payload 5
def rrPkt : Packet :=
  eth 0x0800 ++ ipv4 6 (ihl := 8) (options := [7, 11, 4] ++ be 4 0x0a000009 ++ be 4 0x0a00000a ++ [1]) ++ tcp 12345 80 ++ payload 5

def mss := Arith.field ⟨[("tcp", none), ("options", none), ("MSS", none), ("value", none)]⟩
def tcpW (w : Where) (pkt : Packet) (id : String) (expected : Result) (goStatus : GoStatus := .ok) (note : String := "") : Vector :=
  { id, ast := { layers := chain3, cond := some w }, packet := pkt, expected, goStatus, note }

-- TCP options ----------------------------------------------------------------

vector tcpMss := tcpW (cmp mss .eq (k 1460)) (tcpOpts (mssOpt 1460)) "tcp-opt-mss-value" (.accept [])
vector tcpMssWide := tcpW (cmp mss .eq (.wide 1460)) (tcpOpts (mssOpt 1460)) "tcp-opt-mss-wide" (.accept [])
  (note := "an option value next to int<128>(…) compares at 128 bits")
vector tcpMssMiss := tcpW (cmp mss .eq (k 1460)) (tcpOpts (mssOpt 1400)) "tcp-opt-mss-mismatch" .reject
vector tcpMssAbsent := tcpW (cmp mss .eq (k 1460)) ethIPv4TCP "tcp-opt-mss-absent" .reject (note := "D-027: the atom is false")
vector tcpMssAbsentNot := tcpW (.not (cmp mss .eq (k 1460))) ethIPv4TCP "tcp-opt-mss-absent-not" (.accept [])
  (note := "D-027: absent option ⇒ atom false ⇒ not(false)")
vector tcpMssAfterNop := tcpW (cmp mss .eq (k 1460)) (tcpOpts ([1, 1] ++ mssOpt 1460 ++ [1, 1])) "tcp-opt-mss-after-nop" (.accept [])
vector tcpUnknownSkipped := tcpW (cmp mss .eq (k 1460)) (tcpOpts ([25, 4, 0, 0] ++ mssOpt 1460)) "tcp-opt-unknown-skipped" (.accept [])
vector tcpUnknownLen0 := tcpW (cmp mss .eq (k 1460)) (tcpOpts [25, 0, 0, 0]) "tcp-opt-unknown-len0" .reject (note := "D-028: no progress")
vector tcpUnknownLen1 := tcpW (cmp mss .eq (k 1460)) (tcpOpts [25, 1, 0, 0]) "tcp-opt-unknown-len1" .reject (note := "D-028: no progress")
vector tcpOptCross := tcpW (cmp mss .eq (k 1460)) (tcpOpts [1, 1, 2, 4]) "tcp-opt-crosses-region" .reject
  (note := "MSS declared in the last 2 bytes of the option region: the counter underflows")
vector tcpEol := tcpW (cmp dport .eq (k 80)) (tcpOpts [0, 0, 0, 0]) "tcp-opt-eol" (.accept [])
vector tcpMssDup := tcpW (cmp mss .eq (k 16)) (tcpOpts (mssOpt 1460 ++ mssOpt 16)) "tcp-opt-mss-duplicate-last-wins" (.accept []) (note := "D-030")
vector tcpMssBadLen := tcpW (cmp mss .eq (k 1460)) (tcpOpts [2, 3, 5, 0xb4]) "tcp-opt-mss-bad-length" .reject
vector tcpMssExists := tcpW (.fieldExists ⟨[("tcp", none), ("options", none), ("MSS", none)]⟩) (tcpOpts (mssOpt 1460)) "tcp-opt-mss-exists" (.accept [])
vector tcpMssExistsNot := tcpW (.fieldExists ⟨[("tcp", none), ("options", none), ("MSS", none)]⟩) ethIPv4TCP "tcp-opt-mss-exists-absent" .reject
def sackBlock := Arith.field ⟨[("tcp", none), ("options", none), ("SACK", none), ("blocks", some (.nat 0)), ("left", none)]⟩
def sackIter (f : String) := Arith.field ⟨[("tcp", none), ("options", none), ("SACK", none), ("blocks", none), (f, none)]⟩
def sackPkt : Packet := tcpOpts ([1, 1, 5, 10] ++ be 4 100 ++ be 4 200)
vector tcpSackBlock := tcpW (cmp sackBlock .eq (k 100)) sackPkt "tcp-opt-sack-block-static" (.accept []) (note := "D-030: sack is sighted by kind byte; blocks follow its 2-byte header")
vector tcpSackAny := tcpW (.any (cmp (sackIter "right") .eq (k 200))) sackPkt "tcp-opt-sack-any" (.accept [])
vector tcpSackAll := tcpW (.all (cmp (sackIter "left") .eq (k 1))) sackPkt "tcp-opt-sack-all-false" .reject
vector tcpSackAbsentAny := tcpW (.any (cmp (sackIter "right") .eq (k 200))) ethIPv4TCP "tcp-opt-sack-absent-any" .reject (note := "D-007: empty stack ⇒ any is false")
vector tcpMalformedNoQuery := {
  id := "tcp-opt-malformed-no-query", ast := { layers := chain3 }, packet := tcpOpts [25, 0, 0, 0],
  expected := .accept [], note := "D-029: a malformed option region leaves tcp with no options; the chain goes on" }

def mssExists := Where.fieldExists ⟨[("tcp", none), ("options", none), ("MSS", none)]⟩
def malformedOpts : Packet := tcpOpts [25, 0, 0, 0]
vector tcpMalformedNotQuery := tcpW (.not (cmp mss .eq (k 1460))) malformedOpts "tcp-opt-malformed-not"
  (.accept []) (note := "D-029: no options, so MSS is absent: the atom is false and its negation true")
vector tcpMalformedOrTrue := tcpW (.or (cmp dport .eq (k 80)) mssExists) malformedOpts "tcp-opt-malformed-or"
  (.accept []) (note := "D-029: a true disjunct accepts whatever the other reads")
vector tcpMalformedExists := tcpW mssExists malformedOpts "tcp-opt-malformed-exists" .reject
vector tcpMalformedAfterMss := tcpW (cmp mss .eq (k 1460)) (tcpOpts (mssOpt 1460 ++ [25, 0, 0, 0]))
  "tcp-opt-malformed-after-mss" .reject (note := "D-029: the region is malformed as a whole; an option sighted before the fault is gone too")
vector tcpMalformedChainOn := {
  id := "tcp-opt-malformed-chain-on", ast := { layers := chain3, cond := some (cmp dport .eq (k 80)) },
  packet := tcpOpts [1, 1, 2, 4], expected := .accept [],
  note := "data_offset 6: the MSS starting at the region's third byte crosses its end; malformed, not a bounds failure" }
def ipv4BadOptPkt : Packet :=
  eth 0x0800 ++ ipv4 6 (ihl := 6) (options := [0x99, 4, 0, 0]) ++ tcp 12345 80 ++ payload 5
vector ipv4MalformedOpts := {
  id := "ipv4-opt-malformed", ast := { layers := chain3, cond := some (cmp dport .eq (k 80)) },
  packet := ipv4BadOptPkt, expected := .accept [], note := "D-029: an unknown ipv4 option kind leaves ipv4 with no options" }
vector ipv4MalformedOptsQueried := {
  id := "ipv4-opt-malformed-queried",
  ast := { layers := chain3, cond := some (.or (cmp dport .eq (k 80)) (.fieldExists ⟨[("ipv4", none), ("router_alert", none)]⟩)) },
  packet := ipv4BadOptPkt, expected := .accept [] }

def raExists := Where.fieldExists ⟨[("ipv4", none), ("options", none), ("ROUTER_ALERT", none)]⟩
def ipv4Opt40 (opts : Packet) : Packet :=
  eth 0x0800 ++ ipv4 6 (ihl := 15) (options := opts ++ List.replicate (40 - opts.length) 0) ++ tcp 12345 80 ++ payload 5
vector ipv4OptDepthLastFault := {
  id := "ipv4-opt-depth-last-dispatch-fault",
  ast := { layers := chain3, cond := some raExists },
  packet := ipv4Opt40 ([0x94, 4, 0, 0] ++ List.replicate 7 1 ++ [0x99, 2]), expected := .reject,
  note := "D-026: MAX_DEPTH 8 back edges = 9 dispatches; the 9th reads the bad kind, so the region is malformed" }
vector ipv4OptDepthLastSighting := {
  id := "ipv4-opt-depth-last-dispatch-sighting",
  ast := { layers := chain3, cond := some raExists },
  packet := ipv4Opt40 (List.replicate 8 1 ++ [0x94, 4, 0, 0]), expected := .accept [],
  note := "D-026: the 9th dispatch sights the router alert" }

def tcpValid := Where.optionsValid ⟨[("tcp", none), ("options", none)]⟩
vector tcpOptsValid := tcpW tcpValid (tcpOpts (mssOpt 1460)) "tcp-opts-valid" (.accept [])
vector tcpOptsValidNone := tcpW tcpValid ethIPv4TCP "tcp-opts-valid-empty" (.accept [])
  (note := "an empty option region is well formed")
vector tcpOptsInvalid := tcpW tcpValid malformedOpts "tcp-opts-valid-malformed" .reject
vector tcpOptsInvalidNot := tcpW (.not tcpValid) malformedOpts "tcp-opts-valid-malformed-not" (.accept [])
  (note := "D-029: the way to keep only packets with malformed options")
vector tcpOptsValidWithMss := tcpW (.and tcpValid (cmp mss .eq (k 1460))) (tcpOpts (mssOpt 1460)) "tcp-opts-valid-and-mss" (.accept [])
vector tcpOptsValidAbsent := {
  id := "tcp-opts-valid-absent-layer",
  ast := { layers := [P "eth", P "ipv4", Pq "tcp" .opt], cond := some tcpValid }, packet := eth 0x0800 ++ ipv4 17 ++ udp 1234 53 ++ payload 5,
  expected := .reject, note := "D-003: an absent layer has no options to vouch for" }
vector ipv4OptsInvalid := {
  id := "ipv4-opts-valid-malformed", ast := { layers := chain3, cond := some (.not (.optionsValid ⟨[("ipv4", none), ("options", none)]⟩)) },
  packet := ipv4BadOptPkt, expected := .accept [] }
vector tcpOptsValidAltMember := {
  id := "tcp-opts-valid-alt-member",
  ast := { layers := [P "eth", P "ipv4", .alt [{ name := "tcp" }, { name := "udp" }]], cond := some (.not tcpValid) },
  packet := malformedOpts, expected := .accept [], note := "a member of an alternation has its own flag" }
vector tcpOptsValidAltOther := {
  id := "tcp-opts-valid-alt-other-member",
  ast := { layers := [P "eth", P "ipv4", .alt [{ name := "tcp" }, { name := "udp" }]], cond := some tcpValid },
  packet := eth 0x0800 ++ ipv4 17 ++ udp 1234 53 ++ payload 5, expected := .reject, note := "udp matched: tcp is absent" }
def wsShift := Arith.field ⟨[("tcp", none), ("options", none), ("WS", none), ("shift", none)]⟩
vector tcpMssWsWide := tcpW (.and (cmp mss .eq (.wide 1460)) (cmp wsShift .eq (k 7)))
  (tcpOpts (mssOpt 1460 ++ [3, 3, 7, 1])) "tcp-opt-mss-ws-wide" (.accept [])
  (note := "two option equalities, one against a small int<128>(…): the accumulator takes it")
vector tcpMssWsWideHigh := tcpW (.and (cmp mss .eq (.wide (2 ^ 64 + 1460))) (cmp wsShift .eq (k 7)))
  (tcpOpts (mssOpt 1460 ++ [3, 3, 7, 1])) "tcp-opt-mss-ws-wide-high" .reject
  (note := "a value the option field cannot hold makes its leaf false for every packet; the accumulator rejects outright")
vector tcpMssWsWideFits64 := tcpW (.and (cmp mss .eq (.wide 70000)) (cmp wsShift .eq (k 7)))
  (tcpOpts (mssOpt 4464 ++ [3, 3, 7, 1])) "tcp-opt-mss-ws-wide-fits64" .reject
  (note := "70000 fits 64 bits but not the 16-bit field: compared by value, it never equals an MSS (here 70000 mod 2^16)")
vector tcpOptsValidTwoOptions := tcpW (.and tcpValid (.and (cmp mss .eq (k 1460)) (cmp wsShift .eq (k 7))))
  (tcpOpts (mssOpt 1460 ++ [3, 3, 7, 1])) "tcp-opts-valid-with-two-options" (.accept [])
  (note := "the accumulator plan for two option equalities also checks the validity flag")
vector tcpOptsValidTwoOptionsLast := tcpW (.and (.and (cmp mss .eq (k 1460)) (cmp wsShift .eq (k 7))) tcpValid)
  (tcpOpts (mssOpt 1460 ++ [3, 3, 7, 1])) "tcp-opts-valid-with-two-options-last" (.accept [])
vector tcpOptsValidTwoOptionsMalformed := tcpW (.and tcpValid (.and (cmp mss .eq (k 1460)) (cmp wsShift .eq (k 7))))
  (tcpOpts (mssOpt 1460 ++ [3, 3, 7] ++ [25, 0, 0, 0, 0])) "tcp-opts-valid-with-two-options-malformed" .reject
  (note := "D-029: both options are sighted before the zero-length option faults the walk: no options, and not valid")
def twoOptsValid : Where := .and tcpValid (.and (cmp mss .eq (k 1460)) (cmp wsShift .eq (k 7)))
def twoOptsPkt : Packet := tcpOpts (mssOpt 1460 ++ [3, 3, 7, 1])
vector tcpOptsValidTwoOptionsOptional := {
  id := "tcp-opts-valid-with-two-options-optional",
  ast := { layers := [P "eth", P "ipv4", Pq "tcp" .opt], cond := some twoOptsValid },
  packet := eth 0x0800 ++ ipv4 17 ++ udp 1234 53 ++ payload 5, expected := .reject, note := "tcp absent: every atom is false" }
vector tcpOptsValidTwoOptionsAlt := {
  id := "tcp-opts-valid-with-two-options-alt",
  ast := { layers := [P "eth", P "ipv4", .alt [{ name := "udp" }, { name := "tcp" }]], cond := some twoOptsValid },
  packet := twoOptsPkt, expected := .accept [] }
vector tcpOptsValidTwoOptionsLabel := {
  id := "tcp-opts-valid-with-two-options-label",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", label := some "t" }],
           cond := some (.and (.optionsValid ⟨[("t", none), ("options", none)]⟩)
                              (.and (cmp mss .eq (k 1460)) (cmp wsShift .eq (k 7)))) },
  packet := twoOptsPkt, expected := .accept [] }
vector tcpOptsValidTwoOptionsOtherLayer := {
  id := "tcp-opts-valid-with-two-options-other-layer",
  ast := { layers := chain3, cond := some (.and (.optionsValid ⟨[("ipv4", none), ("options", none)]⟩) twoOptsValid) },
  packet := twoOptsPkt, expected := .accept [],
  note := "another layer's validity flag is checked after the accumulator's mask, with that layer's absent guard" }
vector tcpOptsValidTwoOptionsMiss := tcpW (.and tcpValid (.and (cmp mss .eq (k 1460)) (cmp wsShift .eq (k 8))))
  (tcpOpts (mssOpt 1460 ++ [3, 3, 7, 1])) "tcp-opts-valid-with-two-options-miss" .reject
def tcpValidPred : Predicate := .optionsValid ⟨[("options", none)]⟩
def tcpValidL (q : Quant := .one) : List Layer :=
  [P "eth", P "ipv4", .proto { name := "tcp", preds := [tcpValidPred], quant := q }]
vector bracketValid := {
  id := "bracket-opts-valid", ast := { layers := tcpValidL }, packet := tcpOpts (mssOpt 1460), expected := .accept [] }
vector bracketValidMalformed := {
  id := "bracket-opts-valid-malformed", ast := { layers := tcpValidL }, packet := malformedOpts, expected := .reject }
vector bracketValidOptMalformed := {
  id := "bracket-opts-valid-optional-malformed", ast := { layers := tcpValidL .opt }, packet := malformedOpts, expected := .reject,
  note := "D-001: tcp dispatched, so a false bracket predicate rejects rather than skipping the layer" }
vector bracketValidWithCmp := {
  id := "bracket-opts-valid-and-cmp",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := [.cmp (f "dport") .eq (.int 80), tcpValidPred] }] },
  packet := tcpOpts (mssOpt 1460), expected := .accept [] }
def validMember (name : String) : ProtoLayer := { name, preds := [tcpValidPred] }
vector bracketValidAltFirst := {
  id := "bracket-opts-valid-alt-first", ast := { layers := [P "eth", P "ipv4", .alt [validMember "tcp", { name := "udp" }]] },
  packet := malformedOpts, expected := .reject }
vector bracketValidAltSecond := {
  id := "bracket-opts-valid-alt-second", ast := { layers := [P "eth", P "ipv4", .alt [{ name := "udp" }, validMember "tcp"]] },
  packet := malformedOpts, expected := .reject }
vector bracketValidAltOther := {
  id := "bracket-opts-valid-alt-other-member", ast := { layers := [P "eth", P "ipv4", .alt [validMember "tcp", { name := "udp" }]] },
  packet := eth 0x0800 ++ ipv4 17 ++ udp 1234 53 ++ payload 5, expected := .accept [] }
vector bracketValidFirst := {
  id := "bracket-opts-valid-first-in-list",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := [tcpValidPred, .cmp (f "dport") .eq (.int 80)] }] },
  packet := malformedOpts, expected := .reject }
vector bracketValidNoOpts := {
  id := "bracket-opts-valid-no-options", ast := { layers := tcpValidL }, expected := .accept [] }
vector bracketValidOptAbsent := {
  id := "bracket-opts-valid-optional-absent", ast := { layers := tcpValidL .opt },
  packet := eth 0x0800 ++ ipv4 17 ++ udp 1234 53 ++ payload 5, expected := .accept [],
  note := "tcp does not dispatch under protocol 17, so the optional layer is skipped and its predicate never runs" }
vector bracketValidIPv4 := {
  id := "bracket-opts-valid-ipv4",
  ast := { layers := [P "eth", .proto { name := "ipv4", preds := [tcpValidPred] }, P "tcp"] },
  packet := ipv4BadOptPkt, expected := .reject }
vector bracketValidTwoOptions := {
  id := "bracket-opts-valid-with-two-options",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := [tcpValidPred] }], cond := some (.and (cmp mss .eq (k 1460)) (cmp wsShift .eq (k 7))) },
  packet := tcpOpts (mssOpt 1460 ++ [3, 3, 7, 1]), expected := .accept [],
  note := "the bracket form next to the two-option accumulator; the where form joins the plan's mask check" }
vector bracketValidRepeated := {
  id := "bracket-opts-valid-repeated",
  ast := { layers := [P "eth", .proto { name := "ipv4", preds := [tcpValidPred], quant := .range 1 (some 2) }, P "tcp"] },
  expected := .accept [],
  note := "every matched instance runs its bracket predicates; here the one ipv4 has a well-formed (empty) option region" }
vector bracketValidPlus := {
  id := "bracket-opts-valid-plus",
  ast := { layers := [P "eth", .proto { name := "ipv4", preds := [tcpValidPred], quant := .plus }, P "tcp"] },
  packet := eth 0x0800 ++ ipv4 4 ++ ipv4BadOptPkt.drop 14, expected := .reject,
  note := "the inner header's broken option region fails the predicate of that instance (D-029 under `+`)" }
vector bracketTcpOptionField := {
  id := "bracket-tcp-option-field",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := [.cmp ⟨[("mss", none), ("value", none)]⟩ .eq (.int 1460)] }] },
  packet := tcpOpts (mssOpt 1460), expected := .accept [],
  note := "a TLV option in a bracket: the walk finds it at a runtime offset; Go reads it after the walk from the slot the walk recorded" }
vector bracketTcpOptionFieldAbsent := {
  id := "bracket-tcp-option-field-absent",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := [.cmp ⟨[("mss", none), ("value", none)]⟩ .eq (.int 1460)] }] },
  expected := .reject, note := "no option: the field is absent and the predicate false (D-027)" }
def tsOpt (tsval : Nat) : Packet := [8, 10] ++ be 4 tsval ++ be 4 0 ++ [1, 1]
def tcpOptPred (p : Predicate) : Filter := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := [p] }] }
def tsval : FieldPath := ⟨[("ts", none), ("tsval", none)]⟩
def tsvalLow : FieldPath := ⟨[("ts", none), ("tsval", some (.slice 24 32))]⟩
def mssValue : FieldPath := ⟨[("mss", none), ("value", none)]⟩
vector bracketTcpOptionBehindWs := {
  id := "bracket-tcp-option-behind-ws", ast := tcpOptPred (.cmp mssValue .eq (.int 1460)),
  packet := tcpOpts ([3, 3, 7, 1] ++ mssOpt 1460), expected := .accept [] }
vector bracketTcpOptionNe := {
  id := "bracket-tcp-option-ne-absent", ast := tcpOptPred (.cmp mssValue .ne (.int 1460)),
  expected := .reject, note := "`!=` on an absent option is false too (D-003)" }
vector bracketTcpOptionInList := {
  id := "bracket-tcp-option-in-list", ast := tcpOptPred (.inList mssValue [.int 1400, .range 1450 1460]),
  packet := tcpOpts (mssOpt 1455), expected := .accept [] }
vector bracketTcpOptionInListMiss := {
  id := "bracket-tcp-option-in-list-miss", ast := tcpOptPred (.inList mssValue [.int 1400, .range 1450 1460]),
  packet := tcpOpts (mssOpt 1500), expected := .reject }
vector bracketTcpOptionOrdered := {
  id := "bracket-tcp-option-ordered", ast := tcpOptPred (.cmp tsval .gt (.int 0x01000000)),
  packet := tcpOpts (tsOpt 0x01000001), expected := .accept [] }
vector bracketTcpOptionOrderedMiss := {
  id := "bracket-tcp-option-ordered-miss", ast := tcpOptPred (.cmp tsval .gt (.int 0x01000000)),
  packet := tcpOpts (tsOpt 0x00ffffff), expected := .reject }
vector bracketTcpOptionSwappedWide := {
  id := "bracket-tcp-option-eq-swapped-wide", ast := tcpOptPred (.cmp tsval .eq (.int 128)),
  packet := tcpOpts (tsOpt 128), expected := .accept [], note := "128 byte-swapped is 0x80000000, read off the option's recorded position" }
vector bracketTcpOptionSlice := {
  id := "bracket-tcp-option-slice", ast := tcpOptPred (.cmp tsvalLow .eq (.int 1)),
  packet := tcpOpts (tsOpt 0x0a000101), expected := .accept [] }
vector bracketTcpOptionIPv4Literal := {
  id := "bracket-tcp-option-ipv4-literal", ast := tcpOptPred (.inList tsval [.cidr4 0x0a000000 8, .ipv4 0xc0a80001]),
  packet := tcpOpts (tsOpt 0x0a010203), expected := .accept [] }
vector bracketTcpOptionIPv4LiteralMiss := {
  id := "bracket-tcp-option-ipv4-literal-miss", ast := tcpOptPred (.inList tsval [.cidr4 0x0a000000 8, .ipv4 0xc0a80001]),
  packet := tcpOpts (tsOpt 0x0b000001), expected := .reject }
vector bracketTcpOptionIPv4LiteralNeAbsent := {
  id := "bracket-tcp-option-ipv4-literal-ne-absent", ast := tcpOptPred (.cmp tsval .ne (.ipv4 0x0a000001)),
  packet := tcpOpts (mssOpt 1460), expected := .reject, note := "`!=` against a network literal on an absent option is false (D-003)" }
vector bracketTcpOptionMalformed := {
  id := "bracket-tcp-option-malformed", ast := tcpOptPred (.cmp mssValue .eq (.int 1460)),
  packet := tcpOpts (mssOpt 1460 ++ [99, 1, 0, 0]), expected := .reject,
  note := "a malformed TLV in the region leaves the layer with no options (D-029), so the MSS before it is absent too" }
vector whereTcpOptionIPv4Literal := {
  id := "where-tcp-option-ipv4-literal",
  ast := { layers := chain3, cond := some (.litCmp ⟨[("tcp", none), ("ts", none), ("tsval", none)]⟩ .eq (.ipv4 0x0a000001)) },
  packet := tcpOpts (tsOpt 0x0a000001), expected := .accept [],
  note := "Go used to read the primary header at the option's static offset for a network literal" }
vector whereTcpOptionIPv4LiteralAbsent := {
  id := "where-tcp-option-ipv4-literal-ne-absent",
  ast := { layers := chain3, cond := some (.litCmp ⟨[("tcp", none), ("ts", none), ("tsval", none)]⟩ .ne (.ipv4 0x0a000001)) },
  packet := tcpOpts (mssOpt 1460), expected := .reject, note := "D-003: the atom on an absent option is false" }
vector whereTcpOptionSlice := {
  id := "where-tcp-option-slice", ast := { layers := chain3, cond := some (cmp (.field ⟨[("tcp", none), ("ts", none), ("tsval", some (.slice 24 32))]⟩) .eq (k 1)) },
  packet := tcpOpts (tsOpt 0x0a000101), expected := .accept [],
  note := "Go used to compare the whole tsval, ignoring the slice" }
def mssNested : FieldPath := ⟨[("options", none), ("MSS", none), ("value", none)]⟩
vector bracketTcpOptionNested := {
  id := "bracket-tcp-option-nested", ast := tcpOptPred (.cmp mssNested .eq (.int 1460)),
  packet := tcpOpts ([3, 3, 7, 1] ++ mssOpt 1460), expected := .accept [],
  note := "`options.MSS.value` is the long spelling of `mss.value`" }
vector bracketTcpOptionNestedAbsent := {
  id := "bracket-tcp-option-nested-absent", ast := tcpOptPred (.cmp mssNested .eq (.int 1460)), expected := .reject }
-- Bracket equalities on two TCP options: Go folds them into the
-- accumulator walk like where equalities (one result bit each).
def wsShiftBr : FieldPath := ⟨[("ws", none), ("shift", none)]⟩
def tcpTwoPreds : List Predicate := [.cmp mssValue .eq (.int 1460), .cmp wsShiftBr .eq (.int 7)]
def mssWsPkt : Packet := tcpOpts (mssOpt 1460 ++ [3, 3, 7, 1])
vector bracketTcpTwoOptions := {
  id := "bracket-tcp-two-options", ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := tcpTwoPreds }] },
  packet := mssWsPkt, expected := .accept [] }
vector bracketTcpTwoOptionsReversed := {
  id := "bracket-tcp-two-options-reversed", ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := tcpTwoPreds }] },
  packet := tcpOpts ([1, 3, 3, 7] ++ mssOpt 1460), expected := .accept [] }
vector bracketTcpTwoOptionsWsAbsent := {
  id := "bracket-tcp-two-options-ws-absent", ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := tcpTwoPreds }] },
  packet := tcpOpts (mssOpt 1460), expected := .reject }
vector bracketTcpTwoOptionsWsWrong := {
  id := "bracket-tcp-two-options-ws-wrong", ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := tcpTwoPreds }] },
  packet := tcpOpts (mssOpt 1460 ++ [3, 3, 8, 1]), expected := .reject }
vector bracketTcpTwoOptionsDport := {
  id := "bracket-tcp-two-options-dport",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := .cmp (f "dport") .eq (.int 81) :: tcpTwoPreds }] },
  packet := mssWsPkt, expected := .reject, note := "the primary-header predicate stays a bracket check next to the folded ones" }
vector bracketTcpTwoOptionsWhereDport := {
  id := "bracket-tcp-two-options-where-dport",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := tcpTwoPreds }], cond := some (cmp (.field ⟨[("tcp", none), ("dport", none)]⟩) .eq (k 80)) },
  packet := mssWsPkt, expected := .accept [], note := "a where clause that reads no option stays a where condition" }
vector bracketTcpTwoOptionsNested := {
  id := "bracket-tcp-two-options-nested",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := [.cmp mssNested .eq (.int 1460), .cmp ⟨[("options", none), ("WS", none), ("shift", none)]⟩ .eq (.int 7)] }] },
  packet := mssWsPkt, expected := .accept [] }
vector bracketTcpTwoOptionsValid := {
  id := "bracket-tcp-two-options-valid",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := tcpValidPred :: tcpTwoPreds }] },
  packet := tcpOpts (mssOpt 1460 ++ [3, 3, 7, 1] ++ [99, 1, 0, 0]), expected := .reject,
  note := "a malformed TLV leaves the layer with no options (D-029)" }
vector bracketTcpTwoOptionsAltUdp := {
  id := "bracket-tcp-two-options-alt-udp",
  ast := { layers := [P "eth", P "ipv4", .alt [{ name := "tcp", preds := tcpTwoPreds }, { name := "udp" }]], cond := some tcpValid },
  packet := eth 0x0800 ++ ipv4 17 ++ udp 1234 53 ++ payload 5, expected := .reject,
  note := "udp matched: the where term on tcp is false, so folding the tcp bracket keeps the verdict" }
vector bracketTcpTwoOptionsAltTcp := {
  id := "bracket-tcp-two-options-alt-tcp",
  ast := { layers := [P "eth", P "ipv4", .alt [{ name := "tcp", preds := tcpTwoPreds }, { name := "udp" }]], cond := some tcpValid },
  packet := mssWsPkt, expected := .accept [] }
def tcpDport := Arith.field ⟨[("tcp", none), ("dport", none)]⟩
vector bracketTcpTwoOptionsWhereDportMiss := {
  id := "bracket-tcp-two-options-where-dport-miss",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := tcpTwoPreds }], cond := some (cmp tcpDport .eq (k 81)) },
  packet := mssWsPkt, expected := .reject, note := "the options match, the where condition after them does not" }
vector bracketTcpTwoOptionsWhereNotOr := {
  id := "bracket-tcp-two-options-where-not-or",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := tcpTwoPreds }],
           cond := some (.or (.not (cmp tcpDport .eq (k 80))) (cmp (.field ⟨[("ipv4", none), ("ttl", none)]⟩) .eq (k 1))) },
  packet := mssWsPkt, expected := .reject, note := "dport is 80 and ttl 64: the rest is false" }
vector bracketTcpTwoOptionsValidAccept := {
  id := "bracket-tcp-two-options-valid-accept",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := tcpValidPred :: tcpTwoPreds }] },
  packet := mssWsPkt, expected := .accept [] }
-- A repeated option: the last occurrence is the one a field reads.
def mssTwiceWs (first second : Nat) : Packet := tcpOpts (mssOpt first ++ mssOpt second ++ [3, 3, 7, 1])
vector bracketTcpTwoOptionsRepeatedLast := {
  id := "bracket-tcp-two-options-repeated-last", ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := tcpTwoPreds }] },
  packet := mssTwiceWs 1400 1460, expected := .accept [] }
vector bracketTcpTwoOptionsRepeatedFirst := {
  id := "bracket-tcp-two-options-repeated-first", ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := tcpTwoPreds }] },
  packet := mssTwiceWs 1460 1400, expected := .reject, note := "only the first MSS is 1460; the last one, 1400, decides" }
vector whereTcpTwoOptionsRepeatedFirst := tcpW (.and (cmp mss .eq (k 1460)) (cmp wsShift .eq (k 7))) (mssTwiceWs 1460 1400)
  "where-tcp-two-options-repeated-first" .reject (note := "the where form reads the last MSS too")
def tcpTwoOpt : Layer := .proto { name := "tcp", preds := tcpTwoPreds, quant := .opt }
vector bracketTcpTwoOptionsOptionalWhere := {
  id := "bracket-tcp-two-options-optional-where", ast := { layers := [P "eth", P "ipv4", tcpTwoOpt], cond := some (cmp tcpDport .eq (k 80)) },
  packet := mssWsPkt, expected := .accept [] }
vector bracketTcpTwoOptionsOptionalAbsent := {
  id := "bracket-tcp-two-options-optional-absent", ast := { layers := [P "eth", P "ipv4", tcpTwoOpt], cond := some (cmp tcpDport .eq (k 80)) },
  packet := eth 0x0800 ++ ipv4 17 ++ udp 1234 53 ++ payload 5, expected := .reject,
  note := "no tcp: the bracket is skipped, the where atom on tcp is false (D-003)" }
def udpNoTcp : Packet := eth 0x0800 ++ ipv4 17 ++ udp 1234 53 ++ payload 5
vector bracketTcpTwoOptionsOptionalNoWhere := {
  id := "bracket-tcp-two-options-optional-no-where", ast := { layers := [P "eth", P "ipv4", tcpTwoOpt] },
  packet := udpNoTcp, expected := .accept [], note := "no tcp: the bracket is skipped and the filter matches" }
-- With no where term on the optional layer, the folded bracket is checked
-- where the layer is present only.
vector bracketTcpTwoOptionsOptionalPresent := {
  id := "bracket-tcp-two-options-optional-present", ast := { layers := [P "eth", P "ipv4", tcpTwoOpt] },
  packet := mssWsPkt, expected := .accept [] }
vector bracketTcpTwoOptionsOptionalWsAbsent := {
  id := "bracket-tcp-two-options-optional-ws-absent", ast := { layers := [P "eth", P "ipv4", tcpTwoOpt] },
  packet := tcpOpts (mssOpt 1460), expected := .reject }
vector bracketTcpTwoOptionsOptionalMalformed := {
  id := "bracket-tcp-two-options-optional-malformed", ast := { layers := [P "eth", P "ipv4", tcpTwoOpt] },
  packet := tcpOpts (mssOpt 1460 ++ [3, 3, 7, 1] ++ [99, 1, 0, 0]), expected := .reject,
  note := "a malformed TLV leaves tcp with no options (D-029), so the bracket fails" }
vector bracketTcpTwoOptionsOptionalNotWhere := {
  id := "bracket-tcp-two-options-optional-not-where", ast := { layers := [P "eth", P "ipv4", tcpTwoOpt], cond := some (.not (cmp tcpDport .eq (k 80))) },
  packet := udpNoTcp, expected := .accept [], note := "the where atom on the absent tcp is false and negated" }
vector bracketTcpTwoOptionsOptionalNotWherePresent := {
  id := "bracket-tcp-two-options-optional-not-where-present", ast := { layers := [P "eth", P "ipv4", tcpTwoOpt], cond := some (.not (cmp tcpDport .eq (k 80))) },
  packet := mssWsPkt, expected := .reject }
def tcpTwoOrUdp : Layer := .alt [{ name := "tcp", preds := tcpTwoPreds }, { name := "udp" }]
vector bracketTcpTwoOptionsOptionalNotWherePresentHit := {
  id := "bracket-tcp-two-options-optional-not-where-present-hit", ast := { layers := [P "eth", P "ipv4", tcpTwoOpt], cond := some (.not (cmp tcpDport .eq (k 81))) },
  packet := mssWsPkt, expected := .accept [] }
vector bracketTcpTwoOptionsOptionalNoOptions := {
  id := "bracket-tcp-two-options-optional-no-options", ast := { layers := [P "eth", P "ipv4", tcpTwoOpt] },
  packet := eth 0x0800 ++ ipv4 6 ++ tcp 12345 80 ++ payload 5, expected := .reject, note := "tcp is present with no options, so the bracket fails" }
vector bracketTcpTwoOptionsAltNoWhereTcp := {
  id := "bracket-tcp-two-options-alt-no-where-tcp", ast := { layers := [P "eth", P "ipv4", .alt [{ name := "tcp", preds := tcpTwoPreds }, { name := "udp" }]] },
  packet := mssWsPkt, expected := .accept [] }
vector bracketTcpTwoOptionsAltNoWhere := {
  id := "bracket-tcp-two-options-alt-no-where", ast := { layers := [P "eth", P "ipv4", tcpTwoOrUdp] },
  packet := udpNoTcp, expected := .accept [], note := "udp matched, so the tcp bracket never runs" }
vector bracketTcpTwoOptionsAltNoWhereWsWrong := {
  id := "bracket-tcp-two-options-alt-no-where-ws-wrong", ast := { layers := [P "eth", P "ipv4", tcpTwoOrUdp] },
  packet := tcpOpts (mssOpt 1460 ++ [3, 3, 8, 1]), expected := .reject }
def sackBlockBr (n : Nat) (fieldName : String) : FieldPath :=
  ⟨[("options", none), ("SACK", none), ("blocks", some (.nat n)), (fieldName, none)]⟩
def sackBlocksPkt (blocks : List (Nat × Nat)) : Packet :=
  tcpOpts ([1, 1, 5, UInt8.ofNat (2 + 8 * blocks.length)] ++ (blocks.map (fun (l, r) => be 4 l ++ be 4 r)).flatten)
vector bracketSackNested := {
  id := "bracket-tcp-sack-nested", ast := tcpOptPred (.cmp (sackBlockBr 0 "left") .eq (.int 5)),
  packet := sackBlocksPkt [(5, 9)], expected := .accept [] }
vector bracketSackNestedSecond := {
  id := "bracket-tcp-sack-nested-second", ast := tcpOptPred (.cmp (sackBlockBr 1 "right") .gt (.int 25)),
  packet := sackBlocksPkt [(5, 9), (20, 30)], expected := .accept [] }
def sackOneBlockNops : Packet := tcpOpts ([1, 1, 5, 10] ++ be 4 5 ++ be 4 9 ++ [1, 1, 1, 1, 1, 1, 1, 1])
vector bracketSackNestedAbsent := {
  id := "bracket-tcp-sack-nested-past-count", ast := tcpOptPred (.cmp (sackBlockBr 1 "left") .eq (.int 0x01010101)),
  packet := sackOneBlockNops, expected := .reject,
  note := "one block: entry 1 is absent although the NOPs after the option read 0x01010101 (D-031)" }
vector bracketSackNestedAbsentNe := {
  id := "bracket-tcp-sack-nested-past-count-ne", ast := tcpOptPred (.cmp (sackBlockBr 1 "left") .ne (.int 7)),
  packet := sackOneBlockNops, expected := .reject, note := "`!=` on an absent entry is false too" }
vector typBracketSackBareIter := {
  id := "typ-bracket-tcp-sack-bare-iterator", ast := tcpOptPred (.cmp ⟨[("blocks", none), ("left", none)]⟩ .eq (.int 5)),
  expected := .illTyped "tcp.blocks is reached through tcp.options.sack" }
vector typBracketSackBare := {
  id := "typ-bracket-tcp-sack-bare", ast := tcpOptPred (.cmp ⟨[("blocks", some (.nat 0)), ("left", none)]⟩ .eq (.int 5)),
  expected := .illTyped "tcp.blocks is reached through tcp.options.sack" }
vector typWhereSackBare := {
  id := "typ-where-tcp-sack-bare",
  ast := { layers := chain3, cond := some (cmp (.field ⟨[("tcp", none), ("blocks", some (.nat 0)), ("left", none)]⟩) .eq (k 5)) },
  expected := .illTyped "tcp.blocks is reached through tcp.options.sack" }
vector bracketRRAddrNested := {
  id := "bracket-ipv4-rr-addr-nested",
  ast := { layers := [P "eth", .proto { name := "ipv4", preds := [.cmp ⟨[("options", none), ("RR", none), ("addrs", some (.nat 1)), ("addr", none)]⟩ .eq (.ipv4 0x0a00000a)] }, P "tcp"] },
  packet := rrPkt, expected := .accept [] }
def rrOpt (ptr : Nat) : Packet := [7, 4, UInt8.ofNat ptr, 0]
def ipipRR (outer inner : Option Nat) : Packet :=
  let hdr (proto : Nat) (rr : Option Nat) : Packet := match rr with
    | some p => ipv4 proto (ihl := 6) (options := rrOpt p)
    | none => ipv4 proto
  eth 0x0800 ++ hdr 4 outer ++ hdr 6 inner ++ tcp 12345 80 ++ payload 5
def rrPointerRepeated : Filter :=
  { layers := [P "eth", .proto { name := "ipv4", preds := [.cmp ⟨[("rr", none), ("pointer", none)]⟩ .eq (.int 4)], quant := .range 1 (some 2) }, P "tcp"] }
vector bracketOptionRepeated := {
  id := "bracket-option-repeated", ast := rrPointerRepeated, packet := ipipRR (some 4) (some 4), expected := .accept [] }
vector bracketOptionRepeatedInner := {
  id := "bracket-option-repeated-inner-miss", ast := rrPointerRepeated, packet := ipipRR (some 4) (some 8), expected := .reject,
  note := "every instance reads its own option: the inner RR pointer is 8" }
vector bracketOptionRepeatedInnerAbsent := {
  id := "bracket-option-repeated-inner-absent", ast := rrPointerRepeated, packet := ipipRR (some 4) none, expected := .reject,
  note := "the inner header has no RR; the outer's slot does not leak into it" }
vector typBracketValidSegment := {
  id := "typ-bracket-opts-valid-segment",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := [.optionsValid ⟨[("opts", none)]⟩] }] },
  expected := .illTyped "unsupported: tcp[opts.valid]" }
vector typBracketValidSrv6 := {
  id := "typ-bracket-segments-valid-srv6",
  ast := { layers := [P "eth", P "ipv6", .proto { name := "srv6", preds := [.optionsValid ⟨[("segments", none)]⟩] }, P "tcp"] },
  expected := .illTyped "srv6 has no option region whose faults are skipped; segments.valid needs one (@kunai_option_region[on_fault=skip])" }
vector typBracketValidNoRegion := {
  id := "typ-bracket-opts-valid-no-region",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "udp", preds := [tcpValidPred] }] },
  expected := .illTyped "udp has no option region whose faults are skipped; options.valid needs one (@kunai_option_region[on_fault=skip])" }
vector typOptsValidNoRegion := {
  id := "typ-opts-valid-no-region", ast := { layers := [P "eth", P "ipv4", P "udp"], cond := some (.optionsValid ⟨[("udp", none), ("options", none)]⟩) },
  expected := .illTyped "udp has no option region whose faults are skipped; udp.options.valid needs one (@kunai_option_region[on_fault=skip])" }

-- geneve options (D-029) ----------------------------------------------------

/-- geneve header with `optLen` 4-byte words of options, carrying an
Ethernet payload. -/
def geneveHdr (optLen : Nat) : Packet := [UInt8.ofNat optLen, 0] ++ be 2 0x6558 ++ be 3 100 ++ [0]
def geneveOvn (egress : Nat) : Packet := be 2 0x0102 ++ [0x80, 1] ++ be 2 1 ++ be 2 egress
def geneveUnknown : Packet := be 2 0x0000 ++ [0x01, 1] ++ be 4 0
def genevePkt (optLen : Nat) (opts : Packet) : Packet :=
  eth 0x0800 ++ ipv4 17 ++ udp 1234 6081 ++ geneveHdr optLen ++ opts ++ payload 5
def geneveL : List Layer := [P "eth", P "ipv4", P "udp", P "geneve"]
def ovnExists := Where.fieldExists ⟨[("geneve", none), ("options", none), ("OVN", none)]⟩
def geneveValid := Where.optionsValid ⟨[("geneve", none), ("options", none)]⟩
vector geneveOvnHit := {
  id := "geneve-opt-ovn", ast := { layers := geneveL, cond := some ovnExists },
  packet := genevePkt 2 (geneveOvn 42), expected := .accept [] }
vector geneveMalformedAfter := {
  id := "geneve-opt-malformed-after-ovn", ast := { layers := geneveL, cond := some ovnExists },
  packet := genevePkt 4 (geneveOvn 42 ++ geneveUnknown), expected := .reject,
  note := "D-029: an unknown option after OVN makes the region malformed; OVN is gone too" }
vector geneveMalformedBefore := {
  id := "geneve-opt-malformed-before-ovn", ast := { layers := geneveL, cond := some (.not geneveValid) },
  packet := genevePkt 4 (geneveUnknown ++ geneveOvn 42), expected := .accept [] }
/-- OVN option with its 32-bit value spelled out: rsv(1) ++ ingress(15) ++
egress(16). -/
def geneveOvnPorts (rsv ingress egress : Nat) : Packet :=
  be 2 0x0102 ++ [0x80, 1] ++ be 2 (rsv * 0x8000 + ingress) ++ be 2 egress
def ovnField (f : String) (sl : Option Index := none) :=
  Arith.field ⟨[("geneve", none), ("options", none), ("OVN", none), (f, sl)]⟩
def ovnBracket (p : Predicate) : Filter :=
  { layers := [P "eth", P "ipv4", P "udp", .proto { name := "geneve", preds := [p] }] }
vector geneveOvnIngress := {
  id := "geneve-opt-ovn-ingress", ast := { layers := geneveL, cond := some (cmp (ovnField "ingress_port") .eq (k 7)) },
  packet := genevePkt 2 (geneveOvnPorts 1 7 0xffff), expected := .accept [],
  note := "ingress_port is bits 33..48 of the option; rsv and egress are set around it" }
vector geneveOvnIngressMiss := {
  id := "geneve-opt-ovn-ingress-miss", ast := { layers := geneveL, cond := some (cmp (ovnField "ingress_port") .eq (k 7)) },
  packet := genevePkt 2 (geneveOvnPorts 0 0x4007 0), expected := .reject }
vector geneveOvnIngressBehind := {
  id := "geneve-opt-ovn-ingress-behind", ast := { layers := geneveL, cond := some (cmp (ovnField "ingress_port") .gt (k 0x4000)) },
  packet := genevePkt 4 (geneveOvn 1 ++ geneveOvnPorts 1 0x4001 0), expected := .accept [],
  note := "the last OVN option wins; its ingress port is read off its recorded position" }
vector geneveOvnRsv := {
  id := "geneve-opt-ovn-rsv", ast := { layers := geneveL, cond := some (cmp (ovnField "rsv") .eq (k 1)) },
  packet := genevePkt 2 (geneveOvnPorts 1 0 0), expected := .accept [] }
vector geneveOvnRsvClear := {
  id := "geneve-opt-ovn-rsv-clear", ast := { layers := geneveL, cond := some (cmp (ovnField "rsv") .eq (k 1)) },
  packet := genevePkt 2 (geneveOvnPorts 0 0x7fff 0xffff), expected := .reject }
vector geneveOvnIngressSlice := {
  id := "geneve-opt-ovn-ingress-slice", ast := { layers := geneveL, cond := some (cmp (ovnField "ingress_port" (some (.slice 0 7))) .eq (k 0x40)) },
  packet := genevePkt 2 (geneveOvnPorts 1 0x40ff 0), expected := .accept [],
  note := "the slice counts from the field's first bit, bit 33 of the option" }
vector geneveOvnIngressAbsentNe := {
  id := "geneve-opt-ovn-ingress-absent-ne", ast := { layers := geneveL, cond := some (cmp (ovnField "ingress_port") .ne (k 7)) },
  packet := genevePkt 0 [], expected := .reject,
  note := "D-027: an absent option makes the atom false, != included" }
vector geneveOvnBracketIngress := {
  id := "bracket-geneve-ovn-ingress", ast := ovnBracket (.cmp ⟨[("ovn", none), ("ingress_port", none)]⟩ .eq (.int 0x7fff)),
  packet := genevePkt 2 (geneveOvnPorts 1 0x7fff 0), expected := .accept [] }
vector geneveOvnBracketRsv := {
  id := "bracket-geneve-ovn-rsv", ast := ovnBracket (.cmp ⟨[("ovn", none), ("rsv", none)]⟩ .eq (.int 1)),
  packet := genevePkt 2 (geneveOvnPorts 0 0x7fff 0xffff), expected := .reject }
vector geneveMalformedChainOn := {
  id := "geneve-opt-malformed-chain-on", ast := { layers := geneveL, cond := some (cmp (fld "udp" "dport") .eq (k 6081)) },
  packet := genevePkt 4 (geneveUnknown ++ geneveOvn 42), expected := .accept [],
  note := "D-029: the chain goes on whatever the options are" }
vector geneveRegionPastEnd := {
  id := "geneve-opt-region-past-end", ast := { layers := geneveL, cond := some (cmp (fld "udp" "dport") .eq (k 6081)) },
  packet := eth 0x0800 ++ ipv4 17 ++ udp 1234 6081 ++ geneveHdr 8 ++ geneveOvn 42, expected := .reject,
  note := "the declared region does not fit in the packet: a bounds failure, not a malformed region" }
vector geneveValidEmpty := {
  id := "geneve-opts-valid-empty", ast := { layers := geneveL, cond := some geneveValid },
  packet := genevePkt 0 [], expected := .accept [] }
vector bracketValidGeneve := {
  id := "bracket-opts-valid-geneve",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "geneve", preds := [tcpValidPred] }] },
  packet := genevePkt 4 (geneveUnknown ++ geneveOvn 42), expected := .reject }

-- IPv6 extension headers ---------------------------------------------------

def ipv6L : List Layer := [P "eth", P "ipv6", P "tcp"]
def exts0 := Arith.field ⟨[("ipv6", none), ("exts", some (.nat 0)), ("next_header", none)]⟩
def exts1 := Arith.field ⟨[("ipv6", none), ("exts", some (.nat 1)), ("next_header", none)]⟩
def extsIter := Arith.field ⟨[("ipv6", none), ("exts", none), ("next_header", none)]⟩
def hbhTcp : Packet := ipv6With 0 (ipv6Ext 6)
-- D-039: `capture headers` does not count the extension header the parser walked.
vector capHeadersIPv6Ext := {
  id := "cap-headers-ipv6-ext", ast := { layers := [P "eth", P "ipv6", P "tcp"], captures := [{ spec := .headers }] },
  packet := hbhTcp, expected := .accept [(0, 74)],
  note := "D-039: 14 + 40 + 20; the 8-byte Hop-by-Hop header is walked but not counted, so the record ends 8 bytes inside tcp (cursor 82)" }
vector capHeadersPlusIPv6Ext := {
  id := "cap-headers-plus-ipv6-ext", ast := { layers := [P "eth", P "ipv6", P "tcp"], captures := [{ spec := .headersPlus 8 }] },
  packet := hbhTcp, expected := .accept [(0, 82)], note := "D-039: headers+8 reaches the end of tcp on this frame by coincidence of the sizes" }
def twoExts : Packet := ipv6With 0 (ipv6Ext 60 ++ ipv6Ext 6)

vector ipv6Hbh := {
  id := "ipv6-ext-hbh", ast := { layers := ipv6L }, packet := hbhTcp, expected := .accept [],
  note := "@kunai_writeback: ipv6.next_header becomes 6 so tcp dispatches" }
vector ipv6TwoExts := {
  id := "ipv6-ext-two", ast := { layers := ipv6L }, packet := twoExts, expected := .accept [] }
vector ipv6ExtLong := {
  id := "ipv6-ext-hdr-ext-len", ast := { layers := ipv6L }, packet := ipv6With 0 (ipv6Ext 6 2), expected := .accept [],
  note := "hdr_ext_len = 2: a 24-byte extension" }
vector ipv6ExtTooLong := {
  id := "ipv6-ext-len-exceeds-packet", ast := { layers := ipv6L }, packet := ipv6With 0 ([6, 0xff] ++ List.replicate 6 0 ++ tcp 1 80), expected := .reject }
vector ipv6ExtsIndex := {
  id := "ipv6-exts-index", ast := { layers := ipv6L, cond := some (cmp exts0 .eq (k 60)) }, packet := twoExts, expected := .accept [] }
vector ipv6ExtsIndex1 := {
  id := "ipv6-exts-index-1", ast := { layers := ipv6L, cond := some (cmp exts1 .eq (k 6)) }, packet := twoExts, expected := .accept [] }
def longExts : Packet := ipv6With 0 (ipv6Ext 60 (len := 1) ++ ipv6Ext 6)
vector ipv6ExtsIndexAfterLong := {
  id := "ipv6-exts-index-after-long-ext", ast := { layers := ipv6L, cond := some (cmp exts1 .eq (k 6)) }, packet := longExts,
  expected := .accept [], note := "entry 1 starts after the 16-byte first ext (Go walks the entries before a static index at read time)" }
vector ipv6ExtsAnyAfterLong := {
  id := "ipv6-exts-any-after-long-ext", ast := { layers := ipv6L, cond := some (.any (cmp extsIter .eq (k 6))) }, packet := longExts,
  expected := .accept [] }
vector ipv6ExtsDynamicLong := {
  id := "ipv6-exts-dynamic-index-var-len",
  ast := { layers := ipv6L, cond := some (cmp (Arith.field ⟨[("ipv6", none), ("exts", some (.field ["ipv6", "hop_limit"])), ("next_header", none)]⟩) .eq (k 6)) },
  packet := eth 0x86DD ++ ipv6 0 (hopLimit := 0) ++ ipv6Ext 6 ++ tcp 12345 80 ++ payload 5, expected := .accept [],
  note := "a dynamic index into variable-length entries (Go walks the entries up to the push bound and stops at the indexed one)" }
vector ipv6ExtsDynamicLongSecond := {
  id := "ipv6-exts-dynamic-index-var-len-second",
  ast := { layers := ipv6L, cond := some (cmp (Arith.field ⟨[("ipv6", none), ("exts", some (.field ["ipv6", "hop_limit"])), ("next_header", none)]⟩) .eq (k 6)) },
  packet := eth 0x86DD ++ ipv6 0 (hopLimit := 1) ++ ipv6Ext 60 (len := 1) ++ ipv6Ext 6 ++ tcp 12345 80 ++ payload 5, expected := .accept [],
  note := "index 1 behind a 16-byte first ext" }
/-- `ipv6.exts[ipv6.hop_limit].next_header`: hop_limit doubles as the index. -/
def extsHop : Arith := Arith.field ⟨[("ipv6", none), ("exts", some (.field ["ipv6", "hop_limit"])), ("next_header", none)]⟩
vector ipv6ExtsDynamicLongAbsent := {
  id := "ipv6-exts-dynamic-index-var-len-absent",
  ast := { layers := ipv6L, cond := some (cmp extsHop .eq (k 6)) },
  packet := eth 0x86DD ++ ipv6 0 (hopLimit := 1) ++ ipv6Ext 6 ++ tcp 0x0600 80 ++ payload 5, expected := .reject,
  note := "D-031: index 1 with one entry pushed ⇒ absent ⇒ false (tcp.sport = 0x0600 would read as next_header 6 without the push count guard)" }
def fiveExts : Packet := ipv6Ext 60 ++ ipv6Ext 60 ++ ipv6Ext 60 ++ ipv6Ext 60 ++ ipv6Ext 6
vector ipv6ExtsDynamicLongLast := {
  id := "ipv6-exts-dynamic-index-var-len-last",
  ast := { layers := ipv6L, cond := some (cmp extsHop .eq (k 6)) },
  packet := eth 0x86DD ++ ipv6 0 (hopLimit := 4) ++ fiveExts ++ tcp 12345 80 ++ payload 5, expected := .accept [],
  note := "index 4 is the last entry the depth cap admits (Go: the unrolled walk's final step, reached by fall-through)" }
vector ipv6ExtsDynamicLongLastMiss := {
  id := "ipv6-exts-dynamic-index-var-len-last-miss",
  ast := { layers := ipv6L, cond := some (cmp extsHop .eq (k 60)) },
  packet := eth 0x86DD ++ ipv6 0 (hopLimit := 4) ++ fiveExts ++ tcp 12345 80 ++ payload 5, expected := .reject,
  note := "the walk lands on entry 4 (next_header 6), not on one of the earlier entries (60)" }
def exts4 := Arith.field ⟨[("ipv6", none), ("exts", some (.nat 4)), ("next_header", none)]⟩
vector ipv6ExtsIndex4 := {
  id := "ipv6-exts-index-4", ast := { layers := ipv6L, cond := some (cmp exts4 .eq (k 6)) }, packet := ipv6With 0 fiveExts,
  expected := .accept [], note := "entry 4 exists only after four loop iterations, the depth cap" }
vector ipv6ExtsIndex4Not := {
  id := "ipv6-exts-index-4-not", ast := { layers := ipv6L, cond := some (.not (cmp exts4 .eq (k 6))) }, packet := ipv6With 0 fiveExts,
  expected := .reject, note := "a verifier that covers one loop iteration only takes entry 4 for absent and accepts" }
vector ipv6ExtsDynamicLongBeyond := {
  id := "ipv6-exts-dynamic-index-var-len-beyond",
  ast := { layers := ipv6L, cond := some (cmp extsHop .eq (k 60)) },
  packet := eth 0x86DD ++ ipv6 0 (hopLimit := 6) ++ fiveExts ++ tcp 12345 80 ++ payload 5, expected := .reject,
  note := "D-031: index 6 past the five pushed entries ⇒ absent, although the stack's capacity is 8" }
vector ipv6ExtsDynamicLongSlot := {
  id := "ipv6-exts-dynamic-index-var-len-slot",
  ast := { layers := [P "eth", Pq "vlan" .opt, P "ipv6", P "tcp"], cond := some (cmp extsHop .eq (k 6)) },
  packet := eth 0x8100 ++ vlan 100 0x86DD ++ ipv6 0 (hopLimit := 1) ++ ipv6Ext 60 (len := 1) ++ ipv6Ext 6 ++ tcp 12345 80 ++ payload 5, expected := .accept [],
  note := "ipv6 behind an optional layer: Go anchors the walk on the layer's runtime entry slot" }
vector ipv6ExtsDynamicLongSlotAbsent := {
  id := "ipv6-exts-dynamic-index-var-len-slot-absent",
  ast := { layers := [P "eth", Pq "vlan" .opt, P "ipv6", P "tcp"], cond := some (cmp extsHop .eq (k 6)) },
  packet := eth 0x8100 ++ vlan 100 0x86DD ++ ipv6 0 (hopLimit := 2) ++ ipv6Ext 60 (len := 1) ++ ipv6Ext 6 ++ tcp 0x0600 80 ++ payload 5, expected := .reject,
  note := "D-031 on the slot-anchored walk: index 2 with two entries pushed ⇒ absent" }
-- Bracket predicates on aux fields (issue 17): resolved like a where clause scoped to the layer.
def ipv6Br (ρ : Predicate) : List Layer := [P "eth", .proto { name := "ipv6", preds := [ρ] }, P "tcp"]
def extsBr (i : Nat) : FieldPath := ⟨[("exts", some (.nat i)), ("next_header", none)]⟩
vector ipv6ExtsBracket := {
  id := "ipv6-exts-bracket-index", ast := { layers := ipv6Br (.cmp (extsBr 1) .eq (.int 6)) }, packet := twoExts, expected := .accept [],
  note := "T-FieldStackStatic inside a bracket; Go guards the index by the push count after the walk (D-031)" }
vector ipv6ExtsBracketAbsent := {
  id := "ipv6-exts-bracket-index-absent", ast := { layers := ipv6Br (.cmp (extsBr 1) .eq (.int 6)) },
  packet := ipv6With 0 (ipv6Ext 6) (sport := 0x0600), expected := .reject, note := "D-031 in a bracket: entry 1 was not extracted ⇒ false" }
vector ipv6ExtsBracketLong := {
  id := "ipv6-exts-bracket-after-long-ext", ast := { layers := ipv6Br (.cmp (extsBr 1) .eq (.int 6)) }, packet := longExts, expected := .accept [] }
vector ipv6ExtsBracketDynamic := {
  id := "ipv6-exts-bracket-dynamic-index",
  ast := { layers := ipv6Br (.cmp ⟨[("exts", some (.field ["ipv6", "hop_limit"])), ("next_header", none)]⟩ .eq (.int 6)) },
  expected := .illTyped "stack ipv6.exts needs a constant index inside a bracket predicate (a dynamic index needs a where clause)" }
vector ipv6ExtsBracketIter := {
  id := "ipv6-exts-bracket-iterator", ast := { layers := ipv6Br (.cmp ⟨[("exts", none), ("next_header", none)]⟩ .eq (.int 6)) },
  expected := .illTyped "stack ipv6.exts needs a constant index inside a bracket predicate" }
vector ipv6ExtsBracketInAbsent := {
  id := "ipv6-exts-bracket-in-absent", ast := { layers := ipv6Br (.inList (extsBr 1) [.int 6, .int 60]) },
  packet := ipv6With 0 (ipv6Ext 6) (sport := 0x0600), expected := .reject, note := "D-031 for `in [...]` in a bracket: the entry is absent ⇒ false" }
vector ipv6ExtsBracketInLong := {
  id := "ipv6-exts-bracket-in-after-long-ext", ast := { layers := ipv6Br (.inList (extsBr 1) [.int 6, .int 60]) }, packet := longExts, expected := .accept [] }
-- `in @set` on a walked entry (D-036 with D-031): the key is read from the entry the walk placed.
def nhSet (width : Nat) (members : List Nat) : SetDecl := { name := "nh", width, members }
vector predInSetExtsWalked := {
  id := "pred-inset-exts-walked", ast := { layers := ipv6Br (.inSet (extsBr 1) "nh") }, sets := [nhSet 8 [6]], packet := longExts,
  expected := .accept [], note := "entry 1 starts after the 16-byte first ext; its next_header 6 is a key of @nh" }
vector predInSetExtsAbsent := {
  id := "pred-inset-exts-absent", ast := { layers := ipv6Br (.inSet (extsBr 1) "nh") }, sets := [nhSet 8 [6]],
  packet := ipv6With 0 (ipv6Ext 6) (sport := 0x0600), expected := .reject, note := "D-031: the entry is absent, so the predicate is false before any lookup" }
vector typPredInSetExtsWidth := {
  id := "typ-pred-inset-exts-width", ast := { layers := ipv6Br (.inSet (extsBr 1) "nh") }, sets := [nhSet 16 [6]], packet := longExts,
  expected := .illTyped "set @nh keys are bit<16>, ipv6.exts[1].next_header extracts bit<8>" }
vector ipv6ExtsSliceLong := {
  id := "ipv6-exts-index-slice-after-long-ext",
  ast := { layers := ipv6L, cond := some (cmp (Arith.field ⟨[("ipv6", none), ("exts", some (.nat 1)), ("next_header", some (.slice 4 8))]⟩) .eq (k 6)) },
  packet := longExts, expected := .accept [], note := "a bit slice of a walked entry's field: low nibble of next_header 6" }
vector ipv6ExtsBracketSliceLong := {
  id := "ipv6-exts-bracket-slice-after-long-ext",
  ast := { layers := ipv6Br (.cmp ⟨[("exts", some (.nat 1)), ("next_header", some (.slice 0 4))]⟩ .eq (.int 0)) },
  packet := longExts, expected := .accept [], note := "high nibble of next_header 6 is 0" }
vector gtpExtsBracket := {
  id := "gtp-exts-bracket",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "gtp", preds := [.cmp ⟨[("exts", some (.nat 0)), ("ext_type", none)]⟩ .eq (.int 1)] }, P "ipv4", P "tcp"] },
  packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExt 1 0), expected := .accept [],
  note := "Go evaluates the bracket after the walk when it indexes a push-counted stack, as for a write-back protocol" }
vector gtpExtsBracketAbsent := {
  id := "gtp-exts-bracket-absent",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "gtp", preds := [.cmp ⟨[("exts", some (.nat 1)), ("ext_type", none)]⟩ .eq (.int 0)] }, P "ipv4", P "tcp"] },
  packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExt 1 0), expected := .reject,
  note := "D-031: one ext pushed, entry 1 is absent; the inner ipv4 bytes there read as ext_type 0, so a missing count guard would accept" }
vector gtpExtsBracketNone := {
  id := "gtp-exts-bracket-none",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "gtp", preds := [.cmp ⟨[("exts", some (.nat 0)), ("ext_type", none)]⟩ .eq (.int 0)] }, P "ipv4", P "tcp"] },
  packet := gtpPkt (gtpHdr 0), expected := .reject,
  note := "D-031: no option block, so the walk pushes nothing and entry 0 is absent (Go: the count slot starts at 0; the inner ipv4 bytes would read as ext_type 0)" }
def gtpMixed (teid : Int) : List Layer :=
  [P "eth", P "ipv4", P "udp",
   .proto { name := "gtp", preds := [.cmp (f "teid") .eq (.int teid), .cmp ⟨[("exts", some (.nat 1)), ("ext_type", none)]⟩ .eq (.int 7)] },
   P "ipv4", .proto { name := "tcp", preds := [.cmp (f "dport") .eq (.int 80)] }]
vector gtpExtsBracketMixed := {
  id := "gtp-exts-bracket-mixed", ast := { layers := gtpMixed 1 },
  packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExt 1 0x85 (extLength := 2) ++ gtpExt 7 0), expected := .accept [],
  note := "a primary-header predicate next to an index behind an 8-byte ext, and a predicate on a later layer (Go: teid before the walk, exts[1] after it, R4 restored for tcp)" }
vector gtpExtsBracketMixedMiss := {
  id := "gtp-exts-bracket-mixed-miss", ast := { layers := gtpMixed 2 },
  packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExt 1 0x85 (extLength := 2) ++ gtpExt 7 0), expected := .reject,
  note := "the primary-header predicate fails" }
vector predInSetGtpExtsWalked := {
  id := "pred-inset-gtp-exts-walked",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "gtp", preds := [.inSet ⟨[("exts", some (.nat 1)), ("ext_type", none)]⟩ "types"] }, P "ipv4", P "tcp"] },
  sets := [{ name := "types", width := 16, members := [7] }],
  packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExt 1 0x85 (extLength := 2) ++ gtpExt 7 0), expected := .accept [],
  note := "a two-byte key from the entry behind an 8-byte ext: the walk scales ext_length by 4" }
vector predInSetGeneveVni := {
  id := "pred-inset-geneve-vni",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "geneve", preds := [.inSet (f "vni") "vnis"] }] },
  sets := [{ name := "vnis", width := 32, members := [100] }], packet := genevePkt 0 [], expected := .accept [],
  note := "geneve.vni is 24 bits like vxlan.vni: a bit<32> key" }
vector ipv6ExtsIndexAbsent := {
  id := "ipv6-exts-index-absent", ast := { layers := ipv6L, cond := some (cmp exts1 .eq (k 6)) }, packet := ipv6With 0 (ipv6Ext 6) (sport := 0x0600),
  expected := .reject, note := "D-031: entry 1 was not extracted ⇒ false (Go: the push count slot guards the static index; tcp.sport = 0x0600 would otherwise look like next_header 6)" }
vector ipv6NextHeaderWhere := {
  id := "ipv6-next-header-writeback-where", ast := { layers := ipv6L, cond := some (cmp (fld "ipv6" "next_header") .eq (k 6)) },
  packet := hbhTcp, expected := .accept [], note := "where sees the written-back next_header" }
vector ipv6NextHeaderBracket := {
  id := "ipv6-next-header-writeback-bracket",
  ast := { layers := [P "eth", .proto { name := "ipv6", preds := [.cmp (f "next_header") .eq (.int 6)] }, P "tcp"] }, packet := hbhTcp,
  expected := .accept [], note := "D-032: bracket predicates run after aux-extract (σ'), so they see the written-back next_header" }
def altV6L (last : String) : List Layer := [P "eth", .alt [{ name := "ipv4" }, { name := "ipv6" }], P last]
vector altIPv6MemberWriteBack := {
  id := "alt-ipv6-member-writeback", ast := { layers := altV6L "tcp" }, packet := hbhTcp, expected := .accept [],
  note := "the ipv6 member's dispatch of tcp sees the written-back next_header (6), not the wire byte (0)" }
vector altIPv6MemberWriteBackWhere := {
  id := "alt-ipv6-member-writeback-where", ast := { layers := altV6L "tcp", cond := some (cmp (fld "ipv6" "next_header") .eq (k 6)) },
  packet := hbhTcp, expected := .accept [] }
vector altIPv6MemberWriteBackMiss := {
  id := "alt-ipv6-member-writeback-udp-miss", ast := { layers := altV6L "udp" }, packet := hbhTcp, expected := .reject,
  note := "the written-back value is 6, so udp (17) misses" }
vector ipv6FiveExts := {
  id := "ipv6-ext-five-at-depth", ast := { layers := ipv6L }, packet := ipv6With 0 (ipv6Ext 60 ++ ipv6Ext 60 ++ ipv6Ext 60 ++ ipv6Ext 60 ++ ipv6Ext 6),
  expected := .accept [], note := "D-026: IPV6_MAX_DEPTH = 4 loop iterations after the first extension" }
vector ipv6SixExts := {
  id := "ipv6-ext-six-exceeds-depth", ast := { layers := ipv6L }, packet := ipv6With 0 (ipv6Ext 60 ++ ipv6Ext 60 ++ ipv6Ext 60 ++ ipv6Ext 60 ++ ipv6Ext 60 ++ ipv6Ext 6),
  expected := .reject, note := "D-026: the cap accepts after 5 extensions with next_header = 60, so tcp misses" }
vector ipv6AnyExts := {
  id := "ipv6-exts-any", ast := { layers := ipv6L, cond := some (.any (cmp extsIter .eq (k 60))) }, packet := twoExts,
  expected := .accept [], note := "any ranges over the 2 extracted entries (D-031); Go's unroll agrees here because a hit comes first" }
vector ipv6AllExts := {
  id := "ipv6-exts-all", ast := { layers := ipv6L, cond := some (.all (cmp extsIter .ne (k 1))) }, packet := twoExts,
  expected := .accept [], note := "D-031: all ranges over the 2 extracted entries (Go: the unroll skips entries past the push count)" }
-- The bpf_loop walk reads every extension after the first: a cut or a
-- malformed one there rejects, as the first does.
vector ipv6SecondExtTruncated := {
  id := "ipv6-ext-second-truncated", ast := { layers := [P "eth", P "ipv6"] },
  packet := eth 0x86DD ++ ipv6 0 ++ ipv6Ext 60 ++ [6, 0, 0, 0], expected := .reject,
  note := "the frame ends 4 bytes into the second extension" }
vector ipv6SecondExtTailTruncated := {
  id := "ipv6-ext-second-tail-truncated", ast := { layers := [P "eth", P "ipv6"] },
  packet := eth 0x86DD ++ ipv6 0 ++ ipv6Ext 60 ++ (ipv6Ext 6 3).take 16, expected := .reject,
  note := "hdr_ext_len 3 makes the second extension 32 bytes; the frame holds 16" }
-- A slice of an entry field that starts or ends off a byte boundary reads
-- the entry's own bytes, not a rounded-up window past them.
def optsExt : Packet := [6, 0, 0xAB, 0xCD, 0xEF, 0x12, 0x34, 0x56]
def extsOpts (i lo hi : Nat) : Arith := Arith.field ⟨[("ipv6", none), ("exts", some (.nat i)), ("_opts", some (.slice lo hi))]⟩
vector ipv6ExtsOptsUnalignedFrameEnd := {
  id := "ipv6-exts-opts-unaligned-slice-frame-end",
  ast := { layers := [P "eth", P "ipv6"], cond := some (cmp (extsOpts 0 0 44) .eq (k 0xABCDEF12345)) },
  packet := eth 0x86DD ++ ipv6 0 ++ optsExt, expected := .accept [],
  note := "the frame ends with the extension; an 8-byte window from _opts would run 2 bytes past it" }
vector ipv6ExtsOptsUnalignedSecond := {
  id := "ipv6-exts-opts-unaligned-slice-second",
  ast := { layers := ipv6L, cond := some (cmp (extsOpts 1 4 48) .eq (k 0xBCDEF123456)) },
  packet := ipv6With 0 (ipv6Ext 60 ++ optsExt), expected := .accept [],
  note := "the second entry is read off its walked address: the low 44 bits of its 6 option bytes" }

-- SRv6 -----------------------------------------------------------------------

def srv6L : List Layer := [P "eth", P "ipv6", P "srv6", P "tcp"]
def seg (i : Index) := FieldPath.mk [("srv6", none), ("segments", some i), ("addr", none)]
def segIter := FieldPath.mk [("srv6", none), ("segments", none), ("addr", none)]
def s1 : Nat := 0xfc000000000000000000000000000001
def s2 : Nat := 0xfc000000000000000000000000000002
def srv6Two : Packet := srv6Pkt 1 [s1, s2]
vector capHeadersSrv6 := {
  id := "cap-headers-srv6", ast := { layers := [P "eth", P "ipv6", P "srv6", P "tcp"], captures := [{ spec := .headers }] },
  packet := srv6Two, expected := .accept [(0, 82)],
  note := "D-039: 14 + 40 + 8 + 20; the two 16-byte segments the parser walked are not counted (cursor 114)" }

vector srv6TruncatedFails := {
  id := "srv6-segments-truncated-fails", ast := { layers := [P "eth", P "ipv6", P "srv6"] },
  packet := eth 0x86DD ++ ipv6 43 ++ srv6Hdr 59 1 ++ be 16 s1 ++ be 8 0, expected := .reject,
  note := "D-029: srv6.p4 says @kunai_option_region[on_fault=fail]; a segment list cut short rejects, it does not become empty" }
vector typSrv6NoValid := {
  id := "typ-srv6-segments-valid", ast := { layers := srv6L, cond := some (.optionsValid ⟨[("srv6", none), ("segments", none)]⟩) },
  packet := srv6Two, expected := .illTyped "srv6 has no option region whose faults are skipped; srv6.segments.valid needs one (@kunai_option_region[on_fault=skip])",
  note := "on_fault=fail: a fault rejects the packet, so there is nothing for .valid to report" }
vector geneveVersionOne := {
  id := "geneve-version-one", ast := { layers := geneveL, cond := some (cmp (fld "udp" "dport") .eq (k 6081)) },
  packet := eth 0x0800 ++ ipv4 17 ++ udp 1234 6081 ++ [0x40 + 2, 0] ++ be 2 0x6558 ++ be 3 100 ++ [0] ++ geneveOvn 42 ++ payload 5,
  expected := .reject, note := "a fault in the header itself (version 1), before the option region: rejects" }
vector srv6SegWideLit := {
  id := "srv6-segments-wide-lit", ast := { layers := srv6L, cond := some (cmp (.field (seg (.nat 1))) .eq (.wide s2)) },
  packet := srv6Two, expected := .accept [],
  note := "a 16-byte segment is an Int<128> operand like ipv6.dst; the same value as srv6-segments-static, written as int<128>(…)" }
vector srv6Chain := {
  id := "srv6-chain", ast := { layers := srv6L }, packet := srv6Two, expected := .accept [] }
vector srv6Static := {
  id := "srv6-segments-static", ast := { layers := srv6L, cond := some (.litCmp (seg (.nat 1)) .eq (.ipv6 s2)) }, packet := srv6Two, expected := .accept [] }
vector srv6Dynamic := {
  id := "srv6-segments-dynamic", ast := { layers := srv6L, cond := some (.litCmp (seg (.field ["srv6", "last_entry"])) .eq (.ipv6 s2)) }, packet := srv6Two, expected := .accept [] }
vector srv6Any := {
  id := "srv6-segments-any", ast := { layers := srv6L, cond := some (.any (.litCmp segIter .eq (.ipv6 s1))) }, packet := srv6Two, expected := .accept [] }
-- A label on a `{0,0}` layer read inside any(): only that atom is false.
def srv6AfterEmptyVlan : List Layer :=
  [P "eth", .proto { name := "vlan", label := some "v", quant := .range 0 (some 0) }, P "ipv6", P "srv6", P "tcp"]
def vTciOne : Where := .arith (.field ⟨[("v", none), ("tci", none)]⟩) .eq (.const 1)
vector srv6AnyEmptyLabel := {
  id := "srv6-segments-any-empty-label", ast := { layers := srv6AfterEmptyVlan, cond := some (.any (.or (.litCmp segIter .eq (.ipv6 s1)) vTciOne)) },
  packet := srv6Two, expected := .accept [] }
vector srv6AnyEmptyLabelMiss := {
  id := "srv6-segments-any-empty-label-miss", ast := { layers := srv6AfterEmptyVlan, cond := some (.any (.or (.litCmp segIter .eq (.ipv6 7)) vTciOne)) },
  packet := srv6Two, expected := .reject }
-- A sliced literal inside any()/all(): the bytes of the slice, not the
-- first bytes of the entry.
def segIterSlice (lo hi : Nat) := FieldPath.mk [("srv6", none), ("segments", none), ("addr", some (.slice lo hi))]
def srv6TwoLow20 : Packet := srv6Pkt 1 [s1, 0xfc000000000000000000000000000020]
vector srv6AnySliceIPv4 := {
  id := "srv6-segments-any-slice-ipv4", ast := { layers := srv6L, cond := some (.any (.litCmp (segIterSlice 96 128) .eq (.ipv4 0x20))) },
  packet := srv6TwoLow20, expected := .accept [], note := "the low 32 bits of fc00::20 are 0.0.0.32" }
vector srv6AnySliceIPv4Miss := {
  id := "srv6-segments-any-slice-ipv4-miss", ast := { layers := srv6L, cond := some (.any (.litCmp (segIterSlice 96 128) .eq (.ipv4 0x21))) },
  packet := srv6TwoLow20, expected := .reject }
vector srv6AnySliceMac := {
  id := "srv6-segments-any-slice-mac", ast := { layers := srv6L, cond := some (.any (.litCmp (segIterSlice 80 128) .eq (.mac 0x20))) },
  packet := srv6TwoLow20, expected := .accept [] }
vector srv6AnySliceUnalignedMac := {
  id := "srv6-segments-any-slice-unaligned-mac", ast := { layers := srv6L, cond := some (.any (.litCmp (segIterSlice 76 124) .eq (.mac 2))) },
  packet := srv6TwoLow20, expected := .accept [], note := "a slice off byte boundaries takes the unrolled walk" }
vector srv6AllSliceIPv4 := {
  id := "srv6-segments-all-slice-ipv4", ast := { layers := srv6L, cond := some (.all (.litCmp (segIterSlice 0 32) .eq (.ipv4 0xfc000000))) },
  packet := srv6TwoLow20, expected := .accept [], note := "every segment starts with fc00::" }
vector srv6AllSliceMiddle := {
  id := "srv6-segments-all-slice-middle", ast := { layers := srv6L, cond := some (.all (.litCmp (segIterSlice 64 96) .eq (.ipv4 0))) },
  packet := srv6TwoLow20, expected := .accept [], note := "bytes 8..11 of both segments are zero" }
vector srv6AllSliceIPv4Miss := {
  id := "srv6-segments-all-slice-ipv4-miss", ast := { layers := srv6L, cond := some (.all (.litCmp (segIterSlice 96 128) .eq (.ipv4 0x20))) },
  packet := srv6TwoLow20, expected := .reject, note := "fc00::1 ends in 0.0.0.1" }
vector srv6All := {
  id := "srv6-segments-all-false", ast := { layers := srv6L, cond := some (.all (.litCmp segIter .eq (.ipv6 s1))) }, packet := srv6Two, expected := .reject }
vector srv6AllCidr := {
  id := "srv6-segments-all-cidr", ast := { layers := srv6L, cond := some (.all (.litCmp segIter .eq (.cidr6 0xfc000000000000000000000000000000 8))) }, packet := srv6Two, expected := .accept [] }
vector srv6IndexAbsent := {
  id := "srv6-segments-index-absent", ast := { layers := srv6L, cond := some (.litCmp (seg (.nat 2)) .ne (.ipv6 s1)) }, packet := srv6Two,
  expected := .reject, note := "D-031: entry 2 was not extracted ⇒ false even for !=" }
-- A /0 literal reads no address, but the atom still needs its entry.
vector srv6IndexCidr0Absent := {
  id := "srv6-segments-index-cidr0-absent", ast := { layers := srv6L, cond := some (.litCmp (seg (.nat 2)) .eq (.cidr6 0 0)) }, packet := srv6Two,
  expected := .reject, note := "D-031: ::/0 holds every address, but entry 2 was not extracted ⇒ false" }
vector srv6IndexCidr0AbsentNot := {
  id := "srv6-segments-index-cidr0-absent-not", ast := { layers := srv6L, cond := some (.not (.litCmp (seg (.nat 2)) .eq (.cidr6 0 0))) }, packet := srv6Two,
  expected := .accept [] }
vector srv6AnyCidr0Not := {
  id := "srv6-segments-any-cidr0-not", ast := { layers := srv6L, cond := some (.not (.any (.litCmp segIter .eq (.cidr6 0 0)))) }, packet := srv6Two,
  expected := .reject, note := "both entries are in ::/0" }
vector typWhereNestedTwoStacks := {
  id := "typ-where-nested-quant-two-stacks",
  ast := { layers := srv6L, cond := some (.any (.and (cmp extsIter .eq (k 43)) (.all (.litCmp segIter .eq (.ipv6 s1))))) },
  packet := srv6Two, expected := .illTyped "any/all iterates a single aux header stack" }
def segLeft := seg (.field ["srv6", "segments_left"])
vector srv6DynamicAtCount := {
  id := "srv6-segments-dynamic-at-count", ast := { layers := srv6L, cond := some (.litCmp segLeft .ne (.ipv6 s1)) },
  packet := srv6Pkt 1 [s1, s2] (segsLeft := 2), expected := .reject,
  note := "D-031 for a dynamic index: segments_left = 2 = last_entry + 1 names an entry that was not extracted ⇒ false even for !=; the 16 bytes at that position belong to the tcp header" }
vector srv6DynamicLast := {
  id := "srv6-segments-dynamic-last", ast := { layers := srv6L, cond := some (.litCmp segLeft .eq (.ipv6 s2)) },
  packet := srv6Pkt 1 [s1, s2] (segsLeft := 1), expected := .accept [],
  note := "segments_left = 1 = last_entry is the last extracted entry: the index is in range" }
vector srv6OptDynamicAtCount := {
  id := "srv6-opt-segments-dynamic-at-count", ast := { layers := [P "eth", P "ipv6", Pq "srv6" .opt, P "tcp"], cond := some (.litCmp segLeft .ne (.ipv6 s1)) },
  packet := srv6Pkt 1 [s1, s2] (segsLeft := 2), expected := .reject,
  note := "the optional layer is present and the index is at the count: absent, false for != (the layer guard and the count guard share the verdict)" }
vector srv6OptDynamicLast := {
  id := "srv6-opt-segments-dynamic-last", ast := { layers := [P "eth", P "ipv6", Pq "srv6" .opt, P "tcp"], cond := some (.litCmp segLeft .ne (.ipv6 s1)) },
  packet := srv6Pkt 1 [s1, s2] (segsLeft := 1), expected := .accept [] }
def segLow (i : Nat) : FieldPath := ⟨[("srv6", none), ("segments", some (.nat i)), ("addr", some (.slice 64 128))]⟩
def segHigh (i : Nat) : FieldPath := ⟨[("srv6", none), ("segments", some (.nat i)), ("addr", some (.slice 0 64))]⟩
vector srv6StaticSliceHigh := {
  id := "srv6-segments-static-slice-high", ast := { layers := srv6L, cond := some (cmp (.field (segHigh 0)) .eq (k 0xfc00000000000000)) },
  packet := srv6Two, expected := .accept [], note := "the high 64 bits of segments[0] (fc00::1)" }
vector srv6StaticSliceArith := {
  id := "srv6-segments-static-slice-arith", ast := { layers := srv6L, cond := some (cmp (.field (segLow 1)) .eq (.bin .add (.field (segLow 0)) (k 1))) },
  packet := srv6Two, expected := .accept [], note := "sliced halves as arithmetic operands: low(fc00::2) == low(fc00::1) + 1" }
vector srv6StaticSliceNibble := {
  id := "srv6-segments-static-slice-nibble", ast := { layers := srv6L, cond := some (cmp (.field ⟨[("srv6", none), ("segments", some (.nat 1)), ("addr", some (.slice 124 128))]⟩) .eq (k 2)) },
  packet := srv6Two, expected := .accept [], note := "a sub-byte slice of a segment: the low nibble of fc00::2 is 2" }
vector srv6StaticSlice := {
  id := "srv6-segments-static-slice", ast := { layers := srv6L, cond := some (cmp (.field (segLow 1)) .eq (k 2)) },
  packet := srv6Two, expected := .accept [], note := "the low 64 bits of segments[1] (fc00::2) behind a static index" }
vector srv6StaticSliceAbsent := {
  id := "srv6-segments-static-slice-absent", ast := { layers := srv6L, cond := some (cmp (.field (segLow 1)) .ne (k 2)) },
  packet := srv6Pkt 0 [s1], expected := .reject, note := "D-031: entry 1 was not extracted, the sliced read is absent too" }
def segBr (i : Nat) : FieldPath := ⟨[("segments", some (.nat i)), ("addr", none)]⟩
def srv6Br (ρ : Predicate) : List Layer := [P "eth", P "ipv6", .proto { name := "srv6", preds := [ρ] }, P "tcp"]
vector srv6BracketIndexAbsent := {
  id := "srv6-segments-bracket-index-absent", ast := { layers := srv6Br (.cmp (segBr 1) .ne (.ipv6 s1)) },
  packet := srv6Pkt 0 [s1], expected := .reject,
  note := "D-031 in a bracket on a stack with a count field: entry 1 was not extracted (last_entry = 0) ⇒ false even for !=" }
vector srv6BracketIndex := {
  id := "srv6-segments-bracket-index", ast := { layers := srv6Br (.cmp (segBr 1) .eq (.ipv6 s2)) },
  packet := srv6Two, expected := .accept [] }
vector srv6BracketSlice := {
  id := "srv6-segments-bracket-slice", ast := { layers := srv6Br (.cmp ⟨[("segments", some (.nat 1)), ("addr", some (.slice 64 128))]⟩ .eq (.int 2)) },
  packet := srv6Two, expected := .accept [] }
vector srv6BracketSliceAbsent := {
  id := "srv6-segments-bracket-slice-absent", ast := { layers := srv6Br (.cmp ⟨[("segments", some (.nat 1)), ("addr", some (.slice 64 128))]⟩ .ne (.int 2)) },
  packet := srv6Pkt 0 [s1], expected := .reject, note := "D-031 in a bracket: the sliced read of an entry that was not extracted is false, for != too" }
-- `in [...]` over a segment: address and CIDR alternatives, absent entry false.
vector srv6BracketInList := {
  id := "srv6-segments-bracket-in-list", ast := { layers := srv6Br (.inList (segBr 1) [.ipv6 s1, .ipv6 s2]) },
  packet := srv6Two, expected := .accept [] }
vector srv6BracketInListCidr := {
  id := "srv6-segments-bracket-in-list-cidr", ast := { layers := srv6Br (.inList (segBr 1) [.ipv6 s1, .cidr6 0xfc000000000000000000000000000000 16]) },
  packet := srv6Two, expected := .accept [], note := "segments[1] = fc00::2 is in fc00::/16" }
vector srv6BracketInListAbsent := {
  id := "srv6-segments-bracket-in-list-absent", ast := { layers := srv6Br (.inList (segBr 1) [.ipv6 s1, .ipv6 s2]) },
  packet := srv6Pkt 0 [s1], expected := .reject, note := "D-031: an entry past last_entry is absent, so no alternative matches" }
vector srv6BracketInListRange := {
  id := "srv6-segments-bracket-in-list-range", ast := { layers := srv6Br (.inList (segBr 1) [.range 3 5, .ipv6 s2]) },
  packet := srv6Pkt 1 [s1, 4], expected := .accept [], note := "segments[1] = ::4 is in the range" }
vector srv6BracketInListRangeMiss := {
  id := "srv6-segments-bracket-in-list-range-miss", ast := { layers := srv6Br (.inList (segBr 1) [.ipv6 s1, .range 3 5]) },
  packet := srv6Two, expected := .reject, note := "fc00::2 is above 5 and is not fc00::1" }
def segUnaligned : FieldPath := ⟨[("segments", some (.nat 1)), ("addr", some (.slice 76 124))]⟩
vector srv6BracketUnalignedSliceMac := {
  id := "srv6-segments-bracket-unaligned-slice-mac-literal", ast := { layers := srv6Br (.cmp segUnaligned .eq (.mac 0)) },
  packet := srv6Two, expected := .accept [], note := "bits 76..124 of fc00::2 are all zero" }
vector srv6BracketUnalignedSliceMacMiss := {
  id := "srv6-segments-bracket-unaligned-slice-mac-literal-miss", ast := { layers := srv6Br (.cmp segUnaligned .eq (.mac 0)) },
  packet := srv6Pkt 1 [s1, 0xfc000000000000000000000000000020], expected := .reject, note := "bits 76..124 of fc00::20 are 00:00:00:00:00:02" }
vector srv6BracketUnalignedSliceMacAbsent := {
  id := "srv6-segments-bracket-unaligned-slice-mac-literal-absent", ast := { layers := srv6Br (.cmp segUnaligned .ne (.mac 0)) },
  packet := srv6Pkt 0 [s1], expected := .reject, note := "D-031: entry 1 was not extracted, so the read is false for != too" }
def segUnalignedW (idx : Index) : FieldPath := ⟨[("srv6", none), ("segments", some idx), ("addr", some (.slice 76 124))]⟩
vector srv6WhereUnalignedSliceMacNeAbsent := {
  id := "srv6-segments-where-unaligned-slice-mac-ne-absent", ast := { layers := srv6L, cond := some (.litCmp (segUnalignedW (.nat 1)) .ne (.mac 2)) },
  packet := srv6Pkt 0 [s1], expected := .reject, note := "D-031: entry 1 was not extracted, so the atom is false for != too" }
vector srv6WhereUnalignedSliceMacNotAbsent := {
  id := "srv6-segments-where-unaligned-slice-mac-not-absent", ast := { layers := srv6L, cond := some (.not (.litCmp (segUnalignedW (.nat 1)) .eq (.mac 2))) },
  packet := srv6Pkt 0 [s1], expected := .accept [] }
vector srv6WhereUnalignedSliceMacDynamic := {
  id := "srv6-segments-where-unaligned-slice-mac-dynamic", ast := { layers := srv6L, cond := some (.litCmp (segUnalignedW (.field ["srv6", "last_entry"])) .eq (.mac 2)) },
  packet := srv6Pkt 1 [s1, 0xfc000000000000000000000000000020], expected := .accept [] }
vector srv6WhereUnalignedSliceMacDynamicMiss := {
  id := "srv6-segments-where-unaligned-slice-mac-dynamic-miss", ast := { layers := srv6L, cond := some (.litCmp (segUnalignedW (.field ["srv6", "last_entry"])) .eq (.mac 2)) },
  packet := srv6Two, expected := .reject }
vector srv6WhereUnalignedSliceMac := {
  id := "srv6-segments-where-unaligned-slice-mac-literal",
  ast := { layers := [P "eth", P "ipv6", P "srv6", P "tcp"], cond := some (.litCmp ⟨[("srv6", none), ("segments", some (.nat 1)), ("addr", some (.slice 76 124))]⟩ .eq (.mac 2)) },
  packet := srv6Pkt 1 [s1, 0xfc000000000000000000000000000020], expected := .accept [] }
-- A segment slice straddling 9 bytes: static and dynamic index, bracket.
def segSlice (i : Index) (lo hi : Nat) : Arith := .field ⟨[("srv6", none), ("segments", some i), ("addr", some (.slice lo hi))]⟩
vector srv6NineByteStatic := {
  id := "srv6-segments-slice-nine-byte-static", ast := { layers := srv6L, cond := some (cmp (segSlice (.nat 1) 4 68) .eq (k 0xc000000000000000)) },
  packet := srv6Two, expected := .accept [] }
vector srv6NineByteDynamic := {
  id := "srv6-segments-slice-nine-byte-dynamic", ast := { layers := srv6L, cond := some (cmp (segSlice (.field ["srv6", "last_entry"]) 60 124) .eq (k 2)) },
  packet := srv6TwoLow20, expected := .accept [], note := "bits 60..124 of fc00::20 are 2" }
vector srv6NineByteDynamicMiss := {
  id := "srv6-segments-slice-nine-byte-dynamic-miss", ast := { layers := srv6L, cond := some (cmp (segSlice (.field ["srv6", "last_entry"]) 60 124) .eq (k 2)) },
  packet := srv6Two, expected := .reject }
vector srv6NineByteBracket := {
  id := "srv6-segments-bracket-slice-nine-byte", ast := { layers := srv6Br (.cmp ⟨[("segments", some (.nat 1)), ("addr", some (.slice 60 124))]⟩ .eq (.int 2)) },
  packet := srv6TwoLow20, expected := .accept [] }
vector srv6BracketSliceWide := {
  id := "srv6-segments-bracket-slice-wide-constant", ast := { layers := srv6Br (.cmp ⟨[("segments", some (.nat 1)), ("addr", some (.slice 0 64))]⟩ .eq (.int 0xfc00000000000000)) },
  packet := srv6Two, expected := .accept [], note := "a 64-bit constant in a bracket" }
vector srv6BracketSliceInListIPv4 := {
  id := "srv6-segments-bracket-slice-in-list-ipv4", ast := { layers := srv6Br (.inList ⟨[("segments", some (.nat 1)), ("addr", some (.slice 96 128))]⟩ [.ipv4 1, .ipv4 2]) },
  packet := srv6Two, expected := .accept [], note := "the low 32 bits of fc00::2 are 0.0.0.2" }
-- Ordered IPv6 compares on a segment (aux field): the same order, absent entry false.
vector srv6BracketOrdered := {
  id := "srv6-segments-bracket-ordered", ast := { layers := srv6Br (.cmp (segBr 1) .lt (.ipv6 (s2 + 1))) },
  packet := srv6Two, expected := .accept [] }
vector srv6BracketOrderedBoundary := {
  id := "srv6-segments-bracket-ordered-boundary", ast := { layers := srv6Br (.cmp (segBr 1) .lt (.ipv6 s2)) },
  packet := srv6Two, expected := .reject }
vector srv6BracketOrderedAbsent := {
  id := "srv6-segments-bracket-ordered-absent", ast := { layers := srv6Br (.cmp (segBr 1) .lt (.ipv6 (s2 + 1))) },
  packet := srv6Pkt 0 [s1], expected := .reject, note := "D-031: an entry past last_entry is absent" }
-- Network literals against a sliced segment: typed by the slice width.
def segLow32 (i : Nat) : FieldPath := ⟨[("srv6", none), ("segments", some (.nat i)), ("addr", some (.slice 96 128))]⟩
vector typSrv6SliceIPv6Lit := {
  id := "typ-ipv6-literal-slice-width-aux", ast := { layers := srv6L, cond := some (.litCmp (segLow 1) .eq (.ipv6 s2)) },
  packet := srv6Two, expected := .illTyped "ipv6 literal requires an Int<128> field", note := "a 64-bit half of a segment is an Int<64>" }
vector typSrv6BracketSliceIPv6Lit := {
  id := "typ-ipv6-literal-slice-width-aux-bracket", ast := { layers := srv6Br (.cmp ⟨[("segments", some (.nat 1)), ("addr", some (.slice 64 128))]⟩ .eq (.ipv6 s2)) },
  packet := srv6Two, expected := .illTyped "ipv6 literal requires an Int<128> field" }
vector srv6SliceIPv4Lit := {
  id := "srv6-segments-slice-ipv4-literal", ast := { layers := srv6L, cond := some (.litCmp (segLow32 1) .eq (.ipv4 2)) },
  packet := srv6Two, expected := .accept [], note := "the low 32 bits of fc00::2 are 0.0.0.2" }
vector srv6SliceIPv4LitMiss := {
  id := "srv6-segments-slice-ipv4-literal-miss", ast := { layers := srv6L, cond := some (.litCmp (segLow32 0) .eq (.ipv4 2)) },
  packet := srv6Two, expected := .reject, note := "segments[0] ends in 1" }
vector srv6SliceIPv4LitAbsent := {
  id := "srv6-segments-slice-ipv4-literal-absent", ast := { layers := srv6L, cond := some (.litCmp (segLow32 1) .ne (.ipv4 2)) },
  packet := srv6Pkt 0 [s1], expected := .reject, note := "D-031: entry 1 was not extracted" }
def segLastLow32 : FieldPath := ⟨[("srv6", none), ("segments", some (.field ["srv6", "last_entry"])), ("addr", some (.slice 96 128))]⟩
vector srv6DynSliceIPv4Lit := {
  id := "srv6-segments-dynamic-slice-ipv4-literal", ast := { layers := srv6L, cond := some (.litCmp segLastLow32 .eq (.ipv4 2)) },
  packet := srv6Two, expected := .accept [], note := "the low 32 bits behind a runtime index" }
vector srv6DynSliceIPv4LitNe := {
  id := "srv6-segments-dynamic-slice-ipv4-literal-ne", ast := { layers := srv6L, cond := some (.litCmp segLastLow32 .ne (.ipv4 2)) },
  packet := srv6Two, expected := .reject, note := "!= on the matching word behind a runtime index (Go once inverted this arm)" }
vector srv6DynSliceIPv4LitNeOther := {
  id := "srv6-segments-dynamic-slice-ipv4-literal-ne-other", ast := { layers := srv6L, cond := some (.litCmp segLastLow32 .ne (.ipv4 1)) },
  packet := srv6Two, expected := .accept [] }
vector srv6DynSliceMacLit := {
  id := "srv6-segments-dynamic-slice-mac-literal",
  ast := { layers := srv6L, cond := some (.litCmp ⟨[("srv6", none), ("segments", some (.field ["srv6", "last_entry"])), ("addr", some (.slice 80 128))]⟩ .eq (.mac 2)) },
  packet := srv6Two, expected := .accept [], note := "the low 48 bits of fc00::2 as a MAC literal behind a runtime index" }
vector srv6BracketFullSliceIPv6Lit := {
  id := "srv6-segments-bracket-full-slice-ipv6-literal", ast := { layers := srv6Br (.cmp ⟨[("segments", some (.nat 1)), ("addr", some (.slice 0 128))]⟩ .eq (.ipv6 s2)) },
  packet := srv6Two, expected := .accept [], note := "a full-width slice of a segment in a bracket is the segment" }
vector srv6BracketSliceIPv4Lit := {
  id := "srv6-segments-bracket-slice-ipv4-literal", ast := { layers := srv6Br (.cmp ⟨[("segments", some (.nat 1)), ("addr", some (.slice 96 128))]⟩ .eq (.ipv4 2)) },
  packet := srv6Two, expected := .accept [] }
vector srv6OverCap := {
  id := "srv6-over-capacity", ast := { layers := srv6L }, packet := srv6Pkt 8 (List.replicate 9 s1), expected := .accept [],
  note := "9 segments, capacity 8: the walk keeps 8, steps over the 9th inside the declared region, and tcp follows" }
def nineSegs : Packet := srv6Pkt 8 (List.replicate 8 s1 ++ [s2])
vector srv6OverCapAnyKept := {
  id := "srv6-over-capacity-any-kept", ast := { layers := srv6L, cond := some (.any (.litCmp segIter .eq (.ipv6 s1))) },
  packet := nineSegs, expected := .accept [] }
vector srv6OverCapAnyDropped := {
  id := "srv6-over-capacity-any-dropped", ast := { layers := srv6L, cond := some (.any (.litCmp segIter .eq (.ipv6 s2))) },
  packet := nineSegs, expected := .reject, note := "the 9th segment was not kept, so any() cannot see it" }
vector srv6OverCapAll := {
  id := "srv6-over-capacity-all", ast := { layers := srv6L, cond := some (.all (.litCmp segIter .eq (.ipv6 s1))) },
  packet := srv6Pkt 8 (List.replicate 9 s1), expected := .reject,
  note := "all 9 segments are s1, but only 8 were kept: all() is false on a truncated stack" }
vector srv6OverCapNotAll := {
  id := "srv6-over-capacity-not-all", ast := { layers := srv6L, cond := some (.not (.all (.litCmp segIter .eq (.ipv6 s1)))) },
  packet := srv6Pkt 8 (List.replicate 9 s1), expected := .accept [] }
-- 14 + 40 + 8 + 16*n + 20 bytes through the end of the TCP header.
-- The 512-byte BPF input fits the complete header at n = 26 but not 27.
def srv6Port80 : Filter := { layers := srv6L, cond := some (cmp (fld "tcp" "dport") .eq (k 80)) }
set_option maxRecDepth 65536 in
vector srv6WithinScratch := {
  id := "srv6-within-scratch-window", ast := srv6Port80,
  packet := srv6Pkt 25 (List.replicate 26 s1) ++ payload 32, expected := .accept [],
  note := "TCP ends at byte 498. Payload beyond the filter window does not affect acceptance." }
set_option maxRecDepth 65536 in
vector srv6TcpPastScratch := {
  id := "srv6-tcp-past-scratch-window", ast := srv6Port80,
  packet := srv6Pkt 26 (List.replicate 27 s1), expected := .reject,
  note := "TCP ends at byte 514, beyond the BPF filter window." }
set_option maxRecDepth 65536 in
vector srv6PastScratch := {
  id := "srv6-past-scratch-window", ast := srv6Port80,
  packet := srv6Pkt 29 (List.replicate 30 s1), expected := .reject,
  note := "The SRH itself extends past the BPF filter window." }

-- Without the host limit the same filter can read the entire TCP header.
set_option maxRecDepth 65536 in
example : eval {} vocab srv6Port80 srv6TcpPastScratch.packet = .accept [] := by decide

set_option maxRecDepth 16384 in
vector srv6TenSegs := {
  id := "srv6-ten-segments", ast := { layers := srv6L, cond := some (cmp (fld "tcp" "dport") .eq (k 80)) },
  packet := srv6Pkt 9 (List.replicate 10 s1), expected := .accept [],
  note := "the walk stops at MAX_DEPTH, but the region ends at (last_entry + 1) × 16: tcp is where the header says" }
set_option maxRecDepth 16384 in
vector srv6TwelveSegs := {
  id := "srv6-twelve-segments", ast := { layers := srv6L, cond := some (cmp (fld "tcp" "dport") .eq (k 80)) },
  packet := srv6Pkt 11 (List.replicate 12 s1), expected := .accept [] }
vector srv6OverstatedLastEntry := {
  id := "srv6-last-entry-overstated", ast := { layers := srv6L },
  packet := srv6Pkt 9 (List.replicate 9 s1), expected := .reject,
  note := "last_entry says 10 segments, the packet has 9: tcp would start 16 bytes later and runs past the packet" }
vector srv6OverCapAllOrTrue := {
  id := "srv6-over-capacity-all-or-true", ast := { layers := srv6L, cond := some (.all (.or (.litCmp segIter .eq (.ipv6 s2)) (.boolLit true))) },
  packet := srv6Pkt 8 (List.replicate 9 s1), expected := .reject,
  note := "a true body does not make all() true on a truncated stack" }
vector srv6AbsentAllTrue := {
  id := "srv6-absent-all-true", ast := { layers := [P "eth", P "ipv6", Pq "srv6" .opt, P "tcp"], cond := some (.all (.or (.litCmp segIter .eq (.ipv6 s1)) (.boolLit true))) },
  packet := ipv6TCP, expected := .reject, note := "D-003: all() over the stack of an absent layer is false, even with a true body" }
vector srv6AtCapAll := {
  id := "srv6-at-capacity-all", ast := { layers := srv6L, cond := some (.all (.litCmp segIter .eq (.ipv6 s1))) },
  packet := srv6Pkt 7 (List.replicate 8 s1), expected := .accept [],
  note := "exactly as many segments as the stack holds: nothing truncated, all() decides" }
vector srv6OverCapIndex := {
  id := "srv6-over-capacity-index", ast := { layers := srv6L, cond := some (.litCmp (seg (.nat 7)) .eq (.ipv6 s1)) },
  packet := nineSegs, expected := .accept [] }
vector srv6OverCapLastEntry := {
  id := "srv6-over-capacity-last-entry", ast := { layers := srv6L, cond := some (cmp (fld "srv6" "last_entry") .eq (k 8)) },
  packet := nineSegs, expected := .accept [] }
vector srv6AtCap := {
  id := "srv6-at-capacity", ast := { layers := srv6L }, packet := srv6Pkt 7 (List.replicate 8 s1), expected := .accept [] }

-- GTP --------------------------------------------------------------------------

def gtpL : List Layer := [P "eth", P "ipv4", P "udp", P "gtp", P "ipv4", P "tcp"]
/-- `n` GTP extension headers, the last one ending the chain. -/
def gtpExtChain (n : Nat) : Packet :=
  ((List.range n).map fun i => gtpExt 1 (if i + 1 == n then 0 else 0x85)).flatten
set_option maxRecDepth 16384 in
vector gtpEightExts := {
  id := "gtp-eight-extensions", ast := { layers := gtpL },
  packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExtChain 8), expected := .accept [] }
set_option maxRecDepth 16384 in
vector gtpNineExts := {
  id := "gtp-nine-extensions", ast := { layers := gtpL },
  packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExtChain 9), expected := .accept [],
  note := "the walk can push 1 + GTP_MAX_DEPTH = 9 extensions and the stack holds 9 (the loader requires it outside a declared region)" }
set_option maxRecDepth 16384 in
vector gtpTenExts := {
  id := "gtp-ten-extensions", ast := { layers := gtpL },
  packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExtChain 10), expected := .reject,
  note := "D-026: the walk stops after MAX_DEPTH; the tenth extension is read as the inner layer, which does not dispatch" }

def gtpExists := Where.fieldExists ⟨[("gtp", none), ("opt", none)]⟩
def gtpNextExt := Arith.field ⟨[("gtp", none), ("opt", none), ("next_ext", none)]⟩
def gtpExt0 := Arith.field ⟨[("gtp", none), ("exts", some (.nat 0)), ("ext_type", none)]⟩

vector gtpPlain := {
  id := "gtp-plain", ast := { layers := gtpL }, packet := gtpPkt (gtpHdr 0), expected := .accept [] }
vector gtpOptExists := {
  id := "gtp-opt-exists", ast := { layers := gtpL, cond := some gtpExists }, packet := gtpPkt (gtpHdr 2 ++ gtpOpt 0), expected := .accept [] }
vector gtpOptAbsent := {
  id := "gtp-opt-exists-absent", ast := { layers := gtpL, cond := some gtpExists }, packet := gtpPkt (gtpHdr 0), expected := .reject }
vector gtpOptField := {
  id := "gtp-opt-field", ast := { layers := gtpL, cond := some (cmp gtpNextExt .eq (k 0)) }, packet := gtpPkt (gtpHdr 2 ++ gtpOpt 0), expected := .accept [] }
vector gtpOptFieldAbsent := {
  id := "gtp-opt-field-absent", ast := { layers := gtpL, cond := some (cmp gtpNextExt .eq (k 0)) }, packet := gtpPkt (gtpHdr 0), expected := .reject, note := "D-027" }
vector gtpExtDynamicIndex := {
  id := "gtp-ext-dynamic-index",
  ast := { layers := gtpL, cond := some (cmp (Arith.field ⟨[("gtp", none), ("exts", some (.field ["gtp", "msg_type"])), ("ext_type", none)]⟩) .eq (k 2)) },
  packet := gtpPkt (gtpHdr 4 (msgType := 1) ++ gtpOpt 0x85 ++ gtpExt 1 0x85 (extLength := 2) ++ gtpExt 2 0), expected := .accept [],
  note := "msg_type = 1 indexes the second extension behind an 8-byte first one (variable-length walk, scale 4 with min_total)" }
vector gtpExtLongFirst := {
  id := "gtp-ext-after-long-ext",
  ast := { layers := gtpL, cond := some (cmp (Arith.field ⟨[("gtp", none), ("exts", some (.nat 1)), ("ext_type", none)]⟩) .eq (k 2)) },
  packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExt 1 0x85 (extLength := 2) ++ gtpExt 2 0), expected := .accept [],
  note := "ext_length counts 4-byte units including the fixed part: an 8-byte first ext puts the second at +8" }
vector gtpExtLengthZero := {
  id := "gtp-ext-length-zero", ast := { layers := gtpL }, packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExt 1 0 (extLength := 0)),
  expected := .reject, note := "ext_length 0 is below the 4-byte fixed part ⇒ malformed" }
vector gtpSecondExtLengthZero := {
  id := "gtp-ext-second-length-zero", ast := { layers := gtpL },
  packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExt 1 0x85 ++ gtpExt 1 0 (extLength := 0)), expected := .reject,
  note := "ext_length 0 is malformed on an extension the bpf_loop walk reads too" }
vector gtpSecondExtTruncated := {
  id := "gtp-ext-second-truncated", ast := { layers := [P "eth", P "ipv4", P "udp", P "gtp"] },
  packet := eth 0x0800 ++ ipv4 17 ++ udp 2152 2152 ++ gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExt 1 0x85 ++ [1, 0], expected := .reject,
  note := "the frame ends 2 bytes into the second extension" }
vector gtpExtStack := {
  id := "gtp-ext-stack", ast := { layers := gtpL, cond := some (cmp gtpExt0 .eq (k 1)) }, packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExt 1 0), expected := .accept [] }

-- IPv4 options -----------------------------------------------------------------

def rr (i : Index) := Arith.field ⟨[("ipv4", none), ("options", none), ("RR", none), ("addrs", some i), ("addr", none)]⟩
def rrIter := FieldPath.mk [("ipv4", none), ("options", none), ("RR", none), ("addrs", none), ("addr", none)]
vector ipv4RrStatic := {
  id := "ipv4-rr-static", ast := { layers := chain3, cond := some (.litCmp ⟨[("ipv4", none), ("options", none), ("RR", none), ("addrs", some (.nat 1)), ("addr", none)]⟩ .eq (.ipv4 0x0a00000a)) },
  packet := rrPkt, expected := .accept [], note := "D-030: rr is sighted by kind byte 7; addrs follow its 3-byte header, count (11-3)/4 = 2" }
vector ipv4RrAny := {
  id := "ipv4-rr-any", ast := { layers := chain3, cond := some (.any (.litCmp rrIter .eq (.ipv4 0x0a000009))) }, packet := rrPkt, expected := .accept [] }
vector ipv4RrArith := {
  id := "ipv4-rr-arith", ast := { layers := chain3, cond := some (cmp (rr (.nat 0)) .eq (k 0x0a000009)) }, packet := rrPkt, expected := .accept [] }

-- GRE flag-gated options ---------------------------------------------------------

/-- GRE header: flags/version then protocol type, plus one 4-byte word per set flag (C, K, S). -/
def greHdr (flags : Nat) (words : List Nat) : Packet := be 2 flags ++ be 2 0x0800 ++ (words.map (be 4)).flatten
def grePkt (gre : Packet) : Packet := eth 0x0800 ++ ipv4 47 ++ gre ++ ipv4 6 ++ tcp 12345 80 ++ payload 5
def greL : List Layer := [P "eth", P "ipv4", P "gre", P "ipv4", P "tcp"]

vector grePlain := {
  id := "gre-plain", ast := { layers := greL }, packet := grePkt (greHdr 0 []), expected := .accept [] }
vector greKey := {
  id := "gre-key", ast := { layers := greL }, packet := grePkt (greHdr 0x2000 [42]), expected := .accept [],
  note := "GRE_OPT_TRIGGER_K: the K flag adds a 4-byte key before the payload" }
vector greKeySeq := {
  id := "gre-key-seq", ast := { layers := greL, cond := some (cmp dport .eq (k 80)) }, packet := grePkt (greHdr 0x3000 [42, 7]), expected := .accept [] }
vector greAllFlags := {
  id := "gre-c-k-s", ast := { layers := greL }, packet := grePkt (greHdr 0xb000 [0, 42, 7]), expected := .accept [] }
vector greKeyTruncated := {
  id := "gre-key-truncated", ast := { layers := greL }, packet := eth 0x0800 ++ ipv4 47 ++ greHdr 0x2000 [], expected := .reject,
  note := "K set but the key word is missing" }
vector greAllTruncatedLast := {
  id := "gre-c-k-s-last-truncated", ast := { layers := [P "eth", P "ipv4", P "gre"] },
  packet := eth 0x0800 ++ ipv4 47 ++ greHdr 0xb000 [0, 42], expected := .reject,
  note := "D-005: C, K and S set, the S word missing; gre is the last layer, so only its own bounds check can reject" }
vector greAllLast := {
  id := "gre-c-k-s-last", ast := { layers := [P "eth", P "ipv4", P "gre"] },
  packet := eth 0x0800 ++ ipv4 47 ++ greHdr 0xb000 [0, 42, 7], expected := .accept [],
  note := "all three words present and nothing after them" }

-- Sightings only where the walk dispatched (review finding on D-030) -------------

vector rrNoSighting := {
  id := "ipv4-rr-no-options-sport-looks-like-rr",
  ast := { layers := chain3, cond := some (cmp (rr (.nat 0)) .ne (k 0)) },
  packet := eth 0x0800 ++ ipv4 6 ++ tcp 0x070b 80 ++ payload 5, expected := .reject,
  note := "ihl = 5: the walk's `(true, _)` lookahead reads tcp.sport (0x07) but does not dispatch on it, so RR is not sighted" }
vector sackNoSighting := {
  id := "tcp-opt-sack-payload-looks-like-sack",
  ast := { layers := chain3, cond := some (.any (cmp (sackIter "right") .eq (k 200))) },
  packet := eth 0x0800 ++ ipv4 6 ++ tcp 12345 80 (dataOffset := 6) (options := mssOpt 1460) ++ [5, 10] ++ be 4 100 ++ be 4 200, expected := .reject,
  note := "the payload after the option region starts with a SACK-shaped kind byte; the walk ended on the counter, so no sighting" }

-- Quantifier stack identity and absent layers (review findings) ------------------

vector srv6AnyLabel := {
  id := "srv6-segments-any-label",
  ast := { layers := [P "eth", P "ipv6", .proto { name := "srv6", label := some "sr" }, P "tcp"],
           cond := some (.any (.and (.litCmp ⟨[("sr", none), ("segments", none), ("addr", none)]⟩ .eq (.ipv6 s1))
                                   (.litCmp segIter .ne (.ipv6 s2)))) },
  packet := srv6Two, expected := .accept [], note := "`sr.segments` and `srv6.segments` are the same stack" }
vector srv6AllAbsent := {
  id := "srv6-all-absent-layer",
  ast := { layers := [P "eth", P "ipv6", Pq "srv6" .opt, P "tcp"], cond := some (.all (.litCmp segIter .ne (.ipv6 s1))) },
  packet := ipv6TCP, expected := .reject,
  note := "D-003: a quantifier over an absent layer is false, not vacuously true" }
-- An optional variable-length layer (`srv6?`, `gre?`): the parent's constant decides presence.
def srv6OptL : List Layer := [P "eth", P "ipv6", Pq "srv6" .opt, P "tcp"]
def dport80 : Where := .arith (fld "tcp" "dport") .eq (k 80)
vector srv6OptPresent := {
  id := "srv6-opt-present", ast := { layers := srv6OptL, cond := some dport80 }, packet := srv6Two, expected := .accept [],
  note := "tcp is read past the SRH (Go: runtime entry slot)" }
vector srv6OptAbsent := {
  id := "srv6-opt-absent", ast := { layers := srv6OptL, cond := some dport80 }, packet := ipv6TCP, expected := .accept [],
  note := "no SRH: tcp dispatches on ipv6.next_header (D-034)" }
vector srv6OptAnyPresent := {
  id := "srv6-opt-any-present", ast := { layers := srv6OptL, cond := some (.any (.litCmp segIter .eq (.ipv6 s2))) },
  packet := srv6Two, expected := .accept [] }
vector srv6OptAnyAbsent := {
  id := "srv6-opt-any-absent", ast := { layers := srv6OptL, cond := some (.any (.litCmp segIter .eq (.ipv6 s2))) },
  packet := ipv6TCP, expected := .reject, note := "D-003: a field of the absent layer is false" }
vector srv6OptBroken := {
  id := "srv6-opt-broken", ast := { layers := srv6OptL },
  packet := eth 0x86DD ++ ipv6 43 ++ [6, 2, 5, 0, 0, 0, 0, 0] ++ be 16 s1 ++ tcp 12345 80 ++ payload 5, expected := .reject,
  note := "D-017: ipv6.next_header = 43 names the routing header, so routing_type 5 is a broken SRH, not an absent one" }
vector srv6OptThenIPv4Opt := {
  id := "srv6-opt-then-ipv4-opt", ast := { layers := [P "eth", P "ipv6", Pq "srv6" .opt, Pq "ipv4" .opt] },
  packet := ipv6TCP, expected := .accept [],
  note := "D-017: srv6 absent, so ipv4? faces ipv6, which has no constant for it; the tcp bytes fail ipv4's self-validation, a miss" }
vector tcpOptAccAbsent := {
  id := "tcp-opt-acc-absent-layer",
  ast := { layers := [P "eth", P "ipv4", Pq "tcp" .opt],
           cond := some (.and (cmp mss .eq (k 1460)) (cmp (Arith.field ⟨[("tcp", none), ("options", none), ("WS", none), ("shift", none)]⟩) .eq (k 7))) },
  packet := eth 0x0800 ++ ipv4 17 ++ udp 53 53 ++ payload 5, expected := .reject,
  note := "D-003: tcp is absent, both option atoms are false (Go: the option accumulator slot is zeroed before the optional layer's dispatch)" }
def greOptL : List Layer := [P "eth", P "ipv4", Pq "gre" .opt, P "ipv4", P "tcp"]
vector greOptPresent := {
  id := "gre-opt-present", ast := { layers := greOptL }, packet := grePkt (greHdr 0x2000 [42]), expected := .accept [],
  note := "an optional flag-gated header: the inner ipv4 sits past the key word" }
vector greOptAbsent := {
  id := "gre-opt-absent", ast := { layers := greOptL },
  packet := eth 0x0800 ++ ipv4 4 ++ ipv4 6 ++ tcp 12345 80 ++ payload 5, expected := .accept [],
  note := "no gre: the inner ipv4 dispatches on the outer protocol = 4" }

def auxVectors : List Vector := [
  capHeadersIPv6Ext, capHeadersPlusIPv6Ext, capHeadersSrv6,
  srv6AnyLabel, srv6AllAbsent, srv6OptPresent, srv6OptAbsent, srv6OptAnyPresent, srv6OptAnyAbsent, srv6OptBroken, srv6OptThenIPv4Opt, tcpOptAccAbsent, greOptPresent, greOptAbsent,
  rrNoSighting, sackNoSighting,
  grePlain, greKey, greKeySeq, greAllFlags, greKeyTruncated, greAllTruncatedLast, greAllLast,
  tcpMss, tcpMssWide, tcpMssWsWide, tcpMssWsWideHigh, tcpMssWsWideFits64, tcpMssMiss, tcpMssAbsent, tcpMssAbsentNot, tcpMssAfterNop, tcpUnknownSkipped, tcpUnknownLen0, tcpUnknownLen1,
  tcpOptCross, tcpEol, tcpMssDup, tcpMssBadLen, tcpMssExists, tcpMssExistsNot, tcpSackBlock, tcpSackAny, tcpSackAll,
  tcpSackAbsentAny, tcpMalformedNoQuery, tcpMalformedNotQuery, tcpMalformedOrTrue, tcpMalformedExists,
  tcpMalformedAfterMss, tcpMalformedChainOn, ipv4MalformedOpts, ipv4MalformedOptsQueried, ipv4OptDepthLastFault, ipv4OptDepthLastSighting,
  tcpOptsValid, tcpOptsValidNone, tcpOptsInvalid, tcpOptsInvalidNot, tcpOptsValidWithMss, tcpOptsValidAbsent, tcpOptsValidAltMember, tcpOptsValidAltOther, tcpOptsValidTwoOptions, tcpOptsValidTwoOptionsLast, tcpOptsValidTwoOptionsMalformed, tcpOptsValidTwoOptionsMiss, tcpOptsValidTwoOptionsOptional, tcpOptsValidTwoOptionsAlt, tcpOptsValidTwoOptionsLabel, tcpOptsValidTwoOptionsOtherLayer, bracketValid, bracketValidMalformed, bracketValidOptMalformed, bracketValidWithCmp, typBracketValidNoRegion, bracketValidAltFirst, bracketValidAltSecond, bracketValidAltOther, bracketValidFirst,
  bracketValidNoOpts, bracketValidOptAbsent, bracketValidIPv4, bracketValidGeneve, bracketValidTwoOptions, bracketValidRepeated, bracketTcpOptionField, bracketTcpOptionFieldAbsent, bracketTcpOptionBehindWs, bracketTcpOptionNe, bracketTcpOptionInList, bracketTcpOptionInListMiss, bracketTcpOptionOrdered, bracketTcpOptionOrderedMiss, bracketTcpOptionSwappedWide, bracketTcpOptionSlice, bracketTcpOptionIPv4Literal, bracketTcpOptionIPv4LiteralMiss, bracketTcpOptionIPv4LiteralNeAbsent, bracketTcpOptionMalformed, whereTcpOptionIPv4Literal, whereTcpOptionIPv4LiteralAbsent, whereTcpOptionSlice, bracketOptionRepeated, bracketOptionRepeatedInner, bracketOptionRepeatedInnerAbsent, bracketTcpOptionNested, bracketTcpOptionNestedAbsent, bracketTcpTwoOptions, bracketTcpTwoOptionsReversed, bracketTcpTwoOptionsWsAbsent, bracketTcpTwoOptionsWsWrong, bracketTcpTwoOptionsDport, bracketTcpTwoOptionsWhereDport, bracketTcpTwoOptionsNested, bracketTcpTwoOptionsValid, bracketTcpTwoOptionsAltUdp, bracketTcpTwoOptionsAltTcp, bracketTcpTwoOptionsWhereDportMiss, bracketTcpTwoOptionsWhereNotOr, bracketTcpTwoOptionsValidAccept, bracketTcpTwoOptionsRepeatedLast, bracketTcpTwoOptionsRepeatedFirst, whereTcpTwoOptionsRepeatedFirst, bracketTcpTwoOptionsOptionalWhere, bracketTcpTwoOptionsOptionalAbsent, bracketTcpTwoOptionsOptionalNoWhere, bracketTcpTwoOptionsOptionalPresent, bracketTcpTwoOptionsOptionalWsAbsent, bracketTcpTwoOptionsOptionalMalformed, bracketTcpTwoOptionsOptionalNotWhere, bracketTcpTwoOptionsOptionalNotWherePresent, bracketTcpTwoOptionsOptionalNotWherePresentHit, bracketTcpTwoOptionsOptionalNoOptions, bracketTcpTwoOptionsAltNoWhereTcp, bracketTcpTwoOptionsAltNoWhere, bracketTcpTwoOptionsAltNoWhereWsWrong, bracketSackNested, bracketSackNestedSecond, bracketSackNestedAbsent, bracketSackNestedAbsentNe, typBracketSackBareIter, typBracketSackBare, typWhereSackBare, bracketRRAddrNested, bracketValidPlus, typBracketValidSegment, typBracketValidSrv6, ipv4OptsInvalid,
  geneveOvnHit, geneveMalformedAfter, geneveMalformedBefore, geneveMalformedChainOn,
  geneveOvnIngress, geneveOvnIngressMiss, geneveOvnIngressBehind, geneveOvnRsv, geneveOvnRsvClear, geneveOvnIngressSlice,
  geneveOvnIngressAbsentNe, geneveOvnBracketIngress, geneveOvnBracketRsv, geneveRegionPastEnd, geneveValidEmpty, typOptsValidNoRegion,
  ipv6Hbh, ipv6TwoExts, ipv6ExtLong, ipv6ExtTooLong, ipv6ExtsIndex, ipv6ExtsIndex1, ipv6ExtsIndexAfterLong, ipv6ExtsAnyAfterLong, ipv6ExtsDynamicLong, ipv6ExtsDynamicLongSecond, ipv6ExtsDynamicLongAbsent, ipv6ExtsDynamicLongLast, ipv6ExtsDynamicLongLastMiss, ipv6ExtsIndex4, ipv6ExtsIndex4Not, ipv6ExtsDynamicLongBeyond, ipv6ExtsDynamicLongSlot, ipv6ExtsDynamicLongSlotAbsent,
  ipv6ExtsBracket, ipv6ExtsBracketAbsent, ipv6ExtsBracketLong, ipv6ExtsBracketDynamic, ipv6ExtsBracketIter, ipv6ExtsBracketInAbsent, ipv6ExtsBracketInLong, predInSetExtsWalked, predInSetExtsAbsent, typPredInSetExtsWidth, ipv6ExtsSliceLong, ipv6ExtsBracketSliceLong, gtpExtsBracket, gtpExtsBracketAbsent, gtpExtsBracketNone, gtpExtsBracketMixed, gtpExtsBracketMixedMiss, predInSetGtpExtsWalked, predInSetGeneveVni, ipv6ExtsIndexAbsent,
  ipv6NextHeaderWhere, ipv6NextHeaderBracket, altIPv6MemberWriteBack, altIPv6MemberWriteBackWhere, altIPv6MemberWriteBackMiss, ipv6FiveExts, ipv6SixExts, ipv6AnyExts, ipv6AllExts,
  ipv6SecondExtTruncated, ipv6SecondExtTailTruncated, ipv6ExtsOptsUnalignedFrameEnd, ipv6ExtsOptsUnalignedSecond,
  srv6TruncatedFails, typSrv6NoValid, geneveVersionOne, srv6SegWideLit, srv6Chain, srv6Static, srv6Dynamic, srv6Any, srv6AnyEmptyLabel, srv6AnyEmptyLabelMiss, srv6AnySliceIPv4, srv6AnySliceIPv4Miss, srv6AnySliceMac, srv6AnySliceUnalignedMac, srv6AllSliceIPv4, srv6AllSliceMiddle, srv6AllSliceIPv4Miss, srv6All, srv6AllCidr, srv6IndexAbsent, srv6IndexCidr0Absent, srv6IndexCidr0AbsentNot, srv6AnyCidr0Not, typWhereNestedTwoStacks, srv6DynamicAtCount, srv6DynamicLast, srv6OptDynamicAtCount, srv6OptDynamicLast, srv6BracketIndexAbsent, srv6BracketIndex, srv6StaticSlice, srv6StaticSliceAbsent, srv6StaticSliceHigh, srv6StaticSliceArith, srv6StaticSliceNibble, srv6BracketSlice, srv6BracketSliceAbsent, srv6BracketInList, srv6BracketInListCidr, srv6BracketInListAbsent, srv6BracketInListRange, srv6BracketInListRangeMiss, srv6BracketUnalignedSliceMac, srv6BracketUnalignedSliceMacMiss, srv6BracketUnalignedSliceMacAbsent, srv6WhereUnalignedSliceMacNeAbsent, srv6WhereUnalignedSliceMacNotAbsent, srv6WhereUnalignedSliceMacDynamic, srv6WhereUnalignedSliceMacDynamicMiss, srv6WhereUnalignedSliceMac, srv6BracketSliceInListIPv4, srv6BracketSliceWide, srv6NineByteStatic, srv6NineByteDynamic, srv6NineByteDynamicMiss, srv6NineByteBracket, srv6BracketOrdered, srv6BracketOrderedBoundary, srv6BracketOrderedAbsent, typSrv6SliceIPv6Lit, typSrv6BracketSliceIPv6Lit, srv6SliceIPv4Lit, srv6SliceIPv4LitMiss, srv6SliceIPv4LitAbsent, srv6DynSliceIPv4Lit, srv6DynSliceIPv4LitNe, srv6DynSliceIPv4LitNeOther, srv6DynSliceMacLit, srv6BracketFullSliceIPv6Lit, srv6BracketSliceIPv4Lit, srv6OverCap, srv6OverCapAnyKept, srv6OverCapAnyDropped, srv6OverCapAll, srv6OverCapNotAll,
  srv6OverCapIndex, srv6OverCapLastEntry, srv6AtCapAll, srv6WithinScratch, srv6TcpPastScratch, srv6PastScratch, srv6TenSegs, srv6TwelveSegs, srv6OverstatedLastEntry,
  srv6OverCapAllOrTrue, srv6AbsentAllTrue, srv6AtCap,
  gtpEightExts, gtpNineExts, gtpTenExts, gtpPlain, gtpOptExists, gtpOptAbsent, gtpOptField, gtpOptFieldAbsent, gtpExtDynamicIndex, gtpExtLongFirst, gtpExtLengthZero, gtpSecondExtLengthZero, gtpSecondExtTruncated, gtpExtStack,
  ipv4RrStatic, ipv4RrAny, ipv4RrArith]

end Kunai
