import Kunai.Vectors.Chain

/-!
# `where`, predicate, capture, and typing vectors
-/
namespace Kunai
open Pkt

def W (w : Where) : Filter := { layers := chain3, cond := some w }
def cmp (l : Arith) (op : CmpOp) (r : Arith) : Where := .arith l op r
def dport := fld "tcp" "dport"
def ttl := fld "ipv4" "ttl"

-- Comparisons and literals ---------------------------------------------------

vector whereCmpOps := {
  id := "where-cmp-ops",
  ast := W (.and (cmp dport .gt (k 79)) (.and (cmp dport .le (k 80)) (.and (cmp (k 80) .ge dport) (cmp (fld "tcp" "sport") .ne (k 80))))),
  expected := .accept [] }
vector whereLitIPv4 := {
  id := "where-litcmp-ipv4", ast := W (.litCmp (ff "ipv4" "src") .eq (.ipv4 0x0a000001)), expected := .accept [] }
vector whereCIDRIn := {
  id := "where-cidr-member", ast := W (.litCmp (ff "ipv4" "dst") .eq (.cidr4 0x0a000000 8)), expected := .accept [] }
vector whereCIDRNe := {
  id := "where-cidr-not-member", ast := W (.litCmp (ff "ipv4" "dst") .ne (.cidr4 0x0a000000 8)), expected := .reject }
vector whereCIDR0 := {
  id := "where-cidr-zero", ast := W (.litCmp (ff "ipv4" "dst") .eq (.cidr4 0 0)), expected := .accept [],
  note := "/0 matches everything" }
-- `!=` against a /0 CIDR holds for no address, also inside or/not.
vector whereCIDR0Ne := {
  id := "where-cidr-zero-ne", ast := W (.litCmp (ff "ipv4" "dst") .ne (.cidr4 0 0)), expected := .reject }
vector whereCIDR0NeOr := {
  id := "where-cidr-zero-ne-or", ast := W (.or (.litCmp (ff "ipv4" "dst") .ne (.cidr4 0 0)) (.litCmp (ff "ipv4" "src") .eq (.ipv4 0x0a000001))),
  expected := .accept [] }
vector whereCIDR0NeNot := {
  id := "where-cidr-zero-ne-not", ast := W (.not (.litCmp (ff "ipv4" "dst") .ne (.cidr4 0 0))), expected := .accept [] }
vector predCIDR0Ne := {
  id := "pred-cidr-zero-ne", ast := { layers := [P "eth", .proto { name := "ipv4", preds := [.cmp (f "dst") .ne (.cidr4 0 0)] }, P "tcp"] },
  expected := .reject }
vector whereMAC := {
  id := "where-mac", ast := W (.litCmp (ff "eth" "dst") .eq (.mac 0x001122334455)), expected := .accept [] }
vector whereIPv6CIDR := {
  id := "where-ipv6-cidr",
  ast := { layers := [P "eth", P "ipv6", P "tcp"], cond := some (.litCmp (ff "ipv6" "src") .eq (.cidr6 0xfc000000000000000000000000000000 8)) },
  packet := ipv6TCP, expected := .accept [] }
vector whereIPv6Eq := {
  id := "where-ipv6-eq",
  ast := { layers := [P "eth", P "ipv6", P "tcp"], cond := some (.litCmp (ff "ipv6" "dst") .eq (.ipv6 0xfc000000000000000000000000000002)) },
  packet := ipv6TCP, expected := .accept [] }
vector whereNegLitMiss := {
  id := "where-negative-literal-miss", ast := W (cmp dport .eq (k (-1))), expected := .reject,
  note := "-1 ⤳ 0xffff (Int<16> narrow), dport = 80" }
vector whereNegLitHit := {
  id := "where-negative-literal-hit", ast := W (cmp dport .eq (k (-1))),
  packet := ethIPv4TCP (dport := 65535), expected := .accept [] }
vector whereConstFold := {
  id := "where-const-fold", ast := W (cmp (k 300) .gt (k 200)), expected := .accept [], note := "D-009: 64-bit" }

-- Arithmetic (§13.9, D-014, D-015) ------------------------------------------

vector whereArithOps := {
  id := "where-arith-ops",
  ast := W (cmp (.bin .mod (.bin .div (.bin .sub (.bin .mul dport (k 2)) (k 60)) (k 10)) (k 7)) .eq (k 3)),
  expected := .accept [], note := "((80*2)-60)/10 % 7 = 3" }
vector whereBitwise := {
  id := "where-bitwise",
  ast := W (.and (cmp (.bin .band (fld "tcp" "flags") (k 2)) .eq (k 2))
                 (.and (cmp (.bin .bor ttl (k 1)) .eq (k 65)) (cmp (.bin .bxor ttl (k 64)) .eq (k 0)))),
  expected := .accept [] }
vector whereShiftMasked := {
  id := "where-shift-masked", ast := W (cmp (.bin .shl ttl (k 65)) .eq (k 128)),
  expected := .accept [], note := "D-014: shift amount is masked to 6 bits, so << 65 is << 1" }
vector whereNoWrap := {
  id := "where-arith-no-wrap", ast := W (cmp (.bin .add ttl (k 1)) .gt (k 200)),
  packet := eth 0x0800 ++ ipv4 6 (ttl := 255) ++ tcp 12345 80 ++ payload 5, expected := .accept [],
  note := "D-015: 255 + 1 = 256 in Int<64>" }
vector whereDivLiteralZero := {
  id := "where-div-by-zero-literal", ast := W (cmp (.bin .div dport (k 0)) .eq (k 0)),
  expected := .illTyped "division by zero" }
vector whereModLiteralZero := {
  id := "where-mod-by-zero-literal", ast := W (cmp (.bin .mod dport (k 0)) .eq (k 80)),
  expected := .illTyped "modulo by zero" }
vector whereNestedDivZero := {
  id := "where-div-by-zero-nested", ast := W (.or (.boolLit true)
    (cmp (.bin .add ttl (.bin .div dport (k 0))) .eq (k 0))),
  expected := .illTyped "division by zero" }
vector whereDivZero := {
  id := "where-div-by-zero-dynamic", ast := W (cmp (.bin .div dport ttl) .eq (k 0)),
  packet := eth 0x0800 ++ ipv4 6 (ttl := 0) ++ tcp 12345 80 ++ payload 5, expected := .accept [], note := "§13.9: n₂ = 0 ⇒ 0" }
vector whereModZero := {
  id := "where-mod-by-zero-dynamic", ast := W (cmp (.bin .mod dport ttl) .eq (k 80)),
  packet := eth 0x0800 ++ ipv4 6 (ttl := 0) ++ tcp 12345 80 ++ payload 5, expected := .accept [],
  note := "D-022: BPF MOD by zero leaves the dividend" }
vector whereMixedWidth := {
  id := "where-mixed-width", ast := W (cmp (.bin .add ttl dport) .eq (k 144)),
  expected := .accept [], note := "Int<8> + Int<16>: 64 + 80" }

-- Booleans (§12.4, §13.8) ---------------------------------------------------

vector whereTrue := {
  id := "where-true", ast := W (.boolLit true), expected := .accept [] }
vector whereFalse := {
  id := "where-false", ast := W (.boolLit false), expected := .reject }
vector whereDecay := {
  id := "where-int-decay", ast := W (cmp dport .ne (k 0)), expected := .accept [],
  note := "`where tcp.dport` parses to `tcp.dport != 0` [T-Where-Bool-Decay]" }
vector whereNot := {
  id := "where-not", ast := W (.not (cmp dport .eq (k 80))), expected := .reject }
vector whereOr := {
  id := "where-or", ast := W (.or (cmp dport .eq (k 1)) (cmp ttl .eq (k 64))), expected := .accept [] }
vector whereBoolEqIff := {
  id := "where-booleq-iff", ast := W (.boolEq (cmp dport .eq (k 80)) .eq (cmp ttl .eq (k 64))), expected := .accept [] }
vector whereBoolEqXor := {
  id := "where-booleq-xor", ast := W (.boolEq (cmp dport .eq (k 80)) .ne (.boolLit true)), expected := .reject }

-- Layer references (D-003, D-013, D-018) --------------------------------------

def vlanOptTci (w : Where) : Filter := { layers := vlanOpt, cond := some w }

vector whereAbsentFalse := {
  id := "where-absent-layer-false", ast := vlanOptTci (cmp (fld "vlan" "tci") .eq (k 1)),
  expected := .reject, note := "D-003 (a): atom on an absent layer is false (Go: the layer's entry slot holds the absent sentinel)" }
vector whereAbsentNot := {
  id := "where-absent-layer-not", ast := vlanOptTci (.not (cmp (fld "vlan" "tci") .eq (k 1))),
  expected := .accept [], note := "D-003 (a): not(false)" }
vector whereAbsentNe := {
  id := "where-absent-layer-ne", ast := vlanOptTci (cmp (fld "vlan" "tci") .ne (k 1)),
  expected := .reject, note := "D-003: != on an absent layer is false too; `not (==)` is the \"absent or different\" form" }
vector whereOptPresent := {
  id := "where-optional-present", ast := vlanOptTci (cmp (fld "vlan" "tci") .eq (k 100)),
  packet := vlanPkt, expected := .accept [] }
vector whereAfterOptional := {
  id := "where-after-optional", ast := vlanOptTci (cmp ttl .eq (k 64)), packet := vlanPkt, expected := .accept [],
  note := "a mandatory layer after `?` is always present; only its offset is runtime" }
vector whereAfterOptionalAbsent := {
  id := "where-after-optional-absent", ast := vlanOptTci (cmp ttl .eq (k 64)), expected := .accept [] }
def mplsLabelled : List Layer :=
  [P "eth", .proto { name := "mpls", label := some "m", quant := .range 1 (some 3) }, P "ipv4", P "tcp"]
vector whereLabelRepeatedLast := {
  id := "where-label-repeated-last", ast := { layers := mplsLabelled, cond := some (cmp (fld "m" "label") .eq (k 7)) },
  packet := mpls3, expected := .accept [], note := "D-018: a label on a repeated layer binds the last matched instance (labels 5, 6, 7)" }
vector whereLabelRepeatedFirstMiss := {
  id := "where-label-repeated-first-miss", ast := { layers := mplsLabelled, cond := some (cmp (fld "m" "label") .eq (k 5)) },
  packet := mpls3, expected := .reject, note := "D-018: the first instance is not what the label names" }
vector whereRepeatedUnlabelled := {
  id := "where-repeated-unlabelled", ast := { layers := mplsRange 1 (some 3), cond := some (cmp (fld "mpls" "label") .eq (k 7)) },
  packet := mpls3, expected := .illTyped "protocol mpls is ambiguous; qualify with an @label", note := "D-013: a quantifier whose upper bound is not 1 counts as several instances" }
vector wherePastQuantified := {
  id := "where-past-quantified-ok", ast := vlanOptTci (cmp dport .eq (k 80)),
  packet := vlanPkt, expected := .accept [], note := "Go compiles this one: ipv4 is a runtime-offset layer" }
vector whereLabels := {
  id := "where-label-inner-outer",
  ast := { layers := [P "eth", .proto { name := "ipv4", label := some "outer" }, .proto { name := "ipv4", label := some "inner" }, P "tcp"],
           cond := some (.and (cmp (fld "inner" "ttl") .eq (k 64)) (cmp (fld "outer" "ttl") .eq (k 32))) },
  packet := ipipPkt, expected := .accept [] }
vector whereAmbiguous := {
  id := "where-ambiguous",
  ast := { layers := [P "eth", P "ipv4", P "ipv4", P "tcp"], cond := some (cmp ttl .eq (k 1)) },
  packet := ipipPkt, expected := .illTyped "protocol ipv4 is ambiguous; qualify with an @label" }

-- Actions ----------------------------------------------------------------------

vector actionEntry := {
  id := "where-action-entry-host", ast := W (.action "XDP_DROP"),
  expected := .illTyped "`action ==` is not available on this host" }
vector actionHit := {
  id := "host-xdp-exit-action-hit", host := .xdp_exit, action := 1, ast := W (.action "XDP_DROP"), expected := .accept [] }
vector actionMiss := {
  id := "host-xdp-exit-action-miss", host := .xdp_exit, action := 2, ast := W (.action "XDP_DROP"), expected := .reject }
vector actionUnknown := {
  id := "host-xdp-exit-action-unknown", host := .xdp_exit, action := 1, ast := W (.action "TC_ACT_OK"),
  expected := .illTyped "unknown action TC_ACT_OK" }

-- Bracket predicates (§13.7, D-011) -------------------------------------------

def tcpPred (p : Predicate) : Filter := { layers := [P "eth", P "ipv4", .proto { name := "tcp", preds := [p] }] }

vector predCmp := {
  id := "pred-cmp", ast := tcpPred (.cmp (f "dport") .lt (.int 1024)), expected := .accept [] }
vector whereDportLt := {
  id := "where-dport-lt", ast := W (cmp dport .lt (k 1024)), expected := .accept [] }
vector predCmpBoundary := {
  id := "pred-cmp-boundary", ast := predCmp.ast, packet := ethIPv4TCP (dport := 1024), expected := .reject }
vector whereDportBoundary := {
  id := "where-dport-boundary", ast := whereDportLt.ast, packet := ethIPv4TCP (dport := 1024), expected := .reject }
vector predCmpMiss := {
  id := "pred-cmp-miss", ast := tcpPred (.cmp (f "dport") .gt (.int 1024)), expected := .reject }
vector predInList := {
  id := "pred-in-list", ast := tcpPred (.inList (f "dport") [.int 22, .int 80, .int 443]), expected := .accept [] }
vector predInListMiss := {
  id := "pred-in-list-miss", ast := tcpPred (.inList (f "dport") [.int 22, .int 443]), expected := .reject }
vector predInRange := {
  id := "pred-in-range", ast := tcpPred (.inList (f "dport") [.range 79 81]), expected := .accept [],
  note := "D-011: lo ≤ n ≤ hi" }
vector typPredInRangeWide := {
  id := "typ-pred-in-range-wide", ast := tcpPred (.inList (f "dport") [.range 0 70000]),
  expected := .illTyped "range 0..70000 exceeds bit<16> (tcp.dport)", note := "T-PredIn: both bounds must fit the field" }
vector typPredCmpRange := {
  id := "typ-pred-cmp-range", ast := tcpPred (.cmp (f "dport") .eq (.range 79 81)),
  expected := .illTyped "range literal is only valid in `in [...]` (tcp.dport)",
  note := "a range is an `in` alternative, not a comparison operand" }
vector predInRangeMiss := {
  id := "pred-in-range-miss", ast := tcpPred (.inList (f "dport") [.int 443, .range 8000 8080]), expected := .reject,
  note := "D-011: 80 is neither 443 nor in 8000..8080" }
vector predNegative := {
  id := "pred-negative-literal", ast := tcpPred (.cmp (f "dport") .eq (.int (-1))),
  packet := ethIPv4TCP (dport := 65535), expected := .accept [] }
vector predIPv4 := {
  id := "pred-ipv4-literal",
  ast := { layers := [P "eth", .proto { name := "ipv4", preds := [.cmp (f "dst") .eq (.cidr4 0x0a000000 24), .cmp (f "src") .ne (.ipv4 0x0a000002)] }, P "tcp"] },
  expected := .accept [] }

-- `in [...]` with address and CIDR alternatives: an OR of `==` and subnet tests.
def ipv4Pred (p : Predicate) : Filter := { layers := [P "eth", .proto { name := "ipv4", preds := [p] }, P "tcp"] }
def ethPred (p : Predicate) : Filter := { layers := [.proto { name := "eth", preds := [p] }, P "ipv4", P "tcp"] }
vector predInListIPv4 := {
  id := "pred-in-list-ipv4", ast := ipv4Pred (.inList (f "dst") [.ipv4 0x0a000001, .ipv4 0x0a000002]), expected := .accept [] }
vector predInListIPv4Miss := {
  id := "pred-in-list-ipv4-miss", ast := ipv4Pred (.inList (f "dst") [.ipv4 0x0a000003, .ipv4 0x0a000004]), expected := .reject }
vector predInListCidr4 := {
  id := "pred-in-list-cidr4", ast := ipv4Pred (.inList (f "src") [.ipv4 0xc0a80101, .cidr4 0x0a000000 8]), expected := .accept [],
  note := "10.0.0.1 is in 10.0.0.0/8" }
vector predInListCidr4Zero := {
  id := "pred-in-list-cidr4-zero", ast := ipv4Pred (.inList (f "src") [.ipv4 0xc0a80101, .cidr4 0 0]), expected := .accept [],
  note := "a /0 alternative matches every address" }
vector predInListIPv4IntMixed := {
  id := "pred-in-list-ipv4-int-mixed", ast := ipv4Pred (.inList (f "src") [.ipv4 0x0a000009, .int 0x0a000001]), expected := .accept [],
  note := "an integer alternative on a bit<32> field is the address as a number" }
vector predInListIPv4RangeMixed := {
  id := "pred-in-list-ipv4-range-mixed", ast := ipv4Pred (.inList (f "src") [.ipv4 0x0a000009, .range 0x0a000000 0x0a000005]), expected := .accept [] }
vector predInListMac := {
  id := "pred-in-list-mac", ast := ethPred (.inList (f "src") [.mac 0x112233445566, .mac 0x66778899aabb]), expected := .accept [] }
vector predInListMacMiss := {
  id := "pred-in-list-mac-miss", ast := ethPred (.inList (f "src") [.mac 0x66778899aabc, .mac 0x76778899aabb]), expected := .reject,
  note := "one alternative differs in the last two octets, the other in the first four" }
vector predInListMacFirst := {
  id := "pred-in-list-mac-first", ast := ethPred (.inList (f "src") [.mac 0x66778899aabb, .mac 0x112233445566]), expected := .accept [],
  note := "the first alternative matches; the second is not reached" }
vector predInListCidr4ThenHost := {
  id := "pred-in-list-cidr4-then-host", ast := ipv4Pred (.inList (f "src") [.cidr4 0xc0a80000 16, .ipv4 0x0a000001]), expected := .accept [],
  note := "a CIDR miss leaves the field intact for the host alternative" }
vector predInListCidr4Miss := {
  id := "pred-in-list-cidr4-miss", ast := ipv4Pred (.inList (f "src") [.cidr4 0x0b000000 8, .ipv4 0x0a000005]), expected := .reject }
vector predInListCidr4RangeMixed := {
  id := "pred-in-list-cidr4-range-mixed", ast := ipv4Pred (.inList (f "src") [.cidr4 0x0a000000 8, .range 1 5]), expected := .accept [],
  note := "D-011: a range puts the list in host order; the CIDR mask follows" }
vector predInListMacIntMixed := {
  id := "pred-in-list-mac-int-mixed", ast := ethPred (.inList (f "src") [.mac 0x112233445566, .int 5]), expected := .reject }
-- An integer on a bit<48> field is the address with that number.
vector predInListMacIntMixedHit := {
  id := "pred-in-list-mac-int-mixed-hit", ast := ethPred (.inList (f "src") [.mac 0x112233445566, .int 0x66778899aabb]), expected := .accept [] }
vector predInListMacIntNegative := {
  id := "pred-in-list-mac-int-negative", ast := ethPred (.inList (f "src") [.mac 0x112233445566, .int (-1)]),
  packet := eth 0x0800 (src := 0xffffffffffff) ++ ipv4 6 ++ tcp 12345 80 ++ payload 5, expected := .accept [],
  note := "-1 narrowed to 48 bits is ff:ff:ff:ff:ff:ff" }
vector predInListMacIntOnly := {
  id := "pred-in-list-mac-int-only", ast := ethPred (.inList (f "src") [.int 5, .int 0x66778899aabb]), expected := .accept [] }
vector predInListMacRangeMixed := {
  id := "pred-in-list-mac-range-mixed", ast := ethPred (.inList (f "src") [.mac 0x112233445566, .range 0 0xffffffffffff]), expected := .accept [],
  note := "a range covering every MAC makes the list true" }
-- A range on a MAC compares the 48-bit number of its bytes. The default
-- source is 66:77:88:99:aa:bb, read as a Word and a Half.
def macSrcPkt (src : Nat) : Packet := eth 0x0800 (src := src) ++ ipv4 6 ++ tcp 12345 80 ++ payload 5
vector predInListMacRangeLoHit := {
  id := "pred-in-list-mac-range-lo-hit", ast := ethPred (.inList (f "src") [.mac 0x112233445566, .range 0x66778899aabb 0x66778899ffff]),
  expected := .accept [], note := "the source is the lower bound" }
vector predInListMacRangeHiHitFirst := {
  id := "pred-in-list-mac-range-hi-hit-first", ast := ethPred (.inList (f "src") [.range 0x667788990000 0x66778899aabb, .mac 0x112233445566]),
  expected := .accept [], note := "the source is the upper bound of the first alternative" }
vector predInListMacRangeLoMiss := {
  id := "pred-in-list-mac-range-lo-miss", ast := ethPred (.inList (f "src") [.range 0x66778899aabc 0x66778899ffff]),
  expected := .reject, note := "one below the lower bound" }
vector predInListMacRangeHiMiss := {
  id := "pred-in-list-mac-range-hi-miss", ast := ethPred (.inList (f "src") [.range 0x660000000000 0x66778899aaba, .mac 0x112233445566]),
  expected := .reject, note := "one above the upper bound, and the MAC differs" }
vector predInListMacRangeWordDecides := {
  id := "pred-in-list-mac-range-word-decides", ast := ethPred (.inList (f "src") [.range 0 0x66778898ffff]),
  expected := .reject, note := "the low 16 bits are below the bound's, the high 32 above" }
vector predInListMacRangeWordBetween := {
  id := "pred-in-list-mac-range-word-between", ast := ethPred (.inList (f "src") [.range 0x667788990000 0x6677889a0000]),
  expected := .accept [], note := "the high 32 bits lie strictly between the bounds'" }
vector predInListMacRangeCarryMiss := {
  id := "pred-in-list-mac-range-carry-miss", ast := ethPred (.inList (f "src") [.range 0 0x0000ffffffff]),
  packet := macSrcPkt 0x000100000000, expected := .reject, note := "00:01:00:00:00:00 is one above the bound" }
vector predInListMacRangeCarryHit := {
  id := "pred-in-list-mac-range-carry-hit", ast := ethPred (.inList (f "src") [.range 0x0000ffffffff 0x000100000000]),
  packet := macSrcPkt 0x000100000000, expected := .accept [] }
vector predInListMacRangeFull := {
  id := "pred-in-list-mac-range-full", ast := ethPred (.inList (f "src") [.range 0 0xffffffffffff]), expected := .accept [] }
vector predInListMacRangeLoZeroHit := {
  id := "pred-in-list-mac-range-lo-zero-hit", ast := ethPred (.inList (f "src") [.range 0 0x66778899aabb]), expected := .accept [] }
vector predInListMacRangeLoZeroMiss := {
  id := "pred-in-list-mac-range-lo-zero-miss", ast := ethPred (.inList (f "src") [.range 0 0x66778899aaba]), expected := .reject }
vector predMacIntNegativeEq := {
  id := "pred-mac-int-negative-eq", ast := ethPred (.cmp (f "src") .eq (.int (-1))),
  packet := eth 0x0800 (src := 0xffffffffffff) ++ ipv4 6 ++ tcp 12345 80 ++ payload 5, expected := .accept [] }
vector predMacIntEq := {
  id := "pred-mac-int-eq", ast := ethPred (.cmp (f "src") .eq (.int 0x66778899aabb)), expected := .accept [] }
vector predMacIntEqMiss := {
  id := "pred-mac-int-eq-miss", ast := ethPred (.cmp (f "src") .eq (.int 5)), expected := .reject }
vector predMacIntGt := {
  id := "pred-mac-int-gt", ast := ethPred (.cmp (f "src") .gt (.int 0x66778899aaba)), expected := .accept [] }
vector predMacIntLeMiss := {
  id := "pred-mac-int-le-miss", ast := ethPred (.cmp (f "src") .le (.int 0x66778899aaba)), expected := .reject }
vector predMacEq := {
  id := "pred-mac-eq", ast := ethPred (.cmp (f "src") .eq (.mac 0x66778899aabb)), expected := .accept [] }
vector predMacEqMiss := {
  id := "pred-mac-eq-miss", ast := ethPred (.cmp (f "src") .eq (.mac 0x66778899aabc)), expected := .reject }

-- Ordered comparisons on address literals: the unsigned number of the wire bytes (cmpNat over liftValue).
vector predCmpIPv4Gt := {
  id := "pred-cmp-ipv4-gt", ast := ipv4Pred (.cmp (f "src") .gt (.ipv4 0x0a000000)), expected := .accept [] }
vector predCmpIPv4LeMiss := {
  id := "pred-cmp-ipv4-le-miss", ast := ipv4Pred (.cmp (f "src") .le (.ipv4 0x0a000000)), expected := .reject }
vector predCmpIPv4GeBoundary := {
  id := "pred-cmp-ipv4-ge-boundary", ast := ipv4Pred (.cmp (f "src") .ge (.ipv4 0x0a000001)), expected := .accept [],
  note := "equal satisfies >=" }
vector predCmpIPv4LtBoundary := {
  id := "pred-cmp-ipv4-lt-boundary", ast := ipv4Pred (.cmp (f "src") .lt (.ipv4 0x0a000001)), expected := .reject,
  note := "equal does not satisfy <" }
vector predCmpMacLt := {
  id := "pred-cmp-mac-lt", ast := ethPred (.cmp (f "dst") .lt (.mac 0x001122334456)), expected := .accept [],
  note := "decided by the last two octets" }
vector predCmpMacLtBoundary := {
  id := "pred-cmp-mac-lt-boundary", ast := ethPred (.cmp (f "dst") .lt (.mac 0x001122334455)), expected := .reject }
vector predCmpMacGtWord := {
  id := "pred-cmp-mac-gt-word", ast := ethPred (.cmp (f "dst") .gt (.mac 0x001122000000)), expected := .accept [],
  note := "decided by the first four octets" }
vector predCmpIPv4GtByteOrder := {
  id := "pred-cmp-ipv4-gt-byte-order", ast := ipv4Pred (.cmp (f "src") .gt (.ipv4 0x09ffffff)), expected := .accept [],
  note := "10.0.0.1 > 9.255.255.255 only in network order (byte-swapped, 0x0100000a < 0xffffff09)" }
vector predCmpIPv4Lt := {
  id := "pred-cmp-ipv4-lt", ast := ipv4Pred (.cmp (f "src") .lt (.ipv4 0x0a000002)), expected := .accept [] }
vector predCmpIPv4GtBoundary := {
  id := "pred-cmp-ipv4-gt-boundary", ast := ipv4Pred (.cmp (f "src") .gt (.ipv4 0x0a000001)), expected := .reject }
vector predCmpIPv4Le := {
  id := "pred-cmp-ipv4-le", ast := ipv4Pred (.cmp (f "src") .le (.ipv4 0x0a000001)), expected := .accept [] }
vector predCmpIPv4GeMiss := {
  id := "pred-cmp-ipv4-ge-miss", ast := ipv4Pred (.cmp (f "src") .ge (.ipv4 0x0a000002)), expected := .reject }
vector predCmpMacGe := {
  id := "pred-cmp-mac-ge", ast := ethPred (.cmp (f "dst") .ge (.mac 0x001122334455)), expected := .accept [], note := "equal" }
vector predCmpMacLeMiss := {
  id := "pred-cmp-mac-le-miss", ast := ethPred (.cmp (f "dst") .le (.mac 0x001122334454)), expected := .reject,
  note := "one below in the last two octets" }
vector predCmpMacGtMiss := {
  id := "pred-cmp-mac-gt-miss", ast := ethPred (.cmp (f "dst") .gt (.mac 0x001122ffffff)), expected := .reject,
  note := "decided by the first four octets" }
vector predCidr4Ne := {
  id := "pred-cidr4-ne", ast := ipv4Pred (.cmp (f "src") .ne (.cidr4 0x0a000000 8)), expected := .reject,
  note := "!= on a CIDR is membership negated: 10.0.0.1 is inside" }
vector typPredCidrOrdered := {
  id := "typ-pred-cidr-ordered", ast := ipv4Pred (.cmp (f "src") .lt (.cidr4 0x0a000000 8)),
  expected := .illTyped "ordered comparison on a cidr literal", note := "a CIDR is a set of addresses and has no order" }

-- Captures (§13.6) ---------------------------------------------------------------

vector capAll := {
  id := "cap-specs",
  ast := { layers := chain3, captures := [{ spec := .all }, { spec := .headers }, { spec := .headersPlus 16 },
    { spec := .absolute 32 }, { spec := .toLayer "ipv4" 4 }, { spec := .toLayer "tcp" 0 }] },
  expected := .accept [(0, 59), (0, 54), (0, 59), (0, 32), (14, 38), (34, 54)] }
set_option maxRecDepth 16384 in
vector capPastFilterWindow := {
  id := "capture-past-filter-window", ast := { layers := chain3, captures := [{ spec := .absolute 530 }] },
  packet := ethIPv4TCP ++ payload 500, expected := .accept [(0, 530)],
  note := "The filter only needs 54 bytes. The capture bound refers to the full packet." }
vector capWhereFalse := {
  id := "cap-where-false-rejects",
  ast := { layers := chain3, captures := [{ spec := .all, cond := some (cmp dport .eq (k 80)) }, { spec := .headers, cond := some (cmp dport .eq (k 1)) }] },
  expected := .reject, note := "D-021: per-capture where is ANDed into the verdict" }
vector capWhereTrue := {
  id := "cap-where-true",
  ast := { layers := chain3, cond := some (cmp ttl .eq (k 64)),
           captures := [{ spec := .all, cond := some (cmp dport .eq (k 80)) }, { spec := .headers, cond := some (cmp dport .ne (k 1)) }] },
  expected := .accept [(0, 59), (0, 54)] }
vector capLabel := {
  id := "cap-label",
  ast := { layers := [P "eth", .proto { name := "ipv4", label := some "ip" }, P "tcp"], captures := [{ spec := .toLayer "ip" 0 }] },
  expected := .accept [(14, 34)] }
vector capAbsent := {
  id := "cap-absent-layer",
  ast := { layers := vlanOpt, captures := [{ spec := .toLayer "vlan" 0 }] },
  expected := .accept [], note := "D-020: the clause is dropped; Go captures its compile-time upper bound (18 bytes) instead, the verdict agrees" }
vector capPresent := {
  id := "cap-present-layer",
  ast := { layers := vlanOpt, captures := [{ spec := .toLayer "vlan" 0 }] }, packet := vlanPkt,
  expected := .accept [(14, 18)] }
def capAltL3 (target : String) : Filter :=
  { layers := [P "eth", .alt [{ name := "ipv4", label := some "a" }, { name := "ipv6" }], P "tcp"],
    captures := [{ spec := .toLayer target 0 }] }
vector capAltMemberPresent := {
  id := "cap-alt-member-present", ast := capAltL3 "a", expected := .accept [(14, 34)],
  note := "a label on an alternation member names that member's instance" }
vector capAltMemberAbsent := {
  id := "cap-alt-member-absent", ast := capAltL3 "a", packet := ipv6TCP, expected := .accept [],
  note := "D-020: ipv6 matched, so a is absent and the clause is dropped; Go captures the member's compile-time upper bound (34 bytes), the verdict agrees" }
vector capAltMemberByName := {
  id := "cap-alt-member-by-name", ast := capAltL3 "ipv6", packet := ipv6TCP, expected := .accept [(14, 54)] }
-- D-039: `headers` is a bound from the chain's shape, not the cursor.
def capHeaders (layers : List Layer) (k : Option Nat := none) : Filter :=
  { layers, captures := [{ spec := match k with | some k => .headersPlus k | none => .headers }] }
vector capHeadersIPv4Options := {
  id := "cap-headers-ipv4-options", ast := capHeaders chain3, packet := ihl6Pkt, expected := .accept [(0, 54)],
  note := "D-039: 14 + 20 + 20 fixed bytes; the four option bytes the cursor walked are not counted (the cursor is at 58)" }
vector capHeadersTCPOptions := {
  id := "cap-headers-tcp-options", ast := capHeaders chain3, packet := doff8Pkt, expected := .accept [(0, 54)],
  note := "D-039: tcp data_offset 8 moves the cursor to 66, the capture stays at 54" }
vector capHeadersQuantOpt := {
  id := "cap-headers-quant-opt", ast := capHeaders vlanOpt, expected := .accept [(0, 58)],
  note := "D-039: the absent vlan? still counts its 4 bytes (Go MaxCapLen 58 on an untagged frame)" }
vector capHeadersQuantRange := {
  id := "cap-headers-quant-range", ast := capHeaders (mplsRange 1 (some 3)), packet := mpls3, expected := .accept [(0, 66)],
  note := "D-039: 14 + 3 * 4 + 20 + 20, the upper bound of {1,3}" }
vector capHeadersQuantPlusClamped := {
  id := "cap-headers-quant-plus-clamped", ast := capHeaders [P "eth", Pq "mpls" .plus, P "ipv4", P "tcp"], packet := mpls1,
  expected := .accept [(0, 63)], note := "D-039: 14 + 8 * 4 + 20 + 20 = 86 (mpls maxDepth 8), clamped to the 63-byte frame" }
def mplsLong : Packet := eth 0x8847 ++ mpls 5 1 ++ ipv4 6 ++ tcp 12345 80 ++ payload 30
vector capHeadersQuantPlus := {
  id := "cap-headers-quant-plus", ast := capHeaders [P "eth", Pq "mpls" .plus, P "ipv4", P "tcp"], packet := mplsLong,
  expected := .accept [(0, 86)], note := "D-039: 14 + 8 * 4 + 20 + 20 on an 88-byte frame, mpls maxDepth 8 standing in for the open bound" }
vector capHeadersQuantOpen := {
  id := "cap-headers-quant-open", ast := capHeaders (mplsRange 1 none), packet := mplsLong,
  expected := .accept [(0, 86)], note := "D-039: {1,} is bounded by maxDepth like +" }
def altL3TCP : List Layer := [P "eth", .alt [{ name := "ipv4" }, { name := "ipv6" }], P "tcp"]
vector capHeadersAltIPv6 := {
  id := "cap-headers-alt-ipv6", ast := capHeaders altL3TCP, packet := ipv6TCP, expected := .accept [(0, 74)],
  note := "D-039: the alternation counts its largest member (ipv6, 40)" }
vector capHeadersAltIPv4 := {
  id := "cap-headers-alt-ipv4", ast := capHeaders altL3TCP, packet := eth 0x0800 ++ ipv4 6 ++ tcp 12345 80 ++ payload 25,
  expected := .accept [(0, 74)], note := "D-039: the same 74 when ipv4 matched; the frame is 79 bytes so nothing clamps" }
vector capHeadersVxlan := {
  id := "cap-headers-vxlan", ast := capHeaders [P "eth", P "ipv4", P "udp", P "vxlan", P "eth", P "ipv4", P "tcp"], packet := vxlanPkt,
  expected := .accept [(0, 104)], note := "D-039: 14 + 20 + 8 + 8 + 14 + 20 + 20 through the tunnel" }
vector capHeadersPlusOptions := {
  id := "cap-headers-plus-ipv4-options", ast := capHeaders chain3 (some 8), packet := ihl6Pkt, expected := .accept [(0, 62)],
  note := "D-039: headers+8 is the bound plus 8, whatever the cursor did" }

-- Typing (§12) ------------------------------------------------------------------

vector typUnknownProto := {
  id := "typ-unknown-proto", ast := { layers := [P "eth", P "foo"] }, expected := .illTyped "unknown protocol foo" }
vector typNoDispatch := {
  id := "typ-no-dispatch", ast := { layers := [P "eth", P "udp"] },
  expected := .illTyped "no dispatch constant for udp under eth" }
vector typNotInChain := {
  id := "typ-field-not-in-chain", ast := W (cmp (fld "udp" "dport") .eq (k 1)),
  expected := .illTyped "protocol udp is not in the chain" }
vector typUnknownField := {
  id := "typ-unknown-field", ast := W (cmp (fld "ipv4" "foo") .eq (k 1)), expected := .illTyped "unknown field ipv4.foo" }
vector typFit := {
  id := "typ-literal-fit", ast := W (cmp ttl .eq (k 300)), expected := .illTyped "literal 300 does not fit Int<8>" }
vector typLabelCollides := {
  id := "typ-label-collides", ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", label := some "ipv4" }] },
  expected := .illTyped "label ipv4 collides with protocol name",
  note := "a label never shadows a protocol name" }
vector typLabelCollidesAlt := {
  id := "typ-label-collides-alt",
  ast := { layers := [P "eth", P "ipv4", .alt [{ name := "tcp", label := some "ipv4" }, { name := "udp" }]],
           cond := some (cmp (fld "ipv4" "ttl") .eq (k 64)) },
  expected := .illTyped "label ipv4 collides with protocol name",
  note := "on an alternation member the label would be bound at run time and hide the ipv4 layer" }
vector typLabelDuplicate := {
  id := "typ-label-duplicate",
  ast := { layers := [P "eth", .proto { name := "ipv4", label := some "x" }, .proto { name := "tcp", label := some "x" }] },
  expected := .illTyped "duplicate label x" }
vector typFitArith := {
  id := "typ-literal-fit-arith", ast := W (cmp (.bin .add ttl (k 256)) .eq (k 0)),
  expected := .illTyped "literal 256 does not fit Int<8>", note := "D-009: the constant takes its sibling's width" }
vector whereArithRight := {
  id := "where-arith-binop-right", ast := W (cmp dport .eq (.bin .add ttl (k 16))),
  expected := .accept [], note := "a binary node on the right of a comparison: 64 + 16 = 80" }
vector whereArithRightMiss := {
  id := "where-arith-binop-right-miss", ast := W (cmp dport .eq (.bin .add ttl (k 17))), expected := .reject }
vector typFitArithSibling := {
  id := "typ-literal-fit-arith-sibling", ast := W (cmp (.bin .add ttl (k 300)) .eq dport),
  expected := .illTyped "literal 300 does not fit Int<8>",
  note := "D-009: the sibling's width, not the comparison's (Int<16> here)" }
vector whereNegLitSibling := {
  id := "where-negative-literal-sibling", ast := W (cmp (fld "tcp" "seq") .eq (.bin .add dport (k (-1)))),
  packet := eth 0x0800 ++ ipv4 6 ++ tcp 12345 80 (seq := 65615) ++ payload 5, expected := .accept [],
  note := "-1 next to dport is 0xffff: 80 + 65535, not 80 - 1" }
vector typWidthIPv6 := {
  id := "typ-ipv6-literal-width", ast := W (.litCmp (ff "ipv4" "src") .eq (.ipv6 1)),
  expected := .illTyped "ipv6 literal requires an Int<128> field" }
vector typCIDRWidth := {
  id := "typ-cidr-width", ast := W (.litCmp (ff "tcp" "dport") .eq (.cidr4 0 8)),
  expected := .illTyped "cidr literal requires an Int<32> field" }
vector typPredIdent := {
  id := "typ-pred-ident", ast := tcpPred (.cmp (f "flags") .eq (.ident "NO_SUCH_FLAG")),
  expected := .illTyped "flags has no named constant NO_SUCH_FLAG",
  note := "D-051: an identifier the field's enum does not declare" }
vector typInSet := {
  id := "typ-pred-inset-undeclared", ast := tcpPred (.inSet (f "dport") "ports"), expected := .illTyped "undeclared set @ports",
  note := "D-036: a set the host did not declare" }
-- `in @set` (D-036): membership in a host-declared set. The lookup is the
-- host's, after the filter; Go's runner reads the key the filter stored
-- and looks it up in the declared members.
def ports (members : List Nat) : SetDecl := { name := "ports", width := 16, members }
vector predInSetMember := {
  id := "pred-inset-member", ast := tcpPred (.inSet (f "dport") "ports"), sets := [ports [80, 443]], expected := .accept [],
  note := "dport 80 is a key of @ports" }
vector predInSetMiss := {
  id := "pred-inset-miss", ast := tcpPred (.inSet (f "dport") "ports"), sets := [ports [443]], expected := .reject,
  note := "the host's lookup misses: the verdict is reject" }
vector typPredInSetWidth := {
  id := "typ-pred-inset-width", ast := tcpPred (.inSet (f "dport") "ports"), sets := [{ name := "ports", width := 32, members := [80] }],
  expected := .illTyped "set @ports keys are bit<32>, tcp.dport extracts bit<16>", note := "D-036: key and field widths must match" }
vector predInSetSubByte := {
  id := "pred-inset-subbyte", ast := { layers := [P "eth", .proto { name := "ipv4", preds := [.inSet (f "ihl") "ihls"] }, P "tcp"] },
  sets := [{ name := "ihls", width := 8, members := [5] }], expected := .accept [],
  note := "a 4-bit field is extracted as one byte, so the key is bit<8>" }
vector predInSetWindow := {
  id := "pred-inset-window", ast := { layers := [P "eth", .proto { name := "ipv6", preds := [.inSet (f "traffic_class") "tc"] }, P "tcp"] },
  sets := [{ name := "tc", width := 16, members := [0] }], packet := ipv6TCP, expected := .accept [],
  note := "traffic_class is 8 bits starting at bit 4: the filter loads the 2-byte window, so the key is bit<16>" }
vector predInSetWindowMiss := {
  id := "pred-inset-window-miss", ast := { layers := [P "eth", .proto { name := "ipv6", preds := [.inSet (f "traffic_class") "tc"] }, P "tcp"] },
  sets := [{ name := "tc", width := 16, members := [1] }], packet := ipv6TCP, expected := .reject,
  note := "the 2-byte window is narrowed to traffic_class (0) before the lookup, not compared whole" }
def sids (members : List Nat) : SetDecl := { name := "sids", width := 128, members }
def ipv6DstInSet : Filter := { layers := [P "eth", .proto { name := "ipv6", preds := [.inSet (f "dst") "sids"] }, P "tcp"] }
-- A bracket constant above int32 as the compare sees it: an equality on
-- a whole field compares the byte-swapped constant (128 on tcp.seq is
-- 0x80000000), an ordered compare the plain one.
def seqPkt (seq : Nat) : Packet := eth 0x0800 ++ ipv4 6 ++ tcp 12345 80 (seq := seq) ++ payload 5
vector predSeqSwappedWide := {
  id := "pred-tcp-seq-eq-swapped-wide", ast := tcpPred (.cmp (f "seq") .eq (.int 128)), packet := seqPkt 128, expected := .accept [],
  note := "128 byte-swapped is 0x80000000" }
vector predSeqSwappedWideMiss := {
  id := "pred-tcp-seq-eq-swapped-wide-miss", ast := tcpPred (.cmp (f "seq") .eq (.int 128)), packet := seqPkt 0x80000000, expected := .reject }
vector predSeqWideNe := {
  id := "pred-tcp-seq-ne-swapped-wide", ast := tcpPred (.cmp (f "seq") .ne (.int 128)), packet := seqPkt 1, expected := .accept [] }
vector predSeqWideGt := {
  id := "pred-tcp-seq-gt-wide", ast := tcpPred (.cmp (f "seq") .gt (.int 0x80000000)), packet := seqPkt 0x80000001, expected := .accept [] }
vector predSeqWideGtMiss := {
  id := "pred-tcp-seq-gt-wide-miss", ast := tcpPred (.cmp (f "seq") .gt (.int 0x80000000)), packet := seqPkt 5, expected := .reject }
vector whereCidr32HighOctet := {
  id := "where-cidr32-high-octet", ast := W (.litCmp (ff "ipv4" "dst") .eq (.cidr4 0x0a000080 32)),
  packet := eth 0x0800 ++ ipv4 6 (dst := 0x0a000080) ++ tcp 12345 80 ++ payload 5, expected := .accept [],
  note := "10.0.0.128 byte-swapped is 0x8000000a" }
vector whereCidr32HighOctetNe := {
  id := "where-cidr32-high-octet-ne", ast := W (.litCmp (ff "ipv4" "dst") .ne (.cidr4 0x0a000080 32)),
  packet := eth 0x0800 ++ ipv4 6 (dst := 0x0a000080) ++ tcp 12345 80 ++ payload 5, expected := .reject }
vector predSeqMax := {
  id := "pred-tcp-seq-eq-max", ast := tcpPred (.cmp (f "seq") .eq (.int 0xffffffff)), packet := seqPkt 0xffffffff, expected := .accept [] }
vector predInSetIPv6 := {
  id := "pred-inset-ipv6", ast := ipv6DstInSet, sets := [sids [1, 0xfc000000000000000000000000000002]],
  packet := ipv6TCP, expected := .accept [], note := "a 128-bit key in network order" }
vector predInSetIPv6Miss := {
  id := "pred-inset-ipv6-miss", ast := ipv6DstInSet, sets := [sids [0x020000000000000000000000000000fc, 0xfc000000000000000000000000000003]],
  packet := ipv6TCP, expected := .reject, note := "neither the byte-reversed address nor a neighbour is the key" }
def twoSets : Filter :=
  { layers := [P "eth", .proto { name := "ipv4", preds := [.inSet (f "src") "hosts"] }, .proto { name := "tcp", preds := [.inSet (f "dport") "ports"] }] }
def hosts (members : List Nat) : SetDecl := { name := "hosts", width := 32, members }
vector predInSetTwo := {
  id := "pred-inset-two-sets", ast := twoSets, sets := [hosts [0x0a000001], ports [80]], expected := .accept [] }
vector predInSetTwoSecondMiss := {
  id := "pred-inset-two-sets-second-miss", ast := twoSets, sets := [hosts [0x0a000001], ports [443]], expected := .reject,
  note := "every set the filter extracts a key for must hold it" }
vector predInSetTwoFirstMiss := {
  id := "pred-inset-two-sets-first-miss", ast := twoSets, sets := [hosts [0x0a000002], ports [80]], expected := .reject }
vector predInSetUnused := {
  id := "pred-inset-unused-set", ast := tcpPred (.inSet (f "dport") "ports"),
  sets := [ports [80], { name := "spare", width := 8, members := [] }], expected := .accept [],
  note := "a declared set the filter does not reference takes no part in the verdict" }
vector typPredInSetWindow := {
  id := "typ-pred-inset-window", ast := { layers := [P "eth", .proto { name := "ipv6", preds := [.inSet (f "traffic_class") "tc"] }, P "tcp"] },
  sets := [{ name := "tc", width := 8, members := [0] }], packet := ipv6TCP,
  expected := .illTyped "set @tc keys are bit<8>, ipv6.traffic_class extracts bit<16>" }
vector typPredInSetTwice := {
  id := "typ-pred-inset-twice",
  ast := { layers := [P "eth", .proto { name := "ipv4", preds := [.inSet (f "src") "hosts", .inSet (f "dst") "hosts"] }, P "tcp"] },
  sets := [{ name := "hosts", width := 32, members := [0x0a000001] }],
  expected := .illTyped "set @hosts is referenced twice: the host holds one key per set",
  note := "D-036: the host keeps one key per set and looks it up once; two references would share the slot" }
vector typPredInSetBudget := {
  id := "typ-pred-inset-budget",
  ast := { layers := [P "eth", .proto { name := "ipv6", preds := [.inSet (f "src") "a", .inSet (f "dst") "b"] }, P "tcp"] },
  sets := [{ name := "a", width := 128, members := [1] }, { name := "b", width := 128, members := [2] }],
  packet := ipv6TCP, expected := .illTyped "packet keys take 32 bytes; the host's key buffer holds 16",
  note := "D-036: the host's packet-key buffer is 16 bytes" }
vector typPredInSetOptional := {
  id := "typ-pred-inset-optional",
  ast := { layers := [P "eth", .proto { name := "vlan", preds := [.inSet (f "tci") "vlans"], quant := .opt }, P "ipv4", P "tcp"] },
  sets := [{ name := "vlans", width := 16, members := [100] }],
  expected := .illTyped "in @vlans on an optional, repeated, or alternative layer: the key is only written when the layer is present" }
vector typPredInSetAlt := {
  id := "typ-pred-inset-alt",
  ast := { layers := [P "eth", .alt [{ name := "ipv4", preds := [.inSet (f "src") "hosts"] }, { name := "ipv6" }], P "tcp"] },
  sets := [{ name := "hosts", width := 32, members := [0x0a000001] }],
  expected := .illTyped "in @hosts on an optional, repeated, or alternative layer: the key is only written when the layer is present" }
def vniInSet : Filter :=
  { layers := [P "eth", P "ipv4", P "udp", .proto { name := "vxlan", preds := [.inSet (f "vni") "vnis"] }, P "eth", P "ipv4", P "tcp"] }
def ipv6DstSliceInSet (lo hi : Nat) (set : String) : Filter :=
  { layers := [P "eth", .proto { name := "ipv6", preds := [.inSet ⟨[("dst", some (.slice lo hi))]⟩ set] }, P "tcp"] }
vector predInSetVxlanVni := {
  id := "pred-inset-vxlan-vni", ast := vniInSet, sets := [{ name := "vnis", width := 32, members := [100] }],
  packet := vxlanPkt, expected := .accept [],
  note := "a 24-bit field is read through its 4-byte window: the key is bit<32> and holds the VNI" }
vector predInSetVxlanVniMiss := {
  id := "pred-inset-vxlan-vni-miss", ast := vniInSet, sets := [{ name := "vnis", width := 32, members := [101] }],
  packet := vxlanPkt, expected := .reject }
vector typPredInSetVniWidth := {
  id := "typ-pred-inset-vni-width", ast := vniInSet, sets := [{ name := "vnis", width := 16, members := [100] }],
  packet := vxlanPkt, expected := .illTyped "set @vnis keys are bit<16>, vxlan.vni extracts bit<32>" }
vector predInSetMacDst := {
  id := "pred-inset-mac-dst", ast := ethPred (.inSet (f "dst") "macs"),
  sets := [{ name := "macs", width := 64, members := [0x001122334455] }], expected := .accept [],
  note := "a 48-bit field is read through its 8-byte window: the key is bit<64>, the MAC as a number" }
vector predInSetMacSrc := {
  id := "pred-inset-mac-src", ast := ethPred (.inSet (f "src") "macs"),
  sets := [{ name := "macs", width := 64, members := [0x66778899aabb] }], expected := .accept [] }
vector predInSetMacMiss := {
  id := "pred-inset-mac-miss", ast := ethPred (.inSet (f "dst") "macs"),
  sets := [{ name := "macs", width := 64, members := [0x001122334456] }], expected := .reject }
vector typPredInSetMacWidth := {
  id := "typ-pred-inset-mac-width", ast := ethPred (.inSet (f "dst") "macs"),
  sets := [{ name := "macs", width := 48, members := [0x001122334455] }],
  expected := .illTyped "set @macs keys are bit<48>, eth.dst extracts bit<64>",
  note := "48 is not a key width: the field is extracted as 8 bytes" }
vector predInSetFullSlice := {
  id := "pred-inset-ipv6-full-slice", ast := ipv6DstSliceInSet 0 128 "sids",
  sets := [sids [0xfc000000000000000000000000000002]], packet := ipv6TCP, expected := .accept [],
  note := "a full-width slice is the field: a 16-byte key" }
vector predInSetFullSliceMiss := {
  id := "pred-inset-ipv6-full-slice-miss", ast := ipv6DstSliceInSet 0 128 "sids",
  sets := [sids [1]], packet := ipv6TCP, expected := .reject }
vector typPredInSetSlice96 := {
  id := "typ-pred-inset-slice-96", ast := ipv6DstSliceInSet 0 96 "d",
  sets := [{ name := "d", width := 128, members := [1] }], packet := ipv6TCP,
  expected := .illTyped "ipv6.dst[0:96] is a 96-bit slice: an `in @d` key is at most 64 bits unless it is the whole Int<128> field" }
vector typPredInSetSlice72Unaligned := {
  id := "typ-pred-inset-slice-72-unaligned", ast := ipv6DstSliceInSet 4 76 "d",
  sets := [{ name := "d", width := 64, members := [1] }], packet := ipv6TCP,
  expected := .illTyped "ipv6.dst[4:76] is a 72-bit slice: an `in @d` key is at most 64 bits unless it is the whole Int<128> field" }
vector predInSetSubByteFieldSlice := {
  id := "pred-inset-subbyte-field-slice",
  ast := { layers := [P "eth", .proto { name := "ipv6", preds := [.inSet ⟨[("traffic_class", some (.slice 0 4))]⟩ "tc"] }, P "tcp"] },
  sets := [{ name := "tc", width := 8, members := [0] }], packet := ipv6TCP, expected := .accept [],
  note := "traffic_class starts at bit 4: [0:4] is bits 4..8, one byte" }
vector predInSetIhlSlice := {
  id := "pred-inset-ihl-slice",
  ast := { layers := [P "eth", .proto { name := "ipv4", preds := [.inSet ⟨[("ihl", some (.slice 2 4))]⟩ "k"] }, P "tcp"] },
  sets := [{ name := "k", width := 8, members := [1] }], expected := .accept [],
  note := "ihl 5 is 0101, so bits 2..4 are 01" }
def tcPkt (tc : Nat) (flowLabel : Nat := 0) : Packet :=
  eth 0x86DD ++ ipv6 6 (tc := tc) (flowLabel := flowLabel) ++ tcp 12345 80 ++ payload 5
def dscp : FieldPath := ⟨[("traffic_class", some (.slice 0 6))]⟩
def dscpW : Arith := .field ⟨[("ipv6", none), ("traffic_class", some (.slice 0 6))]⟩
def tcBracket (p : Predicate) : Filter := { layers := [P "eth", .proto { name := "ipv6", preds := [p] }, P "tcp"] }
def tcWhere (w : Where) : Filter := { layers := [P "eth", P "ipv6", P "tcp"], cond := some w }
vector predDscp := {
  id := "pred-ipv6-dscp", ast := tcBracket (.cmp dscp .eq (.int 46)), packet := tcPkt 0xb8, expected := .accept [],
  note := "DSCP is traffic_class[0:6], bits 4..10 of the header: a 2-byte window" }
vector predDscpEcn := {
  id := "pred-ipv6-dscp-ecn", ast := tcBracket (.cmp dscp .eq (.int 46)), packet := tcPkt 0xb9, expected := .accept [],
  note := "the ECN bits after the slice do not leak into it" }
vector predDscpMiss := {
  id := "pred-ipv6-dscp-miss", ast := tcBracket (.cmp dscp .eq (.int 46)), packet := tcPkt 0x28, expected := .reject }
vector predDscpRange := {
  id := "pred-ipv6-dscp-range", ast := tcBracket (.inList dscp [.range 40 47]), packet := tcPkt 0xb8, expected := .accept [] }
vector whereDscp := {
  id := "where-ipv6-dscp", ast := tcWhere (cmp dscpW .eq (k 46)), packet := tcPkt 0xb8, expected := .accept [] }
vector whereDscpOrdered := {
  id := "where-ipv6-dscp-ordered", ast := tcWhere (cmp dscpW .ge (k 40)), packet := tcPkt 0x28, expected := .reject,
  note := "AF11 is DSCP 10" }
vector whereDscpArith := {
  id := "where-ipv6-dscp-arith", ast := tcWhere (cmp (.bin .add dscpW (k 1)) .eq (k 47)), packet := tcPkt 0xb8, expected := .accept [] }
vector whereEcn := {
  id := "where-ipv6-ecn", ast := tcWhere (cmp (.field ⟨[("ipv6", none), ("traffic_class", some (.slice 6 8))]⟩) .eq (k 1)),
  packet := tcPkt 0xb9, expected := .accept [], note := "ECN is bits 10..12 of the header: the window starts at byte 1" }
vector whereFlowLabelSlice := {
  id := "where-ipv6-flow-label-slice", ast := tcWhere (cmp (.field ⟨[("ipv6", none), ("flow_label", some (.slice 0 8))]⟩) .eq (k 0x12)),
  packet := tcPkt 0 0x12345, expected := .accept [] }
vector predInSetDscp := {
  id := "pred-inset-dscp", ast := tcBracket (.inSet dscp "dscp"), sets := [{ name := "dscp", width := 16, members := [46] }],
  packet := tcPkt 0xb8, expected := .accept [], note := "the key is the 2-byte window over bits 4..10" }
vector typPredInSetDscpWidth := {
  id := "typ-pred-inset-dscp-width", ast := tcBracket (.inSet dscp "dscp"), sets := [{ name := "dscp", width := 8, members := [46] }],
  packet := tcPkt 0xb8, expected := .illTyped "set @dscp keys are bit<8>, ipv6.traffic_class[0:6] extracts bit<16>" }
vector typAny := {
  id := "typ-any-unsupported", ast := W (.any (cmp dport .eq (k 1))), expected := .illTyped "any/all needs exactly one index-less stack reference" }
vector typExists := {
  id := "typ-exists-unsupported", ast := W (.fieldExists (ff "tcp" "options")), expected := .illTyped "unknown auxiliary header tcp.options" }
vector typAuxPath := {
  id := "typ-aux-path-unsupported", ast := W (cmp (.field ⟨[("tcp", none), ("options", none), ("mss", none)]⟩) .eq (k 1)),
  expected := .illTyped "tcp.options needs an option name and a field" }
-- 128-bit arithmetic (D-035): `+` and `-` modulo 2^128, comparisons at 128 bits,
-- every other operator ill-typed.
def v6pkt (src dst : Nat) : Packet := eth 0x86DD ++ ipv6 6 (src := src) (dst := dst) ++ tcp 12345 80 ++ payload 5
def W6 (w : Where) : Filter := { layers := [P "eth", P "ipv6", P "tcp"], cond := some w }
def src6 : Arith := fld "ipv6" "src"
def dst6 : Arith := fld "ipv6" "dst"
def lowOnes : Nat := 2 ^ 64 - 1
-- A network literal is typed against the field's width after its slice
-- (T-FieldSlice, then T-IPv4Lit / T-IPv6Lit): a 64-bit half is not an
-- Int<128>, the low 32 bits are an Int<32>.
def dst6Half : FieldPath := ⟨[("ipv6", none), ("dst", some (.slice 64 128))]⟩
def dst6Low : FieldPath := ⟨[("ipv6", none), ("dst", some (.slice 96 128))]⟩
def v6Src1 : Nat := 0xfc000000000000000000000000000001
def v6LowTen : Nat := 0xfc00000000000000000000000a000001
vector typWidthIPv6Slice := {
  id := "typ-ipv6-literal-slice-width", ast := W6 (.litCmp dst6Half .eq (.ipv6 2)), packet := ipv6TCP,
  expected := .illTyped "ipv6 literal requires an Int<128> field", note := "the slice makes the field an Int<64>" }
vector typWidthIPv6SliceBracket := {
  id := "typ-ipv6-literal-slice-width-bracket",
  ast := { layers := [P "eth", .proto { name := "ipv6", preds := [.cmp ⟨[("dst", some (.slice 64 128))]⟩ .eq (.ipv6 2)] }, P "tcp"] },
  packet := ipv6TCP, expected := .illTyped "ipv6 literal requires an Int<128> field" }
vector ipv6DstLow32IPv4 := {
  id := "ipv6-dst-low32-ipv4-literal", ast := W6 (.litCmp dst6Low .eq (.ipv4 0x0a000001)), packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [], note := "the low 32 bits of fc00::a00:1 are 10.0.0.1" }
vector ipv6DstLow32IPv4Miss := {
  id := "ipv6-dst-low32-ipv4-literal-miss", ast := W6 (.litCmp dst6Low .eq (.ipv4 0x0a000002)), packet := v6pkt v6Src1 v6LowTen,
  expected := .reject }
vector ipv6DstLow32Cidr := {
  id := "ipv6-dst-low32-cidr-literal", ast := W6 (.litCmp dst6Low .eq (.cidr4 0x0a000000 8)), packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [], note := "a /8 over the sliced word" }
-- A slice off byte boundaries: the literal compares against the slice's number, whatever its bit position.
def dst6Unaligned : FieldPath := ⟨[("ipv6", none), ("dst", some (.slice 92 124))]⟩
def v6TenShifted : Nat := v6LowTen * 16
vector ipv6DstLow32IPv4Unaligned := {
  id := "ipv6-dst-unaligned-slice-ipv4-literal", ast := W6 (.litCmp dst6Unaligned .eq (.ipv4 0x0a000001)),
  packet := v6pkt v6Src1 v6TenShifted, expected := .accept [],
  note := "dst shifted left by 4 bits puts 10.0.0.1 at bits 92..124" }
vector ipv6DstUnalignedIPv4Miss := {
  id := "ipv6-dst-unaligned-slice-ipv4-literal-miss", ast := W6 (.litCmp dst6Unaligned .eq (.ipv4 0x0a000001)),
  packet := v6pkt v6Src1 v6LowTen, expected := .reject, note := "unshifted, bits 92..124 of fc00::a00:1 are 0.160.0.0" }
vector ipv6DstUnalignedIPv4Ne := {
  id := "ipv6-dst-unaligned-slice-ipv4-literal-ne", ast := W6 (.litCmp dst6Unaligned .ne (.ipv4 0x0a000001)),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [] }
vector ipv6DstUnalignedCidr := {
  id := "ipv6-dst-unaligned-slice-cidr", ast := W6 (.litCmp dst6Unaligned .eq (.cidr4 0x0a000000 8)),
  packet := v6pkt v6Src1 v6TenShifted, expected := .accept [] }
vector ipv6DstUnalignedCidrNeMiss := {
  id := "ipv6-dst-unaligned-slice-cidr-ne-miss", ast := W6 (.litCmp dst6Unaligned .ne (.cidr4 0x0a000000 8)),
  packet := v6pkt v6Src1 v6TenShifted, expected := .reject }
vector ipv6DstLow32IPv4Ne := {
  id := "ipv6-dst-low32-ipv4-literal-ne", ast := W6 (.litCmp dst6Low .ne (.ipv4 0x0a000002)), packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [] }
vector ipv6DstLow32IPv4NeMiss := {
  id := "ipv6-dst-low32-ipv4-literal-ne-miss", ast := W6 (.litCmp dst6Low .ne (.ipv4 0x0a000001)), packet := v6pkt v6Src1 v6LowTen,
  expected := .reject }
vector ipv6DstLow48Mac := {
  id := "ipv6-dst-low48-mac-literal", ast := W6 (.litCmp ⟨[("ipv6", none), ("dst", some (.slice 80 128))]⟩ .eq (.mac 0x00000a000001)),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "the low 48 bits of fc00::a00:1 as a MAC literal (width 48 after the slice)" }
vector ipv6DstFullSliceIPv6 := {
  id := "ipv6-dst-full-slice-ipv6-literal", ast := W6 (.litCmp ⟨[("ipv6", none), ("dst", some (.slice 0 128))]⟩ .eq (.ipv6 v6LowTen)),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "a full-width slice is the field" }
-- Bracket `in [...]` over a 128-bit field and its slices (src fc00::1, dst fc00::a00:1).
def ipv6Pred (p : Predicate) : Filter := { layers := [P "eth", .proto { name := "ipv6", preds := [p] }, P "tcp"] }
def v6Src3 : Nat := 0xfc000000000000000000000000000003
vector ipv6DstUnalignedCidrZero := {
  id := "ipv6-dst-unaligned-slice-cidr-zero", ast := W6 (.litCmp dst6Unaligned .eq (.cidr4 0 0)),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [] }
vector ipv6DstUnalignedCidrZeroNe := {
  id := "ipv6-dst-unaligned-slice-cidr-zero-ne", ast := W6 (.litCmp dst6Unaligned .ne (.cidr4 0 0)),
  packet := v6pkt v6Src1 v6LowTen, expected := .reject }
vector ipv6DstCidr6ZeroNeOr := {
  id := "ipv6-dst-cidr6-zero-ne-or", ast := W6 (.or (.litCmp ⟨[("ipv6", none), ("dst", none)]⟩ .ne (.cidr6 0 0)) (.litCmp dst6Low .eq (.ipv4 0x0a000001))),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [] }
vector ipv6DstUnalignedEndOfFrame := {
  id := "ipv6-dst-unaligned-slice-end-of-frame",
  ast := { layers := [P "eth", P "ipv6"], cond := some (.litCmp dst6Unaligned .eq (.ipv4 0x0a000001)) },
  packet := eth 0x86DD ++ ipv6 59 (src := v6Src1) (dst := v6TenShifted), expected := .accept [],
  note := "the frame ends at the IPv6 header: the load window must stay inside dst" }
vector ipv4DstSliceEndOfFrame := {
  id := "ipv4-dst-slice-end-of-frame",
  ast := { layers := [P "eth", .proto { name := "ipv4", preds := [.cmp ⟨[("dst", some (.slice 12 28))]⟩ .eq (.int 0xbcd0)] }] },
  packet := eth 0x0800 ++ ipv4 59 (dst := 0x0a0bcd02), expected := .accept [],
  note := "the frame ends at the IPv4 header; a 4-byte window over the 4-byte dst stays inside it" }
vector ipv6DstUnalignedIntEndOfFrame := {
  id := "ipv6-dst-unaligned-slice-int-end-of-frame",
  ast := { layers := [P "eth", .proto { name := "ipv6", preds := [.cmp ⟨[("dst", some (.slice 92 124))]⟩ .eq (.int 0x0a000001)] }] },
  packet := eth 0x86DD ++ ipv6 59 (src := v6Src1) (dst := v6TenShifted), expected := .accept [] }
vector predIPv6DstUnalignedIPv4 := {
  id := "pred-ipv6-dst-unaligned-slice-ipv4", ast := ipv6Pred (.cmp ⟨[("dst", some (.slice 92 124))]⟩ .eq (.ipv4 0x0a000001)),
  packet := v6pkt v6Src1 v6TenShifted, expected := .accept [] }
vector predIPv6DstUnalignedIPv4Gt := {
  id := "pred-ipv6-dst-unaligned-slice-ipv4-gt", ast := ipv6Pred (.cmp ⟨[("dst", some (.slice 92 124))]⟩ .gt (.ipv4 0x0a000001)),
  packet := v6pkt v6Src1 v6TenShifted, expected := .reject, note := "10.0.0.1 is not above itself" }
vector predIPv6DstUnalignedIPv4Ge := {
  id := "pred-ipv6-dst-unaligned-slice-ipv4-ge", ast := ipv6Pred (.cmp ⟨[("dst", some (.slice 92 124))]⟩ .ge (.ipv4 0x0a000001)),
  packet := v6pkt v6Src1 v6TenShifted, expected := .accept [] }
vector predIPv6DstUnalignedInListMac := {
  id := "pred-ipv6-dst-unaligned-slice-in-list-mac", ast := ipv6Pred (.inList ⟨[("dst", some (.slice 76 124))]⟩ [.mac 0x112233445566, .mac 0x000000a00000]),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "bits 76..124 of fc00::a00:1 are 00:00:00:a0:00:00" }
vector predIPv6DstUnalignedInListMacInt := {
  id := "pred-ipv6-dst-unaligned-slice-in-list-mac-int", ast := ipv6Pred (.inList ⟨[("dst", some (.slice 76 124))]⟩ [.mac 0x112233445566, .int 0xa00000]),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "an integer alternative is the same 48-bit number" }
vector predEthSrcUnalignedIPv4 := {
  id := "pred-eth-src-unaligned-slice-ipv4", ast := ethPred (.cmp ⟨[("src", some (.slice 4 36))]⟩ .eq (.ipv4 0x6778899a)),
  expected := .accept [], note := "bits 4..36 of 66:77:88:99:aa:bb" }
vector predIPv6DstUnalignedCidrZeroNe := {
  id := "pred-ipv6-dst-unaligned-slice-cidr-zero-ne", ast := ipv6Pred (.cmp ⟨[("dst", some (.slice 92 124))]⟩ .ne (.cidr4 0 0)),
  packet := v6pkt v6Src1 v6LowTen, expected := .reject }
vector predIPv6Cidr6ZeroNe := {
  id := "pred-ipv6-cidr6-zero-ne", ast := ipv6Pred (.cmp (f "dst") .ne (.cidr6 0 0)), packet := v6pkt v6Src1 v6LowTen, expected := .reject }
vector predIPv6DstNineByteSlice := {
  id := "pred-ipv6-dst-slice-nine-byte-window", ast := ipv6Pred (.cmp ⟨[("dst", some (.slice 60 124))]⟩ .eq (.int 0xa00000)),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "the window spans 9 bytes; Go reads 8 and the ninth apart" }
-- A slice straddling 9 bytes in every reader: bracket compares and lists,
-- where atoms and arithmetic, set keys (8 bytes), a frame ending at it.
def dst60 : FieldPath := ⟨[("dst", some (.slice 60 124))]⟩
def dst60W : Arith := .field ⟨[("ipv6", none), ("dst", some (.slice 60 124))]⟩
vector predIPv6NineByteMiss := {
  id := "pred-ipv6-dst-slice-nine-byte-miss", ast := ipv6Pred (.cmp dst60 .eq (.int 0xa00001)), packet := v6pkt v6Src1 v6LowTen, expected := .reject }
vector predIPv6NineByteGt := {
  id := "pred-ipv6-dst-slice-nine-byte-gt", ast := ipv6Pred (.cmp dst60 .gt (.int 0x9fffff)), packet := v6pkt v6Src1 v6LowTen, expected := .accept [] }
vector predIPv6NineByteLtMiss := {
  id := "pred-ipv6-dst-slice-nine-byte-lt-miss", ast := ipv6Pred (.cmp dst60 .lt (.int 0xa00000)), packet := v6pkt v6Src1 v6LowTen, expected := .reject }
vector predIPv6NineByteInList := {
  id := "pred-ipv6-dst-slice-nine-byte-in-list", ast := ipv6Pred (.inList dst60 [.int 1, .int 0xa00000]), packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [] }
vector predIPv6NineByteInRange := {
  id := "pred-ipv6-dst-slice-nine-byte-in-range", ast := ipv6Pred (.inList dst60 [.range 0xa00000 0xa00010]), packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [] }
vector predIPv6NineByteInRangeMiss := {
  id := "pred-ipv6-dst-slice-nine-byte-in-range-miss", ast := ipv6Pred (.inList dst60 [.int 1, .range 0xa00001 0xa00010]),
  packet := v6pkt v6Src1 v6LowTen, expected := .reject }
vector predIPv6NineByteNarrow := {
  id := "pred-ipv6-dst-slice-nine-byte-63-bits", ast := ipv6Pred (.cmp ⟨[("dst", some (.slice 61 124))]⟩ .eq (.int 0xa00000)),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "63 bits over 9 bytes: the value is shifted down after composing" }
vector predIPv6NineByteFrameEnd := {
  id := "pred-ipv6-dst-slice-nine-byte-frame-end", ast := { layers := [P "eth", .proto { name := "ipv6", preds := [.cmp dst60 .eq (.int 0xa00000)] }] },
  packet := eth 0x86DD ++ ipv6 59 (src := v6Src1) (dst := v6LowTen), expected := .accept [], note := "the window ends at the last byte of the frame" }
vector whereIPv6NineByte := {
  id := "where-ipv6-dst-slice-nine-byte", ast := W6 (cmp dst60W .eq (k 0xa00000)), packet := v6pkt v6Src1 v6LowTen, expected := .accept [] }
vector whereIPv6NineByteWide := {
  id := "where-ipv6-dst-slice-nine-byte-wide-value", ast := W6 (cmp (.field ⟨[("ipv6", none), ("dst", some (.slice 4 68))]⟩) .eq (k 0xc000000000000000)),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "bits 4..68 of fc00:: are c000000000000000" }
vector whereIPv6NineByteArith := {
  id := "where-ipv6-dst-slice-nine-byte-arith", ast := W6 (cmp (.bin .add dst60W (k 1)) .eq (k 0xa00001)), packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [] }
-- fc00:0:0:a0::123:456f: the nibble before the slice (a) must drop and
-- the ninth byte's high nibble (6) must be kept, so the value is 0x123456.
def dstOdd : Nat := 0xfc000000000000a0000000000123456f
vector predIPv6NineByteOdd := {
  id := "pred-ipv6-dst-slice-nine-byte-odd", ast := ipv6Pred (.cmp dst60 .eq (.int 0x123456)), packet := v6pkt v6Src1 dstOdd, expected := .accept [] }
vector predIPv6NineByteOddMiss := {
  id := "pred-ipv6-dst-slice-nine-byte-odd-miss", ast := ipv6Pred (.cmp dst60 .eq (.int 0x123456)),
  packet := v6pkt v6Src1 0xfc000000000000a0000000000123450f, expected := .reject, note := "the ninth byte's high nibble is 0" }
vector whereIPv6NineByteAlt := {
  id := "where-ipv6-dst-slice-nine-byte-alt", ast := { layers := altL3TCP, cond := some (cmp dst60W .eq (k 0x123456)) },
  packet := v6pkt v6Src1 dstOdd, expected := .accept [], note := "read through the alternation's runtime anchor" }
vector whereIPv6NineByteAltMiss := {
  id := "where-ipv6-dst-slice-nine-byte-alt-miss", ast := { layers := altL3TCP, cond := some (cmp dst60W .eq (k 0x123450)) },
  packet := v6pkt v6Src1 dstOdd, expected := .reject }
vector predIPv6NineByteWideConst := {
  id := "pred-ipv6-dst-slice-nine-byte-wide-constant", ast := ipv6Pred (.cmp ⟨[("dst", some (.slice 4 68))]⟩ .eq (.int 0xc000000000000000)),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "a 64-bit constant in a bracket" }
def dst60Set (members : List Nat) : SetDecl := { name := "d", width := 64, members }
vector predInSetNineByte := {
  id := "pred-inset-nine-byte-slice", ast := ipv6Pred (.inSet dst60 "d"), sets := [dst60Set [0xa00000]], packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [], note := "the key is the 8-byte value" }
vector predInSetNineByteMiss := {
  id := "pred-inset-nine-byte-slice-miss", ast := ipv6Pred (.inSet dst60 "d"), sets := [dst60Set [1]], packet := v6pkt v6Src1 v6LowTen, expected := .reject }
vector predInListIPv6 := {
  id := "pred-in-list-ipv6", ast := ipv6Pred (.inList (f "src") [.ipv6 v6Src3, .ipv6 v6Src1]), packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [] }
vector predInListCidr6 := {
  id := "pred-in-list-cidr6", ast := ipv6Pred (.inList (f "src") [.ipv6 v6Src3, .cidr6 0xfc000000000000000000000000000000 16]),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "fc00::1 is in fc00::/16, a mask on the high half only" }
vector predInListCidr6LowHalf := {
  id := "pred-in-list-cidr6-low-half", ast := ipv6Pred (.inList (f "src") [.cidr6 0xfc000000000000000000000000000000 100]),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "a /100 masks both halves; the low 28 bits of fc00::1 are outside the prefix" }
vector predInListIPv6First := {
  id := "pred-in-list-ipv6-first", ast := ipv6Pred (.inList (f "src") [.ipv6 v6Src1, .ipv6 v6Src3]), packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [], note := "the first alternative matches" }
vector predInListCidr6Zero := {
  id := "pred-in-list-cidr6-zero", ast := ipv6Pred (.inList (f "src") [.cidr6 0 0, .ipv6 v6Src3]), packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [], note := "a /0 alternative matches every address" }
vector predInListIPv6Miss := {
  id := "pred-in-list-ipv6-miss", ast := ipv6Pred (.inList (f "src") [.ipv6 v6Src3, .cidr6 0xfd000000000000000000000000000000 16]),
  packet := v6pkt v6Src1 v6LowTen, expected := .reject }
vector predInListIPv6IntMixed := {
  id := "pred-in-list-ipv6-int-mixed", ast := ipv6Pred (.inList (f "src") [.ipv6 v6Src3, .int 5]), packet := v6pkt v6Src1 v6LowTen,
  expected := .reject }
-- An integer on a bit<128> field is the address with that number.
vector predInListIPv6IntMixedHit := {
  id := "pred-in-list-ipv6-int-mixed-hit", ast := ipv6Pred (.inList (f "src") [.ipv6 v6Src3, .int 5]), packet := v6pkt 5 v6LowTen,
  expected := .accept [], note := "::5" }
vector predInListIPv6IntNegative := {
  id := "pred-in-list-ipv6-int-negative", ast := ipv6Pred (.inList (f "src") [.ipv6 v6Src3, .int (-1)]),
  packet := v6pkt (2 ^ 128 - 1) v6LowTen, expected := .accept [], note := "-1 narrowed to 128 bits is all ones" }
vector predInListIPv6IntNegativeMiss := {
  id := "pred-in-list-ipv6-int-negative-miss", ast := ipv6Pred (.inList (f "src") [.ipv6 v6Src3, .int (-1)]),
  packet := v6pkt (2 ^ 64 - 1) v6LowTen, expected := .reject, note := "the high half is not all ones" }
vector predInListIPv6RangeMixed := {
  id := "pred-in-list-ipv6-range-mixed", ast := ipv6Pred (.inList (f "src") [.ipv6 v6Src3, .range 0 5]), packet := v6pkt 5 v6LowTen,
  expected := .accept [], note := "::5" }
-- A range on bit<128> compares the address as a number; the bounds the
-- tests use fit the low 64 bits, so the high half must be zero.
vector predInListIPv6RangeFirst := {
  id := "pred-in-list-ipv6-range-first", ast := ipv6Pred (.inList (f "src") [.range 3 5, .ipv6 v6Src1]), packet := v6pkt 3 v6LowTen,
  expected := .accept [], note := "::3 is the lower bound" }
vector predInListIPv6RangeBelow := {
  id := "pred-in-list-ipv6-range-below", ast := ipv6Pred (.inList (f "src") [.range 3 5]), packet := v6pkt 2 v6LowTen, expected := .reject }
vector predInListIPv6RangeAbove := {
  id := "pred-in-list-ipv6-range-above", ast := ipv6Pred (.inList (f "src") [.ipv6 v6Src3, .range 3 5]), packet := v6pkt 6 v6LowTen,
  expected := .reject }
vector predInListIPv6RangeSingle := {
  id := "pred-in-list-ipv6-range-single", ast := ipv6Pred (.inList (f "src") [.range 5 5]), packet := v6pkt 5 v6LowTen, expected := .accept [] }
vector predInListIPv6RangeLow64 := {
  id := "pred-in-list-ipv6-range-low64", ast := ipv6Pred (.inList (f "src") [.range 0 (2 ^ 64 - 1)]), packet := v6pkt (2 ^ 64 - 1) v6LowTen,
  expected := .accept [], note := "::ffff:ffff:ffff:ffff" }
vector predInListIPv6RangeHighHalf := {
  id := "pred-in-list-ipv6-range-high-half", ast := ipv6Pred (.inList (f "src") [.range 0 (2 ^ 64 - 1)]), packet := v6pkt (2 ^ 64 + 5) v6LowTen,
  expected := .reject, note := "::1:0:0:0:5 is above 2^64-1" }
vector predInListIPv6RangeToMax := {
  id := "pred-in-list-ipv6-range-to-max", ast := ipv6Pred (.inList (f "src") [.range 5 (2 ^ 64 - 1)]), packet := v6pkt 4 v6LowTen,
  expected := .reject, note := "only the lower bound is compared after the high half" }
vector predInListIPv6RangeMiss := {
  id := "pred-in-list-ipv6-range-miss", ast := ipv6Pred (.inList (f "src") [.range 0 5]), packet := v6pkt v6Src1 v6LowTen, expected := .reject }
-- A 48-bit slice: with a MAC in the list the integer is an address, and
-- without one the slice is a number compared in one register.
vector predIPv6Slice48InListMacInt := {
  id := "pred-ipv6-slice48-in-list-mac-int", ast := ipv6Pred (.inList ⟨[("dst", some (.slice 80 128))]⟩ [.mac 0xaabbccddeeff, .int 0xa000001]),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "the low 48 bits of fc00::a00:1 are 00:00:0a:00:00:01" }
vector predIPv6Slice48InListIntRange := {
  id := "pred-ipv6-slice48-in-list-int-range", ast := ipv6Pred (.inList ⟨[("dst", some (.slice 80 128))]⟩ [.int 5, .range 0xa000000 0xa0000ff]),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [] }
vector predIPv6Slice48InListMacRange := {
  id := "pred-ipv6-slice48-in-list-mac-range", ast := ipv6Pred (.inList ⟨[("dst", some (.slice 80 128))]⟩ [.mac 0xaabbccddeeff, .range 0xa000000 0xa0000ff]),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "00:00:0a:00:00:01 is in the range" }
vector predIPv6Slice48InListMacRangeMiss := {
  id := "pred-ipv6-slice48-in-list-mac-range-miss", ast := ipv6Pred (.inList ⟨[("dst", some (.slice 80 128))]⟩ [.mac 0xaabbccddeeff, .range 0xa000002 0xa0000ff]),
  packet := v6pkt v6Src1 v6LowTen, expected := .reject }
vector predIPv6IntEq := {
  id := "pred-ipv6-int-eq", ast := ipv6Pred (.cmp (f "src") .eq (.int 5)), packet := v6pkt 5 v6LowTen, expected := .accept [] }
vector predIPv6IntEqMiss := {
  id := "pred-ipv6-int-eq-miss", ast := ipv6Pred (.cmp (f "src") .eq (.int 5)), packet := v6pkt v6Src1 v6LowTen, expected := .reject }
vector predIPv6IntNe := {
  id := "pred-ipv6-int-ne", ast := ipv6Pred (.cmp (f "src") .ne (.int 5)), packet := v6pkt v6Src1 v6LowTen, expected := .accept [] }
vector predIPv6IntLt := {
  id := "pred-ipv6-int-lt", ast := ipv6Pred (.cmp (f "src") .lt (.int 6)), packet := v6pkt 5 v6LowTen, expected := .accept [] }
vector predIPv6IntLtMiss := {
  id := "pred-ipv6-int-lt-miss", ast := ipv6Pred (.cmp (f "src") .lt (.int 6)), packet := v6pkt (2 ^ 64 + 5) v6LowTen, expected := .reject,
  note := "the high half decides" }
vector ipv6DstLow32InListIPv4 := {
  id := "ipv6-dst-low32-in-list-ipv4", ast := ipv6Pred (.inList ⟨[("dst", some (.slice 96 128))]⟩ [.ipv4 0x0a000002, .ipv4 0x0a000001]),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "the sliced word is a bit<32>: IPv4 alternatives compare the last four bytes" }
vector predCmpIPv6Lt := {
  id := "pred-cmp-ipv6-lt", ast := ipv6Pred (.cmp (f "src") .lt (.ipv6 (v6Src1 + 1))), packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [] }
vector predCmpIPv6LtBoundary := {
  id := "pred-cmp-ipv6-lt-boundary", ast := ipv6Pred (.cmp (f "src") .lt (.ipv6 v6Src1)), packet := v6pkt v6Src1 v6LowTen,
  expected := .reject }
vector predCmpIPv6GeHigh := {
  id := "pred-cmp-ipv6-ge-high", ast := ipv6Pred (.cmp (f "dst") .ge (.ipv6 0xfc000000000000000000000000000000)), packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [], note := "the high half is equal, the low half decides" }
vector predCmpIPv6LtHighDecides := {
  id := "pred-cmp-ipv6-lt-high-decides", ast := ipv6Pred (.cmp (f "src") .lt (.ipv6 0xfc000000000000000000000000000002)),
  packet := v6pkt 0xfc000001000000000000000000000001 v6LowTen, expected := .reject,
  note := "the high half is above the literal's although the low half is below" }
vector predCmpIPv6Le := {
  id := "pred-cmp-ipv6-le", ast := ipv6Pred (.cmp (f "src") .le (.ipv6 v6Src1)), packet := v6pkt v6Src1 v6LowTen, expected := .accept [] }
vector predCmpIPv6Gt := {
  id := "pred-cmp-ipv6-gt", ast := ipv6Pred (.cmp (f "src") .gt (.ipv6 0xfc000000000000000000000000000000)), packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [] }
vector predCmpIPv6GeMiss := {
  id := "pred-cmp-ipv6-ge-miss", ast := ipv6Pred (.cmp (f "src") .ge (.ipv6 0xfc000000000000000000000000000002)), packet := v6pkt v6Src1 v6LowTen,
  expected := .reject }
vector predCmpIPv6GtSignLow := {
  id := "pred-cmp-ipv6-gt-sign-low", ast := ipv6Pred (.cmp (f "dst") .gt (.ipv6 v6Src1)),
  packet := v6pkt v6Src1 0xfc000000000000008000000000000000, expected := .accept [],
  note := "the top bit of the low half is set: a large unsigned number, negative if read signed" }
vector predCmpIPv6LtSignHigh := {
  id := "pred-cmp-ipv6-lt-sign-high", ast := ipv6Pred (.cmp (f "src") .lt (.ipv6 v6Src1)),
  packet := v6pkt 0x20010db8000000000000000000000001 v6LowTen, expected := .accept [],
  note := "only the literal's high half has its top bit set: below unsigned, above if read signed" }
vector typPredCidr6Ordered := {
  id := "typ-pred-cidr6-ordered", ast := ipv6Pred (.cmp (f "src") .gt (.cidr6 0xfc000000000000000000000000000000 16)), packet := v6pkt v6Src1 v6LowTen,
  expected := .illTyped "ordered comparison on a cidr literal" }
vector ipv6DstLow32Gt := {
  id := "ipv6-dst-low32-ipv4-literal-gt", ast := ipv6Pred (.cmp ⟨[("dst", some (.slice 96 128))]⟩ .gt (.ipv4 0x0a000000)), packet := v6pkt v6Src1 v6LowTen,
  expected := .accept [], note := "the sliced word 10.0.0.1 orders as a bit<32>" }
vector ipv6DstLow48InListMac := {
  id := "ipv6-dst-low48-in-list-mac", ast := ipv6Pred (.inList ⟨[("dst", some (.slice 80 128))]⟩ [.mac 0x00000a000001]),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [], note := "the sliced 48 bits as a MAC alternative" }
vector ipv6DstFullSliceCidr6 := {
  id := "ipv6-dst-full-slice-cidr6-literal", ast := W6 (.litCmp ⟨[("ipv6", none), ("dst", some (.slice 0 128))]⟩ .eq (.cidr6 0xfc000000000000000000000000000000 16)),
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [] }
vector ipv6DstLow32IPv4Bracket := {
  id := "ipv6-dst-low32-ipv4-literal-bracket",
  ast := { layers := [P "eth", .proto { name := "ipv6", preds := [.cmp ⟨[("dst", some (.slice 96 128))]⟩ .eq (.ipv4 0x0a000001)] }, P "tcp"] },
  packet := v6pkt v6Src1 v6LowTen, expected := .accept [] }
vector arith128AddConst := {
  id := "arith-128-add-const", ast := W6 (cmp (.bin .add src6 (k 1)) .eq dst6), packet := ipv6TCP,
  expected := .accept [], note := "fc00::1 + 1 = fc00::2" }
vector arith128SubConst := {
  id := "arith-128-sub-const", ast := W6 (cmp (.bin .sub dst6 (k 1)) .eq src6), packet := ipv6TCP, expected := .accept [] }
vector arith128AddCarry := {
  id := "arith-128-add-carry", ast := W6 (cmp (.bin .add src6 (k 1)) .eq dst6),
  packet := v6pkt (0xfc00 * 2 ^ 112 + lowOnes) (0xfc00 * 2 ^ 112 + 2 ^ 64), expected := .accept [],
  note := "the carry crosses from the low 64-bit half into the high one" }
vector arith128AddWrap := {
  id := "arith-128-add-wrap", ast := W6 (cmp (.bin .add src6 (k 1)) .eq dst6), packet := v6pkt (2 ^ 128 - 1) 0,
  expected := .accept [], note := "D-035: 2^128 - 1 + 1 wraps to 0" }
vector arith128SubBorrow := {
  id := "arith-128-sub-borrow", ast := W6 (cmp (.bin .sub src6 (k 1)) .eq dst6),
  packet := v6pkt (0xfc00 * 2 ^ 112 + 2 ^ 64) (0xfc00 * 2 ^ 112 + lowOnes), expected := .accept [],
  note := "the borrow crosses from the low half into the high one" }
vector arith128SubWrap := {
  id := "arith-128-sub-wrap", ast := W6 (cmp (.bin .sub src6 (k 1)) .eq dst6), packet := v6pkt 0 (2 ^ 128 - 1),
  expected := .accept [], note := "0 - 1 wraps to 2^128 - 1" }
vector arith128AddMiss := {
  id := "arith-128-add-miss", ast := W6 (cmp (.bin .add src6 (k 1)) .eq dst6), packet := v6pkt 1 3, expected := .reject }
vector arith128FieldAddField := {
  id := "arith-128-field-add-field", ast := W6 (cmp (.bin .add src6 dst6) .eq (k 3)), packet := v6pkt 1 2, expected := .accept [] }
vector arith128FieldAddFieldCarry := {
  id := "arith-128-field-add-field-carry", ast := W6 (cmp (.bin .add src6 dst6) .gt src6), packet := v6pkt lowOnes 1,
  expected := .accept [], note := "2^64 - 1 + 1 = 2^64: the carry reaches the high half, so the sum exceeds src" }
vector arith128FieldSubField := {
  id := "arith-128-field-sub-field", ast := W6 (cmp (.bin .sub src6 dst6) .eq (k 2)), packet := v6pkt 3 1, expected := .accept [] }
vector arith128FieldSubFieldBorrow := {
  id := "arith-128-field-sub-field-borrow", ast := W6 (cmp (.bin .sub src6 dst6) .eq (k lowOnes)), packet := v6pkt (2 ^ 64) 1,
  expected := .accept [], note := "2^64 - 1 borrows from the high half" }
vector arith128AddWideConst := {
  id := "arith-128-add-wide-const", ast := W6 (cmp (.bin .add src6 (k (2 ^ 32))) .eq dst6), packet := v6pkt 1 (2 ^ 32 + 1),
  expected := .accept [], note := "a constant above int32 as the addend" }
vector arith128SubWideConstBorrow := {
  id := "arith-128-sub-wide-const-borrow", ast := W6 (cmp (.bin .sub src6 (k (2 ^ 32))) .eq dst6), packet := v6pkt (2 ^ 64) (2 ^ 64 - 2 ^ 32),
  expected := .accept [], note := "a constant above int32 as the subtrahend, with a borrow from the high half" }
vector arith128AddNegConst := {
  id := "arith-128-add-neg-const", ast := W6 (cmp (.bin .add src6 (k (-1))) .eq dst6),
  packet := v6pkt 0xfc000000000000000000000000000002 0xfc000000000000000000000000000001, expected := .accept [],
  note := "-1 narrows to 2^128 - 1 (§7.3), so src + -1 is src - 1" }
vector arith128SubNegConst := {
  id := "arith-128-sub-neg-const", ast := W6 (cmp (.bin .sub src6 (k (-1))) .eq dst6), packet := ipv6TCP,
  expected := .accept [], note := "src - -1 is src + 1" }
vector arith128CmpNegConst := {
  id := "arith-128-cmp-neg-const", ast := W6 (cmp src6 .eq (k (-1))), packet := v6pkt (2 ^ 128 - 1) 0,
  expected := .accept [], note := "a negative literal compared at 128 bits is all ones in both halves" }
vector arith128MixedWidthAdd := {
  id := "arith-128-mixed-width-add", ast := W6 (cmp (.bin .add src6 (fld "tcp" "dport")) .eq (k 80)), packet := v6pkt 0 0,
  expected := .accept [],
  note := "Int<128> + Int<16> widens to 128 bits (§5.2): the narrower field joins zero-extended" }
vector arith128MixedWidthMul := {
  id := "arith-128-mixed-width-mul", ast := W6 (cmp src6 .eq (.bin .mul (fld "tcp" "dport") (k 2))), packet := v6pkt 160 0,
  expected := .accept [],
  note := "the * node is 16 bits wide and computes in 64 bits; only the comparison is 128 bits wide" }
def dport6 : Arith := fld "tcp" "dport"
vector arith128MixedCarry := {
  id := "arith-128-mixed-width-carry", ast := W6 (cmp (.bin .add src6 dport6) .eq dst6),
  packet := v6pkt lowOnes (2 ^ 64 + 79), expected := .accept [],
  note := "2^64 - 1 + 80: the narrow addend carries into the high half" }
vector arith128MixedBorrow := {
  id := "arith-128-mixed-width-borrow", ast := W6 (cmp (.bin .sub src6 dport6) .eq dst6),
  packet := v6pkt (2 ^ 64) (2 ^ 64 - 80), expected := .accept [] }
vector arith128MixedWrap64 := {
  id := "arith-128-mixed-width-wrap64", ast := W6 (cmp src6 .eq (.bin .sub dport6 (k 100))),
  packet := v6pkt (2 ^ 64 - 20) 0, expected := .accept [],
  note := "80 - 100 wraps at 64 bits (D-015), and that value is what the 128-bit comparison sees" }
vector arith128MixedSlice := {
  id := "arith-128-mixed-width-slice",
  ast := W6 (cmp (.bin .add (.field ⟨[("ipv6", none), ("src", some (.slice 64 128))]⟩) dst6) .eq src6),
  packet := v6pkt (2 ^ 64 + 5) (2 ^ 64), expected := .accept [],
  note := "a 64-bit slice next to the full field" }
vector arith128MixedNested := {
  id := "arith-128-mixed-width-nested", ast := W6 (cmp (.bin .add src6 (.bin .mul dport6 (k 2))) .eq dst6),
  packet := v6pkt 1 161, expected := .accept [], note := "a sub-64-bit expression on the right of +" }
vector arith128MixedNeg := {
  id := "arith-128-mixed-width-neg", ast := W6 (cmp src6 .eq (.bin .add dport6 (k (-1)))),
  packet := v6pkt 65615 0, expected := .accept [],
  note := "-1 next to an Int<16> field is 0xffff (§7.3): 80 + 65535" }
vector arith128ConstBinop := {
  id := "arith-128-const-binop", ast := W6 (cmp src6 .eq (.bin .mul (k 2) (k 3))), packet := v6pkt 6 0,
  expected := .accept [], note := "a node of literals only computes in 64 bits (D-009)" }
vector arith128MixedAux := {
  id := "arith-128-mixed-width-aux",
  ast := { layers := [P "eth", P "ipv6", P "tcp"],
           cond := some (cmp (.bin .add src6 (.field ⟨[("ipv6", none), ("exts", some (.nat 0)), ("next_header", none)]⟩)) .eq (.bin .add dst6 (k 5))) },
  packet := eth 0x86DD ++ ipv6 0 ++ [6, 0, 0, 0, 0, 0, 0, 0] ++ tcp 12345 80 ++ payload 5, expected := .accept [],
  note := "an 8-bit extension header field next to the address: fc00::1 + 6 = fc00::2 + 5" }
vector typArith128NarrowFitNested := {
  id := "typ-arith-128-narrow-fit-nested",
  ast := W6 (cmp src6 .eq (.bin .add (.bin .mul dport6 (k 70000)) (fld "tcp" "seq"))), packet := ipv6TCP,
  expected := .illTyped "literal 70000 does not fit Int<16>" }
vector arith128WideRight := {
  id := "arith-128-wide-right", ast := W6 (cmp (.bin .add src6 (.bin .add dst6 (k 1))) .eq (k 4)),
  packet := v6pkt 1 2, expected := .accept [],
  note := "a 128-bit expression on the right of +: 1 + (2 + 1)" }
vector arith128WideRightSub := {
  id := "arith-128-wide-right-sub", ast := W6 (cmp (.bin .sub src6 (.bin .sub dst6 src6)) .eq (k 7)),
  packet := v6pkt 5 3, expected := .accept [],
  note := "5 - (3 - 5): the inner difference wraps to 2^128 - 2, the outer one back to 7" }
vector arith128WideRightDeep := {
  id := "arith-128-wide-right-deep",
  ast := W6 (cmp (.bin .add src6 (.bin .add dst6 (.bin .add src6 (fld "tcp" "dport")))) .eq (k 84)),
  packet := v6pkt 1 2, expected := .accept [], note := "1 + (2 + (1 + 80))" }
vector arith128WideRightConstLeft := {
  id := "arith-128-wide-right-const-left",
  ast := W6 (cmp (.bin .sub (.bin .add src6 (k 10)) (.bin .add dst6 src6)) .eq (k 4)),
  packet := v6pkt 5 6, expected := .accept [], note := "(5 + 10) - (6 + 5): the left side is itself an expression" }
vector arith128WideRightBorrow := {
  id := "arith-128-wide-right-borrow", ast := W6 (cmp (.bin .sub (k 1) (.bin .add src6 dst6)) .eq (k (-2))),
  packet := v6pkt 1 2, expected := .accept [], note := "1 - (1 + 2) borrows through the high half: 2^128 - 2" }
vector arith128WideRightNarrowLeft := {
  id := "arith-128-wide-right-narrow-left",
  ast := W6 (cmp (.bin .sub (fld "tcp" "dport") (.bin .add src6 dst6)) .eq (k 77)),
  packet := v6pkt 1 2, expected := .accept [], note := "80 - (1 + 2), a 16-bit left operand" }
vector arith128WideRightNarrowLeftRej := {
  id := "arith-128-wide-right-narrow-left-rej",
  ast := W6 (cmp (.bin .sub src6 (.bin .sub (fld "tcp" "dport") (.bin .add src6 dst6))) .eq (k 76)),
  packet := v6pkt 1 2, expected := .reject, note := "1 - (80 - (1 + 2)) wraps below zero to 2^128 - 76, not 76" }
vector arith128WideBoth := {
  id := "arith-128-wide-both", ast := W6 (cmp (.bin .sub (.bin .add src6 dst6) (.bin .add dst6 src6)) .eq (k 0)),
  packet := v6pkt 1 2, expected := .accept [], note := "(1 + 2) - (2 + 1)" }
vector arith128WideBothBorrow := {
  id := "arith-128-wide-both-borrow",
  ast := W6 (cmp (.bin .sub (.bin .add src6 (k 1)) (.bin .add dst6 dst6)) .eq (k (-2))),
  packet := v6pkt 1 2, expected := .accept [], note := "(1 + 1) - (2 + 2) borrows through the high half: 2^128 - 2" }
vector arith128WideBothNested := {
  id := "arith-128-wide-both-nested",
  ast := W6 (cmp (.bin .add (.bin .sub (.bin .add src6 dst6) (.bin .add dst6 (k 1)))
                            (.bin .add (.bin .add src6 dst6) (.bin .sub dst6 src6))) .eq (k 4)),
  packet := v6pkt 1 2, expected := .accept [], note := "((1 + 2) - (2 + 1)) + ((1 + 2) + (2 - 1)): two holds deep" }
vector arith128WideBothNarrow := {
  id := "arith-128-wide-both-narrow",
  ast := W6 (cmp (.bin .sub (.bin .add src6 dst6) (.bin .add src6 (.bin .mul (fld "tcp" "dport") (k 2)))) .eq (k (-158))),
  packet := v6pkt 1 2, expected := .accept [], note := "(1 + 2) - (1 + 80 * 2): a sub-64-bit expression under the held left side" }
vector arith128WideBothRej := {
  id := "arith-128-wide-both-rej", ast := W6 (cmp (.bin .sub (.bin .add src6 dst6) (.bin .add dst6 src6)) .eq (k 1)),
  packet := v6pkt 1 2, expected := .reject }
/-- `S - (S - (… S))` with `n` both-sides nodes, `S = src + dst`. -/
def bothParkChain : Nat → Arith
  | 0 => .bin .add src6 dst6
  | n + 1 => .bin .sub (.bin .add src6 dst6) (bothParkChain n)
/-- `dport + (dport + (… dport))` nested `n` levels. -/
def narrowChain : Nat → Arith
  | 0 => dport6
  | n + 1 => .bin .add dport6 (narrowChain n)
def dport6Is80 : Where := cmp dport6 .eq (k 80)
vector arith128BoolEqBothPark := {
  id := "arith-128-booleq-both-park",
  ast := W6 (.boolEq (.boolEq (cmp (bothParkChain 4) .eq (k 3)) .eq dport6Is80) .eq dport6Is80),
  packet := v6pkt 1 2, expected := .accept [],
  note := "four both-sides nodes inside two `==`, the deepest Go compiles: the hold slots stay below the parked truth values" }
vector arith128BoolEqBothParkRej := {
  id := "arith-128-booleq-both-park-rej",
  ast := W6 (.boolEq (.boolEq (cmp (bothParkChain 4) .eq (k 0)) .eq dport6Is80) .eq dport6Is80),
  packet := v6pkt 1 2, expected := .reject, note := "the chain is 3, so the innermost atom is false" }
vector arith128BoolEqNarrow := {
  id := "arith-128-booleq-narrow",
  ast := W6 (.boolEq (cmp src6 .eq (narrowChain 10)) .eq dport6Is80),
  packet := v6pkt 880 2, expected := .accept [],
  note := "a sub-64-bit expression nested ten levels inside `==`, the deepest Go compiles: 11 × 80" }
vector arith128BoolEqNarrowRej := {
  id := "arith-128-booleq-narrow-rej",
  ast := W6 (.boolEq (cmp src6 .eq (narrowChain 10)) .eq dport6Is80),
  packet := v6pkt 881 2, expected := .reject }
def dport6Is81 : Where := cmp dport6 .eq (k 81)
/-- `b == (b == … (b == atom))` with `d` bool-eqs: the atom on the right, so
it runs while the truth values of the left operands are parked. -/
def boolEqRight (b : Where) : Nat → Where → Where
  | 0, a => a
  | d + 1, a => .boolEq b .eq (boolEqRight b d a)
vector arith128BoolEqRightBoth5 := {
  id := "arith-128-booleq-right-both5",
  ast := W6 (boolEqRight dport6Is80 1 (cmp (bothParkChain 5) .eq (k 0))),
  packet := v6pkt 1 2, expected := .accept [],
  note := "five both-sides nodes on the right of one `==`, the deepest Go compiles: the holds run with the left truth value parked" }
vector arith128BoolEqRightBoth5False := {
  id := "arith-128-booleq-right-both5-false",
  ast := W6 (boolEqRight dport6Is81 1 (cmp (bothParkChain 5) .eq (k 0))),
  packet := v6pkt 1 2, expected := .reject, note := "a parked false next to a true atom" }
vector arith128BoolEqRightBoth5BothFalse := {
  id := "arith-128-booleq-right-both5-both-false",
  ast := W6 (boolEqRight dport6Is81 1 (cmp (bothParkChain 5) .eq (k 3))),
  packet := v6pkt 1 2, expected := .accept [] }
vector arith128BoolEqRightBoth4Deep := {
  id := "arith-128-booleq-right-both4-deep",
  ast := W6 (boolEqRight dport6Is80 3 (cmp (bothParkChain 4) .eq (k 3))),
  packet := v6pkt 1 2, expected := .accept [], note := "four both-sides nodes under three parked truth values" }
vector arith128BoolEqRightBoth4DeepFalse := {
  id := "arith-128-booleq-right-both4-deep-false",
  ast := W6 (boolEqRight dport6Is81 3 (cmp (bothParkChain 4) .eq (k 3))),
  packet := v6pkt 1 2, expected := .reject, note := "false == (false == (false == true))" }
vector arith128BoolEqRightBoth4DeepBothFalse := {
  id := "arith-128-booleq-right-both4-deep-both-false",
  ast := W6 (boolEqRight dport6Is81 3 (cmp (bothParkChain 4) .eq (k 0))),
  packet := v6pkt 1 2, expected := .accept [], note := "false == (false == (false == false))" }
vector arith128BoolEqRightNarrow := {
  id := "arith-128-booleq-right-narrow",
  ast := W6 (boolEqRight dport6Is80 1 (cmp src6 .eq (narrowChain 10))),
  packet := v6pkt 880 2, expected := .accept [] }
vector arith128BoolEqRightNarrowFalse := {
  id := "arith-128-booleq-right-narrow-false",
  ast := W6 (boolEqRight dport6Is81 1 (cmp src6 .eq (narrowChain 10))),
  packet := v6pkt 880 2, expected := .reject }
vector arith128BoolEqRightNarrowBothFalse := {
  id := "arith-128-booleq-right-narrow-both-false",
  ast := W6 (boolEqRight dport6Is81 1 (cmp src6 .eq (narrowChain 10))),
  packet := v6pkt 881 2, expected := .accept [] }
/-- `dport + (dport + (… dport))` nested `n` levels on the IPv4 chain. -/
def dportChain : Nat → Arith
  | 0 => dport
  | n + 1 => .bin .add dport (dportChain n)
vector arithDepth16Left := {
  id := "arith-depth-16-left", ast := W (cmp (dportChain 16) .eq (k 1360)), expected := .accept [],
  note := "sixteen nested binary nodes, the deepest Go compiles: 17 × 80" }
vector arithDepth16Right := {
  id := "arith-depth-16-right", ast := W (cmp (k 1360) .eq (dportChain 16)), expected := .accept [],
  note := "the deeper side is computed first, so the shallow left side parks in a free slot" }
vector arithDepth16RightRej := {
  id := "arith-depth-16-right-rej", ast := W (cmp (k 1361) .eq (dportChain 16)), expected := .reject }
vector arithDepthBothDeep := {
  id := "arith-depth-both-deep", ast := W (cmp (dportChain 15) .lt (dportChain 16)), expected := .accept [],
  note := "16 × 80 < 17 × 80: the 15-deep side goes second and leaves slot 15 for the parked 16-deep side; the operator order is kept" }
vector arithDepthBothDeepRej := {
  id := "arith-depth-both-deep-rej", ast := W (cmp (dportChain 16) .lt (dportChain 15)), expected := .reject }
vector arithDepth15InBoolEq := {
  id := "arith-depth-15-booleq", ast := W (.boolEq (cmp dport .eq (k 80)) .eq (cmp (dportChain 15) .eq (k 1280))),
  expected := .accept [], note := "fifteen nodes on the right of `==`, under the parked truth value" }
def wide (n : Nat) : Arith := .wide n
vector arith128WideLit := {
  id := "arith-128-wide-lit", ast := W6 (cmp (.bin .add src6 (wide (2 ^ 64))) .eq dst6),
  packet := v6pkt 1 (2 ^ 64 + 1), expected := .accept [], note := "int<128>(2^64): a literal above 64 bits" }
vector arith128WideLitHigh := {
  id := "arith-128-wide-lit-high", ast := W6 (cmp src6 .eq (wide (2 ^ 127 + 5))),
  packet := v6pkt (2 ^ 127 + 5) 2, expected := .accept [] }
vector arith128WideLitHighRej := {
  id := "arith-128-wide-lit-high-rej", ast := W6 (cmp src6 .eq (wide (2 ^ 127 + 5))),
  packet := v6pkt 5 2, expected := .reject, note := "the low halves agree, the high halves do not" }
vector arith128WideLitSmall := {
  id := "arith-128-wide-lit-small", ast := W6 (cmp (.bin .add src6 (wide 1)) .eq dst6),
  packet := v6pkt 1 2, expected := .accept [], note := "a small value inside int<128>(…) is the same as the plain literal next to Int<128>" }
vector arith128WideLitNarrow := {
  id := "arith-128-wide-lit-narrow", ast := W6 (cmp (.bin .sub dport6 (wide 100)) .eq (k (-20))),
  packet := v6pkt 1 2, expected := .accept [],
  note := "int<128>(…) makes the node 128 bits wide: 80 - 100 wraps to 2^128 - 20, which -20 also is at that width" }
vector arith128WideLitNarrowRej := {
  id := "arith-128-wide-lit-narrow-rej", ast := W6 (cmp (.bin .sub dport6 (wide 100)) .eq (k (2 ^ 64 - 20))),
  packet := v6pkt 1 2, expected := .reject, note := "not the 64-bit wrap" }
vector arith128WideLitLeft := {
  id := "arith-128-wide-lit-left", ast := W6 (cmp (.bin .sub (wide (2 ^ 64 + 3)) src6) .eq dst6),
  packet := v6pkt 1 (2 ^ 64 + 2), expected := .accept [], note := "int<128>(…) on the left of -, borrowing from the high half" }
vector arith128WideLitCmpLeft := {
  id := "arith-128-wide-lit-cmp-left", ast := W6 (cmp (wide (2 ^ 127)) .eq src6),
  packet := v6pkt (2 ^ 127) 2, expected := .accept [] }
vector arith128WideLitRightNested := {
  id := "arith-128-wide-lit-right-nested", ast := W6 (cmp (.bin .add src6 (.bin .add dst6 (wide (2 ^ 64)))) .eq (wide (2 ^ 64 + 3))),
  packet := v6pkt 1 2, expected := .accept [], note := "a high constant inside the right operand: the right side parks first" }
vector arith128WideLitRightNestedSub := {
  id := "arith-128-wide-lit-right-nested-sub", ast := W6 (cmp (.bin .sub src6 (.bin .add dst6 (wide (2 ^ 64)))) .eq (wide (2 ^ 128 - 2 ^ 64 + 3))),
  packet := v6pkt 5 2, expected := .accept [], note := "5 - (2 + 2^64) wraps below zero" }
vector arith128WideLitSubHigh := {
  id := "arith-128-wide-lit-sub-high", ast := W6 (cmp (.bin .sub src6 (wide (2 ^ 64))) .eq (wide (2 ^ 128 - 2 ^ 64 + 1))),
  packet := v6pkt 1 2, expected := .accept [], note := "a high constant on the right of -" }
vector arith128WideLitNarrowFit := {
  id := "arith-128-wide-lit-narrow-fit", ast := W6 (cmp (.bin .add dport6 (wide 70000)) .eq (wide 70080)),
  packet := v6pkt 1 2, expected := .accept [], note := "int<128>(70000) next to a 16-bit field is not fit-checked against 16 bits" }
vector typArith128WideMod := {
  id := "typ-arith-128-wide-mod", ast := W6 (cmp (.bin .mod dport6 (wide (2 ^ 64))) .eq (k 80)), packet := ipv6TCP,
  expected := .illTyped "unsupported: only + and - are defined on fields wider than 64 bits",
  note := "a divisor of 2^64 is not zero" }
vector typArith128PlainTooNegative := {
  id := "typ-arith-128-plain-too-negative", ast := W6 (cmp src6 .eq (k (-(2 ^ 63) - 1))), packet := ipv6TCP,
  expected := .illTyped "literal -9223372036854775809 is below -2^63" }
vector typArith128WideTooWide := {
  id := "typ-arith-128-wide-too-wide", ast := W6 (cmp src6 .eq (wide (2 ^ 128))), packet := ipv6TCP,
  expected := .illTyped "int<128>(340282366920938463463374607431768211456) does not fit Int<128>" }
vector typArith128WideMul := {
  id := "typ-arith-128-wide-mul", ast := W6 (cmp (.bin .mul dport6 (wide 2)) .eq (k 160)), packet := ipv6TCP,
  expected := .illTyped "unsupported: only + and - are defined on fields wider than 64 bits" }
vector typArith128PlainTooWide := {
  id := "typ-arith-128-plain-too-wide", ast := W6 (cmp src6 .eq (k (2 ^ 64))), packet := ipv6TCP,
  expected := .illTyped "literal 18446744073709551616 exceeds 64 bits; write int<128>(18446744073709551616) for a wider value",
  note := "a plain literal is at most 64 bits (§11.2)" }
vector typArith128NarrowFit := {
  id := "typ-arith-128-narrow-fit", ast := W6 (cmp src6 .eq (.bin .mul dport6 (k 70000))), packet := ipv6TCP,
  expected := .illTyped "literal 70000 does not fit Int<16>",
  note := "a literal fits the width of the node it sits in, not the comparison's" }
vector arith128CmpWideConst := {
  id := "arith-128-cmp-wide-const", ast := W6 (cmp (.bin .add src6 dst6) .eq (k (2 ^ 32))), packet := v6pkt (2 ^ 32 - 1) 1,
  expected := .accept [], note := "a constant above int32 on the comparison side" }
vector arith128Lt := {
  id := "arith-128-lt", ast := W6 (cmp src6 .lt dst6), packet := ipv6TCP, expected := .accept [] }
vector arith128GeMiss := {
  id := "arith-128-ge-miss", ast := W6 (cmp src6 .ge dst6), packet := ipv6TCP, expected := .reject }
vector arith128LtHighHalf := {
  id := "arith-128-lt-high-half", ast := W6 (cmp src6 .lt dst6), packet := v6pkt lowOnes (2 ^ 64),
  expected := .accept [], note := "the high half decides before the low half" }
vector typPathDeep := {
  id := "typ-path-unsupported-deep",
  ast := W (cmp (.field ⟨[("tcp", none), ("a", none), ("b", none), ("c", none), ("d", none), ("e", none)]⟩) .eq (k 1)),
  expected := .illTyped "unsupported: field path tcp.a.b.c.d.e",
  note := "the message names the protocol the path resolved under" }
vector typPathDeepLabel := {
  id := "typ-path-unsupported-deep-label",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "tcp", label := some "t" }],
           cond := some (cmp (.field ⟨[("t", none), ("a", none), ("b", none), ("c", none), ("d", none), ("e", none)]⟩) .eq (k 1)) },
  expected := .illTyped "unsupported: field path tcp.a.b.c.d.e",
  note := "a label head is reported as its protocol" }
vector typPathDeepBracket := {
  id := "typ-path-unsupported-deep-bracket",
  ast := tcpPred (.cmp ⟨[("a", none), ("b", none), ("c", none), ("d", none), ("e", none)]⟩ .eq (.int 1)),
  expected := .illTyped "unsupported: field path tcp.a.b.c.d.e",
  note := "a bracket path is reported under its layer's protocol" }
vector typArith128Mul := {
  id := "typ-arith-128-mul", ast := W6 (cmp (.bin .mul src6 (k 2)) .eq dst6), packet := ipv6TCP,
  expected := .illTyped "unsupported: only + and - are defined on fields wider than 64 bits",
  note := "D-035: Go dropped * on Int<128> (F5); the spec makes it ill-typed" }
vector typArith128Band := {
  id := "typ-arith-128-band", ast := W6 (cmp (.bin .band src6 (k 1)) .eq (k 1)), packet := ipv6TCP,
  expected := .illTyped "unsupported: only + and - are defined on fields wider than 64 bits",
  note := "D-035: bitwise operators too; a CIDR literal covers prefix tests" }

-- Alternation members in `where` (D-023 label note) --------------------------

def qinqPkt (tci : Nat := 100) : Packet := eth 0x88a8 ++ vlan tci 0x0800 ++ ipv4 6 ++ tcp 12345 80 ++ payload 5
def tagAlt (label : Option String) (w : Where) : Filter :=
  { layers := [P "eth", .alt [{ name := "vlan", label }, { name := "qinq" }], P "ipv4", P "tcp"], cond := some w }
def l4Alt (w : Where) : Filter :=
  { layers := [P "eth", P "ipv4", .alt [{ name := "tcp", label := some "x" }, { name := "udp" }]], cond := some w }

vector whereAltLabelHit := {
  id := "where-alt-label-hit", ast := tagAlt (some "v") (cmp (fld "v" "tci") .eq (k 100)), packet := vlanPkt,
  expected := .accept [], note := "a label on an alternation member names that member" }
vector whereAltLabelOther := {
  id := "where-alt-label-other-member", ast := tagAlt (some "v") (cmp (fld "v" "tci") .eq (k 100)), packet := qinqPkt,
  expected := .reject, note := "qinq matched, so v is absent and its atom false (D-003), whatever qinq's tci is" }
vector whereAltLabelOtherNot := {
  id := "where-alt-label-other-member-not", ast := tagAlt (some "v") (.not (cmp (fld "v" "tci") .eq (k 100))),
  packet := qinqPkt, expected := .accept [] }
vector whereAltNameHit := {
  id := "where-alt-name-hit", ast := tagAlt none (cmp (fld "vlan" "tci") .eq (k 100)), packet := vlanPkt,
  expected := .accept [] }
vector whereAltNameOther := {
  id := "where-alt-name-other-member", ast := tagAlt none (cmp (fld "vlan" "tci") .eq (k 100)), packet := qinqPkt,
  expected := .reject, note := "the protocol name of a member that did not match is absent too" }
vector whereAltNameOtherNot := {
  id := "where-alt-name-other-member-not", ast := tagAlt none (.not (cmp (fld "vlan" "tci") .eq (k 100))),
  packet := qinqPkt, expected := .accept [] }
def udpPkt : Packet := eth 0x0800 ++ ipv4 17 ++ udp 12345 80 ++ payload 5
def l3Alt (pre : List Layer) (w : Where) : Filter :=
  { layers := pre ++ [.alt [{ name := "ipv4" }, { name := "ipv6" }], P "tcp"], cond := some w }

vector whereAltLabelHet := {
  id := "where-alt-label-het", ast := l4Alt (cmp (fld "x" "dport") .eq (k 80)),
  expected := .accept [], note := "members of different sizes" }
vector whereAltLabelHetOther := {
  id := "where-alt-label-het-other-member", ast := l4Alt (cmp (fld "x" "dport") .eq (k 80)), packet := udpPkt,
  expected := .reject, note := "udp matched; its dport is 80 at the same offset, but x is absent" }
vector whereAltLabelHetOtherNot := {
  id := "where-alt-label-het-other-member-not", ast := l4Alt (.not (cmp (fld "x" "dport") .eq (k 80))),
  packet := udpPkt, expected := .accept [] }
vector whereAltL3Hit := {
  id := "where-alt-l3-hit", ast := l3Alt [P "eth"] (.and (cmp ttl .eq (k 64)) (cmp dport .eq (k 80))),
  expected := .accept [], note := "a member of a variable-size alternation, and a layer after it" }
vector whereAltL3Other := {
  id := "where-alt-l3-other-member", ast := l3Alt [P "eth"] (cmp ttl .eq (k 64)), packet := ipv6TCP,
  expected := .reject }
vector whereAltL3OtherOr := {
  id := "where-alt-l3-other-member-or", packet := ipv6TCP,
  ast := l3Alt [P "eth"] (.or (cmp ttl .eq (k 64)) (cmp (fld "ipv6" "hop_limit") .gt (k 0))),
  expected := .accept [], note := "one atom per member: the absent one is false, the present one decides" }
vector whereAltL3AfterOpt := {
  id := "where-alt-l3-after-optional", ast := l3Alt [P "eth", Pq "vlan" .opt] (cmp ttl .eq (k 64)), packet := vlanPkt,
  expected := .accept [], note := "the member's start is a runtime offset" }
vector whereAltL3AfterOptOther := {
  id := "where-alt-l3-after-optional-other-member", ast := l3Alt [P "eth", Pq "vlan" .opt] (cmp ttl .eq (k 64)),
  packet := ipv6TCP, expected := .reject }

vector whereAltNameAmbiguous := {
  id := "where-alt-name-ambiguous",
  ast := { layers := [P "eth", .alt [{ name := "ipv4", label := some "a" }, { name := "ipv4", label := some "b" }], P "tcp"],
           cond := some (cmp ttl .eq (k 64)) },
  expected := .illTyped "protocol ipv4 is ambiguous; qualify with an @label",
  note := "two members of one protocol: the name does not say which" }
-- The resolver warns on one protocol in two members: the alternation
-- commits to the first whose dispatch matches (D-004), so the second never
-- matches and a where reading its label reads an absent layer (D-003).
def shadowedAlt (w : Where) : Filter :=
  { layers := [P "eth", .alt [{ name := "ipv4", label := some "a" }, { name := "ipv4", label := some "b" }], P "tcp"],
    cond := some w }
vector whereAltShadowedFirst := {
  id := "where-alt-shadowed-label-first", ast := shadowedAlt (cmp (fld "a" "ttl") .eq (k 64)),
  expected := .accept [], note := "the first member of a repeated protocol commits" }
vector whereAltShadowedSecond := {
  id := "where-alt-shadowed-label-second", ast := shadowedAlt (cmp (fld "b" "ttl") .eq (k 64)),
  expected := .reject,
  note := "D-004 / D-003: the second member of one protocol never matches, so b is absent and its atom false" }
def twoAlts (w : Option Where) : Filter :=
  { layers := [P "eth", .alt [{ name := "ipv4" }, { name := "ipv6" }], .alt [{ name := "tcp" }, { name := "udp" }]], cond := w }
vector altTwoGroups := {
  id := "alt-two-groups", ast := twoAlts none, packet := ipv6TCP, expected := .accept [],
  note := "the second group's members dispatch under whichever member of the first matched" }
vector altTwoGroupsUdp := {
  id := "alt-two-groups-udp", ast := twoAlts none, packet := udpPkt, expected := .accept [] }
vector whereAltTwoGroups := {
  id := "where-alt-two-groups", ast := twoAlts (some (.and (cmp ttl .eq (k 64)) (cmp dport .eq (k 80)))),
  expected := .accept [] }
vector whereAltTwoGroupsOther := {
  id := "where-alt-two-groups-other-member", ast := twoAlts (some (cmp dport .eq (k 80))), packet := udpPkt,
  expected := .reject }
def sackRight := Arith.field ⟨[("tcp", none), ("options", none), ("SACK", none), ("blocks", none), ("right", none)]⟩
def sackPkt' : Packet :=
  eth 0x0800 ++ ipv4 6 ++ tcp 12345 80 (dataOffset := 8) (options := [1, 1, 5, 10] ++ be 4 100 ++ be 4 200) ++ payload 5
vector whereQuantOtherAbsent := {
  id := "where-quant-other-layer-absent",
  ast := { layers := vlanOpt, cond := some (.all (.or (cmp sackRight .eq (k 200)) (cmp (fld "vlan" "tci") .eq (k 5)))) },
  packet := sackPkt', expected := .accept [],
  note := "the absent vlan makes its atom false in each iteration, not the quantifier" }
vector whereQuantOtherAbsentEmpty := {
  id := "where-quant-other-layer-absent-empty-stack",
  ast := { layers := vlanOpt, cond := some (.all (.or (cmp sackRight .eq (k 200)) (cmp (fld "vlan" "tci") .eq (k 5)))) },
  expected := .accept [],
  note := "no SACK blocks: all over an empty stack of a present layer is true, whatever else the body reads" }
vector whereQuantOtherMember := {
  id := "where-quant-other-member",
  ast := { layers := [P "eth", P "ipv4", .alt [{ name := "tcp" }, { name := "udp" }]],
           cond := some (.any (.or (cmp sackRight .eq (k 200)) (cmp (fld "udp" "dport") .eq (k 80)))) },
  packet := sackPkt', expected := .accept [] }

-- `pkt_len()` builtin (D-056): full wire packet length (Int<32>), independent
-- of the 512-byte filter scratch window.
def pktLen600 : Packet := eth 0x0800 ++ ipv4 6 (totalLength := 586) ++ tcp 12345 80 ++ payload 546
def pktLenPadded : Packet := eth 0x0800 ++ ipv4 6 (totalLength := 40) ++ tcp 12345 80 ++ payload 10
def pktLenIPv6 : Packet := eth 0x86dd ++ ipv6 6 (src := 100) (dst := 180) ++ tcp 12345 80 ++ payload 6

vector wherePktLenGtHit := {
  id := "where-pkt-len-gt-hit",
  ast := { layers := [], cond := some (cmp .pktLen .gt (k 50)) },
  expected := .accept [],
  note := "D-056: layer-less where pkt_len() > 50 matches 59-byte tcpPkt" }
vector wherePktLenGtMiss := {
  id := "where-pkt-len-gt-miss",
  ast := { layers := [], cond := some (cmp .pktLen .gt (k 60)) },
  expected := .reject,
  note := "D-056: layer-less where pkt_len() > 60 rejects 59-byte tcpPkt" }
vector wherePktLenEq := {
  id := "where-pkt-len-eq",
  ast := { layers := [], cond := some (cmp .pktLen .eq (k 59)) },
  expected := .accept [],
  note := "D-056: tcpPkt is 14 + 20 + 20 + 5 = 59 bytes" }
set_option maxRecDepth 16384 in
vector wherePktLenPastScratch := {
  id := "where-pkt-len-past-scratch",
  ast := { layers := [P "eth", P "ipv4"], cond := some (cmp .pktLen .eq (k 600)) },
  packet := pktLen600,
  expected := .accept [],
  note := "D-056: pkt_len() reads full packet length (600) even when H.filterBytes is 512" }
set_option maxRecDepth 16384 in
vector wherePktLenArithHeader := {
  id := "where-pkt-len-arith-header",
  ast := { layers := [P "eth", P "ipv4", P "tcp"],
           cond := some (cmp (.bin .add (fld "ipv4" "total_length") (k 14)) .eq .pktLen) },
  packet := pktLen600,
  expected := .accept [],
  note := "D-056: Int<16> ipv4.total_length + 14 widens against Int<32> pkt_len()" }
vector wherePktLenPaddingMismatch := {
  id := "where-pkt-len-padding-mismatch",
  ast := { layers := [P "eth", P "ipv4", P "tcp"],
           cond := some (cmp .pktLen .gt (.bin .add (fld "ipv4" "total_length") (k 14))) },
  packet := pktLenPadded,
  expected := .accept [],
  note := "D-056: 64-byte frame with 40-byte IPv4 total_length detects 10-byte Ethernet padding" }
vector wherePktLenTwice := {
  id := "where-pkt-len-twice",
  ast := { layers := [], cond := some (cmp (.bin .add .pktLen .pktLen) .eq (k 118)) },
  expected := .accept [],
  note := "D-056: multiple pkt_len() calls in one arithmetic atom" }
vector wherePktLenAnd := {
  id := "where-pkt-len-range",
  ast := { layers := [], cond := some (.and (cmp .pktLen .ge (k 50)) (cmp .pktLen .le (k 64))) },
  expected := .accept [],
  note := "D-056: pkt_len() range check in separate atoms" }
vector wherePktLenInt128 := {
  id := "where-pkt-len-int128",
  ast := { layers := [P "eth", P "ipv6", P "tcp"],
           cond := some (cmp (.bin .add (fld "ipv6" "src") .pktLen) .eq (fld "ipv6" "dst")) },
  packet := pktLenIPv6,
  expected := .accept [],
  note := "D-056: pkt_len() (80 bytes) zero-extends into Int<128> arithmetic (100 + 80 == 180)" }
vector typPktLenOverflow := {
  id := "typ-pkt-len-overflow",
  ast := { layers := [], cond := some (cmp .pktLen .eq (k 4294967296)) },
  expected := .illTyped "literal 4294967296 does not fit Int<32>",
  note := "D-056: pkt_len() is typed Int<32>, so 2^32 fails literal fit check" }

def whereVectors : List Vector := [
  wherePktLenGtHit, wherePktLenGtMiss, wherePktLenEq, wherePktLenPastScratch, wherePktLenArithHeader,
  wherePktLenPaddingMismatch, wherePktLenTwice, wherePktLenAnd, wherePktLenInt128, typPktLenOverflow,
  whereAltNameAmbiguous, whereAltShadowedFirst, whereAltShadowedSecond, altTwoGroups, altTwoGroupsUdp, whereAltTwoGroups, whereAltTwoGroupsOther,
  whereQuantOtherAbsent, whereQuantOtherAbsentEmpty, whereQuantOtherMember,
  whereAltLabelHit, whereAltLabelOther, whereAltLabelOtherNot, whereAltNameHit, whereAltNameOther, whereAltNameOtherNot,
  whereAltLabelHet, whereAltLabelHetOther, whereAltLabelHetOtherNot, whereAltL3Hit, whereAltL3Other, whereAltL3OtherOr,
  whereAltL3AfterOpt, whereAltL3AfterOptOther,
  whereCmpOps, whereLitIPv4, whereCIDRIn, whereCIDRNe, whereCIDR0, whereCIDR0Ne, whereCIDR0NeOr, whereCIDR0NeNot, predCIDR0Ne, whereMAC, whereIPv6CIDR, whereIPv6Eq,
  whereNegLitMiss, whereNegLitHit, whereConstFold,
  whereArithOps, whereBitwise, whereShiftMasked, whereNoWrap, whereDivLiteralZero, whereModLiteralZero, whereNestedDivZero,
  whereDivZero, whereModZero, whereMixedWidth,
  whereTrue, whereFalse, whereDecay, whereNot, whereOr, whereBoolEqIff, whereBoolEqXor,
  whereAbsentFalse, whereAbsentNot, whereAbsentNe, whereOptPresent, whereAfterOptional, whereAfterOptionalAbsent,
  whereLabelRepeatedLast, whereLabelRepeatedFirstMiss, whereRepeatedUnlabelled, wherePastQuantified, whereLabels, whereAmbiguous,
  actionEntry, actionHit, actionMiss, actionUnknown,
  predCmp, whereDportLt, predCmpBoundary, whereDportBoundary, predCmpMiss, predInList, predInListMiss, predInRange, typPredInRangeWide, typPredCmpRange, predInRangeMiss, predNegative, predIPv4,
  predInListIPv4, predInListIPv4Miss, predInListCidr4, predInListCidr4Zero, predInListIPv4IntMixed, predInListIPv4RangeMixed, predInListMac, predInListMacMiss,
  predInListMacFirst, predInListCidr4ThenHost, predInListCidr4Miss, predInListCidr4RangeMixed, predInListMacIntMixed, predInListMacIntMixedHit, predInListMacIntNegative, predInListMacIntOnly, predInListMacRangeMixed, predInListMacRangeLoHit, predInListMacRangeHiHitFirst, predInListMacRangeLoMiss, predInListMacRangeHiMiss, predInListMacRangeWordDecides, predInListMacRangeWordBetween, predInListMacRangeCarryMiss, predInListMacRangeCarryHit, predInListMacRangeFull, predInListMacRangeLoZeroHit, predInListMacRangeLoZeroMiss, predMacIntNegativeEq, predMacIntEq, predMacIntEqMiss, predMacIntGt, predMacIntLeMiss, predMacEq, predMacEqMiss,
  predInListIPv6, predInListCidr6, predInListCidr6LowHalf, predInListIPv6First, predInListCidr6Zero, predInListIPv6Miss, predInListIPv6IntMixed, predInListIPv6IntMixedHit, predInListIPv6IntNegative, predInListIPv6IntNegativeMiss, predInListIPv6RangeMixed, predInListIPv6RangeFirst, predInListIPv6RangeBelow, predInListIPv6RangeAbove, predInListIPv6RangeSingle, predInListIPv6RangeLow64, predInListIPv6RangeHighHalf, predInListIPv6RangeToMax, predInListIPv6RangeMiss, predIPv6Slice48InListMacInt, predIPv6Slice48InListIntRange, predIPv6Slice48InListMacRange, predIPv6Slice48InListMacRangeMiss, predIPv6IntEq, predIPv6IntEqMiss, predIPv6IntNe, predIPv6IntLt, predIPv6IntLtMiss, ipv6DstLow32InListIPv4, ipv6DstLow48InListMac,
  predCmpIPv4Gt, predCmpIPv4LeMiss, predCmpIPv4GeBoundary, predCmpIPv4LtBoundary, predCmpMacLt, predCmpMacLtBoundary, predCmpMacGtWord, predCmpIPv4GtByteOrder, predCmpIPv4Lt, predCmpIPv4GtBoundary, predCmpIPv4Le, predCmpIPv4GeMiss, predCmpMacGe, predCmpMacLeMiss, predCmpMacGtMiss, predCidr4Ne, typPredCidrOrdered,
  predCmpIPv6Lt, predCmpIPv6LtBoundary, predCmpIPv6GeHigh, predCmpIPv6LtHighDecides, predCmpIPv6Le, predCmpIPv6Gt, predCmpIPv6GeMiss, predCmpIPv6GtSignLow, predCmpIPv6LtSignHigh, typPredCidr6Ordered, ipv6DstLow32Gt,
  capAll, capPastFilterWindow, capWhereFalse, capWhereTrue, capLabel, capAbsent, capPresent, capAltMemberPresent, capAltMemberAbsent, capAltMemberByName,
  capHeadersIPv4Options, capHeadersTCPOptions, capHeadersQuantOpt, capHeadersQuantRange, capHeadersQuantPlusClamped, capHeadersQuantPlus, capHeadersQuantOpen,
  capHeadersAltIPv6, capHeadersAltIPv4, capHeadersVxlan, capHeadersPlusOptions,
  typUnknownProto, typNoDispatch, typNotInChain, typUnknownField, typFit, typLabelCollides, typLabelCollidesAlt, typLabelDuplicate, typFitArith, whereArithRight, whereArithRightMiss, typFitArithSibling, whereNegLitSibling, typWidthIPv6, typCIDRWidth,
  typWidthIPv6Slice, typWidthIPv6SliceBracket, ipv6DstLow32IPv4, ipv6DstLow32IPv4Miss, ipv6DstLow32Cidr, ipv6DstLow32IPv4Unaligned, ipv6DstUnalignedIPv4Miss, ipv6DstUnalignedIPv4Ne, ipv6DstUnalignedCidr, ipv6DstUnalignedCidrNeMiss, ipv6DstUnalignedCidrZero, ipv6DstUnalignedCidrZeroNe, ipv6DstCidr6ZeroNeOr, ipv6DstUnalignedEndOfFrame, ipv4DstSliceEndOfFrame, ipv6DstUnalignedIntEndOfFrame, predIPv6DstUnalignedIPv4, predIPv6DstUnalignedIPv4Gt, predIPv6DstUnalignedIPv4Ge, predIPv6DstUnalignedInListMac, predIPv6DstUnalignedInListMacInt, predEthSrcUnalignedIPv4, predIPv6DstUnalignedCidrZeroNe, predIPv6Cidr6ZeroNe, predIPv6DstNineByteSlice, predIPv6NineByteMiss, predIPv6NineByteGt, predIPv6NineByteLtMiss, predIPv6NineByteInList, predIPv6NineByteInRange, predIPv6NineByteInRangeMiss, predIPv6NineByteNarrow, predIPv6NineByteFrameEnd, whereIPv6NineByte, whereIPv6NineByteWide, whereIPv6NineByteArith, predInSetNineByte, predInSetNineByteMiss, predIPv6NineByteOdd, predIPv6NineByteOddMiss, whereIPv6NineByteAlt, whereIPv6NineByteAltMiss, ipv6DstLow32IPv4Ne, ipv6DstLow32IPv4NeMiss, ipv6DstLow48Mac, ipv6DstFullSliceIPv6, ipv6DstFullSliceCidr6, ipv6DstLow32IPv4Bracket,
  typPredIdent, typInSet, predInSetMember, predInSetMiss, typPredInSetWidth, predInSetSubByte, predInSetWindow, predInSetWindowMiss, predSeqSwappedWide, predSeqSwappedWideMiss, predSeqWideNe, predSeqWideGt, predSeqWideGtMiss, whereCidr32HighOctet, whereCidr32HighOctetNe, predIPv6NineByteWideConst, predSeqMax, predInSetIPv6, predInSetIPv6Miss, predInSetTwo, predInSetTwoSecondMiss, predInSetTwoFirstMiss, predInSetUnused, typPredInSetWindow, typPredInSetTwice, typPredInSetBudget, typPredInSetOptional, typPredInSetAlt, predInSetVxlanVni, predInSetVxlanVniMiss, typPredInSetVniWidth, predInSetMacDst, predInSetMacSrc, predInSetMacMiss, typPredInSetMacWidth, predInSetFullSlice, predInSetFullSliceMiss, typPredInSetSlice96, typPredInSetSlice72Unaligned, predInSetSubByteFieldSlice, predInSetIhlSlice, predDscp, predDscpEcn, predDscpMiss, predDscpRange, whereDscp, whereDscpOrdered, whereDscpArith, whereEcn, whereFlowLabelSlice, predInSetDscp, typPredInSetDscpWidth, typAny, typExists, typAuxPath,
  arith128AddConst, arith128SubConst, arith128AddCarry, arith128AddWrap, arith128SubBorrow, arith128SubWrap, arith128AddMiss,
  arith128FieldAddField, arith128FieldAddFieldCarry, arith128FieldSubField, arith128FieldSubFieldBorrow, arith128AddWideConst, arith128SubWideConstBorrow,
  arith128AddNegConst, arith128SubNegConst, arith128CmpNegConst,
  arith128MixedWidthAdd, arith128MixedWidthMul, arith128MixedCarry, arith128MixedBorrow, arith128MixedWrap64, arith128MixedSlice,
  arith128MixedNested, arith128MixedNeg, arith128ConstBinop, arith128MixedAux, typArith128NarrowFitNested,
  arith128WideRight, arith128WideRightSub, arith128WideRightDeep, arith128WideRightConstLeft, arith128WideRightBorrow, arith128WideRightNarrowLeft, arith128WideRightNarrowLeftRej, arith128WideBoth, arith128WideBothBorrow, arith128WideBothNested, arith128WideBothNarrow, arith128WideBothRej, arith128BoolEqBothPark, arith128BoolEqBothParkRej, arith128BoolEqNarrow, arith128BoolEqNarrowRej, arith128BoolEqRightBoth5, arith128BoolEqRightBoth5False, arith128BoolEqRightBoth5BothFalse, arith128BoolEqRightBoth4Deep, arith128BoolEqRightBoth4DeepFalse, arith128BoolEqRightBoth4DeepBothFalse, arith128BoolEqRightNarrow, arith128BoolEqRightNarrowFalse, arith128BoolEqRightNarrowBothFalse, arithDepth16Left, arithDepth16Right, arithDepth16RightRej, arithDepthBothDeep, arithDepthBothDeepRej, arithDepth15InBoolEq, arith128WideLit, arith128WideLitHigh, arith128WideLitHighRej, arith128WideLitSmall, arith128WideLitNarrow, arith128WideLitNarrowRej, arith128WideLitLeft, arith128WideLitCmpLeft, arith128WideLitRightNested, arith128WideLitRightNestedSub, arith128WideLitSubHigh, arith128WideLitNarrowFit, typArith128WideMod, typArith128PlainTooNegative, typArith128WideTooWide, typArith128WideMul, typArith128PlainTooWide, typArith128NarrowFit, arith128CmpWideConst,
  arith128Lt, arith128GeMiss, arith128LtHighHalf, typArith128Mul, typArith128Band, typPathDeep, typPathDeepLabel, typPathDeepBracket]

end Kunai
