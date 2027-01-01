import Kunai.Vectors.AuxHeaders

/-!
# Protocol vectors: PFCP, SCTP, ARP, NSH, ERSPAN, IGMP, AH, PIM, VRRP, RARP, PPPoE, LLC, SNAP, STP, IS-IS

Presence, field comparisons, and truncation for each protocol added to the
bundled vocabulary after the first seventeen (DECISIONS.md D-040 onwards),
and the stacked QinQ tags.
-/
namespace Kunai
open Pkt

set_option maxRecDepth 16384

/-- A field path written out part by part (`pfcp.sess.seid`). -/
def fp (parts : List String) : FieldPath := FieldPath.ofParts parts
def fa (parts : List String) : Arith := .field (fp parts)

-- PFCP (D-040) ---------------------------------------------------------------

/-- PFCP common header, version 1; `s` selects the session form. -/
def pfcpHdr (s : Nat) (msgType : Nat) (mp : Nat := 0) (length : Nat := 12) : Packet :=
  [UInt8.ofNat (0x20 + mp * 2 + s), UInt8.ofNat msgType] ++ be 2 length
def pfcpNode (seq : Nat) : Packet := be 3 seq ++ [0]
def pfcpSess (seid seq : Nat) (prio : Nat := 0) : Packet := be 8 seid ++ be 3 seq ++ [UInt8.ofNat (prio * 16)]
def pfcpPkt (pfcp : Packet) (dport : Nat := 8805) : Packet :=
  eth 0x0800 ++ ipv4 17 ++ udp 8805 dport ++ pfcp
/-- Heartbeat Request (type 1), node form. -/
def pfcpHeartbeat : Packet := pfcpPkt (pfcpHdr 0 1 (length := 4) ++ pfcpNode 7)
/-- Session Establishment Request (type 50), session form, priority 3. -/
def pfcpEstab : Packet := pfcpPkt (pfcpHdr 1 50 (mp := 1) ++ pfcpSess 0x1122334455667788 9 (prio := 3))
def pfcpL : List Layer := [P "eth", P "ipv4", P "udp", P "pfcp"]
def pfcpW (w : Where) : Filter := { layers := pfcpL, cond := some w }
def pfcpSeid := fa ["pfcp", "sess", "seid"]

vector pfcpNodePresent := {
  id := "pfcp-node", ast := { layers := pfcpL }, packet := pfcpHeartbeat, expected := .accept [] }
vector pfcpSessPresent := {
  id := "pfcp-sess", ast := { layers := pfcpL }, packet := pfcpEstab, expected := .accept [] }
vector pfcpIPv6 := {
  id := "pfcp-ipv6", ast := { layers := [P "eth", P "ipv6", P "udp", P "pfcp"] },
  packet := eth 0x86DD ++ ipv6 17 ++ udp 8805 8805 ++ pfcpHdr 0 1 (length := 4) ++ pfcpNode 7, expected := .accept [] }
vector pfcpPortMiss := {
  id := "pfcp-port-miss", ast := { layers := pfcpL }, packet := pfcpPkt (pfcpHdr 0 1 ++ pfcpNode 7) (dport := 8806),
  expected := .reject, note := "udp.dport 8806 is not KUNAI_PFCP_UDP_DPORT" }
vector pfcpMsgType := {
  id := "pfcp-pred-msg-type", ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "pfcp", preds := [.cmp (f "msg_type") .eq (.int 50)] }] },
  packet := pfcpEstab, expected := .accept [] }
vector pfcpMsgTypeMiss := {
  id := "pfcp-pred-msg-type-miss", ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "pfcp", preds := [.cmp (f "msg_type") .eq (.int 50)] }] },
  packet := pfcpHeartbeat, expected := .reject }
vector pfcpFlags := {
  id := "pfcp-where-flags", ast := pfcpW (.and (cmp (fa ["pfcp", "version"]) .eq (k 1)) (.and (cmp (fa ["pfcp", "s"]) .eq (k 1)) (cmp (fa ["pfcp", "mp"]) .eq (k 1)))),
  packet := pfcpEstab, expected := .accept [] }
vector pfcpSeidHit := {
  id := "pfcp-sess-seid", ast := pfcpW (cmp pfcpSeid .eq (k 0x1122334455667788)), packet := pfcpEstab, expected := .accept [],
  note := "a 64-bit aux field" }
vector pfcpSeidMiss := {
  id := "pfcp-sess-seid-miss", ast := pfcpW (cmp pfcpSeid .eq (k 0x1122334455667789)), packet := pfcpEstab, expected := .reject }
vector pfcpSeidAbsent := {
  id := "pfcp-sess-seid-absent", ast := pfcpW (cmp pfcpSeid .ne (k 0)), packet := pfcpHeartbeat, expected := .reject,
  note := "D-003/D-027: s = 0, the session tail is not extracted and every comparison on it is false" }
vector pfcpSeidAbsentNot := {
  id := "pfcp-sess-seid-absent-not", ast := pfcpW (.not (cmp pfcpSeid .eq (k 0))), packet := pfcpHeartbeat, expected := .accept [] }
vector pfcpSessExists := {
  id := "pfcp-sess-exists", ast := pfcpW (.fieldExists (fp ["pfcp", "sess"])), packet := pfcpEstab, expected := .accept [] }
vector pfcpSessExistsAbsent := {
  id := "pfcp-sess-exists-absent", ast := pfcpW (.fieldExists (fp ["pfcp", "sess"])), packet := pfcpHeartbeat, expected := .reject }
vector pfcpNodeExistsAbsent := {
  id := "pfcp-node-exists-absent", ast := pfcpW (.fieldExists (fp ["pfcp", "node"])), packet := pfcpEstab, expected := .reject,
  note := "the two tails exclude each other" }
vector pfcpPriority := {
  id := "pfcp-sess-priority", ast := pfcpW (cmp (fa ["pfcp", "sess", "priority"]) .eq (k 3)), packet := pfcpEstab, expected := .accept [],
  note := "a 4-bit aux field" }
vector pfcpBracketSeid := {
  id := "pfcp-pred-sess-seid", ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "pfcp", preds := [.cmp (fp ["sess", "seid"]) .eq (.int 0x1122334455667788)] }] },
  packet := pfcpEstab, expected := .accept [] }
vector pfcpBracketSeidAbsent := {
  id := "pfcp-pred-sess-seid-absent", ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "pfcp", preds := [.cmp (fp ["sess", "seid"]) .ne (.int 0)] }] },
  packet := pfcpHeartbeat, expected := .reject, note := "a bracket on an absent aux is false (D-003)" }
vector pfcpNodeSeq := {
  id := "pfcp-node-seq", ast := pfcpW (cmp (fa ["pfcp", "node", "seq"]) .eq (k 7)), packet := pfcpHeartbeat, expected := .accept [] }
vector pfcpSessSeq := {
  id := "pfcp-sess-seq", ast := pfcpW (cmp (fa ["pfcp", "sess", "seq"]) .eq (k 9)), packet := pfcpEstab, expected := .accept [] }
vector pfcpTruncCommon := {
  id := "pfcp-truncated-common", ast := { layers := pfcpL }, packet := pfcpHeartbeat.take 45, expected := .reject,
  note := "3 of the 4 common bytes" }
vector pfcpNodeExact := {
  id := "pfcp-node-exact-fit", ast := { layers := pfcpL }, packet := pfcpHeartbeat, expected := .accept [],
  note := "the packet ends with the node tail" }
vector pfcpTruncNode := {
  id := "pfcp-truncated-node", ast := { layers := pfcpL }, packet := pfcpHeartbeat.take 49, expected := .reject,
  note := "the node tail is cut: s = 0 commits to it" }
vector pfcpTruncSess := {
  id := "pfcp-truncated-sess", ast := { layers := pfcpL }, packet := pfcpEstab.take 54, expected := .reject,
  note := "s = 1 needs 12 tail bytes, 8 present (enough for the node form)" }

def pfcpVectors : List Vector := [
  pfcpNodePresent, pfcpSessPresent, pfcpIPv6, pfcpPortMiss, pfcpMsgType, pfcpMsgTypeMiss, pfcpFlags,
  pfcpSeidHit, pfcpSeidMiss, pfcpSeidAbsent, pfcpSeidAbsentNot, pfcpSessExists, pfcpSessExistsAbsent, pfcpNodeExistsAbsent,
  pfcpPriority, pfcpBracketSeid, pfcpBracketSeidAbsent, pfcpNodeSeq, pfcpSessSeq,
  pfcpTruncCommon, pfcpNodeExact, pfcpTruncNode, pfcpTruncSess]

-- SCTP (D-041) ---------------------------------------------------------------

def sctpHdr (sport dport : Nat) (vtag : Nat := 0) : Packet := be 2 sport ++ be 2 dport ++ be 4 vtag ++ be 4 0
def sctpChunk (type : Nat) (length : Nat) (flags : Nat := 0) : Packet := [UInt8.ofNat type, UInt8.ofNat flags] ++ be 2 length
/-- INIT (type 1, 20 bytes) from 5000 to the NGAP port 38412, verification tag 0. -/
def sctpInit : Packet := sctpHdr 5000 38412 ++ sctpChunk 1 20 ++ be 4 0x01020304 ++ be 4 65536 ++ be 2 10 ++ be 2 10 ++ be 4 1
/-- DATA (type 0, flags B|E) on an established association. -/
def sctpData : Packet := sctpHdr 5000 38412 (vtag := 0xdeadbeef) ++ sctpChunk 0 20 (flags := 3) ++ be 4 1 ++ be 2 0 ++ be 2 0 ++ be 4 60 ++ payload 4
def sctpPkt (sctp : Packet) : Packet := eth 0x0800 ++ ipv4 132 ++ sctp
def sctpL : List Layer := [P "eth", P "ipv4", P "sctp"]
def sctpW (w : Where) : Filter := { layers := sctpL, cond := some w }
def sctpPred (p : Predicate) : Filter := { layers := [P "eth", P "ipv4", .proto { name := "sctp", preds := [p] }] }
def sctpChunkType := fa ["sctp", "chunk", "type"]

vector sctpInitPresent := {
  id := "sctp-init", ast := { layers := sctpL }, packet := sctpPkt sctpInit, expected := .accept [] }
vector sctpIPv6 := {
  id := "sctp-ipv6", ast := { layers := [P "eth", P "ipv6", P "sctp"] }, packet := eth 0x86DD ++ ipv6 132 ++ sctpData, expected := .accept [] }
vector sctpSrv6 := {
  id := "sctp-srv6", ast := { layers := [P "eth", P "ipv6", P "srv6", P "sctp"] },
  packet := eth 0x86DD ++ ipv6 43 ++ srv6Hdr 132 0 ++ be 16 0xfc000000000000000000000000000003 ++ sctpData, expected := .accept [],
  note := "KUNAI_SCTP_SRV6_NEXT_HEADER" }
vector sctpProtoMiss := {
  id := "sctp-proto-miss", ast := { layers := sctpL }, packet := eth 0x0800 ++ ipv4 17 ++ sctpInit, expected := .reject,
  note := "ipv4.protocol 17 is udp" }
vector sctpNotTcp := {
  id := "sctp-not-tcp", ast := { layers := chain3 }, packet := sctpPkt sctpInit, expected := .reject }
vector sctpDport := {
  id := "sctp-pred-dport", ast := sctpPred (.cmp (f "dport") .eq (.int 38412)), packet := sctpPkt sctpInit, expected := .accept [] }
vector sctpDportMiss := {
  id := "sctp-pred-dport-miss", ast := sctpPred (.cmp (f "dport") .eq (.int 36412)), packet := sctpPkt sctpInit, expected := .reject }
vector sctpVtag := {
  id := "sctp-where-vtag", ast := sctpW (cmp (fa ["sctp", "vtag"]) .eq (k 0xdeadbeef)), packet := sctpPkt sctpData, expected := .accept [] }
vector sctpVtagMiss := {
  id := "sctp-where-vtag-miss", ast := sctpW (cmp (fa ["sctp", "vtag"]) .eq (k 0xdeadbeef)), packet := sctpPkt sctpInit, expected := .reject,
  note := "INIT carries verification tag 0" }
vector sctpChunkInit := {
  id := "sctp-chunk-type", ast := sctpW (cmp sctpChunkType .eq (k 1)), packet := sctpPkt sctpInit, expected := .accept [] }
vector sctpChunkInitMiss := {
  id := "sctp-chunk-type-miss", ast := sctpW (cmp sctpChunkType .eq (k 1)), packet := sctpPkt sctpData, expected := .reject }
vector sctpChunkFlags := {
  id := "sctp-chunk-flags-length", ast := sctpW (.and (cmp (fa ["sctp", "chunk", "flags"]) .eq (k 3)) (cmp (fa ["sctp", "chunk", "length"]) .ge (k 20))),
  packet := sctpPkt sctpData, expected := .accept [] }
vector sctpChunkBracket := {
  id := "sctp-pred-chunk-type", ast := sctpPred (.cmp (fp ["chunk", "type"]) .eq (.int 0)), packet := sctpPkt sctpData, expected := .accept [] }
vector sctpChunkBracketMiss := {
  id := "sctp-pred-chunk-type-miss", ast := sctpPred (.cmp (fp ["chunk", "type"]) .eq (.int 0)), packet := sctpPkt sctpInit, expected := .reject }
vector sctpChunkExists := {
  id := "sctp-chunk-exists", ast := sctpW (.fieldExists (fp ["sctp", "chunk"])), packet := sctpPkt sctpInit, expected := .accept [],
  note := "the first chunk header is extracted unconditionally" }
vector sctpTruncCommon := {
  id := "sctp-truncated-common", ast := { layers := sctpL }, packet := (sctpPkt sctpInit).take 40, expected := .reject,
  note := "6 of the 12 common-header bytes" }
vector sctpNoChunk := {
  id := "sctp-no-chunk", ast := { layers := sctpL }, packet := (sctpPkt sctpInit).take 46, expected := .reject,
  note := "D-041: the common header alone is not an SCTP packet" }
vector sctpTruncChunk := {
  id := "sctp-truncated-chunk", ast := { layers := sctpL }, packet := (sctpPkt sctpInit).take 48, expected := .reject }
vector sctpChunkExact := {
  id := "sctp-chunk-exact-fit", ast := sctpW (cmp sctpChunkType .eq (k 1)), packet := (sctpPkt sctpInit).take 50, expected := .accept [],
  note := "the chunk value is not read" }

def sctpVectors : List Vector := [
  sctpInitPresent, sctpIPv6, sctpSrv6, sctpProtoMiss, sctpNotTcp, sctpDport, sctpDportMiss, sctpVtag, sctpVtagMiss,
  sctpChunkInit, sctpChunkInitMiss, sctpChunkFlags, sctpChunkBracket, sctpChunkBracketMiss, sctpChunkExists,
  sctpTruncCommon, sctpNoChunk, sctpTruncChunk, sctpChunkExact]

-- ARP (D-042) ----------------------------------------------------------------

/-- ARP for IPv4; a request by default (who has 10.0.0.2, tell 10.0.0.1). -/
def arpHdr (oper : Nat := 1) (htype : Nat := 1) (ptype : Nat := 0x0800) (hlen : Nat := 6) (plen : Nat := 4)
    (sha : Nat := 0x66778899aabb) (spa : Nat := 0x0a000001) (tha : Nat := 0) (tpa : Nat := 0x0a000002) : Packet :=
  be 2 htype ++ be 2 ptype ++ be 1 hlen ++ be 1 plen ++ be 2 oper ++ be 6 sha ++ be 4 spa ++ be 6 tha ++ be 4 tpa
/-- Broadcast frame padded to the 60-byte Ethernet minimum. -/
def arpPkt (arp : Packet := arpHdr) : Packet := eth 0x0806 (dst := 0xffffffffffff) ++ arp ++ List.replicate 18 0
def arpL : List Layer := [P "eth", P "arp"]
def arpW (w : Where) : Filter := { layers := arpL, cond := some w }
def arpPred (p : Predicate) : Filter := { layers := [P "eth", .proto { name := "arp", preds := [p] }] }

vector arpRequest := {
  id := "arp-request", ast := { layers := arpL }, packet := arpPkt, expected := .accept [] }
vector arpVlan := {
  id := "arp-vlan", ast := { layers := [P "eth", P "vlan", P "arp"] },
  packet := eth 0x8100 ++ vlan 100 0x0806 ++ arpHdr, expected := .accept [] }
vector arpQinq := {
  id := "arp-qinq", ast := { layers := [P "eth", P "qinq", P "vlan", P "arp"] },
  packet := eth 0x88A8 ++ vlan 200 0x8100 ++ vlan 100 0x0806 ++ arpHdr, expected := .accept [] }
vector arpOptVlanAbsent := {
  id := "arp-opt-vlan-absent", ast := { layers := [P "eth", Pq "vlan" .opt, P "arp"] }, packet := arpPkt, expected := .accept [] }
vector arpOptVlanPresent := {
  id := "arp-opt-vlan-present", ast := { layers := [P "eth", Pq "vlan" .opt, P "arp"] },
  packet := eth 0x8100 ++ vlan 100 0x0806 ++ arpHdr, expected := .accept [] }
vector arpAlt := {
  id := "arp-alt-second", ast := { layers := [P "eth", .alt [{ name := "ipv4" }, { name := "arp" }]] }, packet := arpPkt, expected := .accept [] }
vector arpEthertypeMiss := {
  id := "arp-ethertype-miss", ast := { layers := arpL }, packet := eth 0x0800 ++ arpHdr,
  expected := .reject, note := "a valid ARP header behind eth.ethertype 0x0800 isolates the dispatch check" }
vector arpNotIPv4 := {
  id := "arp-not-ipv4", ast := { layers := chain3 }, packet := arpPkt, expected := .reject }
vector arpOper := {
  id := "arp-pred-oper", ast := arpPred (.cmp (f "oper") .eq (.int 1)), packet := arpPkt, expected := .accept [] }
vector arpOperMiss := {
  id := "arp-pred-oper-miss", ast := arpPred (.cmp (f "oper") .eq (.int 2)), packet := arpPkt, expected := .reject }
vector arpTpaBracket := {
  id := "arp-pred-tpa", ast := arpPred (.cmp (f "tpa") .eq (.ipv4 0x0a000002)), packet := arpPkt, expected := .accept [] }
vector arpSpa := {
  id := "arp-where-spa", ast := arpW (.litCmp (ff "arp" "spa") .eq (.ipv4 0x0a000001)), packet := arpPkt, expected := .accept [] }
vector arpTpaCidr := {
  id := "arp-where-tpa-cidr", ast := arpW (.litCmp (ff "arp" "tpa") .eq (.cidr4 0x0a000000 24)), packet := arpPkt, expected := .accept [] }
vector arpTpaCidrMiss := {
  id := "arp-where-tpa-cidr-miss", ast := arpW (.litCmp (ff "arp" "tpa") .eq (.cidr4 0xc0a80000 16)), packet := arpPkt, expected := .reject }
vector arpSha := {
  id := "arp-where-sha", ast := arpW (.litCmp (ff "arp" "sha") .eq (.mac 0x66778899aabb)), packet := arpPkt, expected := .accept [] }
vector arpThaInt := {
  id := "arp-where-tha-int", ast := arpW (cmp (fld "arp" "tha") .eq (k 0)), packet := arpPkt, expected := .accept [] }
vector arpReply := {
  id := "arp-where-reply", ast := arpW (.and (cmp (fld "arp" "oper") .eq (k 2)) (.litCmp (ff "arp" "tha") .eq (.mac 0x66778899aabb))),
  packet := arpPkt (arpHdr (oper := 2) (sha := 0x020000000001) (spa := 0x0a000002) (tha := 0x66778899aabb) (tpa := 0x0a000001)),
  expected := .accept [] }
vector arpPtype := {
  id := "arp-pred-ptype", ast := arpPred (.cmp (f "ptype") .eq (.int 0x0800)), packet := arpPkt, expected := .accept [] }
vector arpPtypeOther := {
  id := "arp-pred-ptype-other", ast := arpPred (.cmp (f "ptype") .eq (.int 0x0800)), packet := arpPkt (arpHdr (ptype := 0x0801)),
  expected := .reject, note := "D-042: ptype is not validated, so arp is present and the predicate fails" }
vector arpPtypeOtherChain := {
  id := "arp-ptype-not-validated", ast := { layers := arpL }, packet := arpPkt (arpHdr (ptype := 0x0801)), expected := .accept [],
  note := "D-042: the layout does not depend on ptype" }
vector arpHtypeIeee := {
  id := "arp-htype-ieee802", ast := { layers := arpL }, packet := arpPkt (arpHdr (htype := 6)), expected := .accept [],
  note := "D-042: htype is not validated" }
vector arpHlenBad := {
  id := "arp-hlen-reject", ast := { layers := arpL }, packet := arpPkt (arpHdr (hlen := 8)), expected := .reject,
  note := "D-042/D-017: hlen 6 is required; the ethertype named arp, so this is broken, not absent" }
vector arpPlenBad := {
  id := "arp-plen-reject", ast := { layers := arpL }, packet := arpPkt (arpHdr (plen := 16)), expected := .reject }
vector arpOptBroken := {
  id := "arp-opt-broken", ast := { layers := [P "eth", Pq "arp" .opt] }, packet := arpPkt (arpHdr (hlen := 8)), expected := .reject,
  note := "D-017 (c): the parent constant names arp, a failed self-validation rejects instead of skipping" }
vector arpUnderMpls := {
  id := "arp-under-mpls-selfvalidating", ast := { layers := [P "eth", P "mpls", P "arp"] },
  packet := eth 0x8847 ++ mpls 5 1 ++ arpHdr, expected := .illTyped "no dispatch constant for arp under mpls",
  note := "D-070: arp declares no MPLS edge, so the packet is never inspected" }
vector arpUnderMplsBroken := {
  id := "arp-under-mpls-selfvalidating-miss", ast := { layers := [P "eth", P "mpls", P "arp"] },
  packet := mpls1, expected := .illTyped "no dispatch constant for arp under mpls",
  note := "D-070: arp declares no MPLS edge, so the packet is never inspected" }
vector arpExact := {
  id := "arp-exact-fit", ast := { layers := arpL }, packet := eth 0x0806 ++ arpHdr, expected := .accept [] }
vector arpTrunc := {
  id := "arp-truncated", ast := { layers := arpL }, packet := (eth 0x0806 ++ arpHdr).take 41, expected := .reject,
  note := "27 of 28 bytes" }
vector arpTruncBeforeLens := {
  id := "arp-truncated-before-lengths", ast := { layers := arpL }, packet := (eth 0x0806 ++ arpHdr).take 18, expected := .reject }

def arpVectors : List Vector := [
  arpRequest, arpVlan, arpQinq, arpOptVlanAbsent, arpOptVlanPresent, arpAlt, arpEthertypeMiss, arpNotIPv4,
  arpOper, arpOperMiss, arpTpaBracket, arpSpa, arpTpaCidr, arpTpaCidrMiss, arpSha, arpThaInt, arpReply,
  arpPtype, arpPtypeOther, arpPtypeOtherChain, arpHtypeIeee, arpHlenBad, arpPlenBad, arpOptBroken,
  arpUnderMpls, arpUnderMplsBroken, arpExact, arpTrunc, arpTruncBeforeLens]

-- NSH (D-043) ----------------------------------------------------------------

/-- NSH base + service path header; `length` in 4-byte words. -/
def nshHdr (mdType nextProto length : Nat) (spi : Nat := 100) (si : Nat := 255) (ttl : Nat := 63) : Packet :=
  [UInt8.ofNat (ttl / 4), UInt8.ofNat ((ttl % 4) * 64 + length), UInt8.ofNat mdType, UInt8.ofNat nextProto] ++ be 3 spi ++ [UInt8.ofNat si]
def nshMd1 (nextProto : Nat) : Packet := nshHdr 1 nextProto 6 ++ be 4 1 ++ be 4 2 ++ be 4 3 ++ be 4 4
/-- MD type 2 with one 4-byte TLV (class 0, type 1, length 4). -/
def nshMd2 (nextProto : Nat) (length : Nat := 4) : Packet := nshHdr 2 nextProto length ++ be 2 0 ++ [1, 4] ++ be 4 0xcafe
def nshInner : Packet := ipv4 6 ++ tcp 12345 80 ++ payload 5
def nshPkt (nsh : Packet) (inner : Packet := nshInner) : Packet := eth 0x894F ++ nsh ++ inner
def nshL : List Layer := [P "eth", P "nsh", P "ipv4", P "tcp"]
def nshW (w : Where) : Filter := { layers := nshL, cond := some w }
def nshPred (p : Predicate) : Filter := { layers := [P "eth", .proto { name := "nsh", preds := [p] }, P "ipv4", P "tcp"] }
def nshCtx1 := fa ["nsh", "md1", "ctx1"]

vector nshMd1Chain := {
  id := "nsh-md1", ast := nshW (cmp dport .eq (k 80)), packet := nshPkt (nshMd1 1), expected := .accept [] }
vector nshMd2Chain := {
  id := "nsh-md2", ast := nshW (cmp dport .eq (k 80)), packet := nshPkt (nshMd2 1), expected := .accept [],
  note := "length 4 skips the 8 bytes of TLVs" }
vector nshMd2Empty := {
  id := "nsh-md2-no-context", ast := { layers := nshL }, packet := nshPkt (nshHdr 2 1 2), expected := .accept [] }
vector nshTerminal := {
  id := "nsh-terminal", ast := { layers := [P "eth", P "nsh"] }, packet := nshPkt (nshMd1 1), expected := .accept [] }
vector nshIPv6 := {
  id := "nsh-ipv6", ast := { layers := [P "eth", P "nsh", P "ipv6", P "tcp"] },
  packet := nshPkt (nshMd1 2) (ipv6 6 ++ tcp 12345 80 ++ payload 5), expected := .accept [] }
vector nshEth := {
  id := "nsh-eth", ast := { layers := [P "eth", P "nsh", P "eth", P "ipv4", P "tcp"] },
  packet := nshPkt (nshMd2 3) (eth 0x0800 ++ nshInner), expected := .accept [] }
vector nshMpls := {
  id := "nsh-mpls", ast := { layers := [P "eth", P "nsh", P "mpls", P "ipv4", P "tcp"] },
  packet := nshPkt (nshMd1 5) (mpls 16 1 ++ nshInner), expected := .accept [] }
vector nshNextProtoMiss := {
  id := "nsh-next-proto-miss", ast := { layers := [P "eth", P "nsh", P "ipv6", P "tcp"] },
  packet := nshPkt (nshMd1 1) (ipv6 6 ++ tcp 12345 80 ++ payload 5), expected := .reject,
  note := "a valid IPv6 payload behind next_proto 1 isolates the dispatch check" }
vector nshVlan := {
  id := "nsh-vlan", ast := { layers := [P "eth", P "vlan", P "nsh", P "ipv4", P "tcp"] },
  packet := eth 0x8100 ++ vlan 100 0x894F ++ nshMd1 1 ++ nshInner, expected := .accept [] }
vector nshGre := {
  id := "nsh-gre", ast := { layers := [P "eth", P "ipv4", P "gre", P "nsh", P "ipv4", P "tcp"] },
  packet := eth 0x0800 ++ ipv4 47 ++ be 2 0 ++ be 2 0x894F ++ nshMd1 1 ++ nshInner, expected := .accept [] }
vector nshOptAbsent := {
  id := "nsh-opt-absent", ast := { layers := [P "eth", Pq "nsh" .opt, P "ipv4", P "tcp"] }, expected := .accept [] }
vector nshOptPresent := {
  id := "nsh-opt-present", ast := { layers := [P "eth", Pq "nsh" .opt, P "ipv4", P "tcp"] }, packet := nshPkt (nshMd2 1), expected := .accept [] }
vector nshMdTypeBad := {
  id := "nsh-md-type-reject", ast := { layers := nshL }, packet := nshPkt (nshHdr 0 1 2), expected := .reject,
  note := "D-043: MD types other than 1 and 2 reject" }
vector nshMdTypeExperimental := {
  id := "nsh-md-type-15-reject", ast := { layers := nshL }, packet := nshPkt (nshHdr 15 1 2), expected := .reject }
vector nshMd2LengthShort := {
  id := "nsh-md2-length-below-2", ast := { layers := nshL }, packet := nshPkt (nshHdr 2 1 1), expected := .reject,
  note := "length counts the 8-byte base and service path headers" }
vector nshMd2LengthWrong := {
  id := "nsh-md2-length-short-of-tlvs", ast := { layers := nshL }, packet := nshPkt (nshMd2 1 (length := 3)), expected := .reject,
  note := "the cursor lands inside the TLV and the ipv4 self-validation fails" }
vector nshMd2LengthOverrun := {
  id := "nsh-md2-length-past-end", ast := { layers := [P "eth", P "nsh"] }, packet := nshPkt (nshMd2 1 (length := 63)), expected := .reject,
  note := "252 declared bytes do not fit" }
vector nshSi := {
  id := "nsh-pred-si", ast := nshPred (.cmp (f "si") .eq (.int 255)), packet := nshPkt (nshMd1 1), expected := .accept [] }
vector nshSiMiss := {
  id := "nsh-pred-si-miss", ast := nshPred (.cmp (f "si") .eq (.int 254)), packet := nshPkt (nshMd1 1), expected := .reject }
vector nshTtl := {
  id := "nsh-where-ttl", ast := nshW (.and (cmp (fld "nsh" "ttl") .eq (k 63)) (cmp (fld "nsh" "length") .eq (k 6))),
  packet := nshPkt (nshMd1 1), expected := .accept [], note := "ttl straddles bytes 0 and 1" }
vector nshCtx := {
  id := "nsh-md1-ctx", ast := nshW (cmp nshCtx1 .eq (k 1)), packet := nshPkt (nshMd1 1), expected := .accept [] }
vector nshCtxMiss := {
  id := "nsh-md1-ctx-miss", ast := nshW (cmp nshCtx1 .eq (k 2)), packet := nshPkt (nshMd1 1), expected := .reject }
vector nshCtxAbsent := {
  id := "nsh-md1-ctx-absent", ast := nshW (cmp nshCtx1 .ne (k 0)), packet := nshPkt (nshMd2 1), expected := .reject,
  note := "D-003/D-027: MD type 2 has no md1" }
vector nshCtxAbsentNot := {
  id := "nsh-md1-ctx-absent-not", ast := nshW (.not (cmp nshCtx1 .eq (k 1))), packet := nshPkt (nshMd2 1), expected := .accept [] }
vector nshCtxBracket := {
  id := "nsh-pred-md1-ctx", ast := nshPred (.cmp (fp ["md1", "ctx2"]) .eq (.int 2)), packet := nshPkt (nshMd1 1), expected := .accept [] }
vector nshMd1ExistsAbsent := {
  id := "nsh-md1-exists-absent", ast := nshW (.fieldExists (fp ["nsh", "md1"])), packet := nshPkt (nshMd2 1), expected := .reject }
vector nshSpi := {
  id := "nsh-where-spi", ast := nshW (cmp (fld "nsh" "spi") .eq (k 100)), packet := nshPkt (nshMd1 1), expected := .accept [] }
vector nshTruncBase := {
  id := "nsh-truncated-base", ast := { layers := [P "eth", P "nsh"] }, packet := (nshPkt (nshMd1 1)).take 19, expected := .reject }
vector nshTruncMd1 := {
  id := "nsh-truncated-md1", ast := { layers := [P "eth", P "nsh"] }, packet := (nshPkt (nshMd1 1)).take 32, expected := .reject,
  note := "10 of the 16 context bytes" }
vector nshMd1Exact := {
  id := "nsh-md1-exact-fit", ast := { layers := [P "eth", P "nsh"] }, packet := (nshPkt (nshMd1 1)).take 38, expected := .accept [] }
vector nshTruncMd2 := {
  id := "nsh-truncated-md2", ast := { layers := [P "eth", P "nsh"] }, packet := (nshPkt (nshMd2 1)).take 27, expected := .reject,
  note := "5 of the 8 TLV bytes" }

def nshVectors : List Vector := [
  nshMd1Chain, nshMd2Chain, nshMd2Empty, nshTerminal, nshIPv6, nshEth, nshMpls, nshNextProtoMiss, nshVlan, nshGre,
  nshOptAbsent, nshOptPresent, nshMdTypeBad, nshMdTypeExperimental, nshMd2LengthShort, nshMd2LengthWrong, nshMd2LengthOverrun,
  nshSi, nshSiMiss, nshTtl, nshCtx, nshCtxMiss, nshCtxAbsent, nshCtxAbsentNot, nshCtxBracket, nshMd1ExistsAbsent, nshSpi,
  nshTruncBase, nshTruncMd1, nshMd1Exact, nshTruncMd2]

-- ERSPAN (D-044) -------------------------------------------------------------

/-- GRE with the sequence-number bit set, as ERSPAN II and III send it. -/
def greSeq (protoType : Nat) (seq : Nat := 1) : Packet := be 2 0x1000 ++ be 2 protoType ++ be 4 seq
def erspanHdr (version : Nat) (sessionId : Nat := 100) (vlanId : Nat := 10) (t : Nat := 0) (cos : Nat := 0) (en : Nat := 0) : Packet :=
  be 2 (version * 4096 + vlanId) ++ be 2 (cos * 8192 + en * 2048 + t * 1024 + sessionId)
def erspanV2 (index : Nat := 7) : Packet := be 4 index
def erspanV3 (ts : Nat := 0x01020304) (sgt : Nat := 50) (hwId : Nat := 3) (o : Nat := 0) : Packet :=
  be 4 ts ++ be 2 sgt ++ be 2 (hwId * 16 + o)
def erspanInner : Packet := eth 0x0800 ++ ipv4 6 ++ tcp 12345 80 ++ payload 5
def erspanPkt (protoType : Nat) (erspan : Packet) (inner : Packet := erspanInner) : Packet :=
  eth 0x0800 ++ ipv4 47 ++ greSeq protoType ++ erspan ++ inner
def erspan2Pkt : Packet := erspanPkt 0x88BE (erspanHdr 1 ++ erspanV2)
def erspan3Pkt : Packet := erspanPkt 0x22EB (erspanHdr 2 ++ erspanV3)
def erspanL : List Layer := [P "eth", P "ipv4", P "gre", P "erspan", P "eth", P "ipv4", P "tcp"]
def erspanW (w : Where) : Filter := { layers := erspanL, cond := some w }
def erspanPred (p : Predicate) : Filter :=
  { layers := [P "eth", P "ipv4", P "gre", .proto { name := "erspan", preds := [p] }, P "eth", P "ipv4", P "tcp"] }
def erspanTs := fa ["erspan", "v3", "timestamp"]
def erspanTermL : List Layer := [P "eth", P "ipv4", P "gre", P "erspan"]

vector erspan2Chain := {
  id := "erspan2", ast := erspanW (cmp dport .eq (k 80)), packet := erspan2Pkt, expected := .accept [] }
vector erspan3Chain := {
  id := "erspan3", ast := erspanW (cmp dport .eq (k 80)), packet := erspan3Pkt, expected := .accept [],
  note := "KUNAI_ERSPAN_GRE_PROTOCOL_TYPE_ALT_TYPE3" }
vector erspan3Platform := {
  id := "erspan3-platform-subheader", ast := erspanW (cmp dport .eq (k 80)),
  packet := erspanPkt 0x22EB (erspanHdr 2 ++ erspanV3 (o := 1) ++ be 8 0x0102030405060708), expected := .accept [],
  note := "D-044: O = 1 skips the 8-byte platform-specific subheader" }
vector erspan3PlatformMissing := {
  id := "erspan3-platform-subheader-missing", ast := { layers := erspanL },
  packet := erspanPkt 0x22EB (erspanHdr 2 ++ erspanV3 (o := 1)), expected := .reject,
  note := "the inner frame is read 8 bytes late: its ethertype lands on the ipv4 flags" }
vector erspanIPv6 := {
  id := "erspan-ipv6-outer", ast := { layers := [P "eth", P "ipv6", P "gre", P "erspan", P "eth", P "ipv4", P "tcp"] },
  packet := eth 0x86DD ++ ipv6 47 ++ greSeq 0x88BE ++ erspanHdr 1 ++ erspanV2 ++ erspanInner, expected := .accept [] }
vector erspanInnerVlan := {
  id := "erspan-inner-vlan", ast := { layers := [P "eth", P "ipv4", P "gre", P "erspan", P "eth", P "vlan", P "ipv4", P "tcp"] },
  packet := erspanPkt 0x88BE (erspanHdr 1 ++ erspanV2) (eth 0x8100 ++ vlan 10 0x0800 ++ ipv4 6 ++ tcp 12345 80), expected := .accept [] }
vector erspanGreMiss := {
  id := "erspan-gre-type-miss", ast := { layers := erspanTermL }, packet := erspanPkt 0x6558 (erspanHdr 1 ++ erspanV2), expected := .reject,
  note := "0x6558 is transparent Ethernet bridging" }
vector erspanVersion0 := {
  id := "erspan-version-0-reject", ast := { layers := erspanTermL }, packet := erspanPkt 0x88BE (erspanHdr 0 ++ erspanV2), expected := .reject }
vector erspanVersion3 := {
  id := "erspan-version-3-reject", ast := { layers := erspanTermL }, packet := erspanPkt 0x22EB (erspanHdr 3 ++ erspanV3), expected := .reject }
vector erspanVersionCross := {
  id := "erspan-version-over-gre-type", ast := erspanW (cmp erspanTs .eq (k 0x01020304)),
  packet := erspanPkt 0x88BE (erspanHdr 2 ++ erspanV3), expected := .accept [],
  note := "D-044: the version, not the GRE protocol type, picks the layout" }
vector erspanSession := {
  id := "erspan-pred-session", ast := erspanPred (.cmp (f "session_id") .eq (.int 100)), packet := erspan3Pkt, expected := .accept [] }
vector erspanSessionMiss := {
  id := "erspan-pred-session-miss", ast := erspanPred (.cmp (f "session_id") .eq (.int 101)), packet := erspan2Pkt, expected := .reject }
vector erspanVlanT := {
  id := "erspan-where-vlan-t", ast := erspanW (.and (cmp (fld "erspan" "vlan") .eq (k 10)) (cmp (fld "erspan" "t") .eq (k 1))),
  packet := erspanPkt 0x88BE (erspanHdr 1 (t := 1) ++ erspanV2), expected := .accept [] }
vector erspanCos := {
  id := "erspan-where-cos-en", ast := erspanW (.and (cmp (fld "erspan" "cos") .eq (k 5)) (cmp (fld "erspan" "en") .eq (k 3))),
  packet := erspanPkt 0x88BE (erspanHdr 1 (cos := 5) (en := 3) ++ erspanV2), expected := .accept [] }
vector erspanTsHit := {
  id := "erspan3-timestamp", ast := erspanW (cmp erspanTs .eq (k 0x01020304)), packet := erspan3Pkt, expected := .accept [] }
vector erspanTsAbsent := {
  id := "erspan3-timestamp-absent", ast := erspanW (cmp erspanTs .ne (k 0)), packet := erspan2Pkt, expected := .reject,
  note := "D-003/D-027: type II has no v3" }
vector erspanTsAbsentNot := {
  id := "erspan3-timestamp-absent-not", ast := erspanW (.not (cmp erspanTs .eq (k 0))), packet := erspan2Pkt, expected := .accept [] }
vector erspanSgt := {
  id := "erspan3-sgt-hw-id", ast := erspanW (.and (cmp (fa ["erspan", "v3", "sgt"]) .eq (k 50)) (cmp (fa ["erspan", "v3", "hw_id"]) .eq (k 3))),
  packet := erspan3Pkt, expected := .accept [] }
vector erspanOBracket := {
  id := "erspan3-pred-o", ast := erspanPred (.cmp (fp ["v3", "o"]) .eq (.int 1)),
  packet := erspanPkt 0x22EB (erspanHdr 2 ++ erspanV3 (o := 1) ++ be 8 0), expected := .accept [] }
vector erspanOBracketMiss := {
  id := "erspan3-pred-o-miss", ast := erspanPred (.cmp (fp ["v3", "o"]) .eq (.int 1)), packet := erspan3Pkt, expected := .reject }
vector erspanV2Exists := {
  id := "erspan2-exists", ast := erspanW (.fieldExists (fp ["erspan", "v2"])), packet := erspan2Pkt, expected := .accept [] }
vector erspanV3ExistsAbsent := {
  id := "erspan3-exists-absent", ast := erspanW (.fieldExists (fp ["erspan", "v3"])), packet := erspan2Pkt, expected := .reject }
vector erspanIndex := {
  id := "erspan2-index", ast := erspanW (cmp (fa ["erspan", "v2", "index"]) .eq (k 7)), packet := erspan2Pkt, expected := .accept [],
  goStatus := .notImplemented, note := "D-044: Go reads the 20-bit index through a 4-byte window past the 4-byte entry" }
vector erspanTruncBase := {
  id := "erspan-truncated-base", ast := { layers := erspanTermL }, packet := erspan2Pkt.take 44, expected := .reject }
vector erspan2Exact := {
  id := "erspan2-exact-fit", ast := { layers := erspanTermL }, packet := erspan2Pkt.take 50, expected := .accept [] }
vector erspan2Trunc := {
  id := "erspan2-truncated", ast := { layers := erspanTermL }, packet := erspan2Pkt.take 48, expected := .reject }
vector erspan3Trunc := {
  id := "erspan3-truncated", ast := { layers := erspanTermL }, packet := erspan3Pkt.take 52, expected := .reject,
  note := "6 of the 8 type III bytes" }
vector erspan3PlatformTrunc := {
  id := "erspan3-platform-truncated", ast := { layers := erspanTermL },
  packet := (erspanPkt 0x22EB (erspanHdr 2 ++ erspanV3 (o := 1) ++ be 8 0)).take 58, expected := .reject,
  note := "4 of the 8 platform bytes" }
vector erspan3RawIP := {
  id := "erspan3-raw-ip-reject", ast := { layers := erspanTermL ++ [P "eth"] },
  packet := erspanPkt 0x22EB (erspanHdr 2 ++ be 4 0x01020304 ++ be 2 50 ++ be 2 (2 * 1024)) (ipv4 6 ++ tcp 12345 80),
  expected := .reject, note := "D-044: FT 2 is an IP packet; only Ethernet payloads are parsed" }
vector erspanType1 := {
  id := "erspan1-no-sequence-reject", ast := { layers := erspanTermL, cond := some (.fieldExists (fp ["erspan", "v2"])) },
  packet := eth 0x0800 ++ ipv4 47 ++ be 2 0 ++ be 2 0x88be ++ eth 0x0800 (dst := 0x100000000001) ++ ipv4 6 ++ tcp 12345 80,
  expected := .reject, note := "D-044: GRE S=0 is type I even when the inner destination starts with version nibble 1" }
vector erspanFixedOffset := {
  id := "erspan-fixed-offset", ast := { layers := [P "gre", P "erspan"] },
  packet := greSeq 0x88be ++ erspanHdr 1 ++ erspanV2, expected := .accept [] }
vector erspanFixedOffsetNoSequence := {
  id := "erspan-fixed-offset-no-sequence-reject", ast := { layers := [P "gre", P "erspan"] },
  packet := be 2 0 ++ be 2 0x88be ++ erspanHdr 1 ++ erspanV2 ++ be 4 0, expected := .reject,
  note := "trailing padding keeps the root-GRE packet large enough for XDP test-run" }
vector erspan3NoSequence := {
  id := "erspan3-no-sequence-reject", ast := { layers := erspanTermL },
  packet := eth 0x0800 ++ ipv4 47 ++ be 2 0 ++ be 2 0x22eb ++ erspanHdr 2 ++ erspanV3 ++ erspanInner,
  expected := .reject, note := "D-044: type III (0x22EB) also requires the GRE sequence-number bit (0x1000)" }

def erspanVectors : List Vector := [
  erspan2Chain, erspan3Chain, erspan3Platform, erspan3PlatformMissing, erspanIPv6, erspanInnerVlan, erspanGreMiss,
  erspanVersion0, erspanVersion3, erspanVersionCross, erspanSession, erspanSessionMiss, erspanVlanT, erspanCos,
  erspanTsHit, erspanTsAbsent, erspanTsAbsentNot, erspanSgt, erspanOBracket, erspanOBracketMiss, erspanV2Exists,
  erspanV3ExistsAbsent, erspanIndex, erspanTruncBase, erspan2Exact, erspan2Trunc, erspan3Trunc, erspan3PlatformTrunc,
  erspan3RawIP, erspanType1, erspanFixedOffset, erspanFixedOffsetNoSequence, erspan3NoSequence]

-- IGMP (D-045) ---------------------------------------------------------------

def igmpHdr (type : Nat) (group : Nat) (maxResp : Nat := 100) : Packet := [UInt8.ofNat type, UInt8.ofNat maxResp] ++ be 2 0 ++ be 4 group
/-- v3 report header: byte 1 is Flags; the group word holds Reserved (16) + Number of Group Records (16). -/
def igmpV3Report (records : Nat) : Packet := [0x22, 0] ++ be 2 0 ++ be 2 0 ++ be 2 records
def igmpRecord (recType mcast : Nat) (sources : List Nat := []) : Packet :=
  [UInt8.ofNat recType, 0] ++ be 2 sources.length ++ be 4 mcast ++ (sources.map (be 4)).flatten
/-- IGMP rides in an IPv4 header with the Router Alert option (RFC 2113, IHL 6). -/
def igmpPkt (igmp : Packet) : Packet :=
  eth 0x0800 (dst := 0x01005e010101) ++ ipv4 2 (ttl := 1) (dst := 0xef010101) (ihl := 6) (options := [148, 4, 0, 0]) ++ igmp
def igmpV2Report : Packet := igmpPkt (igmpHdr 0x16 0xef010101 (maxResp := 0))
def igmpQuery : Packet := igmpPkt (igmpHdr 0x11 0)
/-- v3 report joining 239.1.1.1 (CHANGE_TO_EXCLUDE_MODE, no sources). -/
def igmpV3Join : Packet := igmpPkt (igmpV3Report 1 ++ igmpRecord 4 0xef010101)
def igmpL : List Layer := [P "eth", P "ipv4", P "igmp"]
def igmpW (w : Where) : Filter := { layers := igmpL, cond := some w }
def igmpPred (p : Predicate) : Filter := { layers := [P "eth", P "ipv4", .proto { name := "igmp", preds := [p] }] }

vector igmpV2 := {
  id := "igmp-v2-report", ast := { layers := igmpL }, packet := igmpV2Report, expected := .accept [] }
vector igmpQ := {
  id := "igmp-query", ast := { layers := igmpL }, packet := igmpQuery, expected := .accept [] }
vector igmpV3 := {
  id := "igmp-v3-report", ast := { layers := igmpL }, packet := igmpV3Join, expected := .accept [] }
vector igmpVlan := {
  id := "igmp-vlan", ast := { layers := [P "eth", P "vlan", P "ipv4", P "igmp"] },
  packet := eth 0x8100 ++ vlan 100 0x0800 ++ ipv4 2 ++ igmpHdr 0x17 0xef010101, expected := .accept [],
  note := "without the Router Alert option" }
vector igmpProtoMiss := {
  id := "igmp-proto-miss", ast := { layers := igmpL }, expected := .reject, note := "ipv4.protocol 6 is tcp" }
vector igmpNotIcmp := {
  id := "igmp-not-icmp", ast := { layers := [P "eth", P "ipv4", P "icmp"] }, packet := igmpV2Report, expected := .reject }
vector igmpType := {
  id := "igmp-pred-type", ast := igmpPred (.cmp (f "type") .eq (.int 0x16)), packet := igmpV2Report, expected := .accept [] }
vector igmpTypeMiss := {
  id := "igmp-pred-type-miss", ast := igmpPred (.cmp (f "type") .eq (.int 0x17)), packet := igmpV2Report, expected := .reject }
vector igmpGroup := {
  id := "igmp-where-group", ast := igmpW (.litCmp (ff "igmp" "group") .eq (.ipv4 0xef010101)), packet := igmpV2Report, expected := .accept [] }
vector igmpGroupCidr := {
  id := "igmp-where-group-cidr", ast := igmpW (.litCmp (ff "igmp" "group") .eq (.cidr4 0xef000000 8)), packet := igmpV2Report, expected := .accept [] }
vector igmpGeneralQuery := {
  id := "igmp-general-query", ast := igmpW (.and (cmp (fld "igmp" "type") .eq (k 0x11)) (cmp (fld "igmp" "group") .eq (k 0))),
  packet := igmpQuery, expected := .accept [] }
vector igmpMaxResp := {
  id := "igmp-where-max-resp", ast := igmpW (cmp (fld "igmp" "max_resp_code") .gt (k 10)), packet := igmpQuery, expected := .accept [] }
vector igmpRouterAlert := {
  id := "igmp-ipv4-router-alert", ast := igmpW (cmp (fa ["ipv4", "options", "ROUTER_ALERT", "value"]) .eq (k 0)),
  packet := igmpV2Report, expected := .accept [], note := "the ipv4 option walk runs before igmp" }
vector igmpV3NoRecords := {
  id := "igmp-v3-report-no-records", ast := { layers := igmpL }, packet := igmpPkt (igmpV3Report 0), expected := .accept [],
  note := "D-045: group records are not parsed" }
vector igmpV3NoRecordsPadded := {
  id := "igmp-v3-report-no-records-padding", ast := { layers := igmpL },
  packet := igmpPkt (igmpV3Report 0) ++ List.replicate 14 0, expected := .accept [],
  note := "D-045: Ethernet padding is not a group record" }
vector igmpV3Query := {
  id := "igmp-v3-query", ast := igmpW (cmp (fld "igmp" "group") .eq (k 0)),
  packet := igmpPkt (igmpHdr 0x11 0 ++ [0x02, 125] ++ be 2 0), expected := .accept [],
  note := "D-045: the v3 query extension after byte 8 is not read" }
vector igmpTrunc := {
  id := "igmp-truncated", ast := { layers := igmpL }, packet := igmpV2Report.take 45, expected := .reject, note := "7 of 8 bytes" }
vector igmpExact := {
  id := "igmp-exact-fit", ast := { layers := igmpL }, packet := igmpV2Report, expected := .accept [] }
def igmpVectors : List Vector := [
  igmpV2, igmpQ, igmpV3, igmpVlan, igmpProtoMiss, igmpNotIcmp, igmpType, igmpTypeMiss, igmpGroup, igmpGroupCidr,
  igmpGeneralQuery, igmpMaxResp, igmpRouterAlert, igmpV3NoRecords, igmpV3NoRecordsPadded, igmpV3Query,
  igmpTrunc, igmpExact]

-- AH (D-046) -----------------------------------------------------------------

/-- AH with `payloadLen` (whole AH in 32-bit words, minus 2) and `icv` bytes of ICV after the 12 fixed bytes. -/
def ahHdr (next payloadLen : Nat) (icv : Nat := (payloadLen - 1) * 4) (spi : Nat := 0x1001) (seq : Nat := 7) : Packet :=
  [UInt8.ofNat next, UInt8.ofNat payloadLen] ++ be 2 0 ++ be 4 spi ++ be 4 seq ++ List.replicate icv 0xaa
def ahTcpTail : Packet := tcp 12345 80 ++ payload 5
/-- eth / ipv4 / AH with a 96-bit ICV (24 bytes) / tcp. -/
def ahPkt (ah : Packet := ahHdr 6 4) (inner : Packet := ahTcpTail) : Packet := eth 0x0800 ++ ipv4 51 ++ ah ++ inner
def ah6Pkt (ah : Packet := ahHdr 6 4) (inner : Packet := ahTcpTail) : Packet := eth 0x86DD ++ ipv6 51 ++ ah ++ inner
def espHdr (spi : Nat := 0x2002) (seq : Nat := 1) : Packet := be 4 spi ++ be 4 seq ++ payload 16
def ahL : List Layer := [P "eth", P "ipv4", P "ah", P "tcp"]
def ahTermL : List Layer := [P "eth", P "ipv4", P "ah"]
def ahW (w : Where) : Filter := { layers := ahL, cond := some w }
def ahPred (p : Predicate) : Filter := { layers := [P "eth", P "ipv4", .proto { name := "ah", preds := [p] }, P "tcp"] }

vector ahTcp := {
  id := "ah-ipv4-tcp", ast := ahW (cmp dport .eq (k 80)), packet := ahPkt, expected := .accept [],
  note := "payload_len 4: 12 bytes of ICV are skipped, AH is 24 bytes" }
vector ahUdpNullIcv := {
  id := "ah-ipv4-udp-no-icv", ast := { layers := [P "eth", P "ipv4", P "ah", P "udp"], cond := some (cmp (fld "udp" "dport") .eq (k 53)) },
  packet := ahPkt (ahHdr 17 1) (udp 5000 53), expected := .accept [],
  note := "D-046: payload_len 1 is a 12-byte AH without ICV" }
vector ahEsp := {
  id := "ah-ipv4-esp", ast := { layers := [P "eth", P "ipv4", P "ah", P "esp"], cond := some (cmp (fld "esp" "spi") .eq (k 0x2002)) },
  packet := ahPkt (ahHdr 50 4) espHdr, expected := .accept [], note := "KUNAI_ESP_AH_NEXT_HEADER" }
vector ahTunnel4 := {
  id := "ah-ipv4-tunnel-ipv4", ast := { layers := [P "eth", P "ipv4", P "ah", P "ipv4", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := ahPkt (ahHdr 4 4) (ipv4 6 ++ ahTcpTail), expected := .accept [], note := "tunnel mode: next_header 4" }
vector ahTunnel6 := {
  id := "ah-ipv6-tunnel-ipv6", ast := { layers := [P "eth", P "ipv6", P "ah", P "ipv6", P "tcp"] },
  packet := ah6Pkt (ahHdr 41 4) (ipv6 6 ++ ahTcpTail), expected := .accept [], note := "tunnel mode: next_header 41" }
vector ahIPv6 := {
  id := "ah-ipv6-tcp", ast := { layers := [P "eth", P "ipv6", P "ah", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := ah6Pkt, expected := .accept [] }
vector ahIPv6Ext := {
  id := "ah-ipv6-hbh-tcp", ast := { layers := [P "eth", P "ipv6", P "ah", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := eth 0x86DD ++ ipv6 0 ++ ipv6Ext 51 ++ ahHdr 6 4 ++ ahTcpTail, expected := .accept [],
  note := "the Hop-by-Hop header's next_header 51 is written back before ah dispatches" }
vector ahSrv6 := {
  id := "ah-srv6-tcp", ast := { layers := [P "eth", P "ipv6", P "srv6", P "ah", P "tcp"] },
  packet := eth 0x86DD ++ ipv6 43 ++ srv6Hdr 51 0 ++ be 16 0xfc000000000000000000000000000003 ++ ahHdr 6 4 ++ ahTcpTail, expected := .accept [],
  note := "KUNAI_AH_SRV6_NEXT_HEADER" }
vector ahIcmp := {
  id := "ah-ipv4-icmp", ast := { layers := [P "eth", P "ipv4", P "ah", .proto { name := "icmp", preds := [.cmp (f "type") .eq (.int 8)] }] },
  packet := ahPkt (ahHdr 1 4) ([8, 0] ++ be 2 0 ++ be 4 1), expected := .accept [] }
vector ahIcmp6 := {
  id := "ah-ipv6-icmp6", ast := { layers := [P "eth", P "ipv6", P "ah", .proto { name := "icmp6", preds := [.cmp (f "type") .eq (.int 128)] }] },
  packet := ah6Pkt (ahHdr 58 4) ([128, 0] ++ be 2 0 ++ be 4 1), expected := .accept [] }
vector ahIgmp := {
  id := "ah-ipv4-igmp", ast := { layers := [P "eth", P "ipv4", P "ah", P "igmp"] },
  packet := ahPkt (ahHdr 2 4) (igmpHdr 0x16 0xef010101), expected := .accept [] }
vector ahSctp := {
  id := "ah-ipv4-sctp", ast := { layers := [P "eth", P "ipv4", P "ah", P "sctp"], cond := some (cmp sctpChunkType .eq (k 1)) },
  packet := ahPkt (ahHdr 132 4) sctpInit, expected := .accept [] }
vector ahGre := {
  id := "ah-ipv4-gre", ast := { layers := [P "eth", P "ipv4", P "ah", P "gre", P "ipv4", P "tcp"] },
  packet := ahPkt (ahHdr 47 4) (be 2 0 ++ be 2 0x0800 ++ ipv4 6 ++ ahTcpTail), expected := .accept [] }
vector ahTerminal := {
  id := "ah-terminal", ast := { layers := ahTermL }, packet := ahPkt, expected := .accept [] }
vector ahProtoMiss := {
  id := "ah-proto-miss", ast := { layers := ahTermL }, expected := .reject, note := "ipv4.protocol 6 is tcp" }
vector ahNotEsp := {
  id := "ah-not-esp", ast := { layers := [P "eth", P "ipv4", P "esp"] }, packet := ahPkt, expected := .reject }
vector ahSpi := {
  id := "ah-pred-spi", ast := ahPred (.cmp (f "spi") .eq (.int 0x1001)), packet := ahPkt, expected := .accept [] }
vector ahSpiMiss := {
  id := "ah-pred-spi-miss", ast := ahPred (.cmp (f "spi") .eq (.int 0x1002)), packet := ahPkt, expected := .reject }
vector ahSpiSeq := {
  id := "ah-where-spi-seq", ast := ahW (.and (cmp (fld "ah" "spi") .eq (k 0x1001)) (cmp (fld "ah" "seq") .gt (k 5))),
  packet := ahPkt, expected := .accept [] }
vector ahSeqMiss := {
  id := "ah-where-seq-miss", ast := ahW (cmp (fld "ah" "seq") .gt (k 7)), packet := ahPkt, expected := .reject }
vector ahPayloadLen := {
  id := "ah-where-payload-len", ast := ahW (.and (cmp (fld "ah" "payload_len") .eq (k 4)) (cmp (fld "ah" "next_header") .eq (k 6))),
  packet := ahPkt, expected := .accept [] }
vector ahLongIcv := {
  id := "ah-icv-256-bit", ast := ahW (cmp dport .eq (k 80)), packet := ahPkt (ahHdr 6 9), expected := .accept [],
  note := "payload_len 9: 32 bytes of ICV, AH is 44 bytes" }
vector ahOptAbsent := {
  id := "ah-opt-absent", ast := { layers := [P "eth", P "ipv4", Pq "ah" .opt, P "tcp"] }, expected := .accept [] }
vector ahOptPresent := {
  id := "ah-opt-present", ast := { layers := [P "eth", P "ipv4", Pq "ah" .opt, P "tcp"] }, packet := ahPkt, expected := .accept [] }
vector ahOptBroken := {
  id := "ah-opt-broken", ast := { layers := [P "eth", P "ipv4", Pq "ah" .opt, P "tcp"] },
  packet := ahPkt (ahHdr 6 0 (icv := 0)), expected := .reject,
  note := "D-017 (c): ipv4.protocol 51 names ah, so payload_len 0 rejects instead of skipping" }
vector ahIPv6OptPresent := {
  id := "ah-ipv6-opt-present", ast := { layers := [P "eth", P "ipv6", Pq "ah" .opt, P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := ah6Pkt, expected := .accept [] }
vector ahIPv6OptAbsent := {
  id := "ah-ipv6-opt-absent", ast := { layers := [P "eth", P "ipv6", Pq "ah" .opt, P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := eth 0x86DD ++ ipv6 6 ++ ahTcpTail, expected := .accept [] }
vector ahIPv6OddLen := {
  id := "ah-ipv6-odd-payload-len", ast := { layers := [P "eth", P "ipv6", P "ah", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := ah6Pkt (ahHdr 6 3), expected := .accept [],
  note := "D-046: permissive 4-byte alignment under IPv6 (20-byte AH)" }
vector ahIPv6PostExtReject := {
  id := "ah-ipv6-post-ext-reject", ast := { layers := [P "eth", P "ipv6", P "ah", P "tcp"] },
  packet := ah6Pkt (ahHdr 60 4) (ipv6Ext 6 ++ ahTcpTail), expected := .reject,
  note := "D-046: extension headers after AH are not walked" }
vector ahPayloadLenZero := {
  id := "ah-payload-len-0-reject", ast := { layers := ahTermL }, packet := ahPkt (ahHdr 6 0 (icv := 0)), expected := .reject,
  note := "D-046: payload_len 0 is shorter than the 12 fixed bytes" }
vector ahPastScratch := {
  id := "ah-past-scratch-window", ast := { layers := ahTermL },
  packet := ahPkt (ahHdr 6 130 (icv := 516)) [], expected := .reject,
  note := "D-046: 528-byte AH crosses the 512-byte scratch window" }
vector ahPayloadLen255 := {
  id := "ah-payload-len-255-reject", ast := { layers := ahTermL },
  packet := ahPkt (ahHdr 6 255 (icv := 12)), expected := .reject,
  note := "max 8-bit payload_len (1016-byte ICV) rejects cleanly" }
vector ahNextHeaderMiss := {
  id := "ah-next-header-miss", ast := { layers := ahL }, packet := ahPkt (ahHdr 17 4), expected := .reject,
  note := "a valid TCP header behind next_header 17 isolates the dispatch check" }
vector ahIcvLenShortAccept := {
  id := "ah-payload-len-short-of-icv",
  ast := { layers := [P "eth", P "ipv4", P "ah", P "udp"], cond := some (cmp (fld "udp" "dport") .eq (k 0xaaaa)) },
  packet := ahPkt (ahHdr 17 3 (icv := 12)) (udp 5000 53), expected := .accept [],
  note := "the cursor lands 4 bytes inside the ICV, so udp.dport reads 0xaaaa" }
vector ahIcvLenShortMiss := {
  id := "ah-payload-len-short-of-icv-miss",
  ast := { layers := [P "eth", P "ipv4", P "ah", P "udp"], cond := some (cmp (fld "udp" "dport") .eq (k 53)) },
  packet := ahPkt (ahHdr 17 3 (icv := 12)) (udp 5000 53), expected := .reject }
-- Alternation between ah (next_header at byte 0) and ipv6 (byte 6 + write-back).
vector ahAltIPv6InnerAh := {
  id := "ah-alt-ipv6-inner-ah",
  ast := { layers := [P "eth", P "ipv6", .alt [{ name := "ah" }, { name := "ipv6" }], P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := ah6Pkt, expected := .accept [] }
vector ahAltIPv6InnerV6 := {
  id := "ah-alt-ipv6-inner-ipv6",
  ast := { layers := [P "eth", P "ipv6", .alt [{ name := "ah" }, { name := "ipv6" }], P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := eth 0x86DD ++ ipv6 41 ++ ipv6 6 ++ ahTcpTail, expected := .accept [],
  note := "inner ipv6 byte 0 is 0x60 while next_header at byte 6 is 6" }
vector ahAltIPv6InnerV6Ext := {
  id := "ah-alt-ipv6-inner-ipv6-hbh",
  ast := { layers := [P "eth", P "ipv6", .alt [{ name := "ah" }, { name := "ipv6" }], P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := eth 0x86DD ++ ipv6 41 ++ ipv6 0 ++ ipv6Ext 6 ++ ahTcpTail, expected := .accept [] }
vector ipv6AltAhInnerAh := {
  id := "ipv6-alt-ah-inner-ah",
  ast := { layers := [P "eth", P "ipv6", .alt [{ name := "ipv6" }, { name := "ah" }], P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := ah6Pkt, expected := .accept [],
  note := "reversed alt order must not read ipv6's write-back slot on the ah branch" }
vector ipv6AltAhInnerV6Ext := {
  id := "ipv6-alt-ah-inner-ipv6-hbh",
  ast := { layers := [P "eth", P "ipv6", .alt [{ name := "ipv6" }, { name := "ah" }], P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := eth 0x86DD ++ ipv6 41 ++ ipv6 0 ++ ipv6Ext 6 ++ ahTcpTail, expected := .accept [] }
vector ahAltIPv6PimFalseAccept := {
  id := "ah-alt-ipv6-pim-tc-reject",
  ast := { layers := [P "eth", P "ipv6", .alt [{ name := "ah" }, { name := "ipv6" }], P "pim"] },
  packet := eth 0x86DD ++ ipv6 41 ++ ipv6 17 (tc := 0x70) ++ udp 5000 53, expected := .reject,
  note := "inner ipv6 byte 0 is 0x67 (103 = PIM) while byte 6 is 17 (UDP)" }
vector ahNoSelfEdge := {
  id := "typ-ah-ah-no-edge", ast := { layers := [P "eth", P "ipv4", P "ah", P "ah", P "tcp"] }, packet := ahPkt,
  expected := .illTyped "no dispatch constant for ah under ah", note := "D-046: AH directly inside AH has no edge" }
vector ahTruncFixed := {
  id := "ah-truncated-fixed", ast := { layers := ahTermL }, packet := ahPkt.take 45, expected := .reject,
  note := "11 of the 12 fixed bytes" }
vector ahTruncIcv := {
  id := "ah-truncated-icv", ast := { layers := ahTermL }, packet := ahPkt.take 54, expected := .reject,
  note := "8 of the 12 ICV bytes: payload_len commits to the whole ICV" }
vector ahExact := {
  id := "ah-exact-fit", ast := { layers := ahTermL }, packet := ahPkt.take 58, expected := .accept [],
  note := "the packet ends with the ICV" }
vector ahNullIcvExact := {
  id := "ah-no-icv-exact-fit", ast := { layers := ahTermL }, packet := (ahPkt (ahHdr 17 1) (udp 5000 53)).take 46, expected := .accept [] }

def ahVectors : List Vector := [
  ahTcp, ahUdpNullIcv, ahEsp, ahTunnel4, ahTunnel6, ahIPv6, ahIPv6Ext, ahSrv6, ahIcmp, ahIcmp6, ahIgmp, ahSctp, ahGre,
  ahTerminal, ahProtoMiss, ahNotEsp, ahSpi, ahSpiMiss, ahSpiSeq, ahSeqMiss, ahPayloadLen, ahLongIcv,
  ahOptAbsent, ahOptPresent, ahOptBroken, ahIPv6OptPresent, ahIPv6OptAbsent, ahIPv6OddLen, ahIPv6PostExtReject,
  ahPayloadLenZero, ahPastScratch, ahPayloadLen255, ahNextHeaderMiss, ahIcvLenShortAccept, ahIcvLenShortMiss,
  ahAltIPv6InnerAh, ahAltIPv6InnerV6, ahAltIPv6InnerV6Ext, ipv6AltAhInnerAh, ipv6AltAhInnerV6Ext, ahAltIPv6PimFalseAccept,
  ahNoSelfEdge, ahTruncFixed, ahTruncIcv, ahExact, ahNullIcvExact]

-- PIM (D-047) ----------------------------------------------------------------

def pimHdr (type : Nat) (version : Nat := 2) : Packet := [UInt8.ofNat (version * 16 + type), 0] ++ be 2 0
/-- Hello (type 0) to ALL-PIM-ROUTERS 224.0.0.13 with a Holdtime option (type 1, length 2, 105 s). -/
def pimHello : Packet := eth 0x0800 (dst := 0x01005e00000d) ++ ipv4 103 (ttl := 1) (dst := 0xe000000d) ++ pimHdr 0 ++ be 2 1 ++ be 2 2 ++ be 2 105
/-- Join/Prune (type 3); the body is not parsed. -/
def pimJoin : Packet := eth 0x0800 (dst := 0x01005e00000d) ++ ipv4 103 (ttl := 1) (dst := 0xe000000d) ++ pimHdr 3 ++ payload 30
def pimL : List Layer := [P "eth", P "ipv4", P "pim"]
def pimW (w : Where) : Filter := { layers := pimL, cond := some w }
def pimPreds (ps : List Predicate) : Filter := { layers := [P "eth", P "ipv4", .proto { name := "pim", preds := ps }] }

vector pimIPv4 := {
  id := "pim-ipv4", ast := { layers := pimL }, packet := pimHello, expected := .accept [] }
vector pimIPv6 := {
  id := "pim-ipv6", ast := { layers := [P "eth", P "ipv6", P "pim"] },
  packet := eth 0x86DD ++ ipv6 103 (hopLimit := 1) ++ pimHdr 0 ++ be 2 1 ++ be 2 2 ++ be 2 105, expected := .accept [] }
vector pimAh := {
  id := "pim-ah", ast := { layers := [P "eth", P "ipv4", P "ah", P "pim"] },
  packet := ahPkt (ahHdr 103 4) (pimHdr 0 ++ be 2 1 ++ be 2 2 ++ be 2 105), expected := .accept [],
  note := "KUNAI_PIM_AH_NEXT_HEADER" }
vector pimSrv6 := {
  id := "pim-srv6", ast := { layers := [P "eth", P "ipv6", P "srv6", P "pim"] },
  packet := eth 0x86DD ++ ipv6 43 ++ srv6Hdr 103 0 ++ be 16 0xfc000000000000000000000000000003 ++ pimHdr 3 ++ payload 30, expected := .accept [],
  note := "KUNAI_PIM_SRV6_NEXT_HEADER" }
vector pimVersionType := {
  id := "pim-pred-version-type", ast := pimPreds [.cmp (f "version") .eq (.int 2), .cmp (f "type") .eq (.int 0)],
  packet := pimHello, expected := .accept [], note := "two 4-bit fields of one byte" }
vector pimTypeMiss := {
  id := "pim-pred-type-miss", ast := pimPreds [.cmp (f "version") .eq (.int 2), .cmp (f "type") .eq (.int 0)],
  packet := pimJoin, expected := .reject }
vector pimWhereType := {
  id := "pim-where-type", ast := pimW (cmp (fld "pim" "type") .eq (k 3)), packet := pimJoin, expected := .accept [] }
vector pimWhereTypeMiss := {
  id := "pim-where-type-miss", ast := pimW (cmp (fld "pim" "type") .eq (k 3)), packet := pimHello, expected := .reject }
vector pimVersionOther := {
  id := "pim-version-not-validated", ast := { layers := pimL },
  packet := eth 0x0800 ++ ipv4 103 ++ pimHdr 0 (version := 1) ++ payload 4, expected := .accept [],
  note := "D-047: the version is not checked; write pim[version == 2]" }
vector pimVersionOtherPred := {
  id := "pim-pred-version-other", ast := pimPreds [.cmp (f "version") .eq (.int 2)],
  packet := eth 0x0800 ++ ipv4 103 ++ pimHdr 0 (version := 1) ++ payload 4, expected := .reject }
vector pimProtoMiss := {
  id := "pim-proto-miss", ast := { layers := pimL }, expected := .reject, note := "ipv4.protocol 6 is tcp" }
vector pimNotIgmp := {
  id := "pim-not-igmp", ast := { layers := [P "eth", P "ipv4", P "igmp"] }, packet := pimHello, expected := .reject }
vector pimTrunc := {
  id := "pim-truncated", ast := { layers := pimL }, packet := pimHello.take 37, expected := .reject, note := "3 of 4 bytes" }
vector pimExact := {
  id := "pim-exact-fit", ast := { layers := pimL }, packet := pimHello.take 38, expected := .accept [] }

def pimVectors : List Vector := [
  pimIPv4, pimIPv6, pimAh, pimSrv6, pimVersionType, pimTypeMiss, pimWhereType, pimWhereTypeMiss,
  pimVersionOther, pimVersionOtherPred, pimProtoMiss, pimNotIgmp, pimTrunc, pimExact]

-- VRRP and CARP (D-048) ------------------------------------------------------

/-- The 8 bytes VRRPv2, VRRPv3 and CARP share; `adver` is bytes 4..5 as one number. -/
def vrrpHdr (version : Nat) (adver : Nat) (vrid : Nat := 1) (priority : Nat := 100) (count : Nat := 1) (type : Nat := 1) : Packet :=
  [UInt8.ofNat (version * 16 + type), UInt8.ofNat vrid, UInt8.ofNat priority, UInt8.ofNat count] ++ be 2 adver ++ be 2 0
def vrrpIPv4 (vrrp : Packet) : Packet := eth 0x0800 (dst := 0x01005e000012) ++ ipv4 112 (ttl := 255) (dst := 0xe0000012) ++ vrrp
/-- VRRPv2: auth type 0, 1 s interval, one address and 8 bytes of authentication data. -/
def vrrpV2 : Packet := vrrpIPv4 (vrrpHdr 2 1 ++ be 4 0xc0a80001 ++ be 8 0)
/-- VRRPv3: rsvd 0, 1000 cs (0x03e8) interval, one address (exercises cross-byte [4:16]). -/
def vrrpV3 : Packet := vrrpIPv4 (vrrpHdr 3 1000 ++ be 4 0xc0a80001)
/-- VRRPv3 with nonzero rsvd (5) and 1000 cs interval (0x53e8): receivers ignore rsvd (RFC 9568 §5.2.6). -/
def vrrpV3Rsvd : Packet := vrrpIPv4 (vrrpHdr 3 0x53e8 ++ be 4 0xc0a80001)
/-- VRRPv2 with simple text authentication (auth type 1, RFC 2338) and a 2 s interval. -/
def vrrpV2Auth : Packet := vrrpIPv4 (vrrpHdr 2 (1 * 256 + 2) ++ be 4 0xc0a80001 ++ be 8 0x7365637265740000)
/-- CARP advertisement: vhid 5, advskew 100, authlen 7, demotion 2, advbase 1, then counter and SHA-1 digest. -/
def carpAdv : Packet := vrrpIPv4 (vrrpHdr 2 (2 * 256 + 1) (vrid := 5) (priority := 100) (count := 7) ++ be 8 0x0102030405060708 ++ List.replicate 20 0xcc)
def vrrpL : List Layer := [P "eth", P "ipv4", P "vrrp"]
def vrrpW (w : Where) : Filter := { layers := vrrpL, cond := some w }
def vrrpPreds (ps : List Predicate) : Filter := { layers := [P "eth", P "ipv4", .proto { name := "vrrp", preds := ps }] }
def vrrpAdver := fld "vrrp" "adver_int"
def vrrpAdverBits (lo hi : Nat) : Arith := .field ⟨[("vrrp", none), ("adver_int", some (.slice lo hi))]⟩

vector vrrpV2Present := {
  id := "vrrp-v2", ast := { layers := vrrpL }, packet := vrrpV2, expected := .accept [] }
vector vrrpV2Adver := {
  id := "vrrp-v2-adver-int", ast := vrrpW (.and (cmp vrrpAdver .eq (k 1)) (.and (cmp (vrrpAdverBits 0 8) .eq (k 0)) (cmp (vrrpAdverBits 8 16) .eq (k 1)))),
  packet := vrrpV2, expected := .accept [], note := "D-048: auth_type is adver_int[0:8], the 8-bit interval adver_int[8:16]" }
vector vrrpV2AuthType := {
  id := "vrrp-v2-auth-type", ast := vrrpW (.and (cmp (vrrpAdverBits 0 8) .eq (k 1)) (cmp (vrrpAdverBits 8 16) .eq (k 2))),
  packet := vrrpV2Auth, expected := .accept [] }
vector vrrpV2AuthWhole := {
  id := "vrrp-v2-auth-type-whole-field-miss", ast := vrrpW (cmp vrrpAdver .eq (k 2)), packet := vrrpV2Auth, expected := .reject,
  note := "D-048: with auth_type 1 the whole field reads 0x0102, not the interval" }
vector vrrpV3Present := {
  id := "vrrp-v3", ast := vrrpPreds [.cmp (f "version") .eq (.int 3)], packet := vrrpV3, expected := .accept [] }
vector vrrpV3Adver := {
  id := "vrrp-v3-max-adver-int", ast := vrrpW (.and (cmp (vrrpAdverBits 4 16) .eq (k 1000)) (.and (cmp (vrrpAdverBits 0 4) .eq (k 0)) (cmp vrrpAdver .eq (k 1000)))),
  packet := vrrpV3, expected := .accept [], note := "D-048: rsvd is adver_int[0:4], the 12-bit interval adver_int[4:16] (0x03e8)" }
vector vrrpV3AdverBracket := {
  id := "vrrp-v3-pred-max-adver-int", ast := vrrpPreds [.cmp ⟨[("adver_int", some (.slice 4 16))]⟩ .eq (.int 1000)],
  packet := vrrpV3, expected := .accept [] }
vector vrrpV3RsvdNonZero := {
  id := "vrrp-v3-rsvd-nonzero", ast := vrrpW (.and (cmp (vrrpAdverBits 0 4) .eq (k 5)) (cmp (vrrpAdverBits 4 16) .eq (k 1000))),
  packet := vrrpV3Rsvd, expected := .accept [], note := "D-048: RFC 9568 §5.2.6 ignores rsvd; read adver_int[4:16]" }
vector vrrpV3RsvdWholeMiss := {
  id := "vrrp-v3-rsvd-nonzero-whole-miss", ast := vrrpW (cmp vrrpAdver .eq (k 1000)),
  packet := vrrpV3Rsvd, expected := .reject, note := "D-048: nonzero rsvd makes whole adver_int read 0x53e8" }
vector vrrpV3AdverMiss := {
  id := "vrrp-v3-max-adver-int-miss", ast := vrrpW (cmp (vrrpAdverBits 4 16) .eq (k 1000)), packet := vrrpV2, expected := .reject }
vector vrrpV3IPv6 := {
  id := "vrrp-v3-ipv6", ast := { layers := [P "eth", P "ipv6", P "vrrp"], cond := some (cmp (vrrpAdverBits 4 16) .eq (k 1000)) },
  packet := eth 0x86DD (dst := 0x333300000012) ++ ipv6 112 (hopLimit := 255) ++ vrrpHdr 3 1000 ++ be 16 0xfe800000000000000000000000000001,
  expected := .accept [] }
vector vrrpAh := {
  id := "vrrp-ah", ast := { layers := [P "eth", P "ipv4", P "ah", P "vrrp"], cond := some (cmp (fld "vrrp" "vrid") .eq (k 1)) },
  packet := ahPkt (ahHdr 112 4) (vrrpHdr 2 (2 * 256 + 1) ++ be 4 0xc0a80001 ++ be 8 0), expected := .accept [],
  note := "KUNAI_VRRP_AH_NEXT_HEADER: auth type 2 of RFC 2338" }
vector vrrpCarp := {
  id := "vrrp-carp", ast := vrrpPreds [.cmp (f "vrid") .eq (.int 5), .cmp (f "priority") .eq (.int 100), .cmp (f "count") .eq (.int 7)],
  packet := carpAdv, expected := .accept [], note := "D-048: CARP's vhid, advskew and authlen under the VRRP names" }
vector vrrpCarpDemotion := {
  id := "vrrp-carp-demotion", ast := vrrpW (.and (cmp (vrrpAdverBits 0 8) .eq (k 2)) (cmp (vrrpAdverBits 8 16) .eq (k 1))),
  packet := carpAdv, expected := .accept [], note := "D-048: OpenBSD CARP demotion is adver_int[0:8], advbase is adver_int[8:16]" }
vector vrrpCarpAdvbase := {
  id := "vrrp-carp-advbase", ast := vrrpW (.and (cmp (fld "vrrp" "version") .eq (k 2)) (cmp (vrrpAdverBits 8 16) .eq (k 1))),
  packet := carpAdv, expected := .accept [] }
vector vrrpVridMiss := {
  id := "vrrp-pred-vrid-miss", ast := vrrpPreds [.cmp (f "vrid") .eq (.int 5)], packet := vrrpV2, expected := .reject }
vector vrrpVersionMiss := {
  id := "vrrp-pred-version-miss", ast := vrrpPreds [.cmp (f "version") .eq (.int 3)], packet := vrrpV2, expected := .reject }
vector vrrpPriority := {
  id := "vrrp-where-priority", ast := vrrpW (.and (cmp (fld "vrrp" "priority") .ge (k 100)) (cmp (fld "vrrp" "type") .eq (k 1))),
  packet := vrrpV3, expected := .accept [] }
vector vrrpProtoMiss := {
  id := "vrrp-proto-miss", ast := { layers := vrrpL }, expected := .reject, note := "ipv4.protocol 6 is tcp" }
vector vrrpTrunc := {
  id := "vrrp-truncated", ast := { layers := vrrpL }, packet := vrrpV3.take 41, expected := .reject, note := "7 of 8 bytes" }
vector vrrpExact := {
  id := "vrrp-exact-fit", ast := { layers := vrrpL }, packet := vrrpV3.take 42, expected := .accept [],
  note := "D-048: the address list is not read" }

def vrrpVectors : List Vector := [
  vrrpV2Present, vrrpV2Adver, vrrpV2AuthType, vrrpV2AuthWhole, vrrpV3Present, vrrpV3Adver, vrrpV3AdverBracket,
  vrrpV3RsvdNonZero, vrrpV3RsvdWholeMiss, vrrpV3AdverMiss, vrrpV3IPv6, vrrpAh, vrrpCarp, vrrpCarpDemotion,
  vrrpCarpAdvbase, vrrpVridMiss, vrrpVersionMiss, vrrpPriority, vrrpProtoMiss, vrrpTrunc, vrrpExact]

-- RARP (D-049) ---------------------------------------------------------------

/-- RARP request by default: who am I (66:77:88:99:aa:bb)? The protocol addresses are unknown. -/
def rarpHdr (oper : Nat := 3) (hlen : Nat := 6) (plen : Nat := 4) (spa : Nat := 0) (tpa : Nat := 0) : Packet :=
  arpHdr (oper := oper) (hlen := hlen) (plen := plen) (spa := spa) (tha := 0x66778899aabb) (tpa := tpa)
/-- Reply from the server 10.0.0.1 (02:00:00:00:00:01): your address is 10.0.0.2. -/
def rarpReply : Packet :=
  arpHdr (oper := 4) (sha := 0x020000000001) (spa := 0x0a000001) (tha := 0x66778899aabb) (tpa := 0x0a000002)
def rarpPkt (rarp : Packet := rarpHdr) : Packet := eth 0x8035 (dst := 0xffffffffffff) ++ rarp ++ List.replicate 18 0
def rarpL : List Layer := [P "eth", P "rarp"]
def rarpW (w : Where) : Filter := { layers := rarpL, cond := some w }
def rarpPred (p : Predicate) : Filter := { layers := [P "eth", .proto { name := "rarp", preds := [p] }] }

vector rarpRequest := {
  id := "rarp-request", ast := { layers := rarpL }, packet := rarpPkt, expected := .accept [] }
vector rarpVlan := {
  id := "rarp-vlan", ast := { layers := [P "eth", P "vlan", P "rarp"] },
  packet := eth 0x8100 ++ vlan 100 0x8035 ++ rarpHdr, expected := .accept [] }
vector rarpQinqVlan := {
  id := "rarp-qinq-vlan", ast := { layers := [P "eth", P "qinq", P "vlan", P "rarp"] },
  packet := eth 0x88A8 ++ vlan 200 0x8100 ++ vlan 100 0x8035 ++ rarpHdr, expected := .accept [] }
vector rarpQinq := {
  id := "rarp-qinq", ast := { layers := [P "eth", P "qinq", P "rarp"] },
  packet := eth 0x88A8 ++ vlan 200 0x8035 ++ rarpHdr, expected := .accept [], note := "KUNAI_RARP_QINQ_ETHERTYPE" }
vector rarpOper := {
  id := "rarp-pred-oper", ast := rarpPred (.cmp (f "oper") .eq (.int 3)), packet := rarpPkt, expected := .accept [] }
vector rarpOperMiss := {
  id := "rarp-pred-oper-miss", ast := rarpPred (.cmp (f "oper") .eq (.int 3)), packet := rarpPkt rarpReply, expected := .reject }
vector rarpSpa := {
  id := "rarp-where-spa", ast := rarpW (.litCmp (ff "rarp" "spa") .eq (.ipv4 0x0a000001)), packet := rarpPkt rarpReply, expected := .accept [] }
vector rarpSpaMiss := {
  id := "rarp-where-spa-miss", ast := rarpW (.litCmp (ff "rarp" "spa") .eq (.ipv4 0x0a000001)), packet := rarpPkt, expected := .reject,
  note := "a request carries no protocol address" }
vector rarpSha := {
  id := "rarp-where-sha", ast := rarpW (.litCmp (ff "rarp" "sha") .eq (.mac 0x66778899aabb)), packet := rarpPkt, expected := .accept [] }
vector rarpReplyTpa := {
  id := "rarp-where-reply-tpa", ast := rarpW (.and (cmp (fld "rarp" "oper") .eq (k 4)) (.litCmp (ff "rarp" "tpa") .eq (.cidr4 0x0a000000 24))),
  packet := rarpPkt rarpReply, expected := .accept [] }
vector rarpAlt := {
  id := "rarp-alt-arp", ast := { layers := [P "eth", .alt [{ name := "arp" }, { name := "rarp" }]] }, packet := rarpPkt, expected := .accept [] }
vector rarpHlenBad := {
  id := "rarp-hlen-reject", ast := { layers := rarpL }, packet := rarpPkt (rarpHdr (hlen := 8)), expected := .reject,
  note := "D-049: hlen 6 is required, as for arp (D-042)" }
vector rarpPlenBad := {
  id := "rarp-plen-reject", ast := { layers := rarpL }, packet := rarpPkt (rarpHdr (plen := 16)), expected := .reject }
vector rarpOptBroken := {
  id := "rarp-opt-broken", ast := { layers := [P "eth", Pq "rarp" .opt] }, packet := rarpPkt (rarpHdr (hlen := 8)), expected := .reject,
  note := "D-017 (c): the parent constant names rarp, a failed self-validation rejects instead of skipping" }
vector rarpNotArp := {
  id := "rarp-arp-packet-reject", ast := { layers := rarpL }, packet := arpPkt, expected := .reject,
  note := "the same layout behind ethertype 0x0806 is arp" }
vector arpNotRarp := {
  id := "arp-rarp-packet-reject", ast := { layers := arpL }, packet := rarpPkt, expected := .reject }
vector rarpOperNotValidated := {
  id := "rarp-oper-not-validated", ast := { layers := rarpL }, packet := rarpPkt (rarpHdr (oper := 1)), expected := .accept [],
  note := "D-049: oper is not checked" }
vector rarpUnderMpls := {
  id := "rarp-under-mpls-selfvalidating", ast := { layers := [P "eth", P "mpls", P "rarp"] },
  packet := eth 0x8847 ++ mpls 5 1 ++ rarpHdr, expected := .illTyped "no dispatch constant for rarp under mpls",
  note := "D-070: rarp declares no MPLS edge, so the packet is never inspected" }
vector rarpExact := {
  id := "rarp-exact-fit", ast := { layers := rarpL }, packet := eth 0x8035 ++ rarpHdr, expected := .accept [] }
vector rarpTrunc := {
  id := "rarp-truncated", ast := { layers := rarpL }, packet := (eth 0x8035 ++ rarpHdr).take 41, expected := .reject,
  note := "27 of 28 bytes" }

def rarpVectors : List Vector := [
  rarpRequest, rarpVlan, rarpQinqVlan, rarpQinq, rarpOper, rarpOperMiss, rarpSpa, rarpSpaMiss, rarpSha, rarpReplyTpa, rarpAlt,
  rarpHlenBad, rarpPlenBad, rarpOptBroken, rarpNotArp, arpNotRarp, rarpOperNotValidated, rarpUnderMpls, rarpExact, rarpTrunc]

-- PPPoE discovery and session (D-050) ----------------------------------------

/-- The 6-byte PPPoE header, version 1 and type 1. -/
def pppoeHdr (code sessionId length : Nat) (version : Nat := 1) : Packet :=
  [UInt8.ofNat (version * 16 + 1), UInt8.ofNat code] ++ be 2 sessionId ++ be 2 length
/-- PADI (code 0x09) with an empty Service-Name tag. -/
def pppoePadi : Packet := pppoeHdr 0x09 0 4 ++ be 2 0x0101 ++ be 2 0
/-- PADS (code 0x65) assigning session 0x1234. -/
def pppoePads : Packet := pppoeHdr 0x65 0x1234 4 ++ be 2 0x0101 ++ be 2 0
def pppoedPkt (pppoe : Packet := pppoePadi) : Packet := eth 0x8863 (dst := 0xffffffffffff) ++ pppoe
/-- Session frame of session 0x1234: PPPoE header, PPP protocol, PPP payload. -/
def pppoesHdr (pppProto : Nat) (length : Nat := 47) (sessionId : Nat := 0x1234) : Packet := pppoeHdr 0 sessionId length ++ be 2 pppProto
def pppoesInner : Packet := ipv4 6 ++ tcp 12345 80 ++ payload 5
def pppoesPkt (pppProto : Nat := 0x0021) (inner : Packet := pppoesInner) (length : Nat := 2 + inner.length) : Packet :=
  eth 0x8864 ++ pppoesHdr pppProto (length := length) ++ inner
/-- LCP Echo-Request (code 9) with a magic number. -/
def pppoesLcp : Packet := pppoesPkt 0xc021 ([9, 1] ++ be 2 8 ++ be 4 0x11223344)
def pppoedL : List Layer := [P "eth", P "pppoed"]
def pppoedPred (p : Predicate) : Filter := { layers := [P "eth", .proto { name := "pppoed", preds := [p] }] }
def pppoesL : List Layer := [P "eth", P "pppoes", P "ipv4", P "tcp"]
def pppoesTermL : List Layer := [P "eth", P "pppoes"]
def pppoesPred (p : Predicate) : Filter := { layers := [P "eth", .proto { name := "pppoes", preds := [p] }, P "ipv4", P "tcp"] }

vector pppoedEth := {
  id := "pppoed-padi", ast := { layers := pppoedL }, packet := pppoedPkt, expected := .accept [] }
vector pppoedVlan := {
  id := "pppoed-vlan", ast := { layers := [P "eth", P "vlan", P "pppoed"] },
  packet := eth 0x8100 ++ vlan 100 0x8863 ++ pppoePadi, expected := .accept [] }
vector pppoedQinqVlan := {
  id := "pppoed-qinq-vlan", ast := { layers := [P "eth", P "qinq", P "vlan", P "pppoed"] },
  packet := eth 0x88A8 ++ vlan 200 0x8100 ++ vlan 100 0x8863 ++ pppoePadi, expected := .accept [],
  note := "an S-tag and a C-tag, as on a broadband access network" }
vector pppoedQinqDirect := {
  id := "pppoed-qinq", ast := { layers := [P "eth", P "qinq", P "pppoed"] },
  packet := eth 0x88A8 ++ vlan 200 0x8863 ++ pppoePadi, expected := .accept [],
  note := "KUNAI_PPPOED_QINQ_ETHERTYPE" }
vector pppoedCode := {
  id := "pppoed-pred-code", ast := pppoedPred (.cmp (f "code") .eq (.int 0x09)), packet := pppoedPkt, expected := .accept [] }
vector pppoedCodeMiss := {
  id := "pppoed-pred-code-miss", ast := pppoedPred (.cmp (f "code") .eq (.int 0x09)), packet := pppoedPkt pppoePads, expected := .reject }
vector pppoedSession := {
  id := "pppoed-where-session-id", ast := { layers := pppoedL, cond := some (.and (cmp (fld "pppoed" "code") .eq (k 0x65)) (cmp (fld "pppoed" "session_id") .eq (k 0x1234))) },
  packet := pppoedPkt pppoePads, expected := .accept [] }
vector pppoedVersionType := {
  id := "pppoed-where-version-type", ast := { layers := pppoedL, cond := some (.and (cmp (fld "pppoed" "version") .eq (k 1)) (cmp (fld "pppoed" "type") .eq (k 1))) },
  packet := pppoedPkt, expected := .accept [] }
vector pppoedVersionOther := {
  id := "pppoed-version-not-validated", ast := { layers := pppoedL }, packet := pppoedPkt (pppoeHdr 0x09 0 0 (version := 2)), expected := .accept [],
  note := "D-050: version and type are not checked" }
vector pppoedNotSession := {
  id := "pppoed-session-packet-reject", ast := { layers := pppoedL }, packet := pppoesPkt, expected := .reject,
  note := "ethertype 0x8864 is the session stage" }
vector pppoedTerminal := {
  id := "typ-pppoed-terminal", ast := { layers := [P "eth", P "pppoed", P "tcp"] }, packet := pppoedPkt,
  expected := .illTyped "no dispatch constant for tcp under pppoed", note := "D-050: pppoed is a terminal layer" }
vector pppoedNotSelfVal := {
  id := "typ-pppoed-not-selfvalidating", ast := { layers := [P "eth", P "mpls", P "pppoed"] }, packet := pppoedPkt,
  expected := .illTyped "no dispatch constant for pppoed under mpls", note := "D-050: pppoed is not self-validating" }
vector pppoedTrunc := {
  id := "pppoed-truncated", ast := { layers := pppoedL }, packet := pppoedPkt.take 19, expected := .reject, note := "5 of 6 bytes" }
vector pppoedExact := {
  id := "pppoed-exact-fit", ast := { layers := pppoedL }, packet := pppoedPkt.take 20, expected := .accept [],
  note := "D-050: the tags are not read" }
vector pppoesIPv4 := {
  id := "pppoes-ipv4-tcp", ast := { layers := pppoesL, cond := some (cmp dport .eq (k 80)) }, packet := pppoesPkt, expected := .accept [] }
vector pppoesVlanIPv6 := {
  id := "pppoes-vlan-ipv6-udp", ast := { layers := [P "eth", P "vlan", P "pppoes", P "ipv6", P "udp"], cond := some (cmp (fld "udp" "dport") .eq (k 53)) },
  packet := eth 0x8100 ++ vlan 100 0x8864 ++ pppoesHdr 0x0057 (length := 50) ++ ipv6 17 (payloadLength := 8) ++ udp 5000 53, expected := .accept [] }
vector pppoesQinqVlan := {
  id := "pppoes-qinq-vlan-ipv4-tcp", ast := { layers := [P "eth", P "qinq", P "vlan", P "pppoes", P "ipv4", P "tcp"] },
  packet := eth 0x88A8 ++ vlan 200 0x8100 ++ vlan 100 0x8864 ++ pppoesHdr 0x0021 ++ pppoesInner, expected := .accept [] }
vector pppoesQinqDirect := {
  id := "pppoes-qinq-ipv4-tcp", ast := { layers := [P "eth", P "qinq", P "pppoes", P "ipv4", P "tcp"] },
  packet := eth 0x88A8 ++ vlan 200 0x8864 ++ pppoesHdr 0x0021 ++ pppoesInner, expected := .accept [],
  note := "KUNAI_PPPOES_QINQ_ETHERTYPE" }
vector pppoesMpls := {
  id := "pppoes-mpls-ipv4-tcp", ast := { layers := [P "eth", P "pppoes", P "mpls", P "ipv4", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := pppoesPkt 0x0281 (mpls 16 1 ++ pppoesInner), expected := .accept [], note := "KUNAI_MPLS_PPPOES_PPP_PROTO" }
vector pppoesSession := {
  id := "pppoes-pred-session-id", ast := pppoesPred (.cmp (f "session_id") .eq (.int 0x1234)), packet := pppoesPkt, expected := .accept [] }
vector pppoesSessionMiss := {
  id := "pppoes-pred-session-id-miss", ast := pppoesPred (.cmp (f "session_id") .eq (.int 0x1235)), packet := pppoesPkt, expected := .reject }
vector pppoesLcpTerminal := {
  id := "pppoes-pred-ppp-proto-lcp", ast := { layers := [P "eth", .proto { name := "pppoes", preds := [.cmp (f "ppp_proto") .eq (.int 0xc021)] }] },
  packet := pppoesLcp, expected := .accept [], note := "control protocols have no child layer; match them on ppp_proto" }
vector pppoesWhereProto := {
  id := "pppoes-where-ppp-proto", ast := { layers := pppoesTermL, cond := some (.and (cmp (fld "pppoes" "ppp_proto") .eq (k 0x0021)) (cmp (fld "pppoes" "code") .eq (k 0))) },
  packet := pppoesPkt, expected := .accept [] }
vector pppoesLengthNotValidated := {
  id := "pppoes-length-not-validated",
  ast := { layers := pppoesTermL, cond := some (cmp (fld "pppoes" "length") .eq (k 999)) },
  packet := pppoesPkt (length := 999), expected := .accept [],
  note := "D-050: length is not compared against actual packet length" }
vector pppoesProtoMiss := {
  id := "pppoes-ppp-proto-miss", ast := { layers := pppoesL }, packet := pppoesPkt 0x0057, expected := .reject,
  note := "a valid IPv4 packet behind ppp_proto 0x0057 isolates the dispatch check" }
vector pppoesLcpNotIPv4 := {
  id := "pppoes-lcp-not-ipv4", ast := { layers := [P "eth", P "pppoes", P "ipv4"] }, packet := pppoesLcp, expected := .reject }
vector pppoesPfc := {
  id := "pppoes-compressed-ppp-proto-reject", ast := { layers := pppoesL },
  packet := eth 0x8864 ++ pppoeHdr 0 0x1234 46 ++ [0x21] ++ pppoesInner, expected := .reject,
  note := "D-050: a 1-byte compressed protocol field reads as 0x2145 and does not dispatch to ipv4" }
vector pppoesPfcTerminal := {
  id := "pppoes-compressed-ppp-proto-terminal",
  ast := { layers := [P "eth", .proto { name := "pppoes", preds := [.cmp (f "ppp_proto") .eq (.int 0x2145)] }] },
  packet := eth 0x8864 ++ pppoeHdr 0 0x1234 46 ++ [0x21] ++ pppoesInner, expected := .accept [],
  note := "D-050: terminal eth/pppoes reads the compressed byte plus the first payload byte" }
vector pppoesNotDiscovery := {
  id := "pppoes-discovery-packet-reject", ast := { layers := pppoesTermL }, packet := pppoedPkt, expected := .reject }
vector pppoesOptAbsent := {
  id := "pppoes-opt-absent", ast := { layers := [P "eth", Pq "pppoes" .opt, P "ipv4", P "tcp"], cond := some (cmp dport .eq (k 80)) }, expected := .accept [],
  note := "D-034: ipv4 dispatches on eth.ethertype when pppoes is absent" }
vector pppoesOptPresent := {
  id := "pppoes-opt-present", ast := { layers := [P "eth", Pq "pppoes" .opt, P "ipv4", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := pppoesPkt, expected := .accept [], note := "D-034: ipv4 dispatches on pppoes.ppp_proto when pppoes is present" }
vector pppoesTrunc := {
  id := "pppoes-truncated", ast := { layers := pppoesTermL }, packet := pppoesPkt.take 21, expected := .reject,
  note := "7 of 8 bytes: the PPP protocol field is cut" }
vector pppoesExact := {
  id := "pppoes-exact-fit", ast := { layers := pppoesTermL }, packet := pppoesPkt.take 22, expected := .accept [] }

def pppoeVectors : List Vector := [
  pppoedEth, pppoedVlan, pppoedQinqVlan, pppoedQinqDirect, pppoedCode, pppoedCodeMiss, pppoedSession, pppoedVersionType,
  pppoedVersionOther, pppoedNotSession, pppoedTerminal, pppoedNotSelfVal, pppoedTrunc, pppoedExact,
  pppoesIPv4, pppoesVlanIPv6, pppoesQinqVlan, pppoesQinqDirect, pppoesMpls, pppoesSession, pppoesSessionMiss, pppoesLcpTerminal,
  pppoesWhereProto, pppoesLengthNotValidated, pppoesProtoMiss, pppoesLcpNotIPv4, pppoesPfc, pppoesPfcTerminal,
  pppoesNotDiscovery, pppoesOptAbsent, pppoesOptPresent, pppoesTrunc, pppoesExact]

-- Stacked QinQ tags ----------------------------------------------------------

def stackTail : Packet := ipv4 6 ++ tcp 12345 80 ++ payload 5
/-- Two 0x88A8 service tags (outer 200, inner 100). -/
def qinqQinqPkt : Packet := eth 0x88A8 ++ vlan 200 0x88A8 ++ vlan 100 0x0800 ++ stackTail
/-- A 0x8100 tag outside a 0x88A8 tag. -/
def vlanQinqPkt : Packet := eth 0x8100 ++ vlan 10 0x88A8 ++ vlan 100 0x0800 ++ stackTail
def qinqTci (n : Int) : Layer := .proto { name := "qinq", preds := [.cmp (f "tci") .eq (.int n)] }

vector qinqQinq := {
  id := "qinq-stack-qinq-qinq", ast := { layers := [P "eth", P "qinq", P "qinq", P "ipv4", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := qinqQinqPkt, expected := .accept [], note := "KUNAI_QINQ_QINQ_ETHERTYPE" }
vector qinqQinqTci := {
  id := "qinq-stack-qinq-qinq-tci", ast := { layers := [P "eth", qinqTci 200, qinqTci 100, P "ipv4", P "tcp"] },
  packet := qinqQinqPkt, expected := .accept [], note := "each bracket reads its own tag" }
vector qinqQinqTciMiss := {
  id := "qinq-stack-qinq-qinq-tci-miss", ast := { layers := [P "eth", qinqTci 100, qinqTci 200, P "ipv4", P "tcp"] },
  packet := qinqQinqPkt, expected := .reject }
vector vlanQinq := {
  id := "qinq-stack-vlan-qinq", ast := { layers := [P "eth", P "vlan", P "qinq", P "ipv4", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := vlanQinqPkt, expected := .accept [], note := "KUNAI_QINQ_VLAN_ETHERTYPE" }
vector qinqPlusTwo := {
  id := "qinq-stack-plus-two", ast := { layers := [P "eth", Pq "qinq" .plus, P "ipv4", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := qinqQinqPkt, expected := .accept [] }
vector qinqPlusOne := {
  id := "qinq-stack-plus-one", ast := { layers := [P "eth", Pq "qinq" .plus, P "ipv4", P "tcp"] },
  packet := eth 0x88A8 ++ vlan 100 0x0800 ++ stackTail, expected := .accept [] }
vector qinqPlusThree := {
  id := "qinq-stack-plus-three", ast := { layers := [P "eth", Pq "qinq" .plus, P "ipv4", P "tcp"] },
  packet := eth 0x88A8 ++ vlan 300 0x88A8 ++ vlan 200 0x88A8 ++ vlan 100 0x0800 ++ stackTail, expected := .accept [] }
vector qinqPlusVlan := {
  id := "qinq-stack-plus-then-vlan", ast := { layers := [P "eth", Pq "qinq" .plus, P "vlan", P "ipv4", P "tcp"] },
  packet := eth 0x88A8 ++ vlan 300 0x88A8 ++ vlan 200 0x8100 ++ vlan 100 0x0800 ++ stackTail, expected := .accept [] }
vector qinqQinqSingle := {
  id := "qinq-stack-qinq-qinq-single-tag-miss", ast := { layers := [P "eth", P "qinq", P "qinq", P "ipv4", P "tcp"] },
  packet := eth 0x88A8 ++ vlan 100 0x0800 ++ stackTail, expected := .reject,
  note := "one tag: the second qinq finds ethertype 0x0800" }
vector qinqQinqNotVlan := {
  id := "qinq-stack-qinq-qinq-inner-vlan-miss", ast := { layers := [P "eth", P "qinq", P "qinq", P "ipv4", P "tcp"] },
  packet := eth 0x88A8 ++ vlan 200 0x8100 ++ vlan 100 0x0800 ++ stackTail, expected := .reject,
  note := "the inner tag is 0x8100: that is eth/qinq/vlan" }
vector vlanQinqMiss := {
  id := "qinq-stack-vlan-qinq-order-miss", ast := { layers := [P "eth", P "vlan", P "qinq", P "ipv4", P "tcp"] },
  packet := eth 0x88A8 ++ vlan 200 0x8100 ++ vlan 100 0x0800 ++ stackTail, expected := .reject,
  note := "the tags are in the other order" }
vector qinqPlusNone := {
  id := "qinq-stack-plus-none-miss", ast := { layers := [P "eth", Pq "qinq" .plus, P "ipv4", P "tcp"] }, expected := .reject }
vector qinqStarNone := {
  id := "qinq-stack-star-none", ast := { layers := [P "eth", Pq "qinq" .star, P "ipv4", P "tcp"] }, expected := .accept [] }
vector qinqStarTwo := {
  id := "qinq-stack-star-two", ast := { layers := [P "eth", Pq "qinq" .star, P "ipv4", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := qinqQinqPkt, expected := .accept [] }
vector qinqTcPlusReject := {
  id := "qinq-stack-tc-plus-mandatory", host := .tc_entry,
  ast := { layers := [P "eth", Pq "qinq" .plus, P "ipv4", P "tcp"] }, packet := qinqQinqPkt,
  expected := .illTyped "qinq is in metadata on this host; the layer must be optional" }
vector qinqTcQinqQinqReject := {
  id := "qinq-stack-tc-qinq-qinq-mandatory", host := .tc_entry,
  ast := { layers := [P "eth", P "qinq", P "qinq", P "ipv4", P "tcp"] }, packet := qinqQinqPkt,
  expected := .illTyped "qinq is in metadata on this host; the layer must be optional" }
vector qinqTcVlanQinqReject := {
  id := "qinq-stack-tc-vlan-qinq-mandatory", host := .tc_entry,
  ast := { layers := [P "eth", P "vlan", P "qinq", P "ipv4", P "tcp"] }, packet := vlanQinqPkt,
  expected := .illTyped "vlan is in metadata on this host; the layer must be optional" }
vector qinqTcStarAccept := {
  id := "qinq-stack-tc-star-accept", host := .tc_entry,
  ast := { layers := [P "eth", Pq "qinq" .star, P "ipv4", P "tcp"] }, expected := .accept [] }
vector qinqTcOptQinqOptAccept := {
  id := "qinq-stack-tc-opt-qinq-opt", host := .tc_entry,
  ast := { layers := [P "eth", Pq "qinq" .opt, Pq "qinq" .opt, P "ipv4", P "tcp"] }, expected := .accept [] }
vector qinqTcOptVlanOptQinqAccept := {
  id := "qinq-stack-tc-opt-vlan-opt-qinq", host := .tc_entry,
  ast := { layers := [P "eth", Pq "vlan" .opt, Pq "qinq" .opt, P "ipv4", P "tcp"] }, expected := .accept [] }
vector qinqTcWireQinqQinq := {
  id := "qinq-stack-tc-wire-qinq-qinq", host := .tc_wire_entry,
  ast := { layers := [P "eth", P "qinq", P "qinq", P "ipv4", P "tcp"] }, packet := qinqQinqPkt, expected := .accept [] }
vector qinqTcWireVlanQinq := {
  id := "qinq-stack-tc-wire-vlan-qinq", host := .tc_wire_entry,
  ast := { layers := [P "eth", P "vlan", P "qinq", P "ipv4", P "tcp"] }, packet := vlanQinqPkt, expected := .accept [] }

def qinqStackVectors : List Vector := [
  qinqQinq, qinqQinqTci, qinqQinqTciMiss, vlanQinq, qinqPlusTwo, qinqPlusOne, qinqPlusThree, qinqPlusVlan,
  qinqQinqSingle, qinqQinqNotVlan, vlanQinqMiss, qinqPlusNone, qinqStarNone, qinqStarTwo,
  qinqTcPlusReject, qinqTcQinqQinqReject, qinqTcVlanQinqReject, qinqTcStarAccept, qinqTcOptQinqOptAccept,
  qinqTcOptVlanOptQinqAccept, qinqTcWireQinqQinq, qinqTcWireVlanQinq]

-- 3- and 6-byte fields as integers (D-036) -------------------------------------
-- The bundled vocabulary has no 5- or 7-byte field; Go tests those widths
-- with a vocabulary of its own (dsltest TestMultiChunk*).

def vxlanPred (p : Predicate) : Filter :=
  { layers := [P "eth", P "ipv4", P "udp", .proto { name := "vxlan", preds := [p] }, P "eth", P "ipv4", P "tcp"] }
def vxlanW (w : Where) : Filter :=
  { layers := [P "eth", P "ipv4", P "udp", P "vxlan", P "eth", P "ipv4", P "tcp"], cond := some w }
def vxlanVni := fld "vxlan" "vni"
/-- `vxlanPkt` with every VNI bit set. -/
def vxlanMaxVniPkt : Packet :=
  eth 0x0800 ++ ipv4 17 ++ udp 1234 4789 ++ vxlan 0xffffff ++ eth 0x0800 ++ ipv4 6 ++ tcp 12345 80 ++ payload 5
def genevePred (p : Predicate) : Filter :=
  { layers := [P "eth", P "ipv4", P "udp", .proto { name := "geneve", preds := [p] }] }
def pfcpPred (p : Predicate) : Filter :=
  { layers := [P "eth", P "ipv4", P "udp", .proto { name := "pfcp", preds := [p] }] }
def pfcpNodeSeqEq (n : Int) : Where := cmp (fa ["pfcp", "node", "seq"]) .eq (k n)
def pfcpSessSeqEq (n : Int) : Where := cmp (fa ["pfcp", "sess", "seq"]) .eq (k n)
def ethW (w : Where) : Filter := { layers := [P "eth"], cond := some w }
def ethSrc := fld "eth" "src"
def ethDst := fld "eth" "dst"
/-- A frame with the two addresses given; the payload keeps it above the 14-byte header. -/
def ethAddrPkt (dst src : Nat) : Packet := eth 0x0800 (dst := dst) (src := src) ++ payload 46
def ipv6OptsBr (i : Nat) : FieldPath := ⟨[("exts", some (.nat i)), ("_opts", none)]⟩
def ipv6OptsWhere (i : Nat) : Arith := Arith.field ⟨[("ipv6", none), ("exts", some (.nat i)), ("_opts", none)]⟩
/-- TCP over IPv6 whose destination is the source plus the Ethernet source address. -/
def ipv6DstSrcPlusMac : Packet :=
  eth 0x86DD ++ ipv6 6 (dst := 0xfc00000000000000000066778899aabc) ++ tcp 12345 80 ++ payload 5
def ipv6SrcPlusMacEqDst : Where := cmp (.bin .add (fld "ipv6" "src") ethSrc) .eq (fld "ipv6" "dst")

vector vxlanPredVni := {
  id := "vxlan-pred-vni", ast := vxlanPred (.cmp (f "vni") .eq (.int 100)),
  packet := vxlanPkt, expected := .accept [] }
vector vxlanPredVniMiss := {
  id := "vxlan-pred-vni-miss", ast := vxlanPred (.cmp (f "vni") .eq (.int 101)),
  packet := vxlanPkt, expected := .reject }
vector vxlanPredVniNe := {
  id := "vxlan-pred-vni-ne", ast := vxlanPred (.cmp (f "vni") .ne (.int 100)),
  packet := vxlanPkt, expected := .reject }
vector vxlanPredVniLt := {
  id := "vxlan-pred-vni-lt", ast := vxlanPred (.cmp (f "vni") .lt (.int 101)),
  packet := vxlanPkt, expected := .accept [] }
vector vxlanPredVniGt := {
  id := "vxlan-pred-vni-gt", ast := vxlanPred (.cmp (f "vni") .gt (.int 100)),
  packet := vxlanPkt, expected := .reject }
vector vxlanPredVniNegative := {
  id := "vxlan-pred-vni-negative", ast := vxlanPred (.cmp (f "vni") .eq (.int (-1))),
  packet := vxlanMaxVniPkt, expected := .accept [], note := "-1 narrows to the field's 24 bits" }
vector vxlanPredVniNegativeMiss := {
  id := "vxlan-pred-vni-negative-miss", ast := vxlanPred (.cmp (f "vni") .eq (.int (-1))),
  packet := vxlanPkt, expected := .reject }
vector vxlanPredVniInList := {
  id := "vxlan-pred-vni-in-list", ast := vxlanPred (.inList (f "vni") [.range 10 50, .int 100]),
  packet := vxlanPkt, expected := .accept [] }
vector vxlanPredVniInListMiss := {
  id := "vxlan-pred-vni-in-list-miss", ast := vxlanPred (.inList (f "vni") [.range 10 50, .int 99]),
  packet := vxlanPkt, expected := .reject }
vector vxlanWhereVniArith := {
  id := "vxlan-where-vni-arith", ast := vxlanW (cmp (.bin .add vxlanVni (k 1)) .eq (k 101)),
  packet := vxlanPkt, expected := .accept [] }
vector vxlanWhereVniArithMiss := {
  id := "vxlan-where-vni-arith-miss", ast := vxlanW (cmp (.bin .add vxlanVni (k 1)) .eq (k 100)),
  packet := vxlanPkt, expected := .reject }
vector vxlanWhereVniGe := {
  id := "vxlan-where-vni-ge", ast := vxlanW (cmp vxlanVni .ge (k 100)), packet := vxlanPkt, expected := .accept [] }
vector vxlanWhereVniLt := {
  id := "vxlan-where-vni-lt", ast := vxlanW (cmp vxlanVni .lt (k 100)), packet := vxlanPkt, expected := .reject }
vector vxlanWhereVniNegative := {
  id := "vxlan-where-vni-negative", ast := vxlanW (cmp vxlanVni .eq (k (-1))),
  packet := vxlanMaxVniPkt, expected := .accept [] }
vector genevePredVni := {
  id := "geneve-pred-vni", ast := genevePred (.cmp (f "vni") .eq (.int 100)),
  packet := genevePkt 0 [], expected := .accept [] }
vector genevePredVniMiss := {
  id := "geneve-pred-vni-miss", ast := genevePred (.cmp (f "vni") .eq (.int 101)),
  packet := genevePkt 0 [], expected := .reject }
vector nshPredSpi := {
  id := "nsh-pred-spi", ast := nshPred (.cmp (f "spi") .eq (.int 100)),
  packet := nshPkt (nshMd1 1), expected := .accept [] }
vector nshPredSpiMiss := {
  id := "nsh-pred-spi-miss", ast := nshPred (.cmp (f "spi") .eq (.int 101)),
  packet := nshPkt (nshMd1 1), expected := .reject }
vector nshWhereSpiLe := {
  id := "nsh-where-spi-le", ast := nshW (cmp (fld "nsh" "spi") .le (k 99)), packet := nshPkt (nshMd1 1), expected := .reject }
vector pfcpPredNodeSeq := {
  id := "pfcp-pred-node-seq", ast := pfcpPred (.cmp (fp ["node", "seq"]) .eq (.int 7)),
  packet := pfcpHeartbeat, expected := .accept [] }
vector pfcpPredNodeSeqAbsent := {
  id := "pfcp-pred-node-seq-absent", ast := pfcpPred (.cmp (fp ["node", "seq"]) .eq (.int 7)),
  packet := pfcpEstab, expected := .reject, note := "a bracket on an absent aux is false (D-003)" }
vector pfcpPredSessSeq := {
  id := "pfcp-pred-sess-seq", ast := pfcpPred (.cmp (fp ["sess", "seq"]) .eq (.int 9)),
  packet := pfcpEstab, expected := .accept [] }
vector pfcpPredSessSeqAbsent := {
  id := "pfcp-pred-sess-seq-absent", ast := pfcpPred (.cmp (fp ["sess", "seq"]) .eq (.int 9)),
  packet := pfcpHeartbeat, expected := .reject }
vector pfcpPredNodeSeqInSet := {
  id := "pfcp-pred-node-seq-inset", ast := pfcpPred (.inSet (fp ["node", "seq"]) "seqs"),
  sets := [{ name := "seqs", width := 32, members := [7] }],
  packet := pfcpHeartbeat, expected := .accept [], note := "D-036: a 3-byte aux field is a 4-byte key" }
vector pfcpPredNodeSeqInSetMiss := {
  id := "pfcp-pred-node-seq-inset-miss", ast := pfcpPred (.inSet (fp ["node", "seq"]) "seqs"),
  sets := [{ name := "seqs", width := 32, members := [8] }],
  packet := pfcpHeartbeat, expected := .reject }
vector pfcpPredSessSeqInSet := {
  id := "pfcp-pred-sess-seq-inset", ast := pfcpPred (.inSet (fp ["sess", "seq"]) "seqs"),
  sets := [{ name := "seqs", width := 32, members := [9] }],
  packet := pfcpEstab, expected := .accept [] }
vector pfcpPredSessSeqInSetAbsent := {
  id := "pfcp-pred-sess-seq-inset-absent", ast := pfcpPred (.inSet (fp ["sess", "seq"]) "seqs"),
  sets := [{ name := "seqs", width := 32, members := [9] }],
  packet := pfcpHeartbeat, expected := .reject }
vector pfcpWhereSeqOrNode := {
  id := "pfcp-where-seq-or-node", ast := pfcpW (.or (pfcpNodeSeqEq 7) (pfcpSessSeqEq 9)),
  packet := pfcpHeartbeat, expected := .accept [] }
vector pfcpWhereSeqOrSess := {
  id := "pfcp-where-seq-or-sess", ast := pfcpW (.or (pfcpNodeSeqEq 7) (pfcpSessSeqEq 9)),
  packet := pfcpEstab, expected := .accept [],
  note := "the absent node form makes the left atom false, not the filter (D-027)" }
vector pfcpWhereSeqOrMiss := {
  id := "pfcp-where-seq-or-miss", ast := pfcpW (.or (pfcpNodeSeqEq 8) (pfcpSessSeqEq 9)),
  packet := pfcpHeartbeat, expected := .reject }
vector pfcpWhereNotNodeSeqAbsent := {
  id := "pfcp-where-not-node-seq-absent", ast := pfcpW (.not (pfcpNodeSeqEq 7)),
  packet := pfcpEstab, expected := .accept [] }
vector pfcpWhereNotNodeSeq := {
  id := "pfcp-where-not-node-seq", ast := pfcpW (.not (pfcpNodeSeqEq 7)),
  packet := pfcpHeartbeat, expected := .reject }
vector pfcpWhereSessSeqNeAbsent := {
  id := "pfcp-where-sess-seq-ne-absent", ast := pfcpW (cmp (fa ["pfcp", "sess", "seq"]) .ne (k 9)),
  packet := pfcpHeartbeat, expected := .reject, note := "`!=` on an absent aux is false too (D-003)" }
vector rarpWhereThaInt := {
  id := "rarp-where-tha-int", ast := rarpW (cmp (fld "rarp" "tha") .eq (k 0x66778899aabb)),
  packet := rarpPkt, expected := .accept [] }
vector rarpWhereThaIntMiss := {
  id := "rarp-where-tha-int-miss", ast := rarpW (cmp (fld "rarp" "tha") .eq (k 0)),
  packet := rarpPkt, expected := .reject }
vector ethWhereSrcEqDst := {
  id := "eth-where-src-eq-dst", ast := ethW (cmp ethSrc .eq ethDst),
  packet := ethAddrPkt 0x66778899aabb 0x66778899aabb, expected := .accept [] }
vector ethWhereSrcEqDstMiss := {
  id := "eth-where-src-eq-dst-miss", ast := ethW (cmp ethSrc .eq ethDst), expected := .reject }
vector ethWhereSrcPlusOneEqDst := {
  id := "eth-where-src-plus-one-eq-dst", ast := ethW (cmp (.bin .add ethSrc (k 1)) .eq ethDst),
  packet := ethAddrPkt 0x66778899aabc 0x66778899aabb, expected := .accept [] }
vector ethWhereSrcPlusOneEqDstMiss := {
  id := "eth-where-src-plus-one-eq-dst-miss", ast := ethW (cmp (.bin .add ethSrc (k 1)) .eq ethDst),
  packet := ethAddrPkt 0x66778899aabb 0x66778899aabb, expected := .reject }
vector ethWhereSrcGtDst := {
  id := "eth-where-src-gt-dst", ast := ethW (cmp ethSrc .gt ethDst), expected := .accept [] }
vector ethWhereSrcLeDst := {
  id := "eth-where-src-le-dst", ast := ethW (cmp ethSrc .le ethDst), expected := .reject }
vector ethWhereDstNegative := {
  id := "eth-where-dst-negative", ast := arpW (cmp ethDst .eq (k (-1))), packet := arpPkt, expected := .accept [],
  note := "-1 narrows to 48 bits: the broadcast address" }
vector ethWhereDstNegativeMiss := {
  id := "eth-where-dst-negative-miss", ast := ethW (cmp ethDst .eq (k (-1))), expected := .reject }
vector ipv6WhereSrcPlusMac := {
  id := "ipv6-where-src-plus-mac", ast := { layers := ipv6L, cond := some ipv6SrcPlusMacEqDst },
  packet := ipv6DstSrcPlusMac, expected := .accept [],
  note := "a 48-bit operand joins the 128-bit sum zero-extended" }
vector ipv6WhereSrcPlusMacMiss := {
  id := "ipv6-where-src-plus-mac-miss", ast := { layers := ipv6L, cond := some ipv6SrcPlusMacEqDst },
  packet := ipv6With 6 [], expected := .reject }
vector predInSetIPv6ExtsOpts := {
  id := "pred-inset-ipv6-exts-opts", ast := { layers := ipv6Br (.inSet (ipv6OptsBr 0) "opts") },
  sets := [{ name := "opts", width := 64, members := [0] }],
  packet := hbhTcp, expected := .accept [],
  note := "D-036: a 6-byte aux field is an 8-byte key; the field ends its 8-byte entry" }
vector predInSetIPv6ExtsOptsMiss := {
  id := "pred-inset-ipv6-exts-opts-miss", ast := { layers := ipv6Br (.inSet (ipv6OptsBr 0) "opts") },
  sets := [{ name := "opts", width := 64, members := [1] }],
  packet := hbhTcp, expected := .reject }
vector predInSetIPv6ExtsOptsWalked := {
  id := "pred-inset-ipv6-exts-opts-walked", ast := { layers := ipv6Br (.inSet (ipv6OptsBr 1) "opts") },
  sets := [{ name := "opts", width := 64, members := [0] }],
  packet := longExts, expected := .accept [], note := "entry 1 starts after the 16-byte first ext" }
vector ipv6ExtsWalkedOpts := {
  id := "ipv6-exts-walked-opts", ast := { layers := ipv6L, cond := some (cmp (ipv6OptsWhere 1) .eq (k 0)) },
  packet := longExts, expected := .accept [] }
vector ipv6ExtsWalkedOptsAbsent := {
  id := "ipv6-exts-walked-opts-absent", ast := { layers := ipv6L, cond := some (cmp (ipv6OptsWhere 1) .eq (k 0)) },
  packet := hbhTcp, expected := .reject, note := "only one ext is present: entry 1 is absent (D-031)" }

-- A byte-aligned 3-, 5-, 6- or 7-byte slice of a field no wider load fits
-- in is read in its own bytes, like the unsliced field: these frames end
-- with the entry, so a wider load would leave the packet.
def ipv6Only : List Layer := [P "eth", P "ipv6"]
def ipv6OptsSlice (i lo hi : Nat) : Arith :=
  Arith.field ⟨[("ipv6", none), ("exts", some (.nat i)), ("_opts", some (.slice lo hi))]⟩
def ipv6OptsSliceBr (i lo hi : Nat) : FieldPath := ⟨[("exts", some (.nat i)), ("_opts", some (.slice lo hi))]⟩
/-- eth / ipv6 / `pre` / an 8-byte extension whose `_opts` is 0x010203040506 and ends the frame. -/
def optsEndPkt (pre : Packet := []) : Packet := eth 0x86DD ++ ipv6 0 ++ pre ++ [59, 0, 1, 2, 3, 4, 5, 6]
example : (optsEndPkt).length = 62 := by decide
def vniSlice : FieldPath := ⟨[("vni", some (.slice 0 24))]⟩
vector ipv6ExtsOptsSliceSelf := {
  id := "ipv6-exts-opts-slice-self", ast := { layers := ipv6Only, cond := some (cmp (ipv6OptsWhere 0) .eq (ipv6OptsSlice 0 0 48)) },
  packet := eth 0x86DD ++ ipv6 0 ++ ipv6Ext 59, expected := .accept [],
  note := "a 62-byte frame ending with the entry: the full-width slice reads the same 6 bytes as the field" }
vector ipv6ExtsOptsSlice := {
  id := "ipv6-exts-opts-slice", ast := { layers := ipv6Only, cond := some (cmp (ipv6OptsSlice 0 0 48) .eq (k 0x010203040506)) },
  packet := optsEndPkt, expected := .accept [] }
vector ipv6ExtsOptsSliceMiss := {
  id := "ipv6-exts-opts-slice-miss", ast := { layers := ipv6Only, cond := some (cmp (ipv6OptsSlice 0 0 48) .eq (k 0x010203040507)) },
  packet := optsEndPkt, expected := .reject }
vector ipv6ExtsOptsSliceTail5 := {
  id := "ipv6-exts-opts-slice-tail-5", ast := { layers := ipv6Only, cond := some (cmp (ipv6OptsSlice 0 8 48) .eq (k 0x0203040506)) },
  packet := optsEndPkt, expected := .accept [], note := "a 5-byte slice ending the entry" }
vector ipv6ExtsOptsSliceHead5 := {
  id := "ipv6-exts-opts-slice-head-5", ast := { layers := ipv6Only, cond := some (cmp (ipv6OptsSlice 0 0 40) .eq (k 0x0102030405)) },
  packet := optsEndPkt, expected := .accept [] }
vector ipv6ExtsOptsSliceHead3 := {
  id := "ipv6-exts-opts-slice-head-3", ast := { layers := ipv6Only, cond := some (cmp (ipv6OptsSlice 0 0 24) .eq (k 0x010203)) },
  packet := optsEndPkt, expected := .accept [], note := "a 4-byte window fits the 6-byte field" }
vector ipv6ExtsWalkedOptsSlice := {
  id := "ipv6-exts-walked-opts-slice", ast := { layers := ipv6Only, cond := some (cmp (ipv6OptsSlice 1 0 48) .eq (k 0x010203040506)) },
  packet := optsEndPkt (ipv6Ext 60), expected := .accept [], note := "entry 1 is walked to and ends the 70-byte frame" }
vector ipv6ExtsWalkedOptsSliceMiss := {
  id := "ipv6-exts-walked-opts-slice-miss", ast := { layers := ipv6Only, cond := some (cmp (ipv6OptsSlice 1 0 48) .eq (k 0x010203040506)) },
  packet := optsEndPkt (ipv6Ext 60 ++ ipv6Ext 60), expected := .reject, note := "entry 1 is the all-zero second extension" }
vector ipv6ExtsBracketWalkedOptsSlice := {
  id := "ipv6-exts-bracket-walked-opts-slice", ast := { layers := ipv6Br (.cmp (ipv6OptsSliceBr 1 0 48) .eq (.int 0)) },
  packet := longExts, expected := .accept [] }
vector ipv6ExtsBracketWalkedOptsSliceAbsent := {
  id := "ipv6-exts-bracket-walked-opts-slice-absent", ast := { layers := ipv6Br (.cmp (ipv6OptsSliceBr 1 0 48) .eq (.int 0)) },
  packet := hbhTcp, expected := .reject, note := "entry 1 is absent (D-031)" }
vector predInSetIPv6ExtsOptsSlice := {
  id := "pred-inset-ipv6-exts-opts-slice", ast := { layers := ipv6Br (.inSet (ipv6OptsSliceBr 0 0 48) "opts") },
  sets := [{ name := "opts", width := 64, members := [0] }],
  packet := hbhTcp, expected := .accept [], note := "D-036: a 6-byte slice is an 8-byte key" }
vector vxlanPredVniSlice := {
  id := "vxlan-pred-vni-slice", ast := vxlanPred (.cmp vniSlice .eq (.int 100)),
  packet := vxlanPkt, expected := .accept [] }
vector vxlanPredVniSliceMiss := {
  id := "vxlan-pred-vni-slice-miss", ast := vxlanPred (.cmp vniSlice .eq (.int 101)),
  packet := vxlanPkt, expected := .reject }
vector vxlanPredVniSliceInSet := {
  id := "vxlan-pred-vni-slice-inset", ast := vxlanPred (.inSet vniSlice "vnis"),
  sets := [{ name := "vnis", width := 32, members := [100] }],
  packet := vxlanPkt, expected := .accept [] }

-- A dynamic index names the value its field holds after the layer's parser
-- ran: ipv6.next_header is written back by the extension walk (D-032).
def extsAtNh (f : String) : Arith :=
  Arith.field ⟨[("ipv6", none), ("exts", some (.field ["ipv6", "next_header"])), (f, none)]⟩
def vlanOptIPv6 (tail : List Layer) : List Layer := [P "eth", Pq "vlan" .opt, P "ipv6"] ++ tail
/-- Two extensions before upper protocol 1: the written-back next_header indexes the second. -/
def nhOneExts : Packet := ipv6 0 ++ ipv6Ext 60 ++ [1, 0, 1, 2, 3, 4, 5, 6] ++ payload 5
vector ipv6ExtsIndexWriteback := {
  id := "ipv6-exts-index-writeback", ast := { layers := ipv6L, cond := some (cmp (extsAtNh "_opts") .eq (k 0)) },
  packet := hbhTcp, expected := .reject,
  note := "D-032: the index is the written-back next_header (6), not the wire byte (0); entry 6 is absent (D-031)" }
vector ipv6ExtsIndexWritebackPresent := {
  id := "ipv6-exts-index-writeback-present",
  ast := { layers := ipv6Only, cond := some (cmp (extsAtNh "_opts") .eq (k 0x010203040506)) },
  packet := eth 0x86DD ++ nhOneExts, expected := .accept [],
  note := "written-back next_header 1 names the second extension; the wire byte 0 would name the all-zero first" }
vector ipv6ExtsIndexWritebackNextHeader := {
  id := "ipv6-exts-index-writeback-next-header",
  ast := { layers := ipv6Only, cond := some (cmp (extsAtNh "next_header") .eq (k 60)) },
  packet := eth 0x86DD ++ nhOneExts, expected := .reject, note := "entry 1 holds next_header 1; entry 0 holds 60" }
vector ipv6ExtsIndexWritebackSlot := {
  id := "ipv6-exts-index-writeback-slot",
  ast := { layers := vlanOptIPv6 [P "tcp"], cond := some (cmp (extsAtNh "_opts") .eq (k 0)) },
  packet := eth 0x8100 ++ vlan 100 0x86DD ++ ipv6 0 ++ ipv6Ext 6 ++ tcp 12345 80 ++ payload 5, expected := .reject,
  note := "the same behind an optional layer: Go anchors the walk on the layer's runtime entry slot" }
vector ipv6ExtsIndexWritebackSlotPresent := {
  id := "ipv6-exts-index-writeback-slot-present",
  ast := { layers := vlanOptIPv6 [], cond := some (cmp (extsAtNh "_opts") .eq (k 0x010203040506)) },
  packet := eth 0x8100 ++ vlan 100 0x86DD ++ nhOneExts, expected := .accept [] }
vector ipv6ExtsIndexWritebackSlotUntagged := {
  id := "ipv6-exts-index-writeback-slot-untagged",
  ast := { layers := vlanOptIPv6 [], cond := some (cmp (extsAtNh "_opts") .eq (k 0x010203040506)) },
  packet := eth 0x86DD ++ nhOneExts, expected := .accept [] }

-- A CIDR literal on an entry behind a runtime index: `==` and `!=` are subnet
-- membership and its negation, and an absent entry is false for both (D-031).
def extsAtNhOpts32 : FieldPath :=
  ⟨[("ipv6", none), ("exts", some (.field ["ipv6", "next_header"])), ("_opts", some (.slice 0 32))]⟩
def extsNhCidr (op : CmpOp) (a : BitVec 32) (plen : Nat) : Filter :=
  { layers := ipv6Only, cond := some (.litCmp extsAtNhOpts32 op (.cidr4 a plen)) }
def extsNhCidrAbsent (op : CmpOp) (plen : Nat) : Filter :=
  { layers := ipv6L, cond := some (.litCmp extsAtNhOpts32 op (.cidr4 0 plen)) }
vector ipv6ExtsIndexCidr32 := {
  id := "ipv6-exts-index-cidr32", ast := extsNhCidr .eq 0x01020304 32,
  packet := eth 0x86DD ++ nhOneExts, expected := .accept [], note := "the entry's first four bytes are 1.2.3.4" }
vector ipv6ExtsIndexCidr32Miss := {
  id := "ipv6-exts-index-cidr32-miss", ast := extsNhCidr .eq 0 32,
  packet := eth 0x86DD ++ nhOneExts, expected := .reject }
vector ipv6ExtsIndexCidr32Ne := {
  id := "ipv6-exts-index-cidr32-ne", ast := extsNhCidr .ne 0x01020304 32,
  packet := eth 0x86DD ++ nhOneExts, expected := .reject, note := "!= on the matching /32 (Go once inverted this arm)" }
vector ipv6ExtsIndexCidr32NeOther := {
  id := "ipv6-exts-index-cidr32-ne-other", ast := extsNhCidr .ne 0 32,
  packet := eth 0x86DD ++ nhOneExts, expected := .accept [] }
vector ipv6ExtsIndexCidr32NeAbsent := {
  id := "ipv6-exts-index-cidr32-ne-absent", ast := extsNhCidrAbsent .ne 32,
  packet := hbhTcp, expected := .reject, note := "entry 6 is absent: false for != too (D-031)" }
vector ipv6ExtsIndexCidr24 := {
  id := "ipv6-exts-index-cidr24", ast := extsNhCidr .eq 0x01020300 24,
  packet := eth 0x86DD ++ nhOneExts, expected := .accept [] }
vector ipv6ExtsIndexCidr24Ne := {
  id := "ipv6-exts-index-cidr24-ne", ast := extsNhCidr .ne 0x01020300 24,
  packet := eth 0x86DD ++ nhOneExts, expected := .reject }
vector ipv6ExtsIndexCidr24NeOther := {
  id := "ipv6-exts-index-cidr24-ne-other", ast := extsNhCidr .ne 0x01020400 24,
  packet := eth 0x86DD ++ nhOneExts, expected := .accept [] }
vector ipv6ExtsIndexCidr0 := {
  id := "ipv6-exts-index-cidr0", ast := extsNhCidr .eq 0 0,
  packet := eth 0x86DD ++ nhOneExts, expected := .accept [] }
vector ipv6ExtsIndexCidr0Absent := {
  id := "ipv6-exts-index-cidr0-absent", ast := extsNhCidrAbsent .eq 0,
  packet := hbhTcp, expected := .reject, note := "a /0 holds every address, but entry 6 is absent (D-031)" }
vector ipv6ExtsIndexCidr0Ne := {
  id := "ipv6-exts-index-cidr0-ne", ast := extsNhCidr .ne 0 0,
  packet := eth 0x86DD ++ nhOneExts, expected := .reject }
def segLastCidr (op : CmpOp) (a : Nat) (plen : Nat) : Filter :=
  { layers := srv6L, cond := some (.litCmp (seg (.field ["srv6", "last_entry"])) op (.cidr6 (BitVec.ofNat 128 a) plen)) }
vector srv6DynCidr128 := {
  id := "srv6-segments-dynamic-cidr128", ast := segLastCidr .eq s2 128, packet := srv6Two, expected := .accept [] }
vector srv6DynCidr128Ne := {
  id := "srv6-segments-dynamic-cidr128-ne", ast := segLastCidr .ne s2 128, packet := srv6Two, expected := .reject }
vector srv6DynCidr128NeOther := {
  id := "srv6-segments-dynamic-cidr128-ne-other", ast := segLastCidr .ne s1 128, packet := srv6Two, expected := .accept [],
  note := "the two addresses differ in the low half only" }
vector srv6DynCidr16Ne := {
  id := "srv6-segments-dynamic-cidr16-ne", ast := segLastCidr .ne 0xfc000000000000000000000000000000 16,
  packet := srv6Two, expected := .reject }
vector srv6DynCidr16NeOther := {
  id := "srv6-segments-dynamic-cidr16-ne-other", ast := segLastCidr .ne 0xfd000000000000000000000000000000 16,
  packet := srv6Two, expected := .accept [] }
vector srv6DynCidr0Absent := {
  id := "srv6-segments-dynamic-cidr0-absent",
  ast := { layers := srv6L, cond := some (.litCmp segLeft .eq (.cidr6 0 0)) },
  packet := srv6Pkt 1 [s1, s2] (segsLeft := 2), expected := .reject, note := "segments_left = 2 names an entry that was not extracted (D-031)" }

def wideFieldIntVectors : List Vector := [
  vxlanPredVni, vxlanPredVniMiss, vxlanPredVniNe, vxlanPredVniLt, vxlanPredVniGt,
  vxlanPredVniNegative, vxlanPredVniNegativeMiss, vxlanPredVniInList, vxlanPredVniInListMiss,
  vxlanWhereVniArith, vxlanWhereVniArithMiss, vxlanWhereVniGe, vxlanWhereVniLt, vxlanWhereVniNegative,
  genevePredVni, genevePredVniMiss, nshPredSpi, nshPredSpiMiss, nshWhereSpiLe,
  pfcpPredNodeSeq, pfcpPredNodeSeqAbsent, pfcpPredSessSeq, pfcpPredSessSeqAbsent,
  pfcpPredNodeSeqInSet, pfcpPredNodeSeqInSetMiss, pfcpPredSessSeqInSet, pfcpPredSessSeqInSetAbsent,
  pfcpWhereSeqOrNode, pfcpWhereSeqOrSess, pfcpWhereSeqOrMiss, pfcpWhereNotNodeSeqAbsent, pfcpWhereNotNodeSeq,
  pfcpWhereSessSeqNeAbsent, rarpWhereThaInt, rarpWhereThaIntMiss,
  ethWhereSrcEqDst, ethWhereSrcEqDstMiss, ethWhereSrcPlusOneEqDst, ethWhereSrcPlusOneEqDstMiss,
  ethWhereSrcGtDst, ethWhereSrcLeDst, ethWhereDstNegative, ethWhereDstNegativeMiss,
  ipv6WhereSrcPlusMac, ipv6WhereSrcPlusMacMiss,
  predInSetIPv6ExtsOpts, predInSetIPv6ExtsOptsMiss, predInSetIPv6ExtsOptsWalked,
  ipv6ExtsWalkedOpts, ipv6ExtsWalkedOptsAbsent,
  ipv6ExtsOptsSliceSelf, ipv6ExtsOptsSlice, ipv6ExtsOptsSliceMiss, ipv6ExtsOptsSliceTail5,
  ipv6ExtsOptsSliceHead5, ipv6ExtsOptsSliceHead3, ipv6ExtsWalkedOptsSlice, ipv6ExtsWalkedOptsSliceMiss,
  ipv6ExtsBracketWalkedOptsSlice, ipv6ExtsBracketWalkedOptsSliceAbsent, predInSetIPv6ExtsOptsSlice,
  vxlanPredVniSlice, vxlanPredVniSliceMiss, vxlanPredVniSliceInSet,
  ipv6ExtsIndexWriteback, ipv6ExtsIndexWritebackPresent, ipv6ExtsIndexWritebackNextHeader,
  ipv6ExtsIndexWritebackSlot, ipv6ExtsIndexWritebackSlotPresent, ipv6ExtsIndexWritebackSlotUntagged,
  ipv6ExtsIndexCidr32, ipv6ExtsIndexCidr32Miss, ipv6ExtsIndexCidr32Ne, ipv6ExtsIndexCidr32NeOther,
  ipv6ExtsIndexCidr32NeAbsent, ipv6ExtsIndexCidr24, ipv6ExtsIndexCidr24Ne, ipv6ExtsIndexCidr24NeOther,
  ipv6ExtsIndexCidr0, ipv6ExtsIndexCidr0Absent, ipv6ExtsIndexCidr0Ne,
  srv6DynCidr128, srv6DynCidr128Ne, srv6DynCidr128NeOther, srv6DynCidr16Ne, srv6DynCidr16NeOther,
  srv6DynCidr0Absent]

/-! ## Named constants (D-051)

A field whose P4 type is an `enum bit<N>` takes the enum's member names as
values: in a bracket comparison and an `in [...]` list, and in a `where`
comparison, where a bare identifier is a constant of the enum the
comparison's fields share. -/

/-- A constant in an arithmetic expression: a one-segment path. -/
def nc (name : String) : Arith := .field (f name)
def tcpFlags := fld "tcp" "flags"
/-- eth / ipv4 / tcp with the given TCP flags (`ethIPv4TCP` has SYN). -/
def tcpFlagsPkt (flags : Nat) : Packet := eth 0x0800 ++ ipv4 6 (totalLength := 45) ++ tcp 12345 80 (flags := flags) ++ payload 5
/-- `ethIPv4TCP` with DF set: byte 6 of the IPv4 header holds the flags. -/
def dfPkt : Packet := Pkt.ethIPv4TCP.set 20 0x40
def icmpL : List Layer := [P "eth", P "ipv4", P "icmp"]
def icmpPkt (type : Nat) : Packet := eth 0x0800 ++ ipv4 1 ++ [UInt8.ofNat type, 0] ++ be 2 0 ++ be 4 1
def icmpPred (p : Predicate) : Filter := { layers := [P "eth", P "ipv4", .proto { name := "icmp", preds := [p] }] }
def icmp6Pkt (type : Nat) : Packet := eth 0x86DD ++ ipv6 58 ++ [UInt8.ofNat type, 0] ++ be 2 0 ++ be 4 0 ++ be 16 0
def icmp6Pred (p : Predicate) : Filter := { layers := [P "eth", P "ipv6", .proto { name := "icmp6", preds := [p] }] }
def gtpPred (p : Predicate) : Filter := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "gtp", preds := [p] }, P "ipv4", P "tcp"] }
/-- GTP-U with a PDU Session Container: `opt.next_ext` names it (0x85) and
the one extension ends the chain. -/
def gtpPduPkt : Packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExt 1 0)
/-- Two extensions: the first one's `next_ext` names another container. -/
def gtpTwoExtPkt : Packet := gtpPkt (gtpHdr 4 ++ gtpOpt 0x85 ++ gtpExt 1 0x85 ++ gtpExt 7 0)
def gtpExtsNext := fa ["gtp", "exts", "next_ext"]

-- Bracket comparisons.
vector constPredSyn := {
  id := "const-pred-tcp-syn", ast := tcpPred (.cmp (f "flags") .eq (.ident "SYN")), expected := .accept [],
  note := "D-051: SYN is 0x002 of tcp_flags_t, and the frame carries SYN alone" }
vector constPredSynMiss := {
  id := "const-pred-tcp-syn-miss", ast := tcpPred (.cmp (f "flags") .eq (.ident "SYN")), packet := tcpFlagsPkt 0x12, expected := .reject,
  note := "SYN+ACK is not equal to SYN: a flag test is `where tcp.flags & SYN != 0`" }
vector constPredSynNe := {
  id := "const-pred-tcp-syn-ne", ast := tcpPred (.cmp (f "flags") .ne (.ident "SYN")), packet := tcpFlagsPkt 0x12, expected := .accept [] }
vector constPredAe := {
  id := "const-pred-tcp-ae", ast := tcpPred (.cmp (f "flags") .ge (.ident "AE")), packet := tcpFlagsPkt 0x102, expected := .accept [],
  note := "AE is the ninth bit (0x100) of the 9-bit flags field; an ordered comparison reads it as the integer" }
vector constPredIcmpEcho := {
  id := "const-pred-icmp-echo", ast := icmpPred (.cmp (f "type") .eq (.ident "ECHO_REQUEST")), packet := icmpPkt 8, expected := .accept [] }
vector constPredIcmpEchoMiss := {
  id := "const-pred-icmp-echo-miss", ast := icmpPred (.cmp (f "type") .eq (.ident "ECHO_REQUEST")), packet := icmpPkt 0, expected := .reject }
vector constPredIcmpZero := {
  id := "const-pred-icmp-reply-zero", ast := icmpPred (.cmp (f "type") .eq (.ident "ECHO_REPLY")), packet := icmpPkt 0, expected := .accept [],
  note := "a constant whose value is 0" }
vector constPredIcmpIn := {
  id := "const-pred-icmp-in", ast := icmpPred (.inList (f "type") [.ident "ECHO_REQUEST", .ident "ECHO_REPLY"]), packet := icmpPkt 0, expected := .accept [] }
vector constPredIcmpInMiss := {
  id := "const-pred-icmp-in-miss", ast := icmpPred (.inList (f "type") [.ident "ECHO_REQUEST", .ident "ECHO_REPLY"]), packet := icmpPkt 3, expected := .reject }
vector constPredIcmpInMixed := {
  id := "const-pred-icmp-in-mixed", ast := icmpPred (.inList (f "type") [.ident "ECHO_REQUEST", .int 3, .range 11 12]), packet := icmpPkt 12, expected := .accept [],
  note := "names, integers and ranges mix in one list" }
vector constPredIcmp6Ns := {
  id := "const-pred-icmp6-ns", ast := icmp6Pred (.cmp (f "type") .eq (.ident "NEIGHBOR_SOLICIT")), packet := icmp6Pkt 135, expected := .accept [] }
vector constPredIcmp6NsMiss := {
  id := "const-pred-icmp6-ns-miss", ast := icmp6Pred (.cmp (f "type") .eq (.ident "NEIGHBOR_SOLICIT")), packet := icmp6Pkt 136, expected := .reject }
vector constPredSctpInit := {
  id := "const-pred-sctp-chunk-init", ast := sctpPred (.cmp (fp ["chunk", "type"]) .eq (.ident "INIT")), packet := sctpPkt sctpInit, expected := .accept [],
  note := "the constants follow the field into an aux header" }
vector constPredSctpInitMiss := {
  id := "const-pred-sctp-chunk-init-miss", ast := sctpPred (.cmp (fp ["chunk", "type"]) .eq (.ident "INIT")), packet := sctpPkt sctpData, expected := .reject }
vector constPredGtpOpt := {
  id := "const-pred-gtp-opt-next", ast := gtpPred (.cmp (fp ["opt", "next_ext"]) .eq (.ident "PDU_SESSION_CONTAINER")), packet := gtpPduPkt, expected := .accept [] }
vector constPredGtpExt := {
  id := "const-pred-gtp-ext-none", ast := gtpPred (.cmp ⟨[("exts", some (.nat 0)), ("next_ext", none)]⟩ .eq (.ident "NONE")), packet := gtpPduPkt, expected := .accept [],
  note := "a stack entry's field carries the same enum as opt.next_ext" }
vector constPredGtpMsg := {
  id := "const-pred-gtp-gpdu", ast := gtpPred (.cmp (f "msg_type") .eq (.ident "G_PDU")), packet := gtpPduPkt, expected := .accept [] }

-- `where` comparisons.
vector constWhereIcmp := {
  id := "const-where-icmp-echo", ast := { layers := icmpL, cond := some (cmp (fld "icmp" "type") .eq (nc "ECHO_REQUEST")) }, packet := icmpPkt 8, expected := .accept [] }
vector constWhereIcmpMiss := {
  id := "const-where-icmp-echo-miss", ast := { layers := icmpL, cond := some (cmp (fld "icmp" "type") .eq (nc "ECHO_REQUEST")) }, packet := icmpPkt 0, expected := .reject }
vector constWhereLeft := {
  id := "const-where-const-left", ast := { layers := icmpL, cond := some (cmp (nc "ECHO_REQUEST") .eq (fld "icmp" "type")) }, packet := icmpPkt 8, expected := .accept [],
  note := "the constant may stand on either side of the comparison" }
vector constWhereSynBit := {
  id := "const-where-tcp-syn-bit", ast := W (cmp (.bin .band tcpFlags (nc "SYN")) .ne (k 0)), packet := tcpFlagsPkt 0x12, expected := .accept [],
  note := "the flag test; the parser reads `where tcp.flags & SYN` as this comparison" }
vector constWhereSynBitMiss := {
  id := "const-where-tcp-syn-bit-miss", ast := W (cmp (.bin .band tcpFlags (nc "SYN")) .ne (k 0)), packet := tcpFlagsPkt 0x10, expected := .reject }
vector constWhereSynOnly := {
  id := "const-where-tcp-syn-not-ack", ast := W (cmp (.bin .band tcpFlags (.bin .bor (nc "SYN") (nc "ACK"))) .eq (nc "SYN")), expected := .accept [],
  note := "SYN set and ACK clear: three constants in one comparison" }
vector constWhereSynOnlyMiss := {
  id := "const-where-tcp-syn-not-ack-miss", ast := W (cmp (.bin .band tcpFlags (.bin .bor (nc "SYN") (nc "ACK"))) .eq (nc "SYN")), packet := tcpFlagsPkt 0x12, expected := .reject }
vector constWhereSameEnum := {
  id := "const-where-same-field-twice", ast := W (cmp (.bin .band tcpFlags (nc "SYN")) .ne (.bin .band tcpFlags (nc "ACK"))), expected := .accept [],
  note := "two references to one field share its constants" }
vector constWhereDf := {
  id := "const-where-ipv4-df", ast := W (cmp (.bin .band (fld "ipv4" "flags") (nc "DF")) .ne (k 0)), packet := dfPkt, expected := .accept [],
  note := "DF is 0x2 of the 3-bit flags field: the bit after the reserved one" }
vector constWhereDfMiss := {
  id := "const-where-ipv4-df-miss", ast := W (cmp (.bin .band (fld "ipv4" "flags") (nc "DF")) .ne (k 0)), expected := .reject }
vector constWhereTwoEnums := {
  id := "const-where-two-comparisons",
  ast := W (.and (cmp (.bin .band tcpFlags (nc "SYN")) .ne (k 0)) (cmp (.bin .band (fld "ipv4" "flags") (nc "DF")) .ne (k 0))),
  packet := dfPkt, expected := .accept [],
  note := "the scope of a constant is one comparison: each takes its own field's enum" }
vector constWhereLabels := {
  id := "const-where-two-labels",
  ast := { layers := [P "eth", .proto { name := "ipv4", label := some "outer" }, .proto { name := "ipv4", label := some "inner" }, P "tcp"],
           cond := some (cmp (fld "outer" "flags") .eq (.bin .bor (fld "inner" "flags") (nc "DF"))) },
  packet := (eth 0x0800 ++ ipv4 4 ++ ipv4 6 ++ tcp 12345 80 ++ payload 5).set 20 0x40, expected := .accept [],
  note := "two instances of one protocol: the same field, the same enum" }
vector constWhereSctp := {
  id := "const-where-sctp-chunk-init", ast := sctpW (cmp sctpChunkType .eq (nc "INIT")), packet := sctpPkt sctpInit, expected := .accept [] }
vector constWhereGtpIndexed := {
  id := "const-where-gtp-ext-indexed",
  ast := { layers := gtpL, cond := some (cmp (.field ⟨[("gtp", none), ("exts", some (.nat 0)), ("next_ext", none)]⟩) .eq (nc "PDU_SESSION_CONTAINER")) },
  packet := gtpTwoExtPkt, expected := .accept [] }
vector constWhereAny := {
  id := "const-where-any-gtp-ext", ast := { layers := gtpL, cond := some (.any (cmp gtpExtsNext .eq (nc "PDU_SESSION_CONTAINER"))) },
  packet := gtpTwoExtPkt, expected := .accept [],
  note := "inside a quantifier the bare name is a constant, not the stack the quantifier looks for" }
vector constWhereAnyMiss := {
  id := "const-where-any-gtp-ext-miss", ast := { layers := gtpL, cond := some (.any (cmp gtpExtsNext .eq (nc "PDU_SESSION_CONTAINER"))) },
  packet := gtpPduPkt, expected := .reject, note := "the only extension has next_ext 0" }
vector constWhereAll := {
  id := "const-where-all-gtp-ext", ast := { layers := gtpL, cond := some (.all (cmp gtpExtsNext .eq (nc "NONE"))) },
  packet := gtpPduPkt, expected := .accept [] }

-- Flag bits that no vector above sets: each name against the frame that
-- carries its bit, and against the frame that carries the bit next to it.
def bitSet (field : Arith) (name : String) : Where := cmp (.bin .band field (nc name)) .ne (k 0)
/-- `ethIPv4TCP` with MF set (0x20 of byte 6 of the IPv4 header). -/
def mfPkt : Packet := Pkt.ethIPv4TCP.set 20 0x20
/-- Geneve without options; `flags` is the second byte of the header. -/
def geneveFlagsPkt (flags : Nat) : Packet := (genevePkt 0 []).set 43 (UInt8.ofNat flags)
def geneveFlags := fld "geneve" "flags"
def vxlanL : List Layer := [P "eth", P "ipv4", P "udp", P "vxlan", P "eth", P "ipv4", P "tcp"]
vector constWhereMf := {
  id := "const-where-ipv4-mf", ast := W (bitSet (fld "ipv4" "flags") "MF"), packet := mfPkt, expected := .accept [],
  note := "MF is 0x1 of the 3-bit flags field: the last of the three bits" }
vector constWhereMfMiss := {
  id := "const-where-ipv4-mf-miss", ast := W (bitSet (fld "ipv4" "flags") "MF"), packet := dfPkt, expected := .reject,
  note := "DF alone" }
vector constWhereDfOnMf := {
  id := "const-where-ipv4-df-on-mf", ast := W (bitSet (fld "ipv4" "flags") "DF"), packet := mfPkt, expected := .reject }
vector constWhereCwr := {
  id := "const-where-tcp-cwr", ast := W (bitSet tcpFlags "CWR"), packet := tcpFlagsPkt 0x80, expected := .accept [],
  note := "CWR is 0x080 and ECE 0x040 (RFC 3168)" }
vector constWhereCwrMiss := {
  id := "const-where-tcp-cwr-miss", ast := W (bitSet tcpFlags "CWR"), packet := tcpFlagsPkt 0x40, expected := .reject }
vector constWhereEce := {
  id := "const-where-tcp-ece", ast := W (bitSet tcpFlags "ECE"), packet := tcpFlagsPkt 0x40, expected := .accept [] }
vector constWhereEceMiss := {
  id := "const-where-tcp-ece-miss", ast := W (bitSet tcpFlags "ECE"), packet := tcpFlagsPkt 0x80, expected := .reject }
vector constWhereGeneveO := {
  id := "const-where-geneve-o", ast := { layers := geneveL, cond := some (bitSet geneveFlags "O") }, packet := geneveFlagsPkt 0x80, expected := .accept [],
  note := "O is the first bit of the flags byte and C the second (RFC 8926)" }
vector constWhereGeneveOMiss := {
  id := "const-where-geneve-o-miss", ast := { layers := geneveL, cond := some (bitSet geneveFlags "O") }, packet := geneveFlagsPkt 0x40, expected := .reject }
vector constWhereGeneveC := {
  id := "const-where-geneve-c", ast := { layers := geneveL, cond := some (bitSet geneveFlags "C") }, packet := geneveFlagsPkt 0x40, expected := .accept [] }
vector constWhereGeneveCMiss := {
  id := "const-where-geneve-c-miss", ast := { layers := geneveL, cond := some (bitSet geneveFlags "C") }, packet := geneveFlagsPkt 0x80, expected := .reject }
vector constPredVxlanI := {
  id := "const-pred-vxlan-i",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "vxlan", preds := [.cmp (f "flags") .eq (.ident "I")] }, P "eth", P "ipv4", P "tcp"] },
  packet := vxlanPkt, expected := .accept [], note := "I is 0x08 of the flags byte (RFC 7348)" }
vector constWhereVxlanI := {
  id := "const-where-vxlan-i", ast := { layers := vxlanL, cond := some (bitSet (fld "vxlan" "flags") "I") }, packet := vxlanPkt, expected := .accept [] }
vector constWhereVxlanIMiss := {
  id := "const-where-vxlan-i-miss", ast := { layers := vxlanL, cond := some (bitSet (fld "vxlan" "flags") "I") },
  packet := vxlanPkt.set 42 0x10, expected := .reject, note := "another bit of the flags byte" }

-- Typing errors.
vector typConstOtherField := {
  id := "typ-const-other-field", ast := tcpPred (.cmp (f "dport") .eq (.ident "SYN")),
  expected := .illTyped "dport has no named constant SYN", note := "SYN belongs to tcp.flags; dport is a plain bit<16>" }
vector typConstOtherEnum := {
  id := "typ-const-other-enum", ast := icmpPred (.cmp (f "type") .eq (.ident "SYN")), packet := icmpPkt 8,
  expected := .illTyped "type has no named constant SYN" }
vector typConstCase := {
  id := "typ-const-case", ast := tcpPred (.cmp (f "flags") .eq (.ident "syn")),
  expected := .illTyped "flags has no named constant syn", note := "names are matched exactly" }
vector typConstInList := {
  id := "typ-const-in-list", ast := icmpPred (.inList (f "type") [.ident "ECHO_REQUEST", .ident "NO_SUCH_TYPE"]), packet := icmpPkt 8,
  expected := .illTyped "type has no named constant NO_SUCH_TYPE" }
vector typConstSliceBracket := {
  id := "typ-const-slice-bracket", ast := tcpPred (.cmp ⟨[("flags", some (.slice 0 4))]⟩ .eq (.ident "SYN")),
  expected := .illTyped "flags has no named constant SYN", note := "a bit-slice is not the field: it has no named constants" }
vector typConstSliceWhere := {
  id := "typ-const-slice-where", ast := W (cmp (.field ⟨[("tcp", none), ("flags", some (.slice 0 4))]⟩) .eq (nc "SYN")),
  expected := .illTyped "named constant SYN cannot be used with a bit-slice" }
vector typConstAmbiguous := {
  id := "typ-const-ambiguous",
  ast := { layers := [P "eth", P "ipv4", .alt [{ name := "tcp" }, { name := "icmp" }]],
           cond := some (cmp (.bin .band tcpFlags (nc "SYN")) .eq (fld "icmp" "type")) },
  expected := .illTyped "named constant SYN is ambiguous: the fields of the comparison do not have the same named constants",
  note := "tcp.flags and icmp.type are of two enums" }
vector typConstAmbiguousPlain := {
  id := "typ-const-ambiguous-plain-field", ast := W (cmp (.bin .band tcpFlags (nc "SYN")) .eq dport),
  expected := .illTyped "named constant SYN is ambiguous: the fields of the comparison do not have the same named constants",
  note := "tcp.dport has no constants, so the comparison has no single table" }
vector typConstBare := {
  id := "typ-const-no-field", ast := W (cmp (nc "SYN") .eq (k 2)),
  expected := .illTyped "field path SYN must be qualified", note := "no field in the comparison to take a constant from" }
vector typConstUnknownWhere := {
  id := "typ-const-unknown-where", ast := W (cmp (.bin .band tcpFlags (nc "NO_SUCH_FLAG")) .ne (k 0)),
  expected := .illTyped "no named constant NO_SUCH_FLAG" }
vector typConstNoEnumWhere := {
  id := "typ-const-no-enum-where", ast := W (cmp dport .eq (nc "SYN")),
  expected := .illTyped "tcp.dport has no named constants" }
vector typConstFieldFirst := {
  id := "typ-const-bad-field-first", ast := W (cmp (.bin .band (fld "tcp" "nope") (nc "SYN")) .ne (k 0)),
  expected := .illTyped "unknown field tcp.nope", note := "an unresolvable field is reported before the constant" }
vector typConstQuant := {
  id := "typ-const-unknown-in-any", ast := { layers := gtpL, cond := some (.any (cmp gtpExtsNext .eq (nc "NO_SUCH_EXT"))) },
  packet := gtpPduPkt, expected := .illTyped "no named constant NO_SUCH_EXT" }

def namedConstVectors : List Vector := [
  constPredSyn, constPredSynMiss, constPredSynNe, constPredAe, constPredIcmpEcho, constPredIcmpEchoMiss, constPredIcmpZero,
  constPredIcmpIn, constPredIcmpInMiss, constPredIcmpInMixed, constPredIcmp6Ns, constPredIcmp6NsMiss,
  constPredSctpInit, constPredSctpInitMiss, constPredGtpOpt, constPredGtpExt, constPredGtpMsg,
  constWhereIcmp, constWhereIcmpMiss, constWhereLeft, constWhereSynBit, constWhereSynBitMiss, constWhereSynOnly, constWhereSynOnlyMiss,
  constWhereSameEnum, constWhereDf, constWhereDfMiss, constWhereTwoEnums, constWhereLabels, constWhereSctp, constWhereGtpIndexed,
  constWhereAny, constWhereAnyMiss, constWhereAll,
  constWhereMf, constWhereMfMiss, constWhereDfOnMf, constWhereCwr, constWhereCwrMiss, constWhereEce, constWhereEceMiss,
  constWhereGeneveO, constWhereGeneveOMiss, constWhereGeneveC, constWhereGeneveCMiss,
  constPredVxlanI, constWhereVxlanI, constWhereVxlanIMiss,
  typConstOtherField, typConstOtherEnum, typConstCase, typConstInList, typConstSliceBracket, typConstSliceWhere,
  typConstAmbiguous, typConstAmbiguousPlain, typConstBare, typConstUnknownWhere, typConstNoEnumWhere, typConstFieldFirst, typConstQuant]

/-! ## Conformance regression vectors (bracket field indexes / `.exists`, quantifier `BoolEq`, resolver-time iterator binding) -/

vector typBracketPrimIndex := {
  id := "typ-bracket-prim-index",
  ast := tcpPred (.cmp ⟨[("flags", some (.nat 999))]⟩ .eq (.int 2)),
  expected := .illTyped "field flags does not take an index" }
vector typBracketAuxFieldIndex := {
  id := "typ-bracket-aux-field-index",
  ast := sctpPred (.cmp ⟨[("chunk", none), ("type", some (.nat 7))]⟩ .eq (.int 1)),
  packet := sctpPkt sctpInit,
  expected := .illTyped "field type does not take an index" }
vector typBracketStackFieldIndex := {
  id := "typ-bracket-stack-field-index",
  ast := gtpPred (.cmp ⟨[("exts", some (.nat 0)), ("next_ext", some (.nat 0))]⟩ .eq (.int 0)),
  packet := gtpPduPkt,
  expected := .illTyped "field next_ext does not take an index" }
vector typBracketAuxExists := {
  id := "typ-bracket-aux-exists",
  ast := gtpPred (.cmp (fp ["opt", "exists"]) .eq (.int 1)),
  packet := gtpPduPkt,
  expected := .illTyped "unknown field gtp_opt_h.exists" }
vector whereAnyBoolEqTrue := {
  id := "where-any-booleq-true",
  ast := { layers := gtpL, cond := some (.any (.boolEq (cmp gtpExtsNext .eq (nc "NONE")) .eq (.boolLit true))) },
  packet := gtpPduPkt, expected := .accept [],
  note := "BoolEq inside any() rebinds the stack iterator inside BoolL/BoolR" }
vector whereAllBoolEqMiss := {
  id := "where-all-booleq-miss",
  ast := { layers := gtpL, cond := some (.all (.boolEq (cmp gtpExtsNext .eq (nc "NONE")) .eq (.boolLit true))) },
  packet := gtpTwoExtPkt, expected := .reject,
  note := "first extension has next_ext = 0x85, so all((... == NONE) == true) rejects" }
vector whereAllBoolEqTrue := {
  id := "where-all-booleq-true",
  ast := { layers := gtpL, cond := some (.all (.boolEq (cmp gtpExtsNext .eq (nc "NONE")) .eq (.boolLit true))) },
  packet := gtpPduPkt, expected := .accept [] }
vector typWhereIterFoldedAnd := {
  id := "typ-where-iter-folded-and",
  ast := { layers := gtpL, cond := some (.and (.boolLit false) (cmp gtpExtsNext .eq (k 0))) },
  packet := gtpPduPkt,
  expected := .illTyped "index-less stack reference gtp.exts outside any/all" }
vector typWhereIterFoldedOr := {
  id := "typ-where-iter-folded-or",
  ast := { layers := gtpL, cond := some (.or (.boolLit true) (cmp gtpExtsNext .eq (k 0))) },
  packet := gtpPduPkt,
  expected := .illTyped "index-less stack reference gtp.exts outside any/all" }
vector typWhereNestedAnySameStack := {
  id := "typ-where-nested-any-same-stack",
  ast := { layers := gtpL, cond := some (.any (.any (cmp gtpExtsNext .eq (k 0)))) },
  packet := gtpPduPkt,
  expected := .illTyped "any/all needs exactly one index-less stack reference" }
vector typWhereNestedAnyFolded := {
  id := "typ-where-nested-any-folded",
  ast := { layers := gtpL, cond := some (.or (.boolLit true) (.any (.any (cmp gtpExtsNext .eq (k 0))))) },
  packet := gtpPduPkt,
  expected := .illTyped "any/all needs exactly one index-less stack reference" }
vector typWhereOptStackIterOutside := {
  id := "typ-where-opt-stack-iter-outside",
  ast := W (cmp (.field ⟨[("tcp", none), ("options", none), ("SACK", none), ("blocks", none), ("left", none)]⟩) .eq (k 0)),
  expected := .illTyped "index-less stack reference tcp.blocks outside any/all" }

def gtpOptOnlyPkt : Packet := gtpPkt (gtpHdr 2 ++ gtpOpt 0)
def ipv6SctpL : List Layer := [P "eth", P "ipv6", P "sctp"]
def ipv6SctpOneExtPkt : Packet := eth 0x86DD ++ ipv6 0 ++ ipv6Ext 132 ++ sctpInit
def ipv6SctpNoExtPkt : Packet := eth 0x86DD ++ ipv6 132 ++ sctpInit
def gtpAfterEmptyVlan : List Layer :=
  [P "eth", .proto { name := "vlan", label := some "v", quant := .range 0 (some 0) }, P "ipv4", P "udp", P "gtp", P "ipv4", P "tcp"]

vector whereAnyBoolEqRhsHit := {
  id := "where-any-booleq-rhs-hit",
  ast := { layers := gtpL, cond := some (.any (.boolEq gtpExists .eq (cmp gtpExtsNext .eq (nc "NONE")))) },
  packet := gtpTwoExtPkt, expected := .accept [],
  note := "second extension matches NONE while first is 0x85; exercises BoolR + BoolField + index > 0" }
vector whereAnyBoolEqRhsEmptyExts := {
  id := "where-any-booleq-rhs-empty-exts",
  ast := { layers := gtpL, cond := some (.any (.boolEq gtpExists .eq (cmp gtpExtsNext .eq (nc "NONE")))) },
  packet := gtpOptOnlyPkt, expected := .reject,
  note := "opt exists (S=1, E=0) with zero extensions: any() over empty stack rejects" }
vector whereAnyOrAlwaysTrueHit := {
  id := "where-any-or-always-true-hit",
  ast := { layers := ipv6SctpL, cond := some (.any (.boolEq (.or (cmp (fa ["ipv6", "exts", "next_header"]) .eq (k 0)) (.fieldExists ⟨[("sctp", none), ("chunk", none)]⟩)) .eq (.boolLit true))) },
  packet := ipv6SctpOneExtPkt, expected := .accept [],
  note := "always-extracted sctp.chunk.exists as or-RHS inside any() accepts when extension stack is non-empty" }
vector whereAnyOrAlwaysTrueEmpty := {
  id := "where-any-or-always-true-empty",
  ast := { layers := ipv6SctpL, cond := some (.any (.boolEq (.or (cmp (fa ["ipv6", "exts", "next_header"]) .eq (k 0)) (.fieldExists ⟨[("sctp", none), ("chunk", none)]⟩)) .eq (.boolLit true))) },
  packet := ipv6SctpNoExtPkt, expected := .reject,
  note := "always-extracted sctp.chunk.exists inside any() still rejects when ipv6.exts is empty" }
vector whereAnyCidr0BoolEq := {
  id := "where-any-cidr0-booleq",
  ast := { layers := srv6L, cond := some (.any (.boolEq (.litCmp segIter .eq (.cidr6 0 0)) .eq (.boolLit true))) },
  packet := srv6Two, expected := .accept [],
  note := "always-true /0 CIDR inside BoolEq within any() avoids unreachable false arm" }
vector whereAnyDroppedLayerHit := {
  id := "where-any-dropped-layer-hit",
  ast := { layers := gtpAfterEmptyVlan, cond := some (.any (.boolEq (cmp (fa ["gtp", "exts", "ext_type"]) .eq (fld "v" "tci")) .eq (.boolLit false))) },
  packet := gtpPduPkt, expected := .accept [],
  note := "dropped {0,0} layer folds inner atom to false while retaining QuantTarget iteration domain" }
vector whereAnyDroppedLayerEmpty := {
  id := "where-any-dropped-layer-empty",
  ast := { layers := gtpAfterEmptyVlan, cond := some (.any (.boolEq (cmp (fa ["gtp", "exts", "ext_type"]) .eq (fld "v" "tci")) .eq (.boolLit false))) },
  packet := gtpOptOnlyPkt, expected := .reject,
  note := "dropped {0,0} layer inside any((... == v.tci) == false) rejects when gtp.exts is empty" }
vector typWhereOptSegIndex := {
  id := "typ-where-opt-seg-index",
  ast := W (cmp (.field ⟨[("tcp", none), ("options", some (.nat 0)), ("MSS", none), ("value", none)]⟩) .eq (k 1460)),
  expected := .illTyped "unsupported: field path tcp.options[0].MSS.value" }
vector typWhereOptNameIndex := {
  id := "typ-where-opt-name-index",
  ast := W (cmp (.field ⟨[("tcp", none), ("options", none), ("SACK", some (.nat 0)), ("blocks", some (.nat 0)), ("left", none)]⟩) .eq (k 0)),
  expected := .illTyped "unsupported: field path tcp.options.SACK[0].blocks[0].left" }
vector typWhereDynIdxCrossProto := {
  id := "typ-where-dyn-idx-cross-proto",
  ast := { layers := [P "eth", P "ipv4", P "udp", P "gtp"], cond := some (.or (.boolLit true) (cmp (.field ⟨[("gtp", none), ("exts", some (.field ["ipv4", "ttl"])), ("next_ext", none)]⟩) .eq (k 0))) },
  packet := gtpPduPkt,
  expected := .illTyped "dynamic index ipv4.ttl must be a primary field of gtp" }

def tcpAfterEmptyVlan : List Layer :=
  [P "eth", .proto { name := "vlan", label := some "v", quant := .range 0 (some 0) }, P "ipv4", P "tcp"]
def nshCtx1Cidr0 : Where := .litCmp (fp ["nsh", "md1", "ctx1"]) .eq (.cidr4 0 0)

vector whereNshMd1Cidr0OrMiss := {
  id := "where-nsh-md1-cidr0-or-miss",
  ast := nshW (.or (cmp dport .eq (k 81)) nshCtx1Cidr0),
  packet := nshPkt (nshMd2 1), expected := .reject,
  note := "gated aux /0 CIDR keeps its aux-presence guard on MD2 packets (must not fold or-RHS to true)" }
vector whereNshMd1Cidr0OrHit := {
  id := "where-nsh-md1-cidr0-or-hit",
  ast := nshW (.or (cmp dport .eq (k 81)) nshCtx1Cidr0),
  packet := nshPkt (nshMd1 1), expected := .accept [] }
vector whereNshMd1Cidr0BoolEqMiss := {
  id := "where-nsh-md1-cidr0-booleq-miss",
  ast := nshW (.boolEq nshCtx1Cidr0 .eq (.boolLit true)),
  packet := nshPkt (nshMd2 1), expected := .reject }
vector whereNshMd1Cidr0NotHit := {
  id := "where-nsh-md1-cidr0-not-hit",
  ast := nshW (.not nshCtx1Cidr0),
  packet := nshPkt (nshMd2 1), expected := .accept [] }
vector whereFoldedSackMssHit := {
  id := "where-folded-sack-mss-hit",
  ast := { layers := tcpAfterEmptyVlan, cond := some (.or (.any (cmp (.field ⟨[("tcp", none), ("options", none), ("SACK", none), ("blocks", none), ("left", none)]⟩) .eq (fld "v" "tci"))) (cmp mss .eq (k 1460))) },
  packet := tcpOpts (mssOpt 1460), expected := .accept [],
  note := "folded any(false) drops dead SACK option demand so MSS remains compilable" }
vector whereFoldedSackMssMiss := {
  id := "where-folded-sack-mss-miss",
  ast := { layers := tcpAfterEmptyVlan, cond := some (.or (.any (cmp (.field ⟨[("tcp", none), ("options", none), ("SACK", none), ("blocks", none), ("left", none)]⟩) .eq (fld "v" "tci"))) (cmp mss .eq (k 1460))) },
  packet := tcpOpts (mssOpt 1400), expected := .reject }
vector whereSrv6AnyCidr0OuterBoolEq := {
  id := "where-srv6-any-cidr0-outer-booleq",
  ast := { layers := srv6L, cond := some (.boolEq (.any (.litCmp segIter .eq (.cidr6 0 0))) .eq (.boolLit true)) },
  packet := srv6Two, expected := .accept [],
  note := "direct /0 CIDR in bpf_loop any() callback omits unreachable mismatch block" }
vector whereSrv6AllCidr0 := {
  id := "where-srv6-all-cidr0",
  ast := { layers := srv6L, cond := some (.all (.litCmp segIter .eq (.cidr6 0 0))) },
  packet := srv6Two, expected := .accept [],
  note := "direct /0 CIDR in bpf_loop all() callback omits unreachable mismatch block" }
vector whereIpv4RrAnyCidr0Hit := {
  id := "where-ipv4-rr-any-cidr0-hit",
  ast := { layers := chain3, cond := some (.any (.litCmp rrIter .eq (.cidr4 0 0))) },
  packet := rrPkt, expected := .accept [] }
vector whereIpv4RrAnyCidr0Miss := {
  id := "where-ipv4-rr-any-cidr0-miss",
  ast := { layers := chain3, cond := some (.any (.litCmp rrIter .eq (.cidr4 0 0))) },
  packet := ethIPv4TCP, expected := .reject }
vector whereAnyDeadOptInQuantHit := {
  id := "where-any-dead-opt-in-quant-hit",
  ast := { layers := chain3, cond := some (.any (.or (cmp (sackIter "left") .eq (k 100)) (.and (.boolLit false) (cmp mss .eq (k 1460))))) },
  packet := sackPkt, expected := .accept [],
  note := "dead MSS branch inside any() folds away before option-demand planning" }
vector whereAnyDeadOptInQuantMiss := {
  id := "where-any-dead-opt-in-quant-miss",
  ast := { layers := chain3, cond := some (.any (.or (cmp (sackIter "left") .eq (k 100)) (.and (.boolLit false) (cmp mss .eq (k 1460))))) },
  packet := tcpOpts (mssOpt 1460), expected := .reject }
vector whereFoldedDynIdxSubbyte := {
  id := "where-folded-dyn-idx-subbyte",
  ast := { layers := chain3, cond := some (.or (.boolLit true) (cmp (rr (.field ["ipv4", "ihl"])) .eq (k 0))) },
  packet := ethIPv4TCP, expected := .accept [],
  note := "sub-byte primary field dynamic index is well-typed in Lean and folds away under `true or ...`" }
vector whereAnyCidr0DeadOptHit := {
  id := "where-any-cidr0-dead-opt-hit",
  ast := { layers := chain3, cond := some (.any (.and (cmp (sackIter "left") .eq (k 100)) (.or (.litCmp (fp ["ipv4", "src"]) .eq (.cidr4 0 0)) (cmp mss .eq (k 1460))))) },
  packet := sackPkt, expected := .accept [],
  note := "mandatory primary /0 CIDR folds to true before demand planning, dropping dead MSS branch" }
vector whereAnyCidr0DeadOptMiss := {
  id := "where-any-cidr0-dead-opt-miss",
  ast := { layers := chain3, cond := some (.any (.and (cmp (sackIter "left") .eq (k 100)) (.or (.litCmp (fp ["ipv4", "src"]) .eq (.cidr4 0 0)) (cmp mss .eq (k 1460))))) },
  packet := tcpOpts (mssOpt 1460), expected := .reject }
vector whereAltCidr0OtherMember := {
  id := "where-alt-cidr0-other-member",
  ast := { layers := [P "eth", .alt [{ name := "ipv4" }, { name := "ipv6" }], P "tcp"], cond := some (.litCmp (fp ["ipv4", "src"]) .eq (.cidr4 0 0)) },
  packet := ipv6TCP, expected := .reject,
  note := "alternation member /0 CIDR must NOT fold to true when another member matched" }

def rrTruncPtrPkt : Packet :=
  eth 0x0800 ++ ipv4 6 (ihl := 6) (options := [1, 1, 7, 2])
def rrPtrEq1 : Where :=
  cmp (.field ⟨[("ipv4", none), ("options", none), ("RR", none), ("pointer", none)]⟩) .eq (k 1)
def ipv4SrcCidr0 : Where :=
  .litCmp (fp ["ipv4", "src"]) .eq (.cidr4 0 0)

vector whereRrTruncPtrOrCidr0 := {
  id := "where-rr-trunc-ptr-or-cidr0",
  ast := { layers := [P "eth", P "ipv4"], cond := some (.or rrPtrEq1 ipv4SrcCidr0) },
  packet := rrTruncPtrPkt, expected := .reject,
  note := "D-006 + D-019: RR.pointer past packet end rejects before RHS /0 CIDR" }
vector whereCidr0OrRrTruncPtr := {
  id := "where-cidr0-or-rr-trunc-ptr",
  ast := { layers := [P "eth", P "ipv4"], cond := some (.or ipv4SrcCidr0 rrPtrEq1) },
  packet := rrTruncPtrPkt, expected := .accept [],
  note := "D-019: LHS /0 CIDR short-circuits RR.pointer packet-end reject" }
vector whereNotRrTruncPtrAndNotCidr0 := {
  id := "where-not-rr-trunc-ptr-and-not-cidr0",
  ast := { layers := [P "eth", P "ipv4"], cond := some (.not (.and rrPtrEq1 (.not ipv4SrcCidr0))) },
  packet := rrTruncPtrPkt, expected := .reject,
  note := "D-006 + D-019: `x and false` must not fold away LHS packet-end reject under `not`" }
vector typChainDepth33FoldedFalse := {
  id := "typ-chain-depth-33-folded-false",
  ast := { layers := [P "eth", .proto { name := "vlan", quant := .range 33 (some 33) }, P "ipv4"],
           cond := some (.not ipv4SrcCidr0) },
  packet := ethIPv4TCP, expected := .illTyped "chain depth 33 exceeds 32" }
vector typInSetMissingFoldedFalse := {
  id := "typ-inset-missing-folded-false",
  ast := { layers := [P "eth", .proto { name := "ipv4", preds := [.inSet (f "src") "missing"] }],
           cond := some (.not ipv4SrcCidr0) },
  sets := [{ name := "known", width := 32, members := [0x0a000001] }],
  packet := ethIPv4TCP, expected := .illTyped "undeclared set @missing" }
vector whereEthSrcSliceCidr0 := {
  id := "where-eth-src-slice-cidr0",
  ast := { layers := [P "eth"], cond := some (.litCmp ⟨[("eth", none), ("src", some (.slice 12 44))]⟩ .eq (.cidr4 0 0)) },
  packet := eth 0x0800 ++ payload 1, expected := .accept [] }
vector whereEthSrcUnalignedSliceFrameEnd := {
  id := "where-eth-src-unaligned-slice-frame-end",
  ast := { layers := [P "eth"], cond := some (cmp (.field ⟨[("eth", none), ("src", some (.slice 12 44))]⟩) .eq (k 0x78899aab)) },
  packet := eth 0x0800, expected := .accept [],
  note := "bits 12..44 of 66:77:88:99:aa:bb sit in frame bytes 7..11; the frame is the 14-byte header alone" }

def rrPtrField : Arith := .field ⟨[("ipv4", none), ("options", none), ("RR", none), ("pointer", none)]⟩
def raValField : Arith := .field ⟨[("ipv4", none), ("options", none), ("ROUTER_ALERT", none), ("value", none)]⟩
def rrAddr0Field : Arith := .field ⟨[("ipv4", none), ("options", none), ("RR", none), ("addrs", some (.nat 0)), ("addr", none)]⟩

vector whereArithOrderRaThenRrPlus0 := {
  id := "where-arith-order-ra-then-rr-plus0",
  ast := { layers := [P "eth", P "ipv4"], cond := some (.not (cmp raValField .eq (.bin .add rrPtrField (k 0)))) },
  packet := rrTruncPtrPkt, expected := .accept [],
  note := "D-027 before D-006: absent LHS ROUTER_ALERT short-circuits before RHS RR.pointer + 0" }
vector whereArithOrderRrThenRaPlus0 := {
  id := "where-arith-order-rr-then-ra-plus0",
  ast := { layers := [P "eth", P "ipv4"], cond := some (.not (cmp rrPtrField .eq (.bin .add raValField (k 0)))) },
  packet := rrTruncPtrPkt, expected := .reject,
  note := "D-006 before D-027: LHS RR.pointer past packet end rejects before absent RHS ROUTER_ALERT + 0" }
vector whereArithOrderRrThenRrAddr0 := {
  id := "where-arith-order-rr-then-rr-addr0",
  ast := { layers := [P "eth", P "ipv4"], cond := some (.not (cmp rrPtrField .eq rrAddr0Field)) },
  packet := rrTruncPtrPkt, expected := .reject,
  note := "D-006 before D-031: LHS RR.pointer past packet end rejects before RHS stack count guard" }
vector whereArithOrderRrAddr0ThenRr := {
  id := "where-arith-order-rr-addr0-then-rr",
  ast := { layers := [P "eth", P "ipv4"], cond := some (.not (cmp rrAddr0Field .eq rrPtrField)) },
  packet := rrTruncPtrPkt, expected := .accept [],
  note := "D-031 before D-006: absent LHS RR.addrs[0] short-circuits before RHS RR.pointer" }
vector predTcpTsCidr0Absent := {
  id := "pred-tcp-ts-cidr0-absent",
  ast := tcpPred (.cmp ⟨[("options", none), ("TS", none), ("tsval", none)]⟩ .eq (.cidr4 0 0)),
  packet := ethIPv4TCP, expected := .reject,
  note := "D-027: bracket /0 CIDR on absent TCP TS option must reject" }
vector predTcpTsCidr0Present := {
  id := "pred-tcp-ts-cidr0-present",
  ast := tcpPred (.cmp ⟨[("options", none), ("TS", none), ("tsval", none)]⟩ .eq (.cidr4 0 0)),
  packet := tcpOpts (tsOpt 123), expected := .accept [] }
vector typInSetOrderBudgetFoldedFalse := {
  id := "typ-inset-order-budget-folded-false",
  ast := { layers := [P "eth", .proto { name := "ipv4", preds := [
             .inSet ⟨[("options", none), ("RR", none), ("kind", none)]⟩ "a",
             .inSet (f "src") "b",
             .inSet (f "ttl") "c",
             .inSet (f "dst") "d",
             .inSet (f "protocol") "e"] }],
           cond := some (.boolLit false) },
  sets := [{ name := "a", width := 8, members := [7] },
           { name := "b", width := 32, members := [0x0a000001] },
           { name := "c", width := 8, members := [64] },
           { name := "d", width := 32, members := [0x0a000002] },
           { name := "e", width := 8, members := [6] }],
  packet := ethIPv4TCP,
  expected := .illTyped "packet keys take 17 bytes; the host's key buffer holds 16",
  note := "D-036: key-buffer layout follows source order, independent of pre/post walk split" }

def conformanceFixVectors : List Vector := [
  typBracketPrimIndex, typBracketAuxFieldIndex, typBracketStackFieldIndex, typBracketAuxExists,
  whereAnyBoolEqTrue, whereAllBoolEqMiss, whereAllBoolEqTrue,
  whereAnyBoolEqRhsHit, whereAnyBoolEqRhsEmptyExts,
  whereAnyOrAlwaysTrueHit, whereAnyOrAlwaysTrueEmpty,
  whereAnyCidr0BoolEq, whereAnyDroppedLayerHit, whereAnyDroppedLayerEmpty,
  whereNshMd1Cidr0OrMiss, whereNshMd1Cidr0OrHit, whereNshMd1Cidr0BoolEqMiss, whereNshMd1Cidr0NotHit,
  whereFoldedSackMssHit, whereFoldedSackMssMiss,
  whereSrv6AnyCidr0OuterBoolEq, whereSrv6AllCidr0,
  whereIpv4RrAnyCidr0Hit, whereIpv4RrAnyCidr0Miss,
  whereAnyDeadOptInQuantHit, whereAnyDeadOptInQuantMiss, whereFoldedDynIdxSubbyte,
  whereAnyCidr0DeadOptHit, whereAnyCidr0DeadOptMiss, whereAltCidr0OtherMember,
  whereRrTruncPtrOrCidr0, whereCidr0OrRrTruncPtr, whereNotRrTruncPtrAndNotCidr0,
  typChainDepth33FoldedFalse, typInSetMissingFoldedFalse, whereEthSrcSliceCidr0, whereEthSrcUnalignedSliceFrameEnd,
  whereArithOrderRaThenRrPlus0, whereArithOrderRrThenRaPlus0,
  whereArithOrderRrThenRrAddr0, whereArithOrderRrAddr0ThenRr,
  predTcpTsCidr0Absent, predTcpTsCidr0Present, typInSetOrderBudgetFoldedFalse,
  typWhereIterFoldedAnd, typWhereIterFoldedOr, typWhereNestedAnySameStack, typWhereNestedAnyFolded,
  typWhereOptStackIterOutside, typWhereOptSegIndex, typWhereOptNameIndex, typWhereDynIdxCrossProto]

-- LLC (D-052) ----------------------------------------------------------------

def llcHdr (dsap ssap ctrl : Nat) : Packet :=
  [UInt8.ofNat dsap, UInt8.ofNat ssap, UInt8.ofNat ctrl]
def llcPkt (dsap ssap ctrl : Nat) (ethLen : Nat := 64) (body : Packet := payload 4) : Packet :=
  eth ethLen ++ llcHdr dsap ssap ctrl ++ body
def llcL : List Layer := [P "eth", P "llc"]
def llcW (w : Where) : Filter := { layers := llcL, cond := some w }
def llcPred (ps : List Predicate) : Filter := { layers := [P "eth", .proto { name := "llc", preds := ps }] }

vector llcPresent := {
  id := "llc-present", ast := { layers := llcL }, packet := llcPkt 0xaa 0xaa 0x03, expected := .accept [] }
vector llcMaxLen := {
  id := "llc-max-802-3-length", ast := { layers := llcL }, packet := llcPkt 0x42 0x42 0x03 (ethLen := 0x05DC), expected := .accept [],
  note := "D-052: 0x05DC (1500) is the upper bound of IEEE 802.3 length framing" }
vector llcZeroLen := {
  id := "llc-zero-length", ast := { layers := llcL }, packet := llcPkt 0x00 0x00 0x03 (ethLen := 0), expected := .accept [] }
vector llcLenTooLarge := {
  id := "llc-length-0x05dd-reject", ast := { layers := llcL }, packet := llcPkt 0xaa 0xaa 0x03 (ethLen := 0x05DD), expected := .reject,
  note := "0x05DD (1501) is above the IEEE 802.3 length range" }
vector llcEtherIIReject := {
  id := "llc-ether-ii-reject", ast := { layers := llcL }, packet := ethIPv4TCP, expected := .reject }
vector llcRaw8023Reject := {
  id := "llc-raw-802-3-reject", ast := { layers := llcL }, packet := llcPkt 0xff 0xff 0x00, expected := .reject,
  note := "D-052: Novell NetWare raw 802.3 IPX (0xFFFF) is rejected by LlcParser" }
vector llcGlobalDsapOnly := {
  id := "llc-global-dsap-only", ast := { layers := llcL }, packet := llcPkt 0xff 0xfe 0x03, expected := .accept [] }
vector llcGlobalSsapOnly := {
  id := "llc-global-ssap-only", ast := { layers := llcL }, packet := llcPkt 0xfe 0xff 0x03, expected := .accept [] }
vector llcOptAbsent := {
  id := "llc-opt-absent", ast := { layers := [P "eth", Pq "llc" .opt] }, packet := ethIPv4TCP, expected := .accept [] }
vector llcOptPresent := {
  id := "llc-opt-present", ast := { layers := [P "eth", Pq "llc" .opt] }, packet := llcPkt 0xaa 0xaa 0x03, expected := .accept [] }
vector llcOptRawBroken := {
  id := "llc-opt-raw-broken", ast := { layers := [P "eth", Pq "llc" .opt] }, packet := llcPkt 0xff 0xff 0x00, expected := .reject,
  note := "D-017 (c): eth.ethertype <= 0x05DC committed to llc, so raw 802.3 0xFFFF rejects instead of skipping" }
vector llcVlan := {
  id := "llc-vlan", ast := { layers := [P "eth", P "vlan", P "llc"] },
  packet := eth 0x8100 ++ vlan 100 64 ++ llcHdr 0xaa 0xaa 0x03 ++ payload 4, expected := .accept [] }
vector llcQinqVlan := {
  id := "llc-qinq-vlan", ast := { layers := [P "eth", P "qinq", P "vlan", P "llc"] },
  packet := eth 0x88A8 ++ vlan 200 0x8100 ++ vlan 100 64 ++ llcHdr 0xaa 0xaa 0x03 ++ payload 4, expected := .accept [] }
vector llcOptQinqVlan := {
  id := "llc-opt-qinq-vlan", ast := { layers := [P "eth", Pq "qinq" .opt, Pq "vlan" .opt, P "llc"] },
  packet := eth 0x8100 ++ vlan 100 64 ++ llcHdr 0x42 0x42 0x03 ++ payload 4, expected := .accept [] }
vector llcAltVlanQinq := {
  id := "llc-alt-vlan-qinq", ast := { layers := [P "eth", .alt [{ name := "vlan" }, { name := "qinq" }], P "llc"] },
  packet := eth 0x88A8 ++ vlan 200 64 ++ llcHdr 0xfe 0xfe 0x03 ++ payload 4, expected := .accept [] }
vector llcAltWithIPv4First := {
  id := "llc-alt-with-ipv4-llc", ast := { layers := [P "eth", .alt [{ name := "llc" }, { name := "ipv4" }]] },
  packet := llcPkt 0xaa 0xaa 0x03, expected := .accept [] }
vector llcAltWithIPv4Second := {
  id := "llc-alt-with-ipv4-ipv4", ast := { layers := [P "eth", .alt [{ name := "llc" }, { name := "ipv4" }]] },
  packet := ethIPv4TCP, expected := .accept [] }
vector llcPredSnapSap := {
  id := "llc-pred-dsap-snap", ast := llcPred [.cmp (f "dsap") .eq (.ident "SNAP")],
  packet := llcPkt 0xaa 0xaa 0x03, expected := .accept [] }
vector llcPredNetbios := {
  id := "llc-pred-netbios", ast := llcPred [.cmp (f "dsap") .eq (.ident "NETBIOS"), .cmp (f "ssap") .eq (.ident "NETBIOS")],
  packet := llcPkt 0xf0 0xf0 0x03, expected := .accept [] }
vector llcWhereUiPf := {
  id := "llc-where-ui-pf-masked", ast := llcW (cmp (.bin .band (fld "llc" "ctrl") (k 0xef)) .eq (nc "UI")),
  packet := llcPkt 0xaa 0xaa 0x13, expected := .accept [],
  note := "masking 0xef ignores the P/F bit (0x10), matching pcap-filter `llc ui`" }
vector llcWhereXid := {
  id := "llc-where-xid", ast := llcW (cmp (.bin .band (fld "llc" "ctrl") (k 0xef)) .eq (nc "XID")),
  packet := llcPkt 0x00 0x00 0xbf, expected := .accept [] }
vector llcWhereRr := {
  id := "llc-where-rr", ast := llcW (cmp (.bin .band (fld "llc" "ctrl") (k 0x0f)) .eq (nc "RR")),
  packet := llcPkt 0x04 0x04 0x01, expected := .accept [] }
vector llcWhereIFrame := {
  id := "llc-where-i-frame", ast := llcW (cmp (.bin .band (fld "llc" "ctrl") (k 1)) .eq (k 0)),
  packet := llcPkt 0x04 0x04 0x02, expected := .accept [] }
vector llcWhereSFrameMiss := {
  id := "llc-where-s-frame-miss", ast := llcW (cmp (.bin .band (fld "llc" "ctrl") (k 3)) .eq (k 1)),
  packet := llcPkt 0xaa 0xaa 0x03, expected := .reject }
vector llcTrunc := {
  id := "llc-truncated", ast := { layers := llcL }, packet := (llcPkt 0xaa 0xaa 0x03).take 16, expected := .reject }
vector llcExact := {
  id := "llc-exact-fit", ast := { layers := llcL }, packet := (llcPkt 0xaa 0xaa 0x03).take 17, expected := .accept [] }
vector typLlcNotSelfVal := {
  id := "typ-llc-not-selfvalidating", ast := { layers := [P "eth", P "mpls", P "llc"] }, packet := mpls1,
  expected := .illTyped "no dispatch constant for llc under mpls" }

def llcVectors : List Vector := [
  llcPresent, llcMaxLen, llcZeroLen, llcLenTooLarge, llcEtherIIReject, llcRaw8023Reject,
  llcGlobalDsapOnly, llcGlobalSsapOnly, llcOptAbsent, llcOptPresent, llcOptRawBroken,
  llcVlan, llcQinqVlan, llcOptQinqVlan, llcAltVlanQinq, llcAltWithIPv4First, llcAltWithIPv4Second,
  llcPredSnapSap, llcPredNetbios, llcWhereUiPf, llcWhereXid, llcWhereRr, llcWhereIFrame, llcWhereSFrameMiss,
  llcTrunc, llcExact, typLlcNotSelfVal]

-- SNAP (D-053) ---------------------------------------------------------------

def snapHdr (oui pid : Nat) : Packet := be 3 oui ++ be 2 pid
def snapPkt (oui pid : Nat) (body : Packet := payload 4) (ethLen : Nat := 64)
    (dsap : Nat := 0xaa) (ssap : Nat := 0xaa) (ctrl : Nat := 0x03) : Packet :=
  eth ethLen ++ llcHdr dsap ssap ctrl ++ snapHdr oui pid ++ body
def snapL : List Layer := [P "eth", P "llc", P "snap"]
def snapIPv4TCP : Packet := snapPkt 0x000000 0x0800 (ipv4 6 ++ tcp 12345 80 ++ payload 5)
def snapIPv6TCP : Packet := snapPkt 0x000000 0x86DD (ipv6 6 ++ tcp 12345 80 ++ payload 5)
def snapVlanIPv4TCP : Packet := snapPkt 0x000000 0x8100 (vlan 100 0x0800 ++ ipv4 6 ++ tcp 12345 80 ++ payload 5)

vector snapPresent := {
  id := "snap-present", ast := { layers := snapL }, packet := snapPkt 0x000000 0x0800, expected := .accept [] }
vector snapVlan := {
  id := "snap-vlan", ast := { layers := [P "eth", P "vlan", P "llc", P "snap"] },
  packet := eth 0x8100 ++ vlan 100 64 ++ llcHdr 0xaa 0xaa 0x03 ++ snapHdr 0x000000 0x0800 ++ payload 4, expected := .accept [] }
vector snapQinq := {
  id := "snap-qinq", ast := { layers := [P "eth", P "qinq", P "llc", P "snap"] },
  packet := eth 0x88A8 ++ vlan 200 64 ++ llcHdr 0xaa 0xaa 0x03 ++ snapHdr 0x000000 0x0800 ++ payload 4, expected := .accept [] }
vector snapDsapMiss := {
  id := "snap-dsap-miss", ast := { layers := snapL }, packet := snapPkt 0x000000 0x0800 (dsap := 0x42), expected := .reject }
vector snapSsapMiss := {
  id := "snap-ssap-miss", ast := { layers := snapL }, packet := snapPkt 0x000000 0x0800 (ssap := 0xab), expected := .reject }
vector snapCtrlMiss := {
  id := "snap-ctrl-miss", ast := { layers := snapL }, packet := snapPkt 0x000000 0x0800 (ctrl := 0x13), expected := .reject }
vector snapPredCisco := {
  id := "snap-pred-cisco-cdp",
  ast := { layers := [P "eth", P "llc", .proto { name := "snap", preds := [.cmp (f "oui") .eq (.ident "CISCO"), .cmp (f "pid") .eq (.int 0x2000)] }] },
  packet := snapPkt 0x00000c 0x2000, expected := .accept [] }
vector snapPredCiscoMiss := {
  id := "snap-pred-cisco-cdp-miss",
  ast := { layers := [P "eth", P "llc", .proto { name := "snap", preds := [.cmp (f "oui") .eq (.ident "CISCO"), .cmp (f "pid") .eq (.int 0x2000)] }] },
  packet := snapPkt 0x000000 0x2000, expected := .reject }
vector snapWhereAppletalk := {
  id := "snap-where-appletalk",
  ast := { layers := snapL, cond := some (cmp (fld "snap" "oui") .eq (nc "APPLETALK")) },
  packet := snapPkt 0x080007 0x809b, expected := .accept [] }
vector snapIPv4 := {
  id := "snap-ipv4-tcp", ast := { layers := [P "eth", P "llc", P "snap", P "ipv4", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := snapIPv4TCP, expected := .accept [] }
vector snapIPv4OuiMiss := {
  id := "snap-ipv4-oui-miss", ast := { layers := [P "eth", P "llc", P "snap", P "ipv4", P "tcp"] },
  packet := snapPkt 0x00000c 0x0800 (ipv4 6 ++ tcp 12345 80 ++ payload 5), expected := .reject,
  note := "D-053: non-zero OUI must reject even when pid is 0x0800" }
vector snapIPv4PidMiss := {
  id := "snap-ipv4-pid-miss", ast := { layers := [P "eth", P "llc", P "snap", P "ipv4", P "tcp"] },
  packet := snapIPv6TCP, expected := .reject }
vector snapIPv6 := {
  id := "snap-ipv6-tcp", ast := { layers := [P "eth", P "llc", P "snap", P "ipv6", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := snapIPv6TCP, expected := .accept [] }
vector snapIPv6OuiMiss := {
  id := "snap-ipv6-oui-miss", ast := { layers := [P "eth", P "llc", P "snap", P "ipv6", P "tcp"] },
  packet := snapPkt 0x00000c 0x86DD (ipv6 6 ++ tcp 12345 80 ++ payload 5), expected := .reject }
vector snapArp := {
  id := "snap-arp", ast := { layers := [P "eth", P "llc", P "snap", P "arp"] },
  packet := snapPkt 0x000000 0x0806 arpHdr, expected := .accept [] }
vector snapArpHlenBad := {
  id := "snap-arp-hlen-reject", ast := { layers := [P "eth", P "llc", P "snap", P "arp"] },
  packet := snapPkt 0x000000 0x0806 (arpHdr (hlen := 8)), expected := .reject }
vector snapRarp := {
  id := "snap-rarp", ast := { layers := [P "eth", P "llc", P "snap", P "rarp"] },
  packet := snapPkt 0x000000 0x8035 (arpHdr (oper := 3)), expected := .accept [] }
vector snapRarpPidMiss := {
  id := "snap-rarp-pid-miss", ast := { layers := [P "eth", P "llc", P "snap", P "rarp"] },
  packet := snapPkt 0x000000 0x0806 (arpHdr (oper := 3)), expected := .reject }
vector snapVlanInner := {
  id := "snap-vlan-ipv4-tcp", ast := { layers := [P "eth", P "llc", P "snap", P "vlan", P "ipv4", P "tcp"] },
  packet := snapVlanIPv4TCP, expected := .accept [] }
vector snapVlanInnerTC := {
  id := "snap-vlan-ipv4-tcp-tc", host := .tc_entry,
  ast := { layers := [P "eth", P "llc", P "snap", P "vlan", P "ipv4", P "tcp"] },
  packet := snapVlanIPv4TCP, expected := .accept [],
  note := "vlan behind llc/snap is inner, not an outer kernel-metadata tag" }
vector snapAltIPv4IPv6 := {
  id := "snap-alt-ipv4-ipv6", ast := { layers := [P "eth", P "llc", P "snap", .alt [{ name := "ipv4" }, { name := "ipv6" }], P "tcp"] },
  packet := snapIPv6TCP, expected := .accept [] }
vector snapOptPresent := {
  id := "snap-opt-present", ast := { layers := [P "eth", P "llc", Pq "snap" .opt, P "ipv4"] },
  packet := snapIPv4TCP, expected := .accept [] }
vector snapOptAbsent := {
  id := "snap-opt-absent-selfval", ast := { layers := [P "eth", P "llc", Pq "snap" .opt, P "ipv4"] },
  packet := llcPkt 0x06 0x06 0x03 (body := ipv4 6 ++ tcp 12345 80 ++ payload 5), expected := .accept [],
  note := "when snap? is absent, the LLC UI frame selects ipv4 by SAP 0x06" }
vector typSnapAfterOptLlc := {
  id := "typ-snap-after-opt-llc", ast := { layers := [P "eth", Pq "llc" .opt, Pq "snap" .opt, P "ipv4", P "tcp"] },
  packet := ethIPv4TCP, expected := .illTyped "no dispatch constant for snap under eth",
  note := "D-034: if llc? is absent, snap has no dispatch edge under eth" }
vector llcOptIPv4Absent := {
  id := "llc-opt-ipv4-absent", ast := { layers := [P "eth", Pq "llc" .opt, P "ipv4", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := ethIPv4TCP, expected := .accept [],
  note := "D-034: plain Ethernet II IPv4/TCP skips llc? and dispatches ipv4 on eth.ethertype" }
vector llcOptIPv4Present := {
  id := "llc-opt-ipv4-present", ast := { layers := [P "eth", Pq "llc" .opt, P "ipv4", P "tcp"], cond := some (cmp dport .eq (k 80)) },
  packet := llcPkt 0x06 0x06 0x03 (body := ipv4 6 ++ tcp 12345 80 ++ payload 5), expected := .accept [],
  note := "D-034: present llc? selects ipv4 by its SAP and control fields" }
vector snapTrunc := {
  id := "snap-truncated", ast := { layers := snapL }, packet := (snapPkt 0x000000 0x0800).take 21, expected := .reject }
vector snapExact := {
  id := "snap-exact-fit", ast := { layers := snapL }, packet := (snapPkt 0x000000 0x0800).take 22, expected := .accept [] }
vector typSnapNotSelfVal := {
  id := "typ-snap-not-selfvalidating", ast := { layers := [P "eth", P "mpls", P "snap"] }, packet := mpls1,
  expected := .illTyped "no dispatch constant for snap under mpls" }

def snapVectors : List Vector := [
  snapPresent, snapVlan, snapQinq, snapDsapMiss, snapSsapMiss, snapCtrlMiss,
  snapPredCisco, snapPredCiscoMiss, snapWhereAppletalk,
  snapIPv4, snapIPv4OuiMiss, snapIPv4PidMiss, snapIPv6, snapIPv6OuiMiss,
  snapArp, snapArpHlenBad, snapRarp, snapRarpPidMiss, snapVlanInner, snapVlanInnerTC,
  snapAltIPv4IPv6, snapOptPresent, snapOptAbsent, typSnapAfterOptLlc, llcOptIPv4Absent, llcOptIPv4Present,
  snapTrunc, snapExact, typSnapNotSelfVal]

-- STP (D-054) ----------------------------------------------------------------

def stpHdr (version bpduType : Nat) (protoId : Nat := 0) : Packet :=
  be 2 protoId ++ [UInt8.ofNat version, UInt8.ofNat bpduType]
def stpCfgBody (flags : Nat := 0x01) (rootPrio : Nat := 0x8000) (rootMac : Nat := 0x001122334455)
    (cost : Nat := 20000) (bridgePrio : Nat := 0x8000) (bridgeMac : Nat := 0x00aabbccddee)
    (portId : Nat := 0x8001) : Packet :=
  [UInt8.ofNat flags] ++ be 2 rootPrio ++ be 6 rootMac ++ be 4 cost
    ++ be 2 bridgePrio ++ be 6 bridgeMac ++ be 2 portId
    ++ be 2 0 ++ be 2 5120 ++ be 2 512 ++ be 2 3840
def stpPkt (body : Packet) (dsap : Nat := 0x42) (ssap : Nat := 0x42) (ctrl : Nat := 0x03) : Packet :=
  eth 64 ++ llcHdr dsap ssap ctrl ++ body
def stpConfigPkt : Packet := stpPkt (stpHdr 0 0 ++ stpCfgBody)
def stpRstPkt : Packet := stpPkt (stpHdr 2 2 ++ stpCfgBody (flags := 0x3e) ++ [0])
def stpMstPkt : Packet := stpPkt (stpHdr 3 2 ++ stpCfgBody (flags := 0x3e) ++ [0])
def stpTcnPkt : Packet := stpPkt (stpHdr 0 0x80)
def stpL : List Layer := [P "eth", P "llc", P "stp"]
def stpW (w : Where) : Filter := { layers := stpL, cond := some w }

vector stpConfig := {
  id := "stp-config", ast := { layers := stpL }, packet := stpConfigPkt, expected := .accept [] }
vector stpRst := {
  id := "stp-rstp", ast := { layers := stpL }, packet := stpRstPkt, expected := .accept [] }
vector stpMst := {
  id := "stp-mstp", ast := { layers := stpL }, packet := stpMstPkt, expected := .accept [] }
vector stpTcn := {
  id := "stp-tcn", ast := { layers := stpL }, packet := stpTcnPkt, expected := .accept [] }
vector stpUnknownType := {
  id := "stp-unknown-bpdu-type", ast := { layers := stpL }, packet := stpPkt (stpHdr 0 0x05), expected := .accept [],
  note := "D-054: default branch accepts after the 4-octet common header" }
vector stpVlan := {
  id := "stp-vlan", ast := { layers := [P "eth", P "vlan", P "llc", P "stp"] },
  packet := eth 0x8100 ++ vlan 100 64 ++ llcHdr 0x42 0x42 0x03 ++ stpHdr 0 0x80, expected := .accept [] }
vector stpDsapMiss := {
  id := "stp-dsap-miss", ast := { layers := stpL }, packet := stpPkt (stpHdr 0 0x80) (dsap := 0xaa), expected := .reject }
vector stpSsapMiss := {
  id := "stp-ssap-miss", ast := { layers := stpL }, packet := stpPkt (stpHdr 0 0x80) (ssap := 0x43), expected := .reject }
vector stpCtrlMiss := {
  id := "stp-ctrl-miss", ast := { layers := stpL }, packet := stpPkt (stpHdr 0 0x80) (ctrl := 0x13), expected := .reject }
vector stpPredTcn := {
  id := "stp-pred-tcn", ast := { layers := [P "eth", P "llc", .proto { name := "stp", preds := [.cmp (f "bpdu_type") .eq (.ident "TCN")] }] },
  packet := stpTcnPkt, expected := .accept [] }
vector stpPredRst := {
  id := "stp-pred-rstp",
  ast := { layers := [P "eth", P "llc", .proto { name := "stp", preds := [.cmp (f "version") .eq (.ident "RSTP"), .cmp (f "bpdu_type") .eq (.ident "RST")] }] },
  packet := stpRstPkt, expected := .accept [] }
vector stpCfgExists := {
  id := "stp-cfg-exists", ast := stpW (.fieldExists (fp ["stp", "cfg"])), packet := stpConfigPkt, expected := .accept [] }
vector stpCfgExistsOnTcn := {
  id := "stp-cfg-exists-on-tcn", ast := stpW (.fieldExists (fp ["stp", "cfg"])), packet := stpTcnPkt, expected := .reject }
vector stpRstExists := {
  id := "stp-rst-exists", ast := stpW (.fieldExists (fp ["stp", "rst"])), packet := stpRstPkt, expected := .accept [] }
vector stpRstExistsOnConfig := {
  id := "stp-rst-exists-on-config", ast := stpW (.fieldExists (fp ["stp", "rst"])), packet := stpConfigPkt, expected := .reject }
vector stpCfgFlagsTc := {
  id := "stp-cfg-flags-tc", ast := stpW (cmp (.bin .band (fa ["stp", "cfg", "flags"]) (nc "TC")) .ne (k 0)),
  packet := stpConfigPkt, expected := .accept [] }
vector stpRstFlagsProposal := {
  id := "stp-rst-flags-proposal", ast := stpW (cmp (.bin .band (fa ["stp", "rst", "flags"]) (nc "PROPOSAL")) .ne (k 0)),
  packet := stpRstPkt, expected := .accept [] }
vector stpCfgRootMac := {
  id := "stp-pred-cfg-root-mac",
  ast := { layers := [P "eth", P "llc", .proto { name := "stp", preds := [.cmp (fp ["cfg", "root_mac"]) .eq (.mac 0x001122334455)] }] },
  packet := stpConfigPkt, expected := .accept [] }
vector stpRstBridgeMac := {
  id := "stp-where-rst-bridge-mac", ast := stpW (.litCmp (fp ["stp", "rst", "bridge_mac"]) .eq (.mac 0x00aabbccddee)),
  packet := stpRstPkt, expected := .accept [] }
vector stpCfgCost := {
  id := "stp-where-cfg-cost", ast := stpW (cmp (fa ["stp", "cfg", "root_path_cost"]) .eq (k 20000)),
  packet := stpConfigPkt, expected := .accept [] }
vector stpRstV1Len := {
  id := "stp-where-rst-v1len", ast := stpW (cmp (fa ["stp", "rst", "version_1_length"]) .eq (k 0)),
  packet := stpRstPkt, expected := .accept [] }
vector stpCfgAbsent := {
  id := "stp-cfg-absent-cmp", ast := stpW (cmp (fa ["stp", "cfg", "port_id"]) .ne (k 0)),
  packet := stpTcnPkt, expected := .reject,
  note := "D-003/D-027: cfg is absent on TCN, so every comparison on it is false" }
vector stpCfgAbsentNot := {
  id := "stp-cfg-absent-not", ast := stpW (.not (cmp (fa ["stp", "cfg", "port_id"]) .eq (k 0))),
  packet := stpTcnPkt, expected := .accept [] }
vector stpTruncTcn := {
  id := "stp-truncated-tcn", ast := { layers := stpL }, packet := stpTcnPkt.take 20, expected := .reject }
vector stpExactTcn := {
  id := "stp-exact-tcn", ast := { layers := stpL }, packet := stpTcnPkt, expected := .accept [] }
vector stpTruncCfg := {
  id := "stp-truncated-cfg", ast := { layers := stpL }, packet := stpConfigPkt.take 51, expected := .reject }
vector stpExactCfg := {
  id := "stp-exact-cfg", ast := { layers := stpL }, packet := stpConfigPkt, expected := .accept [] }
vector stpTruncRst := {
  id := "stp-truncated-rst", ast := { layers := stpL }, packet := stpRstPkt.take 52, expected := .reject }
vector stpExactRst := {
  id := "stp-exact-rst", ast := { layers := stpL }, packet := stpRstPkt, expected := .accept [] }
vector typStpTerminal := {
  id := "typ-stp-terminal", ast := { layers := [P "eth", P "llc", P "stp", P "tcp"] }, packet := stpConfigPkt,
  expected := .illTyped "no dispatch constant for tcp under stp" }
vector typStpNotSelfVal := {
  id := "typ-stp-not-selfvalidating", ast := { layers := [P "eth", P "mpls", P "stp"] }, packet := mpls1,
  expected := .illTyped "no dispatch constant for stp under mpls" }

def stpVectors : List Vector := [
  stpConfig, stpRst, stpMst, stpTcn, stpUnknownType, stpVlan,
  stpDsapMiss, stpSsapMiss, stpCtrlMiss, stpPredTcn, stpPredRst,
  stpCfgExists, stpCfgExistsOnTcn, stpRstExists, stpRstExistsOnConfig,
  stpCfgFlagsTc, stpRstFlagsProposal, stpCfgRootMac, stpRstBridgeMac, stpCfgCost, stpRstV1Len,
  stpCfgAbsent, stpCfgAbsentNot,
  stpTruncTcn, stpExactTcn, stpTruncCfg, stpExactCfg, stpTruncRst, stpExactRst,
  typStpTerminal, typStpNotSelfVal]

-- IS-IS (D-055) --------------------------------------------------------------

def isisHdr (pduType : Nat) (nlpid : Nat := 0x83) (reserved : Nat := 0) (hdrLen : Nat := 27) : Packet :=
  [UInt8.ofNat nlpid, UInt8.ofNat hdrLen, 1, 0, UInt8.ofNat (reserved * 32 + pduType), 1, 0, 0]
def isisPkt (pduType : Nat) (nlpid : Nat := 0x83) (reserved : Nat := 0)
    (dsap : Nat := 0xfe) (ssap : Nat := 0xfe) (ctrl : Nat := 0x03) : Packet :=
  eth 64 ++ llcHdr dsap ssap ctrl ++ isisHdr pduType (nlpid := nlpid) (reserved := reserved)
def isisL : List Layer := [P "eth", P "llc", P "isis"]
def isisPred (p : Predicate) : Filter := { layers := [P "eth", P "llc", .proto { name := "isis", preds := [p] }] }

vector isisPresent := {
  id := "isis-present", ast := { layers := isisL }, packet := isisPkt 18, expected := .accept [] }
vector isisVlan := {
  id := "isis-vlan", ast := { layers := [P "eth", P "vlan", P "llc", P "isis"] },
  packet := eth 0x8100 ++ vlan 100 64 ++ llcHdr 0xfe 0xfe 0x03 ++ isisHdr 15, expected := .accept [] }
vector isisDsapMiss := {
  id := "isis-dsap-miss", ast := { layers := isisL }, packet := isisPkt 18 (dsap := 0x42), expected := .reject }
vector isisSsapMiss := {
  id := "isis-ssap-miss", ast := { layers := isisL }, packet := isisPkt 18 (ssap := 0xff), expected := .reject }
vector isisCtrlMiss := {
  id := "isis-ctrl-miss", ast := { layers := isisL }, packet := isisPkt 18 (ctrl := 0x13), expected := .reject }
vector isisClnpReject := {
  id := "isis-clnp-nlpid-reject", ast := { layers := isisL }, packet := isisPkt 18 (nlpid := 0x81), expected := .reject,
  note := "D-055: CLNP shares LLC SAP 0xFE but carries NLPID 0x81" }
vector isisEsisReject := {
  id := "isis-esis-nlpid-reject", ast := { layers := isisL }, packet := isisPkt 18 (nlpid := 0x82), expected := .reject }
vector isisOptClnpReject := {
  id := "isis-opt-clnp-reject", ast := { layers := [P "eth", P "llc", Pq "isis" .opt] },
  packet := isisPkt 18 (nlpid := 0x81), expected := .reject,
  note := "D-017 (c): LLC SAP 0xFE/0xFE/0x03 committed to isis, so CLNP rejects instead of skipping" }
vector isisAltSnap := {
  id := "llc-alt-snap-stp-isis-snap", ast := { layers := [P "eth", P "llc", .alt [{ name := "snap" }, { name := "stp" }, { name := "isis" }]] },
  packet := snapPkt 0x000000 0x0800, expected := .accept [] }
vector isisAltStp := {
  id := "llc-alt-snap-stp-isis-stp", ast := { layers := [P "eth", P "llc", .alt [{ name := "snap" }, { name := "stp" }, { name := "isis" }]] },
  packet := stpTcnPkt, expected := .accept [] }
vector isisAltIsis := {
  id := "llc-alt-snap-stp-isis-isis", ast := { layers := [P "eth", P "llc", .alt [{ name := "snap" }, { name := "stp" }, { name := "isis" }]] },
  packet := isisPkt 18, expected := .accept [] }
vector isisAltMiss := {
  id := "llc-alt-snap-stp-isis-miss", ast := { layers := [P "eth", P "llc", .alt [{ name := "snap" }, { name := "stp" }, { name := "isis" }]] },
  packet := llcPkt 0xf0 0xf0 0x03, expected := .reject }
vector isisPredL1Lsp := {
  id := "isis-pred-l1-lsp", ast := isisPred (.cmp (f "pdu_type") .eq (.ident "L1_LSP")),
  packet := isisPkt 18, expected := .accept [] }
vector isisPredL1Group := {
  id := "isis-pred-l1-group",
  ast := isisPred (.inList (f "pdu_type") [.ident "L1_LAN_IIH", .ident "PTP_IIH", .ident "L1_LSP", .ident "L1_CSNP", .ident "L1_PSNP"]),
  packet := isisPkt 26, expected := .accept [] }
vector isisPredL1GroupMiss := {
  id := "isis-pred-l1-group-miss",
  ast := isisPred (.inList (f "pdu_type") [.ident "L1_LAN_IIH", .ident "PTP_IIH", .ident "L1_LSP", .ident "L1_CSNP", .ident "L1_PSNP"]),
  packet := isisPkt 20, expected := .reject }
vector isisPredL2Group := {
  id := "isis-pred-l2-group",
  ast := isisPred (.inList (f "pdu_type") [.ident "L2_LAN_IIH", .ident "PTP_IIH", .ident "L2_LSP", .ident "L2_CSNP", .ident "L2_PSNP"]),
  packet := isisPkt 25, expected := .accept [] }
vector isisPredIih := {
  id := "isis-pred-iih", ast := isisPred (.inList (f "pdu_type") [.ident "L1_LAN_IIH", .ident "L2_LAN_IIH", .ident "PTP_IIH"]),
  packet := isisPkt 17, expected := .accept [] }
vector isisPredLspReservedNonzero := {
  id := "isis-pred-lsp-reserved-nonzero", ast := isisPred (.cmp (f "pdu_type") .eq (.ident "L2_LSP")),
  packet := isisPkt 20 (reserved := 5), expected := .accept [],
  note := "pdu_type is the low 5 bits of octet 5, independent of the upper 3 reserved bits" }
vector isisUnderMplsSelfVal := {
  id := "isis-under-mpls-selfvalidating", ast := { layers := [P "eth", P "mpls", P "isis"] },
  packet := eth 0x8847 ++ mpls 5 1 ++ isisHdr 18, expected := .illTyped "no dispatch constant for isis under mpls",
  note := "D-070: isis declares no MPLS edge, so the packet is never inspected" }
vector isisUnderMplsMiss := {
  id := "isis-under-mpls-selfvalidating-miss", ast := { layers := [P "eth", P "mpls", P "isis"] },
  packet := eth 0x8847 ++ mpls 5 1 ++ isisHdr 18 (nlpid := 0x81), expected := .illTyped "no dispatch constant for isis under mpls",
  note := "D-070: isis declares no MPLS edge, so the packet is never inspected" }
vector isisUnderMplsOptSkip := {
  id := "isis-under-mpls-opt-skip", ast := { layers := [P "eth", P "mpls", Pq "isis" .opt] },
  packet := eth 0x8847 ++ mpls 5 1 ++ isisHdr 18 (nlpid := 0x81), expected := .illTyped "no dispatch constant for isis under mpls",
  note := "D-070: isis declares no MPLS edge, so the packet is never inspected" }
vector isisTrunc := {
  id := "isis-truncated", ast := { layers := isisL }, packet := (isisPkt 18).take 24, expected := .reject }
vector isisExact := {
  id := "isis-exact-fit", ast := { layers := isisL }, packet := isisPkt 18, expected := .accept [] }
vector typIsisTerminal := {
  id := "typ-isis-terminal", ast := { layers := [P "eth", P "llc", P "isis", P "tcp"] }, packet := isisPkt 18,
  expected := .illTyped "no dispatch constant for tcp under isis" }

def isisVectors : List Vector := [
  isisPresent, isisVlan, isisDsapMiss, isisSsapMiss, isisCtrlMiss,
  isisClnpReject, isisEsisReject, isisOptClnpReject,
  isisAltSnap, isisAltStp, isisAltIsis, isisAltMiss,
  isisPredL1Lsp, isisPredL1Group, isisPredL1GroupMiss, isisPredL2Group, isisPredIih, isisPredLspReservedNonzero,
  isisUnderMplsSelfVal, isisUnderMplsMiss, isisUnderMplsOptSkip,
  isisTrunc, isisExact, typIsisTerminal]

-- SRv6 & GRE inter-layer dispatch edges (D-057) ------------------------------

def srv6Hdr1 (nextHdr : Nat) : Packet :=
  [UInt8.ofNat nextHdr, 2, 4, 0, 0, 0, 0, 0] ++ be 16 0x20010db8000000000000000000000001
def icmp6Hdr1 (typ : Nat := 128) (code : Nat := 0) : Packet :=
  [UInt8.ofNat typ, UInt8.ofNat code, 0, 0] ++ be 4 0
def espHdr1 (spi seq : Nat) : Packet := be 4 spi ++ be 4 seq
def greHdr1 (proto : Nat) (flags : Nat := 0) : Packet := be 2 flags ++ be 2 proto

vector srv6Icmp6 := {
  id := "srv6-icmp6", ast := { layers := [P "eth", P "ipv6", P "srv6", .proto { name := "icmp6", preds := [.cmp (f "type") .eq (.ident "ECHO_REQUEST")] }] },
  packet := eth 0x86dd ++ ipv6 43 ++ srv6Hdr1 58 ++ icmp6Hdr1 128, expected := .accept [] }
vector srv6Icmp6Miss := {
  id := "srv6-icmp6-miss", ast := { layers := [P "eth", P "ipv6", P "srv6", P "icmp6"] },
  packet := eth 0x86dd ++ ipv6 43 ++ srv6Hdr1 6 ++ tcp 12345 80, expected := .reject }
vector srv6Esp := {
  id := "srv6-esp", ast := { layers := [P "eth", P "ipv6", P "srv6", .proto { name := "esp", preds := [.cmp (f "spi") .eq (.int 0x11223344)] }] },
  packet := eth 0x86dd ++ ipv6 43 ++ srv6Hdr1 50 ++ espHdr1 0x11223344 7, expected := .accept [] }
vector srv6GreIPv4TCP := {
  id := "srv6-gre-ipv4-tcp", ast := { layers := [P "eth", P "ipv6", P "srv6", P "gre", P "ipv4", P "tcp"] },
  packet := eth 0x86dd ++ ipv6 43 ++ srv6Hdr1 47 ++ greHdr1 0x0800 ++ ipv4 6 ++ tcp 12345 80, expected := .accept [] }
vector greEthIPv4TCP := {
  id := "gre-eth-ipv4-tcp", ast := { layers := [P "eth", P "ipv4", P "gre", P "eth", P "ipv4", P "tcp"] },
  packet := eth 0x0800 ++ ipv4 47 ++ greHdr1 0x6558 ++ ethIPv4TCP, expected := .accept [] }
vector greEthKeyFlag := {
  id := "gre-eth-with-key", ast := { layers := [P "eth", P "ipv4", P "gre", P "eth", P "ipv4", P "tcp"] },
  packet := eth 0x0800 ++ ipv4 47 ++ greHdr1 0x6558 (flags := 0x2000) ++ be 4 0xdeadbeef ++ ethIPv4TCP, expected := .accept [],
  note := "D-057: GRE K flag advances 4 bytes before Transparent Ethernet Bridging (0x6558)" }
vector greEthMiss := {
  id := "gre-eth-proto-miss", ast := { layers := [P "eth", P "ipv4", P "gre", P "eth"] },
  packet := eth 0x0800 ++ ipv4 47 ++ greHdr1 0x0800 ++ ethIPv4TCP, expected := .reject }
vector greMplsIPv4TCP := {
  id := "gre-mpls-ipv4-tcp", ast := { layers := [P "eth", P "ipv4", P "gre", Pq "mpls" .plus, P "ipv4", P "tcp"] },
  packet := eth 0x0800 ++ ipv4 47 ++ greHdr1 0x8847 ++ mpls 100 0 ++ mpls 200 1 ++ ipv4 6 ++ tcp 12345 80, expected := .accept [] }
vector greMplsSeqFlag := {
  id := "gre-mpls-with-csum-seq", ast := { layers := [P "eth", P "ipv4", P "gre", Pq "mpls" .plus, P "ipv4", P "tcp"] },
  packet := eth 0x0800 ++ ipv4 47 ++ greHdr1 0x8847 (flags := 0x9000) ++ be 4 0 ++ be 4 1 ++ mpls 42 1 ++ ipv4 6 ++ tcp 12345 80, expected := .accept [],
  note := "D-057: GRE C+S flags advance 8 bytes before MPLS-in-GRE (0x8847)" }

def edgeExtVectors : List Vector := [
  srv6Icmp6, srv6Icmp6Miss, srv6Esp, srv6GreIPv4TCP,
  greEthIPv4TCP, greEthKeyFlag, greEthMiss, greMplsIPv4TCP, greMplsSeqFlag]

-- LLDP (D-058) ---------------------------------------------------------------

def lldpHdr (tlvType tlvLen : Nat) : Packet := be 2 (tlvType * 512 + tlvLen)
def lldpPkt (tlvType : Nat := 1) (tlvLen : Nat := 7) : Packet :=
  eth 0x88cc ++ lldpHdr tlvType tlvLen ++ payload 7
def lldpL : List Layer := [P "eth", P "lldp"]

vector lldpPresent := {
  id := "lldp-present", ast := { layers := lldpL }, packet := lldpPkt, expected := .accept [] }
vector lldpVlan := {
  id := "lldp-vlan", ast := { layers := [P "eth", P "vlan", P "lldp"] },
  packet := eth 0x8100 ++ vlan 100 0x88cc ++ lldpHdr 1 7 ++ payload 7, expected := .accept [] }
vector lldpQinq := {
  id := "lldp-qinq", ast := { layers := [P "eth", P "qinq", P "lldp"] },
  packet := eth 0x88a8 ++ vlan 10 0x88cc ++ lldpHdr 1 7 ++ payload 7, expected := .accept [] }
vector lldpSnap := {
  id := "lldp-snap", ast := { layers := [P "eth", P "llc", P "snap", P "lldp"] },
  packet := snapPkt 0x000000 0x88cc (lldpHdr 1 7 ++ payload 7), expected := .accept [] }
vector lldpEthertypeMiss := {
  id := "lldp-ethertype-miss", ast := { layers := lldpL }, packet := eth 0x0800 ++ lldpHdr 1 7, expected := .reject }
vector lldpPredChassis := {
  id := "lldp-pred-chassis-id",
  ast := { layers := [P "eth", .proto { name := "lldp", preds := [.cmp (f "tlv_type") .eq (.ident "CHASSIS_ID"), .cmp (f "tlv_len") .eq (.int 7)] }] },
  packet := lldpPkt 1 7, expected := .accept [] }
vector lldpPredLongLen := {
  id := "lldp-pred-tlv-len-high-bit",
  ast := { layers := [P "eth", .proto { name := "lldp", preds := [.cmp (f "tlv_type") .eq (.ident "ORG_SPECIFIC"), .cmp (f "tlv_len") .eq (.int 261)] }] },
  packet := lldpPkt 127 261, expected := .accept [] }
vector lldpPredMiss := {
  id := "lldp-pred-type-miss",
  ast := { layers := [P "eth", .proto { name := "lldp", preds := [.cmp (f "tlv_type") .eq (.ident "END")] }] },
  packet := lldpPkt 1 7, expected := .reject }
vector lldpTrunc := {
  id := "lldp-truncated", ast := { layers := lldpL }, packet := (eth 0x88cc ++ lldpHdr 1 7).take 15, expected := .reject }
vector lldpExact := {
  id := "lldp-exact-fit", ast := { layers := lldpL }, packet := eth 0x88cc ++ lldpHdr 0 0, expected := .accept [] }
vector typLldpTerminal := {
  id := "typ-lldp-terminal", ast := { layers := [P "eth", P "lldp", P "tcp"] }, packet := lldpPkt,
  expected := .illTyped "no dispatch constant for tcp under lldp" }
vector typLldpNotSelfVal := {
  id := "typ-lldp-not-selfvalidating", ast := { layers := [P "eth", P "mpls", P "lldp"] }, packet := mpls1,
  expected := .illTyped "no dispatch constant for lldp under mpls" }

def lldpVectors : List Vector := [
  lldpPresent, lldpVlan, lldpQinq, lldpSnap, lldpEthertypeMiss,
  lldpPredChassis, lldpPredLongLen, lldpPredMiss, lldpTrunc, lldpExact, typLldpTerminal, typLldpNotSelfVal]

-- LACP (D-059) ---------------------------------------------------------------

def lacpHdr (subtype : Nat := 1) (version : Nat := 1)
    (actorSys : Nat := 0x001122334455) (actorState : Nat := 0x3d)
    (partnerSys : Nat := 0x00aabbccddee) (partnerState : Nat := 0x3c)
    (maxDelay : Nat := 10) : Packet :=
  [UInt8.ofNat subtype, UInt8.ofNat version, 1, 20]
    ++ be 2 32768 ++ be 6 actorSys ++ be 2 1 ++ be 2 32768 ++ be 2 1 ++ [UInt8.ofNat actorState, 0, 0, 0]
    ++ [2, 20]
    ++ be 2 32768 ++ be 6 partnerSys ++ be 2 2 ++ be 2 32768 ++ be 2 2 ++ [UInt8.ofNat partnerState, 0, 0, 0]
    ++ [3, 16] ++ be 2 maxDelay
def lacpPkt (subtype : Nat := 1) (actorSys : Nat := 0x001122334455) (actorState : Nat := 0x3d) : Packet :=
  eth 0x8809 ++ lacpHdr (subtype := subtype) (actorSys := actorSys) (actorState := actorState)
def lacpL : List Layer := [P "eth", P "lacp"]

vector lacpPresent := {
  id := "lacp-present", ast := { layers := lacpL }, packet := lacpPkt, expected := .accept [] }
vector lacpVlan := {
  id := "lacp-vlan", ast := { layers := [P "eth", P "vlan", P "lacp"] },
  packet := eth 0x8100 ++ vlan 100 0x8809 ++ lacpHdr, expected := .accept [] }
vector lacpQinq := {
  id := "lacp-qinq", ast := { layers := [P "eth", P "qinq", P "lacp"] },
  packet := eth 0x88a8 ++ vlan 10 0x8809 ++ lacpHdr, expected := .accept [] }
vector lacpSnap := {
  id := "lacp-snap", ast := { layers := [P "eth", P "llc", P "snap", P "lacp"] },
  packet := snapPkt 0x000000 0x8809 lacpHdr, expected := .accept [] }
vector lacpMarkerReject := {
  id := "lacp-marker-subtype-reject", ast := { layers := lacpL }, packet := lacpPkt (subtype := 2), expected := .reject,
  note := "D-059: IEEE 802.3 Slow Protocols subtype 2 (Marker) is rejected by LacpParser" }
vector lacpOptMarkerReject := {
  id := "lacp-opt-marker-reject", ast := { layers := [P "eth", Pq "lacp" .opt] }, packet := lacpPkt (subtype := 2), expected := .reject,
  note := "D-017(c): ethertype 0x8809 commits optional lacp?, then subtype != 1 rejects" }
vector lacpEthertypeMiss := {
  id := "lacp-ethertype-miss", ast := { layers := lacpL }, packet := eth 0x0800 ++ lacpHdr, expected := .reject }
vector lacpPredActorMac := {
  id := "lacp-pred-actor-sys-mac",
  ast := { layers := [P "eth", .proto { name := "lacp", preds := [.cmp (f "actor_sys") .eq (.mac 0x001122334455), .cmp (f "collector_max_delay") .eq (.int 10)] }] },
  packet := lacpPkt, expected := .accept [] }
vector lacpWhereSync := {
  id := "lacp-where-actor-state-sync",
  ast := { layers := lacpL, cond := some (cmp (.bin .band (fld "lacp" "actor_state") (nc "SYNCHRONIZATION")) .ne (k 0)) },
  packet := lacpPkt, expected := .accept [] }
vector lacpWhereExpiredMiss := {
  id := "lacp-where-actor-state-expired-miss",
  ast := { layers := lacpL, cond := some (cmp (.bin .band (fld "lacp" "actor_state") (nc "EXPIRED")) .ne (k 0)) },
  packet := lacpPkt, expected := .reject }
vector lacpUnderMplsSelfVal := {
  id := "lacp-under-mpls-selfvalidating", ast := { layers := [P "eth", P "mpls", P "lacp"] },
  packet := eth 0x8847 ++ mpls 5 1 ++ lacpHdr, expected := .illTyped "no dispatch constant for lacp under mpls",
  note := "D-070: lacp declares no MPLS edge, so the packet is never inspected" }
vector lacpUnderMplsOptSkip := {
  id := "lacp-under-mpls-opt-skip", ast := { layers := [P "eth", P "mpls", Pq "lacp" .opt] },
  packet := eth 0x8847 ++ mpls 5 1 ++ lacpHdr (subtype := 2), expected := .illTyped "no dispatch constant for lacp under mpls",
  note := "D-070: lacp declares no MPLS edge, so the packet is never inspected" }
vector lacpTrunc := {
  id := "lacp-truncated", ast := { layers := lacpL }, packet := lacpPkt.take 59, expected := .reject }
vector lacpExact := {
  id := "lacp-exact-fit", ast := { layers := lacpL }, packet := lacpPkt, expected := .accept [] }
vector typLacpTerminal := {
  id := "typ-lacp-terminal", ast := { layers := [P "eth", P "lacp", P "tcp"] }, packet := lacpPkt,
  expected := .illTyped "no dispatch constant for tcp under lacp" }

def lacpVectors : List Vector := [
  lacpPresent, lacpVlan, lacpQinq, lacpSnap, lacpMarkerReject, lacpOptMarkerReject, lacpEthertypeMiss,
  lacpPredActorMac, lacpWhereSync, lacpWhereExpiredMiss,
  lacpUnderMplsSelfVal, lacpUnderMplsOptSkip, lacpTrunc, lacpExact, typLacpTerminal]

-- BFD (D-060) ----------------------------------------------------------------

def bfdHdr (ver : Nat := 1) (diag : Nat := 0) (state : Nat := 3) (flags : Nat := 0x20)
    (mult : Nat := 3) (length : Nat := 24) (myDisc : Nat := 0x10203040) (yourDisc : Nat := 0x50607080) : Packet :=
  [UInt8.ofNat (ver * 32 + diag), UInt8.ofNat (state * 64 + flags), UInt8.ofNat mult, UInt8.ofNat length]
    ++ be 4 myDisc ++ be 4 yourDisc ++ be 4 100000 ++ be 4 100000 ++ be 4 0
def bfdPkt (dport : Nat := 3784) (diag : Nat := 0) (state : Nat := 3) (flags : Nat := 0x20) : Packet :=
  eth 0x0800 ++ ipv4 17 ++ udp 49152 dport ++ bfdHdr (diag := diag) (state := state) (flags := flags)
def bfdL : List Layer := [P "eth", P "ipv4", P "udp", P "bfd"]

vector bfdSingleHop := {
  id := "bfd-single-hop-3784", ast := { layers := bfdL }, packet := bfdPkt 3784, expected := .accept [] }
vector bfdMultiHop := {
  id := "bfd-multi-hop-4784", ast := { layers := bfdL }, packet := bfdPkt 4784, expected := .accept [] }
vector bfdEchoReject := {
  id := "bfd-echo-3785-reject", ast := { layers := bfdL }, packet := bfdPkt 3785, expected := .reject,
  note := "D-060: BFD Echo (UDP 3785) has implementation-defined payload and is excluded" }
vector bfdIPv6 := {
  id := "bfd-ipv6-3784", ast := { layers := [P "eth", P "ipv6", P "udp", P "bfd"] },
  packet := eth 0x86dd ++ ipv6 17 ++ udp 49152 3784 ++ bfdHdr, expected := .accept [] }
vector bfdPredStateDiag := {
  id := "bfd-pred-state-diag",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "bfd", preds := [.cmp (f "sta") .eq (.ident "DOWN"), .cmp (f "diag") .eq (.ident "NEIGHBOR_DOWN")] }] },
  packet := bfdPkt 3784 (diag := 3) (state := 1), expected := .accept [] }
vector bfdWherePoll := {
  id := "bfd-where-flags-poll",
  ast := { layers := bfdL, cond := some (cmp (.bin .band (fld "bfd" "flags") (nc "POLL")) .ne (k 0)) },
  packet := bfdPkt 3784 (flags := 0x20), expected := .accept [] }
vector bfdWhereAuthMiss := {
  id := "bfd-where-flags-auth-miss",
  ast := { layers := bfdL, cond := some (cmp (.bin .band (fld "bfd" "flags") (nc "AUTH")) .ne (k 0)) },
  packet := bfdPkt 3784 (flags := 0x20), expected := .reject }
vector bfdPredDisc := {
  id := "bfd-pred-my-disc",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "bfd", preds := [.cmp (f "my_disc") .eq (.int 0x10203040)] }] },
  packet := bfdPkt 4784, expected := .accept [] }
vector bfdTrunc := {
  id := "bfd-truncated", ast := { layers := bfdL }, packet := (bfdPkt 3784).take 65, expected := .reject }
vector bfdExact := {
  id := "bfd-exact-fit", ast := { layers := bfdL }, packet := bfdPkt 3784, expected := .accept [] }
vector typBfdTerminal := {
  id := "typ-bfd-terminal", ast := { layers := [P "eth", P "ipv4", P "udp", P "bfd", P "tcp"] }, packet := bfdPkt 3784,
  expected := .illTyped "no dispatch constant for tcp under bfd" }
vector typBfdNotSelfVal := {
  id := "typ-bfd-not-selfvalidating", ast := { layers := [P "eth", P "ipv4", P "bfd"] }, packet := bfdPkt 3784,
  expected := .illTyped "no dispatch constant for bfd under ipv4" }

def bfdVectors : List Vector := [
  bfdSingleHop, bfdMultiHop, bfdEchoReject, bfdIPv6,
  bfdPredStateDiag, bfdWherePoll, bfdWhereAuthMiss, bfdPredDisc,
  bfdTrunc, bfdExact, typBfdTerminal, typBfdNotSelfVal]

-- ICMP / ICMPv6 aux headers & UDP->ESP NAT-T (D-061..D-063) ----------------

def icmpAuxPkt (typ : Nat) (code : Nat := 0) (word : Nat := 0) : Packet :=
  eth 0x0800 ++ ipv4 1 ++ [UInt8.ofNat typ, UInt8.ofNat code] ++ be 2 0 ++ be 4 word
def icmp6AuxPkt (typ : Nat) (code : Nat := 0) (body : Packet := []) : Packet :=
  eth 0x86dd ++ ipv6 58 ++ [UInt8.ofNat typ, UInt8.ofNat code] ++ be 2 0 ++ body
def natTPkt (sport dport spi : Nat) : Packet :=
  eth 0x0800 ++ ipv4 17 ++ udp sport dport ++ espHdr1 spi 7

vector icmpEchoReqAux := {
  id := "icmp-aux-echo-req",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "icmp", preds := [.cmp (fp ["echo_req", "id"]) .eq (.int 0x1234), .cmp (fp ["echo_req", "seq"]) .eq (.int 5)] }] },
  packet := icmpAuxPkt 8 (word := 0x12340005), expected := .accept [] }
vector icmpEchoRepAux := {
  id := "icmp-aux-echo-rep",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "icmp", preds := [.cmp (fp ["echo_rep", "id"]) .eq (.int 0x1234), .cmp (fp ["echo_rep", "seq"]) .eq (.int 6)] }] },
  packet := icmpAuxPkt 0 (word := 0x12340006), expected := .accept [] }
vector icmpEchoWrongType := {
  id := "icmp-aux-echo-req-on-reply-miss",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "icmp", preds := [.cmp (fp ["echo_req", "id"]) .eq (.int 0x1234)] }] },
  packet := icmpAuxPkt 0 (word := 0x12340006), expected := .reject,
  note := "D-061: echo_req is gated on type == ECHO_REQUEST, so an ECHO_REPLY frame rejects" }
vector icmpUnreachMtu := {
  id := "icmp-aux-unreach-mtu",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "icmp", preds := [.cmp (fp ["unreach", "next_hop_mtu"]) .lt (.int 1500)] }] },
  packet := icmpAuxPkt 3 (code := 4) (word := 1400), expected := .accept [] }
vector icmpRedirectGw := {
  id := "icmp-aux-redirect-gateway",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "icmp", preds := [.cmp (fp ["redirect", "gateway"]) .eq (.ipv4 0xc0a80101)] }] },
  packet := icmpAuxPkt 5 (word := 0xc0a80101), expected := .accept [] }
vector icmpEchoTrunc := {
  id := "icmp-aux-echo-truncated",
  ast := { layers := icmpL }, packet := (icmpAuxPkt 8 (word := 0x12340005)).take 41, expected := .reject,
  note := "D-061: ECHO_REQUEST requires 8-byte ICMP header (4B primary + 4B echo_req)" }
vector icmpOtherDefault4B := {
  id := "icmp-default-other-type-4b",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "icmp", preds := [.cmp (f "type") .eq (.ident "TIME_EXCEEDED")] }] },
  packet := eth 0x0800 ++ ipv4 1 (totalLength := 24) ++ [11, 0, 0, 0], expected := .reject,
  note := "D-073: Time Exceeded requires the second word even for a type-only filter" }

vector icmp6EchoReqAux := {
  id := "icmp6-aux-echo-req",
  ast := { layers := [P "eth", P "ipv6", .proto { name := "icmp6", preds := [.cmp (fp ["echo_req", "id"]) .eq (.int 0xabcd), .cmp (fp ["echo_req", "seq"]) .eq (.int 9)] }] },
  packet := icmp6AuxPkt 128 (body := be 2 0xabcd ++ be 2 9), expected := .accept [] }
vector icmp6EchoRepAux := {
  id := "icmp6-aux-echo-rep",
  ast := { layers := [P "eth", P "ipv6", .proto { name := "icmp6", preds := [.cmp (fp ["echo_rep", "seq"]) .eq (.int 9)] }] },
  packet := icmp6AuxPkt 129 (body := be 2 0xabcd ++ be 2 9), expected := .accept [] }
vector icmp6PtbMtu := {
  id := "icmp6-aux-ptb-mtu",
  ast := { layers := [P "eth", P "ipv6", .proto { name := "icmp6", preds := [.cmp (fp ["ptb", "mtu"]) .eq (.int 1280)] }] },
  packet := icmp6AuxPkt 2 (body := be 4 1280), expected := .accept [] }
vector icmp6NsTarget := {
  id := "icmp6-aux-ns-target",
  ast := { layers := [P "eth", P "ipv6", .proto { name := "icmp6", preds := [.cmp (fp ["ns", "target"]) .eq (.ipv6 0xfe800000000000000000000000000001)] }] },
  packet := icmp6AuxPkt 135 (body := be 4 0 ++ be 16 0xfe800000000000000000000000000001), expected := .accept [] }
vector icmp6NsTargetCidrMiss := {
  id := "icmp6-aux-ns-target-miss",
  ast := { layers := [P "eth", P "ipv6", .proto { name := "icmp6", preds := [.cmp (fp ["ns", "target"]) .eq (.cidr6 0xfe800000000000000000000000000000 64)] }] },
  packet := icmp6AuxPkt 135 (body := be 4 0 ++ be 16 0x20010db8000000000000000000000001), expected := .reject }
vector icmp6NaFlagsWhere := {
  id := "icmp6-aux-na-flags-router",
  ast := { layers := [P "eth", P "ipv6", P "icmp6"],
           cond := some (.and (cmp (.bin .band (fa ["icmp6", "na", "flags"]) (nc "ROUTER")) .ne (k 0))
                              (.litCmp (fp ["icmp6", "na", "target"]) .eq (.ipv6 0xfc000000000000000000000000000002))) },
  packet := icmp6AuxPkt 136 (body := [0xa0, 0, 0, 0] ++ be 16 0xfc000000000000000000000000000002), expected := .accept [],
  note := "D-062: NA flags 0x5 = ROUTER | OVERRIDE sit in top 3 bits of byte +4 (0xa0)" }
vector icmp6RaFlagsWhere := {
  id := "icmp6-aux-ra-managed-lifetime",
  ast := { layers := [P "eth", P "ipv6", P "icmp6"],
           cond := some (.and (cmp (.bin .band (fa ["icmp6", "ra", "flags"]) (nc "MANAGED")) .ne (k 0))
                              (cmp (fa ["icmp6", "ra", "router_lifetime"]) .eq (k 1800))) },
  packet := icmp6AuxPkt 134 (body := [64, 0x80] ++ be 2 1800 ++ be 4 30000 ++ be 4 1000), expected := .accept [] }
vector icmp6NsOnNaAbsent := {
  id := "icmp6-aux-ns-on-na-miss",
  ast := { layers := [P "eth", P "ipv6", .proto { name := "icmp6", preds := [.cmp (fp ["ns", "target"]) .eq (.ipv6 0xfc000000000000000000000000000002)] }] },
  packet := icmp6AuxPkt 136 (body := [0xa0, 0, 0, 0] ++ be 16 0xfc000000000000000000000000000002), expected := .reject }
vector icmp6NsTrunc := {
  id := "icmp6-aux-ns-truncated",
  ast := { layers := [P "eth", P "ipv6", P "icmp6"] },
  packet := (icmp6AuxPkt 135 (body := be 4 0 ++ be 16 1)).take 77, expected := .reject,
  note := "D-062: 14 eth + 40 ipv6 + 4 icmp6 + 20 ns = 78 bytes required; 77 rejects" }
vector icmp6OtherDefault4B := {
  id := "icmp6-default-other-type-4b",
  ast := { layers := [P "eth", P "ipv6", .proto { name := "icmp6", preds := [.cmp (f "type") .eq (.ident "TIME_EXCEEDED")] }] },
  packet := icmp6AuxPkt 3, expected := .reject }

vector espUdpNatTDport := {
  id := "esp-udp-natt-dport",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "esp", preds := [.cmp (f "spi") .eq (.int 0x11223344)] }] },
  packet := natTPkt 4500 4500 0x11223344, expected := .accept [] }
vector espUdpNatTSport := {
  id := "esp-udp-natt-sport",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "esp", preds := [.cmp (f "spi") .eq (.int 0x11223344)] }] },
  packet := natTPkt 4500 50000 0x11223344, expected := .accept [] }
vector espUdpNatTIkeZeroReject := {
  id := "esp-udp-natt-non-esp-marker-filter",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "esp", preds := [.cmp (f "spi") .ne (.int 0)] }] },
  packet := natTPkt 4500 4500 0, expected := .reject,
  note := "D-063: RFC 3948 IKEv2 Non-ESP Marker (SPI == 0) is excluded explicitly via esp[spi != 0]" }
vector espUdpNatTPortMiss := {
  id := "esp-udp-natt-wrong-port-miss",
  ast := { layers := [P "eth", P "ipv4", P "udp", P "esp"] },
  packet := natTPkt 500 500 0x11223344, expected := .reject }

def icmpAuxAndNatTVectors : List Vector := [
  icmpEchoReqAux, icmpEchoRepAux, icmpEchoWrongType, icmpUnreachMtu, icmpRedirectGw,
  icmpEchoTrunc, icmpOtherDefault4B,
  icmp6EchoReqAux, icmp6EchoRepAux, icmp6PtbMtu, icmp6NsTarget, icmp6NsTargetCidrMiss,
  icmp6NaFlagsWhere, icmp6RaFlagsWhere, icmp6NsOnNaAbsent, icmp6NsTrunc, icmp6OtherDefault4B,
  espUdpNatTDport, espUdpNatTSport, espUdpNatTIkeZeroReject, espUdpNatTPortMiss]

-- DNS (D-064) ----------------------------------------------------------------

def dnsHdr (id : Nat := 0x1234) (flags : Nat := 0x0100) (qd : Nat := 1) (an : Nat := 0) : Packet :=
  be 2 id ++ be 2 flags ++ be 2 qd ++ be 2 an ++ be 2 0 ++ be 2 0
def dnsPkt (sport : Nat := 5353) (dport : Nat := 53) (flags : Nat := 0x0100) (an : Nat := 0) : Packet :=
  eth 0x0800 ++ ipv4 17 ++ udp sport dport ++ dnsHdr (flags := flags) (an := an)
def dnsL : List Layer := [P "eth", P "ipv4", P "udp", P "dns"]

vector dnsQueryDport := {
  id := "dns-query-dport-53", ast := { layers := dnsL }, packet := dnsPkt, expected := .accept [] }
vector dnsResponseSport := {
  id := "dns-response-sport-53",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "dns", preds := [.cmp (f "qr") .eq (.int 1), .cmp (f "rcode") .eq (.ident "NXDOMAIN")] }] },
  packet := dnsPkt (sport := 53) (dport := 49152) (flags := 0x8183), expected := .accept [] }
vector dnsRcodeMiss := {
  id := "dns-rcode-miss",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "dns", preds := [.cmp (f "rcode") .eq (.ident "NXDOMAIN")] }] },
  packet := dnsPkt (sport := 53) (dport := 49152) (flags := 0x8180), expected := .reject }
vector dnsPortMiss := {
  id := "dns-wrong-port-miss", ast := { layers := dnsL },
  packet := dnsPkt (sport := 5353) (dport := 5353), expected := .reject }
vector dnsTrunc := {
  id := "dns-truncated", ast := { layers := dnsL },
  packet := (dnsPkt).take 53, expected := .reject }
vector typDnsNotSelfVal := {
  id := "typ-dns-not-selfvalidating", ast := { layers := [P "eth", P "ipv4", P "dns"] },
  packet := dnsPkt, expected := .illTyped "no dispatch constant for dns under ipv4" }
vector typDnsTerminal := {
  id := "typ-dns-terminal", ast := { layers := dnsL ++ [P "tcp"] },
  packet := dnsPkt, expected := .illTyped "no dispatch constant for tcp under dns" }

def dnsVectors : List Vector := [
  dnsQueryDport, dnsResponseSport, dnsRcodeMiss, dnsPortMiss,
  dnsTrunc, typDnsNotSelfVal, typDnsTerminal]

-- WireGuard (D-065) ----------------------------------------------------------

def wgPkt (sport : Nat := 51820) (dport : Nat := 51820) (typ : Nat := 1) (body : Packet := be 4 0x01020304) : Packet :=
  eth 0x0800 ++ ipv4 17 ++ udp sport dport ++ [UInt8.ofNat typ, 0, 0, 0] ++ body
def wgL : List Layer := [P "eth", P "ipv4", P "udp", P "wireguard"]

vector wgInit := {
  id := "wireguard-handshake-init",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "wireguard", preds := [.cmp (f "type") .eq (.ident "HANDSHAKE_INIT"), .cmp (fp ["init", "sender_index"]) .eq (.int 0x01020304)] }] },
  packet := wgPkt (typ := 1) (body := be 4 0x01020304), expected := .accept [] }
vector wgResp := {
  id := "wireguard-handshake-resp",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "wireguard", preds := [.cmp (fp ["resp", "receiver_index"]) .eq (.int 0x0a0b0c0d)] }] },
  packet := wgPkt (typ := 2) (body := be 4 0x01020304 ++ be 4 0x0a0b0c0d), expected := .accept [] }
vector wgDataCounter := {
  id := "wireguard-transport-data-counter",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "wireguard", preds := [.cmp (fp ["data", "counter"]) .eq (.int 42)] }] },
  packet := wgPkt (typ := 4) (body := be 4 0x0a0b0c0d ++ be 8 42), expected := .accept [] }
vector wgWrongAuxMiss := {
  id := "wireguard-init-on-data-miss",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "wireguard", preds := [.cmp (fp ["init", "sender_index"]) .eq (.int 0x0a0b0c0d)] }] },
  packet := wgPkt (typ := 4) (body := be 4 0x0a0b0c0d ++ be 8 42), expected := .reject }
vector wgTypeReject := {
  id := "wireguard-invalid-type-reject", ast := { layers := wgL },
  packet := wgPkt (typ := 99) (body := be 8 0), expected := .reject }
vector wgUnderMplsSelfVal := {
  id := "wireguard-under-mpls-selfvalidating",
  ast := { layers := [P "eth", P "mpls", P "wireguard"] },
  packet := eth 0x8847 ++ mpls 5 1 ++ [1, 0, 0, 0] ++ be 4 0x01020304, expected := .illTyped "no dispatch constant for wireguard under mpls",
  note := "D-070: wireguard declares no MPLS edge, so the packet is never inspected" }
vector wgDataTrunc := {
  id := "wireguard-data-truncated", ast := { layers := wgL },
  packet := (wgPkt (typ := 4) (body := be 4 1 ++ be 8 42)).take 57, expected := .reject }
vector typWgTerminal := {
  id := "typ-wireguard-terminal", ast := { layers := wgL ++ [P "tcp"] },
  packet := wgPkt, expected := .illTyped "no dispatch constant for tcp under wireguard" }

def wireguardVectors : List Vector := [
  wgInit, wgResp, wgDataCounter, wgWrongAuxMiss, wgTypeReject,
  wgUnderMplsSelfVal, wgDataTrunc, typWgTerminal]

-- OSPF (D-066) ---------------------------------------------------------------

def ospfV2Hdr (typ : Nat := 1) (routerId : Nat := 0x0a000001) (auType : Nat := 0) : Packet :=
  [2, UInt8.ofNat typ] ++ be 2 44 ++ be 4 routerId ++ be 4 0 ++ be 2 0 ++ be 2 auType ++ be 8 0
def ospfV3Hdr (typ : Nat := 1) (routerId : Nat := 0x0a000002) (inst : Nat := 7) : Packet :=
  [3, UInt8.ofNat typ] ++ be 2 36 ++ be 4 routerId ++ be 4 0 ++ be 2 0 ++ [UInt8.ofNat inst, 0]
def ospfPkt4 (hdr : Packet := ospfV2Hdr) : Packet := eth 0x0800 ++ ipv4 89 ++ hdr
def ospfPkt6 (hdr : Packet := ospfV3Hdr) : Packet := eth 0x86dd ++ ipv6 89 ++ hdr

vector ospfV2Hello := {
  id := "ospf-v2-hello",
  ast := { layers := [P "eth", P "ipv4", .proto { name := "ospf", preds := [.cmp (f "version") .eq (.ident "V2"), .cmp (f "type") .eq (.ident "HELLO"), .cmp (f "router_id") .eq (.ipv4 0x0a000001), .cmp (fp ["v2", "au_type"]) .eq (.int 0)] }] },
  packet := ospfPkt4, expected := .accept [] }
vector ospfV3Instance := {
  id := "ospf-v3-instance",
  ast := { layers := [P "eth", P "ipv6", .proto { name := "ospf", preds := [.cmp (f "version") .eq (.ident "V3"), .cmp (fp ["v3", "instance_id"]) .eq (.int 7)] }] },
  packet := ospfPkt6, expected := .accept [] }
vector ospfV2AuxOnV3Miss := {
  id := "ospf-v2-aux-on-v3-miss",
  ast := { layers := [P "eth", P "ipv6", .proto { name := "ospf", preds := [.cmp (fp ["v2", "au_type"]) .eq (.int 0)] }] },
  packet := ospfPkt6, expected := .reject }
vector ospfSrv6 := {
  id := "ospf-srv6", ast := { layers := [P "eth", P "ipv6", P "srv6", P "ospf"] },
  packet := eth 0x86dd ++ ipv6 43 ++ srv6Hdr1 89 ++ ospfV3Hdr, expected := .accept [] }
vector ospfInvalidVersion := {
  id := "ospf-invalid-version-reject", ast := { layers := [P "eth", P "ipv4", P "ospf"] },
  packet := eth 0x0800 ++ ipv4 89 ++ ([4, 1] ++ be 2 24 ++ be 20 0), expected := .reject }
vector ospfV2Trunc := {
  id := "ospf-v2-truncated", ast := { layers := [P "eth", P "ipv4", P "ospf"] },
  packet := ospfPkt4.take 57, expected := .reject }
vector typOspfTerminal := {
  id := "typ-ospf-terminal", ast := { layers := [P "eth", P "ipv4", P "ospf", P "tcp"] },
  packet := ospfPkt4, expected := .illTyped "no dispatch constant for tcp under ospf" }

def ospfVectors : List Vector := [
  ospfV2Hello, ospfV3Instance, ospfV2AuxOnV3Miss, ospfSrv6,
  ospfInvalidVersion, ospfV2Trunc, typOspfTerminal]

-- DHCP (D-067) ---------------------------------------------------------------

def dhcpHdr (op : Nat := 1) (flags : Nat := 0x8000) (yiaddr : Nat := 0xc0a80132) (mac : Nat := 0x001122334455) : Packet :=
  [UInt8.ofNat op, 1, 6, 0] ++ be 4 0x12345678 ++ be 2 0 ++ be 2 flags
    ++ be 4 0 ++ be 4 yiaddr ++ be 4 0 ++ be 4 0
    ++ be 6 mac ++ be 2 0 ++ be 8 0
def dhcpPkt (sport : Nat := 68) (dport : Nat := 67) (op : Nat := 1) : Packet :=
  eth 0x0800 ++ ipv4 17 ++ udp sport dport ++ dhcpHdr (op := op)
def dhcpL : List Layer := [P "eth", P "ipv4", P "udp", P "dhcp"]

vector dhcpRequest67 := {
  id := "dhcp-bootrequest-port-67",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "dhcp", preds := [.cmp (f "op") .eq (.ident "BOOTREQUEST"), .cmp (f "chaddr_mac") .eq (.mac 0x001122334455)] }] },
  packet := dhcpPkt 68 67 1, expected := .accept [] }
vector dhcpReply68 := {
  id := "dhcp-bootreply-port-68",
  ast := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "dhcp", preds := [.cmp (f "op") .eq (.ident "BOOTREPLY"), .cmp (f "yiaddr") .eq (.ipv4 0xc0a80132)] }] },
  packet := dhcpPkt 67 68 2, expected := .accept [] }
vector dhcpWhereBroadcast := {
  id := "dhcp-where-broadcast-flag",
  ast := { layers := dhcpL, cond := some (cmp (.bin .band (fld "dhcp" "flags") (nc "BROADCAST")) .ne (k 0)) },
  packet := dhcpPkt 68 67 1, expected := .accept [] }
vector dhcpSport67Reject := {
  id := "dhcp-wrong-port-miss", ast := { layers := dhcpL },
  packet := dhcpPkt 67 12345 1, expected := .reject,
  note := "D-067: DHCP dispatches on dport 67 or 68" }
vector dhcpTrunc := {
  id := "dhcp-truncated", ast := { layers := dhcpL },
  packet := (dhcpPkt 68 67 1).take 85, expected := .reject }
vector typDhcpNotSelfVal := {
  id := "typ-dhcp-not-selfvalidating", ast := { layers := [P "eth", P "ipv4", P "dhcp"] },
  packet := dhcpPkt 68 67 1, expected := .illTyped "no dispatch constant for dhcp under ipv4" }
vector typDhcpTerminal := {
  id := "typ-dhcp-terminal", ast := { layers := dhcpL ++ [P "tcp"] },
  packet := dhcpPkt 68 67 1, expected := .illTyped "no dispatch constant for tcp under dhcp" }

def dhcpVectors : List Vector := [
  dhcpRequest67, dhcpReply68, dhcpWhereBroadcast, dhcpSport67Reject,
  dhcpTrunc, typDhcpNotSelfVal, typDhcpTerminal]

-- BGP (D-068) ----------------------------------------------------------------

def bgpHdr (typ : Nat := 4) (len : Nat := 19) : Packet :=
  List.replicate 16 0xff ++ be 2 len ++ [UInt8.ofNat typ]
def bgpOpenBody (myAs : Nat := 65001) (bgpId : Nat := 0x0a000001) : Packet :=
  [4] ++ be 2 myAs ++ be 2 180 ++ be 4 bgpId ++ [0]
def bgpNotifBody (code : Nat := 6) (subcode : Nat := 4) : Packet :=
  [UInt8.ofNat code, UInt8.ofNat subcode]
def bgpPkt (sport : Nat := 54321) (dport : Nat := 179) (msg : Packet := bgpHdr 4 19) : Packet :=
  eth 0x0800 ++ ipv4 6 ++ tcp sport dport ++ msg
def bgpL : List Layer := [P "eth", P "ipv4", P "tcp", P "bgp"]

vector bgpKeepaliveDport := {
  id := "bgp-keepalive-dport-179",
  ast := { layers := [P "eth", P "ipv4", P "tcp", .proto { name := "bgp", preds := [.cmp (f "type") .eq (.ident "KEEPALIVE"), .cmp (f "length") .eq (.int 19)] }] },
  packet := bgpPkt 54321 179 (bgpHdr 4 19), expected := .accept [] }
vector bgpOpenSport := {
  id := "bgp-open-sport-179",
  ast := { layers := [P "eth", P "ipv4", P "tcp", .proto { name := "bgp", preds := [.cmp (f "type") .eq (.ident "OPEN"), .cmp (fp ["open", "my_as"]) .eq (.int 65001)] }] },
  packet := bgpPkt 179 54321 (bgpHdr 1 29 ++ bgpOpenBody 65001), expected := .accept [] }
vector bgpNotif := {
  id := "bgp-notification-cease",
  ast := { layers := [P "eth", P "ipv4", P "tcp", .proto { name := "bgp", preds := [.cmp (fp ["notif", "error_code"]) .eq (.ident "CEASE"), .cmp (fp ["notif", "error_subcode"]) .eq (.int 4)] }] },
  packet := bgpPkt 54321 179 (bgpHdr 3 21 ++ bgpNotifBody 6 4), expected := .accept [] }
vector bgpNotifOnKeepaliveMiss := {
  id := "bgp-notif-on-keepalive-miss",
  ast := { layers := [P "eth", P "ipv4", P "tcp", .proto { name := "bgp", preds := [.cmp (fp ["notif", "error_code"]) .eq (.ident "CEASE")] }] },
  packet := bgpPkt 54321 179 (bgpHdr 4 19), expected := .reject }
set_option maxRecDepth 16384 in
vector bgpWithTcpOptsMss := {
  id := "bgp-after-tcp-options-mss",
  ast := { layers := bgpL,
           cond := some (.and (cmp (fa ["tcp", "options", "MSS", "value"]) .eq (k 1460))
                              (cmp (fld "bgp" "type") .eq (nc "OPEN"))) },
  packet := eth 0x0800 ++ ipv4 6 ++ tcp 54321 179 (dataOffset := 6) (options := [2, 4] ++ be 2 1460) ++ bgpHdr 1 29 ++ bgpOpenBody,
  expected := .accept [],
  note := "D-068: verifies TCP variable-option bulk advance / walk re-anchors R4 cleanly onto BGP" }
vector bgpInvalidTypeReject := {
  id := "bgp-invalid-type-reject", ast := { layers := bgpL },
  packet := bgpPkt 54321 179 (bgpHdr 99 19), expected := .reject }
vector bgpWrongPortMiss := {
  id := "bgp-wrong-port-miss", ast := { layers := bgpL },
  packet := bgpPkt 54321 80 (bgpHdr 4 19), expected := .reject }
vector bgpOpenTrunc := {
  id := "bgp-open-truncated", ast := { layers := bgpL },
  packet := (bgpPkt 54321 179 (bgpHdr 1 29 ++ bgpOpenBody)).take 82, expected := .reject }
vector typBgpTerminal := {
  id := "typ-bgp-terminal", ast := { layers := bgpL ++ [P "udp"] },
  packet := bgpPkt, expected := .illTyped "no dispatch constant for udp under bgp" }

def bgpVectors : List Vector := [
  bgpKeepaliveDport, bgpOpenSport, bgpNotif, bgpNotifOnKeepaliveMiss,
  bgpWithTcpOptsMss, bgpInvalidTypeReject, bgpWrongPortMiss, bgpOpenTrunc, typBgpTerminal]

-- QUIC (D-069) ---------------------------------------------------------------

/-- QUIC long header: the first byte (long form, fixed bit set, type `typ`),
the version, and the two connection IDs behind their length bytes. -/
def quicLong (typ : Nat := 0) (version : Nat := 1) (dcid scid : Packet := be 8 0x0102030405060708) : Packet :=
  [UInt8.ofNat (0xc0 + typ * 16)] ++ be 4 version ++ [UInt8.ofNat dcid.length] ++ dcid ++ [UInt8.ofNat scid.length] ++ scid
def quicPkt (quic : Packet := quicLong) (sport : Nat := 50000) (dport : Nat := 443) : Packet :=
  eth 0x0800 ++ ipv4 17 ++ udp sport dport ++ quic
/-- QUIC short header: the first byte, then an 8-byte connection ID with no
length in front. -/
def quicShort : Packet := [0x40] ++ be 8 0x0102030405060708 ++ be 4 0xa0a1a2a3
def quicL : List Layer := [P "eth", P "ipv4", P "udp", P "quic"]
def quicW (w : Where) : Filter := { layers := quicL, cond := some w }
def quicPred (ps : List Predicate) : Filter := { layers := [P "eth", P "ipv4", P "udp", .proto { name := "quic", preds := ps }] }
def quicScidLen := fa ["quic", "scid", "len"]
def quicDcidId := fa ["quic", "dcid", "id"]

vector quicLongDport := {
  id := "quic-long-dport-443",
  ast := quicPred [.cmp (f "form") .eq (.ident "LONG"), .cmp (f "long_type") .eq (.int 2), .cmp (fp ["long", "version"]) .eq (.int 1)],
  packet := quicPkt (quicLong (typ := 2)), expected := .accept [] }
vector quicShortSport := {
  id := "quic-short-sport-443",
  ast := quicPred [.cmp (f "form") .eq (.ident "SHORT")],
  packet := quicPkt quicShort (sport := 443) (dport := 50000), expected := .accept [] }
vector quicPortMiss := {
  id := "quic-wrong-port-miss", ast := { layers := quicL }, packet := quicPkt (dport := 4433), expected := .reject }
vector quicDcidLen := {
  id := "quic-dcid-len", ast := quicW (cmp (fa ["quic", "long", "dcid_len"]) .eq (k 20)),
  packet := quicPkt (quicLong (dcid := List.replicate 20 9)), expected := .accept [] }
vector quicScidBehindDcid := {
  id := "quic-scid-len-behind-dcid", ast := quicW (cmp quicScidLen .eq (k 5)),
  packet := quicPkt (quicLong (dcid := List.replicate 11 9) (scid := List.replicate 5 7)), expected := .accept [],
  note := "D-069: scid lies behind the destination connection ID, whose length the packet decides" }
vector quicScidNoDcid := {
  id := "quic-scid-len-empty-dcid", ast := quicW (cmp quicScidLen .eq (k 5)),
  packet := quicPkt (quicLong (dcid := []) (scid := List.replicate 5 7)), expected := .accept [] }
vector quicScidMiss := {
  id := "quic-scid-len-miss", ast := quicW (cmp quicScidLen .eq (k 9)),
  packet := quicPkt (quicLong (dcid := List.replicate 11 9) (scid := List.replicate 5 7)), expected := .reject,
  note := "the bytes of the destination connection ID are 9, not the length" }
vector quicScidBracket := {
  id := "quic-scid-len-bracket", ast := quicPred [.cmp (fp ["scid", "len"]) .eq (.int 0)],
  packet := quicPkt (quicLong (scid := [])), expected := .accept [] }
vector quicScidLongDcid := {
  id := "quic-scid-len-255-byte-dcid", ast := quicW (cmp quicScidLen .eq (k 5)),
  packet := quicPkt (quicLong (version := 0) (dcid := List.replicate 255 9) (scid := List.replicate 5 7)), expected := .accept [],
  note := "D-069: another version may use connection IDs up to 255 bytes (RFC 8999)" }
vector quicScidAbsent := {
  id := "quic-scid-absent-on-short", ast := quicW (.fieldExists (fp ["quic", "scid"])),
  packet := quicPkt quicShort, expected := .reject }
vector quicScidAbsentNot := {
  id := "quic-scid-absent-on-short-not", ast := quicW (.not (.fieldExists (fp ["quic", "scid"]))),
  packet := quicPkt quicShort, expected := .accept [] }
vector quicScidLenAbsentNot := {
  id := "quic-scid-len-absent-on-short-not", ast := quicW (.not (cmp quicScidLen .eq (k 5))),
  packet := quicPkt quicShort, expected := .accept [] }
vector quicVersionAbsent := {
  id := "quic-version-absent-on-short", ast := quicPred [.cmp (fp ["long", "version"]) .eq (.int 0x01020304)],
  packet := quicPkt quicShort, expected := .reject }
vector quicDcidTrunc := {
  id := "quic-dcid-truncated", ast := { layers := quicL }, packet := quicPkt.take 54, expected := .reject,
  note := "a long header whose destination connection ID is cut short is not a QUIC layer" }
vector quicDcidIdEq := {
  id := "quic-dcid-id", ast := quicW (cmp quicDcidId .eq (k 0x0102030405060708)),
  packet := quicPkt (quicLong (scid := [])), expected := .accept [],
  note := "D-069: a destination connection ID of 8 bytes" }
vector quicDcidIdBracket := {
  id := "quic-dcid-id-bracket", ast := quicPred [.cmp (fp ["dcid", "id"]) .eq (.int 0x0102030405060709)],
  packet := quicPkt, expected := .reject }
vector quicDcidIdOtherLen := {
  id := "quic-dcid-id-20-bytes", ast := quicW (cmp quicDcidId .eq (k 0x0909090909090909)),
  packet := quicPkt (quicLong (dcid := List.replicate 20 9)), expected := .reject,
  note := "D-069: a connection ID of another length is not exposed" }
vector quicDcidIdOtherLenNot := {
  id := "quic-dcid-absent-20-bytes", ast := quicW (.not (.fieldExists (fp ["quic", "dcid"]))),
  packet := quicPkt (quicLong (dcid := List.replicate 20 9)), expected := .accept [] }
vector quicDcidIdShort := {
  id := "quic-dcid-absent-on-short", ast := quicW (.fieldExists (fp ["quic", "dcid"])),
  packet := quicPkt quicShort, expected := .reject }
vector quicDcidLongTrunc := {
  id := "quic-dcid-20-bytes-truncated", ast := { layers := quicL },
  packet := (quicPkt (quicLong (dcid := List.replicate 20 9))).take 60, expected := .reject }
vector quicScidTrunc := {
  id := "quic-scid-truncated", ast := { layers := quicL }, packet := quicPkt.take 60, expected := .accept [],
  note := "D-069: the layer ends at the length of the source connection ID" }
vector typQuicNotSelfVal := {
  id := "typ-quic-not-selfvalidating", ast := { layers := [P "eth", P "ipv4", P "quic"] },
  packet := quicPkt, expected := .illTyped "no dispatch constant for quic under ipv4" }
vector typQuicTerminal := {
  id := "typ-quic-terminal", ast := { layers := quicL ++ [P "tcp"] },
  packet := quicPkt, expected := .illTyped "no dispatch constant for tcp under quic" }

def quicVectors : List Vector := [
  quicLongDport, quicShortSport, quicPortMiss, quicDcidLen, quicScidBehindDcid, quicScidNoDcid,
  quicScidMiss, quicScidBracket, quicScidLongDcid, quicScidAbsent, quicScidAbsentNot,
  quicScidLenAbsentNot, quicVersionAbsent, quicDcidTrunc,
  quicDcidIdEq, quicDcidIdBracket, quicDcidIdOtherLen, quicDcidIdOtherLenNot, quicDcidIdShort,
  quicDcidLongTrunc, quicScidTrunc, typQuicNotSelfVal, typQuicTerminal]

-- IP packets quoted in ICMP errors (D-073) ----------------------------------

def quote4Dst (q : Quant := .one) : Filter :=
  { layers := icmpL ++ [.proto { name := "ipv4", quant := q, preds := [.cmp (f "dst") .eq (.ipv4 0xc0000201)] }] }
def quote6Dst (q : Quant := .one) : Filter :=
  { layers := [P "eth", P "ipv6", P "icmp6",
               .proto { name := "ipv6", quant := q, preds := [.cmp (f "dst") .eq (.ipv6 0x20010db8000000000000000000000001)] }] }
/-- The invoking UDP probe, starting after the two words of the error. -/
def probe4 (dst : Nat := 0xc0000201) : Packet := ipv4 17 (dst := dst) (totalLength := 28) ++ udp 1234 33434
def probe6 (dst : Nat := 0x20010db8000000000000000000000001) : Packet :=
  ipv6 17 (dst := dst) (payloadLength := 8) ++ udp 1234 33434

def quoted4 (typ : Nat) (word : Nat := 0) (quoteLen : Nat := 28) : Packet :=
  eth 0x0800 ++ ipv4 1 (totalLength := 28 + quoteLen) ++ [UInt8.ofNat typ, 0, 0, 0] ++ be 4 word
def quoted6 (typ : Nat) (word : Nat := 0) (quoteLen : Nat := 48) : Packet :=
  eth 0x86dd ++ ipv6 58 (payloadLength := 8 + quoteLen) ++ [UInt8.ofNat typ, 0, 0, 0] ++ be 4 word

vector quoteTime4 := {
  id := "quote-time4", ast := quote4Dst,
  packet := quoted4 11 ++ probe4, expected := .accept [] }
vector quoteTime4Miss := {
  id := "quote-time4-miss", ast := quote4Dst,
  packet := quoted4 8 ++ probe4, expected := .reject }
vector quoteOtherDst4 := {
  id := "quote-other-dst4", ast := quote4Dst,
  packet := quoted4 11 ++ probe4 0xc0000202, expected := .reject }
vector quoteOptionalOtherDst4 := {
  id := "quote-optional-other-dst4", ast := quote4Dst .opt,
  packet := quoteOtherDst4.packet, expected := .reject,
  note := "D-073: the quote is present, so the destination must match" }
vector quoteParam4 := {
  id := "quote-param4", ast := quote4Dst,
  packet := quoted4 12 0x09000000 ++ probe4, expected := .accept [] }
vector quoteUnreach6 := {
  id := "quote-unreach6", ast := quote6Dst,
  packet := quoted6 1 ++ probe6, expected := .accept [] }
vector quoteTime6 := {
  id := "quote-time6", ast := quote6Dst,
  packet := quoted6 3 ++ probe6, expected := .accept [] }
vector quoteTime6Miss := {
  id := "quote-time6-miss", ast := quote6Dst,
  packet := quoted6 128 ++ probe6, expected := .reject }
vector quoteOtherDst6 := {
  id := "quote-other-dst6", ast := quote6Dst,
  packet := quoted6 3 ++ probe6 0x20010db8000000000000000000000002, expected := .reject }
vector quoteOptionalOtherDst6 := {
  id := "quote-optional-other-dst6", ast := quote6Dst .opt,
  packet := quoteOtherDst6.packet, expected := .reject,
  note := "D-073: the quote is present, so the destination must match" }
vector quoteParam6 := {
  id := "quote-param6", ast := quote6Dst,
  packet := quoted6 4 6 ++ probe6, expected := .accept [] }

-- The same second word is required even when the chain ends at ICMP.
vector icmpTimestamp4B := {
  id := "icmp-timestamp-4b", ast := icmpPred (.cmp (f "type") .eq (.ident "TIMESTAMP_REQUEST")),
  packet := eth 0x0800 ++ ipv4 1 (totalLength := 24) ++ [13, 0, 0, 0], expected := .accept [] }
vector icmpTimeFull := {
  id := "icmp-time-full", ast := icmpPred (.cmp (f "type") .eq (.ident "TIME_EXCEEDED")),
  packet := quoted4 11 0 0, expected := .accept [] }
vector icmpTimePadded := {
  id := "icmp-time-padded", ast := icmpOtherDefault4B.ast,
  packet := icmpOtherDefault4B.packet ++ List.replicate 22 0, expected := .accept [],
  note := "D-073: Ethernet padding supplies the second word beyond the IPv4 total length" }
vector icmpParamShort := {
  id := "icmp-param-short", ast := { layers := icmpL },
  packet := (quoted4 12 0x09000000 0).take 41, expected := .reject }
vector icmp6UnreachShort := {
  id := "icmp6-unreach-short", ast := { layers := [P "eth", P "ipv6", P "icmp6"] },
  packet := icmp6AuxPkt 1 0 (be 3 0), expected := .reject }
vector icmp6RS4B := {
  id := "icmp6-rs-4b", ast := icmp6Pred (.cmp (f "type") .eq (.ident "ROUTER_SOLICIT")),
  packet := eth 0x86dd ++ ipv6 58 (payloadLength := 4) ++ [133, 0, 0, 0], expected := .accept [] }
vector icmp6TimeFull := {
  id := "icmp6-time-full", ast := icmp6Pred (.cmp (f "type") .eq (.ident "TIME_EXCEEDED")),
  packet := quoted6 3 0 0, expected := .accept [] }
vector icmp6ParamShort := {
  id := "icmp6-param-short", ast := { layers := [P "eth", P "ipv6", P "icmp6"] },
  packet := icmp6AuxPkt 4 0 (be 3 0), expected := .reject }

def paramPointer (n : Nat) : Predicate := .cmp (fp ["param", "pointer"]) .eq (.int n)
vector icmpParamPointer := {
  id := "icmp-param-pointer", ast := icmpPred (paramPointer 9),
  packet := quoted4 12 0x09000000 0, expected := .accept [] }
vector icmpParamPointerMiss := {
  id := "icmp-param-pointer-miss", ast := icmpPred (paramPointer 9),
  packet := quoted4 5 0x09000000 0, expected := .reject }
vector icmpParamOtherPointer := {
  id := "icmp-param-other-pointer", ast := icmpPred (paramPointer 9),
  packet := quoted4 12 0x08000000 0, expected := .reject }
vector icmp6ParamPointer := {
  id := "icmp6-param-pointer", ast := icmp6Pred (paramPointer 260),
  packet := quoted6 4 260 0, expected := .accept [] }
vector icmp6ParamPointerMiss := {
  id := "icmp6-param-pointer-miss", ast := icmp6Pred (paramPointer 260),
  packet := quoted6 2 260 0, expected := .reject }
vector icmp6ParamOtherPointer := {
  id := "icmp6-param-other-pointer", ast := icmp6Pred (paramPointer 260),
  packet := quoted6 4 0x01000104 0, expected := .reject,
  note := "Only the high byte of the 32-bit pointer differs" }

def quoteVectors : List Vector := [
  quoteTime4, quoteTime4Miss, quoteOtherDst4, quoteOptionalOtherDst4, quoteParam4,
  quoteUnreach6, quoteTime6, quoteTime6Miss, quoteOtherDst6, quoteOptionalOtherDst6, quoteParam6,
  icmpTimestamp4B, icmpTimeFull, icmpTimePadded, icmpParamShort, icmp6UnreachShort, icmp6RS4B, icmp6TimeFull,
  icmp6ParamShort, icmpParamPointer, icmpParamPointerMiss, icmpParamOtherPointer,
  icmp6ParamPointer, icmp6ParamPointerMiss, icmp6ParamOtherPointer]

-- ESP with NULL encryption (D-071) ------------------------------------------

/-- ESP trailer: no padding, pad length 0, next header, 96-bit ICV. -/
def espTail (nh : Nat) : Packet := [0, UInt8.ofNat nh] ++ List.replicate 12 0xaa
/-- An outer IPv4 packet of `len` bytes that carries ESP. -/
def espIn4 (len : Nat) : Packet := eth 0x0800 ++ ipv4 50 (totalLength := len) ++ espHdr1 0x1001 7
def espL (inner : String) : List Layer := [P "eth", P "ipv4", P "esp", P inner]
def espLenL : List Layer :=
  [P "eth", .proto { name := "ipv4", label := some "outer" }, P "esp",
   .proto { name := "ipv4", label := some "inner" }]
def espLenC : Where :=
  cmp (.bin .sub (fld "outer" "total_length") (fld "inner" "total_length")) .lt (k 80)
/-- 20 bytes of ciphertext that read as IPv4 version 4, IHL 5 and total length `len`. -/
def espCipherLikeIpv4 (len : Nat) : Packet :=
  [0x45, 0x9c] ++ be 2 len ++ List.replicate 16 0x3b

vector espNull4 := {
  id := "edge-esp4", ast := { layers := espL "ipv4" ++ [P "tcp"] },
  packet := espIn4 82 ++ ipv4 6 ++ tcp 1234 443 ++ espTail 4, expected := .accept [] }
vector espNull4Miss := {
  id := "edge-esp4-miss", ast := { layers := espL "ipv4" },
  packet := espIn4 82 ++ ipv6 6 ++ espTail 41, expected := .reject }
vector espNull6 := {
  id := "edge-esp6", ast := { layers := espL "ipv6" ++ [P "tcp"] },
  packet := espIn4 102 ++ ipv6 6 ++ tcp 1234 443 ++ espTail 41, expected := .accept [] }
vector espNull6Miss := {
  id := "edge-esp6-miss", ast := { layers := espL "ipv6" },
  packet := espIn4 82 ++ ipv4 6 ++ espTail 4, expected := .reject }
vector espNullNatT := {
  id := "edge-esp4-natt", ast := { layers := [P "eth", P "ipv4", P "udp", P "esp", P "ipv4", P "tcp"] },
  packet := natTPkt 4500 4500 0x1001 ++ ipv4 6 ++ tcp 1234 443 ++ espTail 4, expected := .accept [] }
vector espNullTrunc := {
  id := "edge-esp4-truncated", ast := { layers := espL "ipv4" },
  packet := (espIn4 82 ++ ipv4 6).take 61, expected := .reject }
vector espNullOptAbsent := {
  id := "edge-esp4-optional-absent", ast := { layers := [P "eth", P "ipv4", P "esp", Pq "ipv4" .opt] },
  packet := espIn4 82 ++ ipv6 6 ++ espTail 41, expected := .accept [] }
vector espNullByChance := {
  id := "edge-esp4-ciphertext-by-chance", ast := { layers := espL "ipv4" },
  packet := espIn4 1000 ++ espCipherLikeIpv4 0x3b3b, expected := .accept [],
  note := "D-071: nothing in front of the payload tells ciphertext from an IPv4 header" }
vector espNullLen := {
  id := "edge-esp4-length", ast := { layers := espLenL, cond := some espLenC },
  packet := espIn4 82 ++ ipv4 6 ++ tcp 1234 443 ++ espTail 4, expected := .accept [] }
vector espNullLenLong := {
  id := "edge-esp4-length-ciphertext-long", ast := { layers := espLenL, cond := some espLenC },
  packet := espIn4 1000 ++ espCipherLikeIpv4 0x3b3b, expected := .reject,
  note := "the difference is negative and wraps to a large unsigned value" }
vector espNullLenShort := {
  id := "edge-esp4-length-ciphertext-short", ast := { layers := espLenL, cond := some espLenC },
  packet := espIn4 1000 ++ espCipherLikeIpv4 40, expected := .reject }
vector typEspTcp := {
  id := "typ-esp-tcp", ast := { layers := espL "tcp" },
  packet := espIn4 62 ++ tcp 1234 443 ++ espTail 6, expected := .illTyped "no dispatch constant for tcp under esp",
  note := "D-071: a transport-mode payload has nothing that identifies it" }

def espNullVectors : List Vector := [
  espNull4, espNull4Miss, espNull6, espNull6Miss, espNullNatT, espNullTrunc, espNullOptAbsent,
  espNullByChance, espNullLen, espNullLenLong, espNullLenShort, typEspTcp]

-- Declared parent edges (D-070) ---------------------------------------------

def directUdp (port : Nat) : Packet := eth 0x0800 ++ ipv4 17 ++ udp 1234 port
def directGeneve (proto : Nat) : Packet := directUdp 6081 ++ [0, 0] ++ be 2 proto ++ be 4 0

vector edgeMpls4 := {
  id := "edge-mpls4", ast := { layers := [P "eth", P "mpls", P "ipv4"] },
  packet := eth 0x8847 ++ mpls 5 1 ++ ipv4 6, expected := .accept [] }
vector edgeMpls4Miss := {
  id := "edge-mpls4-miss", ast := { layers := [P "eth", P "mpls", P "ipv4"] },
  packet := eth 0x8847 ++ mpls 5 1 ++ ipv6 6, expected := .reject }
vector edgeGtp4 := {
  id := "edge-gtp4", ast := { layers := [P "eth", P "ipv4", P "udp", P "gtp", P "ipv4"] },
  packet := directUdp 2152 ++ gtpHdr 0 ++ ipv4 6, expected := .accept [] }
vector edgeGtp4Miss := {
  id := "edge-gtp4-miss", ast := { layers := [P "eth", P "ipv4", P "udp", P "gtp", P "ipv4"] },
  packet := directUdp 2152 ++ gtpHdr 0 ++ ipv6 6, expected := .reject }
vector edgeUdp4 := {
  id := "edge-udp4", ast := { layers := [P "eth", P "ipv4", P "udp", P "ipv4"] },
  packet := directUdp 9999 ++ ipv4 6, expected := .accept [] }
vector edgeUdp4Miss := {
  id := "edge-udp4-miss", ast := { layers := [P "eth", P "ipv4", P "udp", P "ipv4"] },
  packet := directUdp 9999 ++ ipv6 6, expected := .reject }
vector edgeGeneve4 := {
  id := "edge-geneve4", ast := { layers := [P "eth", P "ipv4", P "udp", P "geneve", P "ipv4"] },
  packet := directGeneve 0x0800 ++ ipv4 6, expected := .accept [] }
vector edgeGeneve4Miss := {
  id := "edge-geneve4-miss", ast := { layers := [P "eth", P "ipv4", P "udp", P "geneve", P "ipv4"] },
  packet := directGeneve 0x6558 ++ ipv4 6, expected := .reject }
vector edgeMpls6 := {
  id := "edge-mpls6", ast := { layers := [P "eth", P "mpls", P "ipv6"] },
  packet := eth 0x8847 ++ mpls 5 1 ++ ipv6 6, expected := .accept [] }
vector edgeMpls6Miss := {
  id := "edge-mpls6-miss", ast := { layers := [P "eth", P "mpls", P "ipv6"] },
  packet := eth 0x8847 ++ mpls 5 1 ++ ipv4 6, expected := .reject }
vector edgeGtp6 := {
  id := "edge-gtp6", ast := { layers := [P "eth", P "ipv4", P "udp", P "gtp", P "ipv6"] },
  packet := directUdp 2152 ++ gtpHdr 0 ++ ipv6 6, expected := .accept [] }
vector edgeGtp6Miss := {
  id := "edge-gtp6-miss", ast := { layers := [P "eth", P "ipv4", P "udp", P "gtp", P "ipv6"] },
  packet := directUdp 2152 ++ gtpHdr 0 ++ ipv4 6, expected := .reject }
vector edgeUdp6 := {
  id := "edge-udp6", ast := { layers := [P "eth", P "ipv4", P "udp", P "ipv6"] },
  packet := directUdp 9999 ++ ipv6 6, expected := .accept [] }
vector edgeUdp6Miss := {
  id := "edge-udp6-miss", ast := { layers := [P "eth", P "ipv4", P "udp", P "ipv6"] },
  packet := directUdp 9999 ++ ipv4 6, expected := .reject }
vector edgeGeneve6 := {
  id := "edge-geneve6", ast := { layers := [P "eth", P "ipv4", P "udp", P "geneve", P "ipv6"] },
  packet := directGeneve 0x86dd ++ ipv6 6, expected := .accept [] }
vector edgeGeneve6Miss := {
  id := "edge-geneve6-miss", ast := { layers := [P "eth", P "ipv4", P "udp", P "geneve", P "ipv6"] },
  packet := directGeneve 0x6558 ++ ipv6 6, expected := .reject }
vector edgeQuote4 := {
  id := "edge-quote4", ast := { layers := [P "eth", P "ipv4", P "icmp", P "ipv4"] },
  packet := icmpAuxPkt 3 ++ ipv4 6, expected := .accept [] }
vector edgeQuote4Miss := {
  id := "edge-quote4-miss", ast := { layers := [P "eth", P "ipv4", P "icmp", P "ipv4"] },
  packet := icmpAuxPkt 8 ++ ipv4 6, expected := .reject }
vector edgeRedirect4 := {
  id := "edge-redirect4", ast := { layers := [P "eth", P "ipv4", P "icmp", P "ipv4"] },
  packet := icmpAuxPkt 5 ++ ipv4 6, expected := .accept [] }
vector edgeQuote6 := {
  id := "edge-quote6", ast := { layers := [P "eth", P "ipv6", P "icmp6", P "ipv6"] },
  packet := icmp6AuxPkt 2 0 (be 4 1280) ++ ipv6 6, expected := .accept [] }
vector edgeQuote6Miss := {
  id := "edge-quote6-miss", ast := { layers := [P "eth", P "ipv6", P "icmp6", P "ipv6"] },
  packet := icmp6AuxPkt 128 0 (be 4 0) ++ ipv6 6, expected := .reject }
vector edgeIp4In6 := {
  id := "edge-ip4-in6", ast := { layers := [P "eth", P "ipv6", P "ipv4"] },
  packet := eth 0x86dd ++ ipv6 4 ++ ipv4 6, expected := .accept [] }
vector edgeIp4In6Miss := {
  id := "edge-ip4-in6-miss", ast := { layers := [P "eth", P "ipv6", P "ipv4"] },
  packet := eth 0x86dd ++ ipv6 6 ++ ipv4 6, expected := .reject }
vector edgeIp6In4 := {
  id := "edge-ip6-in4", ast := { layers := [P "eth", P "ipv4", P "ipv6"] },
  packet := eth 0x0800 ++ ipv4 41 ++ ipv6 6, expected := .accept [] }
vector edgeIp6In4Miss := {
  id := "edge-ip6-in4-miss", ast := { layers := [P "eth", P "ipv4", P "ipv6"] },
  packet := eth 0x0800 ++ ipv4 6 ++ ipv6 6, expected := .reject }
vector edgeSrh6 := {
  id := "edge-srh6", ast := { layers := [P "eth", P "ipv6", P "srv6", P "ipv6"] },
  packet := eth 0x86dd ++ ipv6 43 ++ srv6Hdr1 41 ++ ipv6 6, expected := .accept [] }
vector edgeSrh6Miss := {
  id := "edge-srh6-miss", ast := { layers := [P "eth", P "ipv6", P "srv6", P "ipv6"] },
  packet := eth 0x86dd ++ ipv6 43 ++ srv6Hdr1 6 ++ ipv6 6, expected := .reject }
vector edgeLlc4 := {
  id := "edge-llc4", ast := { layers := [P "eth", P "llc", P "ipv4"] },
  packet := llcPkt 6 6 3 (body := ipv4 6), expected := .accept [] }
vector edgeLlc4Miss := {
  id := "edge-llc4-miss", ast := { layers := [P "eth", P "llc", P "ipv4"] },
  packet := llcPkt 6 7 3 (body := ipv4 6), expected := .reject }
vector edgeUdpOptPresent := {
  id := "edge-udp-opt-present", ast := { layers := [P "eth", P "ipv4", P "udp", Pq "ipv4" .opt] },
  packet := directUdp 9999 ++ ipv4 6, expected := .accept [] }
vector edgeMplsOptPresent := {
  id := "edge-mpls-opt-present", ast := { layers := [P "eth", P "mpls", Pq "ipv4" .opt] },
  packet := eth 0x8847 ++ mpls 5 1 ++ ipv4 6, expected := .accept [] }
vector edgeUdpOptAbsent := {
  id := "edge-udp-opt-absent", ast := { layers := [P "eth", P "ipv4", P "udp", Pq "ipv4" .opt] },
  packet := directUdp 9999 ++ ipv6 6, expected := .accept [] }
vector edgeMplsOptAbsent := {
  id := "edge-mpls-opt-absent", ast := { layers := [P "eth", P "mpls", Pq "ipv4" .opt] },
  packet := eth 0x8847 ++ mpls 5 1 ++ ipv6 6, expected := .accept [] }
vector edgeGtpOptPresent := {
  id := "edge-gtp-opt-present", ast := { layers := [P "eth", P "ipv4", P "udp", Pq "gtp" .opt, P "ipv4"] },
  packet := directUdp 2152 ++ gtpHdr 0 ++ ipv4 6, expected := .accept [] }
vector edgeGtpOptAbsent := {
  id := "edge-gtp-opt-absent", ast := { layers := [P "eth", P "ipv4", P "udp", Pq "gtp" .opt, P "ipv4"] },
  packet := directUdp 9999 ++ ipv4 6, expected := .accept [] }
vector edgeAltIp := {
  id := "edge-alt-ip", ast := { layers := [P "eth", .alt [{ name := "ipv4" }, { name := "ipv6" }], P "ipv4"] },
  packet := eth 0x86dd ++ ipv6 4 ++ ipv4 6, expected := .accept [] }
vector edgeAltIpMiss := {
  id := "edge-alt-ip-miss", ast := { layers := [P "eth", .alt [{ name := "ipv4" }, { name := "ipv6" }], P "ipv4"] },
  packet := eth 0x0800 ++ ipv4 6 ++ ipv4 6, expected := .reject }
vector edgeAltProbe := {
  id := "edge-alt-probe", ast := { layers := [P "eth", .alt [{ name := "mpls" }, { name := "ipv4" }], Pq "ipv4" .opt] },
  packet := eth 0x8847 ++ mpls 5 1 ++ ipv6 6, expected := .accept [] }
vector edgeAltField := {
  id := "edge-alt-field", ast := { layers := [P "eth", .alt [{ name := "mpls" }, { name := "ipv4" }], Pq "ipv4" .opt] },
  packet := eth 0x0800 ++ ipv4 4 ++ ipv6 6, expected := .reject }
vector edgeTcpGeneve := {
  id := "edge-tcp-geneve", ast := { layers := [P "eth", P "ipv4", P "tcp", P "geneve"] },
  packet := ethIPv4TCP, expected := .illTyped "no dispatch constant for geneve under tcp" }
vector edgeArpIp := {
  id := "edge-arp-ip", ast := { layers := [P "eth", P "arp", P "ipv4"] },
  packet := ethIPv4TCP, expected := .illTyped "no dispatch constant for ipv4 under arp" }
vector edgeDnsIp := {
  id := "edge-dns-ip", ast := { layers := [P "eth", P "ipv4", P "udp", P "dns", P "ipv4"] },
  packet := ethIPv4TCP, expected := .illTyped "no dispatch constant for ipv4 under dns" }
vector edgeVxlanIp := {
  id := "edge-vxlan-ip", ast := { layers := [P "eth", P "ipv4", P "udp", P "vxlan", P "ipv4"] },
  packet := ethIPv4TCP, expected := .illTyped "no dispatch constant for ipv4 under vxlan" }
vector edgeAltMissing := {
  id := "edge-alt-missing", ast := { layers := [P "eth", .alt [{ name := "ipv4" }, { name := "arp" }], P "ipv4"] },
  packet := ethIPv4TCP, expected := .illTyped "no dispatch constant for ipv4 under arp" }
vector edgeOptMissing := {
  id := "edge-opt-missing", ast := { layers := [P "eth", P "ipv4", P "udp", Pq "geneve" .opt, P "eth"] },
  packet := ethIPv4TCP, expected := .illTyped "no dispatch constant for eth under udp" }

vector edgeAltNeedsField := {
  id := "edge-alt-needs-field",
  ast := { layers := [P "eth", P "ipv4", P "udp", .alt [{ name := "geneve" }, { name := "gtp" }],
                      .alt [{ name := "ipv4" }, { name := "ipv6" }]] },
  packet := directUdp 2152 ++ gtpHdr 0 ++ ipv4 6,
  expected := .illTyped "alternative ipv4 needs a field dispatch under gtp" }

def parentEdgeVectors : List Vector := [
  edgeAltNeedsField,
  edgeMpls4, edgeMpls4Miss, edgeGtp4, edgeGtp4Miss,
  edgeUdp4, edgeUdp4Miss, edgeGeneve4, edgeGeneve4Miss,
  edgeMpls6, edgeMpls6Miss, edgeGtp6, edgeGtp6Miss,
  edgeUdp6, edgeUdp6Miss, edgeGeneve6, edgeGeneve6Miss,
  edgeQuote4, edgeQuote4Miss, edgeRedirect4, edgeQuote6,
  edgeQuote6Miss, edgeIp4In6, edgeIp4In6Miss, edgeIp6In4,
  edgeIp6In4Miss, edgeSrh6, edgeSrh6Miss, edgeLlc4,
  edgeLlc4Miss, edgeUdpOptPresent, edgeMplsOptPresent, edgeUdpOptAbsent,
  edgeMplsOptAbsent, edgeGtpOptPresent, edgeGtpOptAbsent, edgeAltIp,
  edgeAltIpMiss, edgeAltProbe, edgeAltField, edgeTcpGeneve,
  edgeArpIp, edgeDnsIp, edgeVxlanIp, edgeAltMissing,
  edgeOptMissing]

-- Encapsulation by EtherType, next protocol or UDP port (D-072) -------------

def tunnelUdp (port : Nat) (body : Packet) : Packet :=
  eth 0x0800 ++ ipv4 17 (totalLength := 28 + body.length) ++ udp 1234 port (8 + body.length) ++ body
def tunnelGeneve (proto : Nat) (body : Packet) : Packet :=
  tunnelUdp 6081 ([0, 0] ++ be 2 proto ++ be 4 0 ++ body)
def tunnelGeneveOpt (proto : Nat) (body : Packet) : Packet :=
  tunnelUdp 6081 ([2, 0] ++ be 2 proto ++ be 4 0 ++ [0x01, 0x02, 0x80, 0x01, 0, 0, 0, 42] ++ body)
def tunnelTcp : Packet := ipv4 6 (totalLength := 45) ++ tcp 12345 80 ++ payload 5
def tunnelMpls : Packet := mpls 100 1 ++ probe4

vector edgeGeneveNsh := {
  id := "edge-geneve-nsh", ast := { layers := [P "eth", P "ipv4", P "udp", P "geneve", P "nsh"] },
  packet := tunnelGeneve 0x894f (nshMd1 1 ++ tunnelTcp), expected := .accept [] }
vector edgeGeneveNshMiss := {
  id := "edge-geneve-nsh-miss", ast := { layers := [P "eth", P "ipv4", P "udp", P "geneve", P "nsh"] },
  packet := tunnelGeneve 0x0800 (nshMd1 1 ++ tunnelTcp), expected := .reject }
vector edgeNshNsh := {
  id := "edge-nsh-nsh", ast := { layers := [P "eth", P "nsh", P "nsh"] },
  packet := nshPkt (nshMd1 4 ++ nshHdr 2 1 2) tunnelTcp, expected := .accept [] }
vector edgeNshNshMiss := {
  id := "edge-nsh-nsh-miss", ast := { layers := [P "eth", P "nsh", P "nsh"] },
  packet := nshPkt (nshMd1 1 ++ nshHdr 2 1 2) tunnelTcp, expected := .reject }
vector edgeNshPlus := {
  id := "edge-nsh-plus", ast := { layers := [P "eth", Pq "nsh" .plus, P "ipv4", P "tcp"] },
  packet := nshPkt (nshMd1 4 ++ nshHdr 2 1 2) tunnelTcp, expected := .accept [] }
vector edgeGeneveMpls := {
  id := "edge-geneve-mpls", ast := { layers := [P "eth", P "ipv4", P "udp", P "geneve", P "mpls"] },
  packet := tunnelGeneve 0x8847 tunnelMpls, expected := .accept [] }
vector edgeGeneveMplsMiss := {
  id := "edge-geneve-mpls-miss", ast := { layers := [P "eth", P "ipv4", P "udp", P "geneve", P "mpls"] },
  packet := tunnelGeneve 0x0800 tunnelMpls, expected := .reject }
vector edgeIpv4Mpls := {
  id := "edge-ipv4-mpls", ast := { layers := [P "eth", P "ipv4", P "mpls"] },
  packet := eth 0x0800 ++ ipv4 137 (totalLength := 52) ++ tunnelMpls, expected := .accept [] }
vector edgeIpv4MplsMiss := {
  id := "edge-ipv4-mpls-miss", ast := { layers := [P "eth", P "ipv4", P "mpls"] },
  packet := eth 0x0800 ++ ipv4 47 (totalLength := 52) ++ tunnelMpls, expected := .reject }
vector edgeIpv6Mpls := {
  id := "edge-ipv6-mpls", ast := { layers := [P "eth", P "ipv6", P "mpls"] },
  packet := eth 0x86dd ++ ipv6 137 (payloadLength := 32) ++ tunnelMpls, expected := .accept [] }
vector edgeIpv6MplsMiss := {
  id := "edge-ipv6-mpls-miss", ast := { layers := [P "eth", P "ipv6", P "mpls"] },
  packet := eth 0x86dd ++ ipv6 47 (payloadLength := 32) ++ tunnelMpls, expected := .reject }
vector edgeSrv6Mpls := {
  id := "edge-srv6-mpls", ast := { layers := [P "eth", P "ipv6", P "srv6", P "mpls"] },
  packet := eth 0x86dd ++ ipv6 43 (payloadLength := 56) ++ srv6Hdr1 137 ++ tunnelMpls, expected := .accept [] }
vector edgeSrv6MplsMiss := {
  id := "edge-srv6-mpls-miss", ast := { layers := [P "eth", P "ipv6", P "srv6", P "mpls"] },
  packet := eth 0x86dd ++ ipv6 43 (payloadLength := 56) ++ srv6Hdr1 47 ++ tunnelMpls, expected := .reject }
vector edgeAhMpls := {
  id := "edge-ah-mpls", ast := { layers := [P "eth", P "ipv4", P "ah", P "mpls"] },
  packet := eth 0x0800 ++ ipv4 51 (totalLength := 76) ++ ahHdr 137 4 ++ tunnelMpls, expected := .accept [] }
vector edgeAhMplsMiss := {
  id := "edge-ah-mpls-miss", ast := { layers := [P "eth", P "ipv4", P "ah", P "mpls"] },
  packet := eth 0x0800 ++ ipv4 51 (totalLength := 76) ++ ahHdr 47 4 ++ tunnelMpls, expected := .reject }
vector edgeUdpMpls := {
  id := "edge-udp-mpls", ast := { layers := [P "eth", P "ipv4", P "udp", P "mpls"] },
  packet := tunnelUdp 6635 tunnelMpls, expected := .accept [] }
vector edgeUdpMplsMiss := {
  id := "edge-udp-mpls-miss", ast := { layers := [P "eth", P "ipv4", P "udp", P "mpls"] },
  packet := tunnelUdp 6636 tunnelMpls, expected := .reject }
vector edgeUdpGre := {
  id := "edge-udp-gre", ast := { layers := [P "eth", P "ipv4", P "udp", P "gre"] },
  packet := tunnelUdp 4754 (greHdr1 0x0800 ++ tunnelTcp), expected := .accept [] }
vector edgeUdpGreMiss := {
  id := "edge-udp-gre-miss", ast := { layers := [P "eth", P "ipv4", P "udp", P "gre"] },
  packet := tunnelUdp 4755 (greHdr1 0x0800 ++ tunnelTcp), expected := .reject }

vector edgeAltVlanMpls := {
  id := "edge-alt-vlan-mpls",
  ast := { layers := [P "eth", .alt [{ name := "vlan" }, { name := "mpls" }], Pq "mpls" .plus] },
  packet := eth 0x8100 ++ vlan 1 0x8847 ++ tunnelMpls, expected := .accept [] }
vector edgeAltGeneveMpls := {
  id := "edge-alt-geneve-mpls",
  ast := { layers := [P "eth", P "ipv4", P "udp", .alt [{ name := "geneve" }, { name := "mpls" }], Pq "mpls" .plus] },
  packet := tunnelUdp 6635 (mpls 99 0 ++ tunnelMpls), expected := .accept [] }

-- Only the MPLS member tests the previous label's bottom-of-stack bit.
def altVlanMplsL (q : Quant) : List Layer :=
  [P "eth", .alt [{ name := "vlan" }, { name := "mpls" }], Pq "mpls" q, P "ipv4"]
def altGeneveMplsL (q : Quant) : List Layer :=
  [P "eth", P "ipv4", P "udp", .alt [{ name := "geneve" }, { name := "mpls" }], Pq "mpls" q, P "ipv4"]

vector edgeAltVlanMplsOne := {
  id := "edge-alt-vlan-mpls-one", ast := { layers := altVlanMplsL .plus },
  packet := eth 0x8100 ++ vlan 1 0x8847 ++ tunnelMpls, expected := .accept [] }
vector edgeAltVlanMplsTwo := {
  id := "edge-alt-vlan-mpls-two", ast := { layers := altVlanMplsL .plus },
  packet := eth 0x8100 ++ vlan 1 0x8847 ++ mpls 99 0 ++ tunnelMpls, expected := .accept [] }
vector edgeAltVlanMplsContinue := {
  id := "edge-alt-vlan-mpls-continue", ast := { layers := altVlanMplsL .plus },
  packet := eth 0x8847 ++ mpls 98 0 ++ mpls 99 0 ++ tunnelMpls, expected := .accept [] }
vector edgeAltVlanMplsEnded := {
  id := "edge-alt-vlan-mpls-ended", ast := { layers := altVlanMplsL .plus },
  packet := eth 0x8847 ++ tunnelMpls, expected := .reject }
vector edgeAltVlanMplsOpt := {
  id := "edge-alt-vlan-mpls-opt", ast := { layers := altVlanMplsL .opt },
  packet := eth 0x8847 ++ tunnelMpls, expected := .accept [] }
vector edgeAltVlanMplsStar := {
  id := "edge-alt-vlan-mpls-star", ast := { layers := altVlanMplsL .star },
  packet := eth 0x8847 ++ tunnelMpls, expected := .accept [] }
vector edgeAltVlanMplsMiss := {
  id := "edge-alt-vlan-mpls-miss", ast := { layers := altVlanMplsL .plus },
  packet := eth 0x8100 ++ vlan 1 0x0800 ++ tunnelMpls, expected := .reject }
vector edgeAltVlanMplsAbsent := {
  id := "edge-alt-vlan-mpls-absent", ast := { layers := altVlanMplsL .opt },
  packet := eth 0x8100 ++ vlan 1 0x0800 ++ probe4, expected := .accept [] }
vector edgeAltVlanMplsWrong := {
  id := "edge-alt-vlan-mpls-wrong", ast := { layers := altVlanMplsL .star },
  packet := eth 0x8100 ++ vlan 1 0x86dd ++ probe4, expected := .reject }
vector edgeAltGeneveMplsOne := {
  id := "edge-alt-geneve-mpls-one", ast := { layers := altGeneveMplsL .plus },
  packet := tunnelGeneve 0x8847 tunnelMpls, expected := .accept [] }
vector edgeAltGeneveMplsTwo := {
  id := "edge-alt-geneve-mpls-two", ast := { layers := altGeneveMplsL .plus },
  packet := tunnelGeneveOpt 0x8847 (mpls 99 0 ++ tunnelMpls), expected := .accept [] }
vector edgeAltGeneveMplsContinue := {
  id := "edge-alt-geneve-mpls-continue", ast := { layers := altGeneveMplsL .plus },
  packet := tunnelUdp 6635 (mpls 98 0 ++ mpls 99 0 ++ tunnelMpls), expected := .accept [] }
vector edgeAltGeneveMplsEnded := {
  id := "edge-alt-geneve-mpls-ended", ast := { layers := altGeneveMplsL .plus },
  packet := tunnelUdp 6635 tunnelMpls, expected := .reject }
vector edgeAltGeneveMplsOpt := {
  id := "edge-alt-geneve-mpls-opt", ast := { layers := altGeneveMplsL .opt },
  packet := tunnelUdp 6635 tunnelMpls, expected := .accept [] }
vector edgeAltGeneveMplsStar := {
  id := "edge-alt-geneve-mpls-star", ast := { layers := altGeneveMplsL .star },
  packet := tunnelUdp 6635 tunnelMpls, expected := .accept [] }
vector edgeAltGeneveMplsMiss := {
  id := "edge-alt-geneve-mpls-miss", ast := { layers := altGeneveMplsL .plus },
  packet := tunnelGeneve 0x0800 tunnelMpls, expected := .reject }
vector edgeAltGeneveMplsAbsent := {
  id := "edge-alt-geneve-mpls-absent", ast := { layers := altGeneveMplsL .opt },
  packet := tunnelGeneveOpt 0x0800 probe4, expected := .accept [] }
vector edgeAltGeneveMplsWrong := {
  id := "edge-alt-geneve-mpls-wrong", ast := { layers := altGeneveMplsL .star },
  packet := tunnelGeneve 0x86dd probe4, expected := .reject }

vector edgeAltMplsMandatory := {
  id := "edge-alt-mpls-mandatory",
  ast := { layers := [P "eth", .alt [{ name := "mpls" }, { name := "vlan" }], P "mpls"] },
  packet := eth 0x8847 ++ tunnelMpls, expected := .reject,
  note := "an ended label cannot dispatch another MPLS header, even with four bytes available" }
vector edgeAltMplsRangeShort := {
  id := "edge-alt-mpls-range-short", ast := { layers := altVlanMplsL (.range 2 (some 3)) },
  packet := eth 0x8847 ++ mpls 99 0 ++ tunnelMpls, expected := .reject }
vector edgeAltMplsRangeFull := {
  id := "edge-alt-mpls-range-full", ast := { layers := altVlanMplsL (.range 2 (some 3)) },
  packet := eth 0x8100 ++ vlan 1 0x8847 ++ mpls 99 0 ++ tunnelMpls, expected := .accept [] }
vector edgeAltMplsFirst := {
  id := "edge-alt-mpls-first",
  ast := { layers := [P "eth", .alt [{ name := "mpls", preds := [.cmp (f "label") .eq (.int 42)] },
                                    { name := "vlan" }, { name := "mpls" }], Pq "mpls" .plus, P "ipv4"] },
  packet := eth 0x8847 ++ mpls 99 0 ++ tunnelMpls, expected := .reject,
  note := "D-004 commits to the first MPLS dispatch, even when its label predicate fails" }

-- A where clause tells the group's label g from the continuation x.
def altLabelledMplsL : List Layer :=
  [P "eth", .alt [{ name := "vlan", label := some "v" }, { name := "mpls", label := some "g" }],
   .proto { name := "mpls", label := some "x", quant := .opt }, P "ipv4"]
def altWhereMember : Filter := { layers := altLabelledMplsL, cond := some (.arith (fld "g" "label") .eq (k 99)) }
def altWhereNotNext : Filter := { layers := altLabelledMplsL, cond := some (.not (.arith (fld "x" "label") .eq (k 100))) }
vector edgeAltMplsWhereMember := {
  id := "edge-alt-mpls-where-member", ast := altWhereMember,
  packet := eth 0x8847 ++ mpls 99 0 ++ tunnelMpls, expected := .accept [] }
vector edgeAltMplsWhereMemberAbsent := {
  id := "edge-alt-mpls-where-member-absent", ast := altWhereMember,
  packet := eth 0x8100 ++ vlan 1 0x8847 ++ mpls 99 1 ++ probe4, expected := .reject,
  note := "label 99 belongs to the continuation; the group matched vlan" }
vector edgeAltMplsWhereNotNext := {
  id := "edge-alt-mpls-where-not-next", ast := altWhereNotNext,
  packet := eth 0x8847 ++ mpls 99 0 ++ tunnelMpls, expected := .reject }
vector edgeAltMplsWhereNotNextAbsent := {
  id := "edge-alt-mpls-where-not-next-absent", ast := altWhereNotNext,
  packet := eth 0x8847 ++ tunnelMpls, expected := .accept [],
  note := "label 100 belongs to the group; the atom on the absent continuation is false and negated" }

-- IPv4 options move the cursor, so its protocol is read from the entry.
def altIpv4MplsL : List Layer :=
  [P "eth", .alt [{ name := "ipv4" }, { name := "mpls" }], Pq "mpls" .star, P "ipv4"]
def altIpv4Opt (proto : Nat) : Packet :=
  eth 0x0800 ++ ipv4 proto (ihl := 6) (options := [1, 1, 1, 0])
vector edgeAltIpv4MplsPresent := {
  id := "edge-alt-ipv4-mpls-present", ast := { layers := altIpv4MplsL },
  packet := altIpv4Opt 137 ++ tunnelMpls, expected := .accept [] }
vector edgeAltIpv4MplsAbsent := {
  id := "edge-alt-ipv4-mpls-absent", ast := { layers := altIpv4MplsL },
  packet := altIpv4Opt 4 ++ probe4, expected := .accept [] }
vector edgeAltIpv4MplsWrong := {
  id := "edge-alt-ipv4-mpls-wrong", ast := { layers := altIpv4MplsL },
  packet := altIpv4Opt 41 ++ probe4, expected := .reject }
vector edgeAltIpv4MplsEnded := {
  id := "edge-alt-ipv4-mpls-ended", ast := { layers := altIpv4MplsL },
  packet := eth 0x8847 ++ tunnelMpls, expected := .accept [] }

def altThreeMplsL : List Layer :=
  [P "eth", .alt [{ name := "vlan" }, { name := "mpls" }, { name := "ipv4" }], Pq "mpls" .plus, P "ipv4"]
vector edgeAltThreeMplsVlan := {
  id := "edge-alt-three-mpls-vlan", ast := { layers := altThreeMplsL },
  packet := eth 0x8100 ++ vlan 1 0x8847 ++ tunnelMpls, expected := .accept [] }
vector edgeAltThreeMplsContinue := {
  id := "edge-alt-three-mpls-continue", ast := { layers := altThreeMplsL },
  packet := eth 0x8847 ++ mpls 99 0 ++ tunnelMpls, expected := .accept [] }
vector edgeAltThreeMplsEnded := {
  id := "edge-alt-three-mpls-ended", ast := { layers := altThreeMplsL },
  packet := eth 0x8847 ++ tunnelMpls, expected := .reject }
vector edgeAltThreeMplsIpv4 := {
  id := "edge-alt-three-mpls-ipv4", ast := { layers := altThreeMplsL },
  packet := altIpv4Opt 137 ++ tunnelMpls, expected := .accept [] }
vector edgeAltThreeMplsIpv4Miss := {
  id := "edge-alt-three-mpls-ipv4-miss", ast := { layers := altThreeMplsL },
  packet := altIpv4Opt 4 ++ tunnelMpls, expected := .reject }

-- Each of two mixed groups dispatches through its own matched member.
def altTwoGroupsMplsL : List Layer :=
  [P "eth", .alt [{ name := "vlan" }, { name := "mpls" }], Pq "mpls" .opt, P "ipv4", P "udp",
   .alt [{ name := "geneve" }, { name := "mpls" }], Pq "mpls" .plus, P "ipv4"]
vector edgeAltTwoGroupsMplsSecond := {
  id := "edge-alt-two-groups-mpls-second", ast := { layers := altTwoGroupsMplsL },
  packet := eth 0x8100 ++ vlan 1 0x0800 ++ (tunnelUdp 6635 (mpls 99 0 ++ tunnelMpls)).drop 14, expected := .accept [] }
vector edgeAltTwoGroupsMplsFirst := {
  id := "edge-alt-two-groups-mpls-first", ast := { layers := altTwoGroupsMplsL },
  packet := eth 0x8847 ++ mpls 98 1 ++ (tunnelGeneveOpt 0x8847 tunnelMpls).drop 14, expected := .accept [] }
vector edgeAltTwoGroupsMplsEnded := {
  id := "edge-alt-two-groups-mpls-ended", ast := { layers := altTwoGroupsMplsL },
  packet := eth 0x8100 ++ vlan 1 0x0800 ++ (tunnelUdp 6635 tunnelMpls).drop 14, expected := .reject }

vector edgeAltGeneveMplsIpv4Geneve := {
  id := "edge-alt-geneve-mpls-ipv4-geneve",
  ast := { layers := [P "eth", P "ipv4", P "udp", .alt [{ name := "geneve" }, { name := "mpls" }], P "ipv4"] },
  packet := tunnelGeneve 0x0800 tunnelTcp, expected := .accept [] }
vector edgeAltGeneveMplsIpv4Mpls := {
  id := "edge-alt-geneve-mpls-ipv4-mpls",
  ast := { layers := [P "eth", P "ipv4", P "udp", .alt [{ name := "geneve" }, { name := "mpls" }], P "ipv4"] },
  packet := tunnelUdp 6635 tunnelMpls, expected := .accept [] }
vector edgeAltGeneveMplsIpv4Miss := {
  id := "edge-alt-geneve-mpls-ipv4-miss",
  ast := { layers := [P "eth", P "ipv4", P "udp", .alt [{ name := "geneve" }, { name := "mpls" }], P "ipv4"] },
  packet := tunnelGeneve 0x86dd tunnelTcp, expected := .reject }

-- Geneve Transparent Ethernet Bridging (D-074) -------------------------------

def tunnelVxlan (body : Packet) : Packet :=
  tunnelUdp 4789 (vxlan 100 ++ body)
def tunnelInnerEthTo (dst : Nat) : Packet :=
  eth 0x0800 ++ ipv4 6 (dst := dst) (totalLength := 45) ++ tcp 12345 80 ++ payload 5
def altVxlanGeneveEthTcpL : List Layer :=
  [P "eth", P "ipv4", P "udp", .alt [{ name := "vxlan" }, { name := "geneve" }], P "eth", P "ipv4", P "tcp"]
def altGeneveVxlanEthTcpL : List Layer :=
  [P "eth", P "ipv4", P "udp", .alt [{ name := "geneve" }, { name := "vxlan" }], P "eth", P "ipv4", P "tcp"]
def altVxlanGeneveEthInnerL : List Layer :=
  [P "eth", P "ipv4", P "udp", .alt [{ name := "vxlan" }, { name := "geneve" }], P "eth",
   .proto { name := "ipv4", label := some "inner" }, P "tcp"]

vector edgeGeneveEth := {
  id := "edge-geneve-eth", ast := { layers := [P "eth", P "ipv4", P "udp", P "geneve", P "eth"] },
  packet := tunnelGeneve 0x6558 ethIPv4TCP, expected := .accept [] }
vector edgeGeneveEthMiss := {
  id := "edge-geneve-eth-miss", ast := { layers := [P "eth", P "ipv4", P "udp", P "geneve", P "eth"] },
  packet := tunnelGeneve 0x0800 ethIPv4TCP, expected := .reject }
vector edgeGeneveEthDirectIp := {
  id := "edge-geneve-eth-direct-ip", ast := { layers := [P "eth", P "ipv4", P "udp", P "geneve", P "eth"] },
  packet := tunnelGeneve 0x0800 tunnelTcp, expected := .reject }
vector edgeAltVxlanGeneveEthVxlan := {
  id := "edge-alt-vxlan-geneve-eth-vxlan", ast := { layers := altVxlanGeneveEthTcpL },
  packet := tunnelVxlan ethIPv4TCP, expected := .accept [] }
vector edgeAltVxlanGeneveEthGeneve := {
  id := "edge-alt-vxlan-geneve-eth-geneve", ast := { layers := altVxlanGeneveEthTcpL },
  packet := tunnelGeneve 0x6558 ethIPv4TCP, expected := .accept [] }
vector edgeAltVxlanGeneveEthMiss := {
  id := "edge-alt-vxlan-geneve-eth-miss", ast := { layers := altVxlanGeneveEthTcpL },
  packet := tunnelGeneve 0x0800 ethIPv4TCP, expected := .reject }
vector edgeAltGeneveVxlanEthVxlan := {
  id := "edge-alt-geneve-vxlan-eth-vxlan", ast := { layers := altGeneveVxlanEthTcpL },
  packet := tunnelVxlan ethIPv4TCP, expected := .accept [] }
vector edgeAltGeneveVxlanEthGeneve := {
  id := "edge-alt-geneve-vxlan-eth-geneve", ast := { layers := altGeneveVxlanEthTcpL },
  packet := tunnelGeneve 0x6558 ethIPv4TCP, expected := .accept [] }
vector edgeAltGeneveVxlanEthMiss := {
  id := "edge-alt-geneve-vxlan-eth-miss", ast := { layers := altGeneveVxlanEthTcpL },
  packet := tunnelGeneve 0x0800 ethIPv4TCP, expected := .reject }
vector edgeAltVxlanGeneveEthWhere := {
  id := "edge-alt-vxlan-geneve-eth-where",
  ast := { layers := altVxlanGeneveEthInnerL, cond := some (.litCmp (ff "inner" "dst") .eq (.ipv4 0xc0000201)) },
  packet := tunnelGeneveOpt 0x6558 (tunnelInnerEthTo 0xc0000201), expected := .accept [] }
vector edgeAltVxlanGeneveEthWhereMiss := {
  id := "edge-alt-vxlan-geneve-eth-where-miss",
  ast := { layers := altVxlanGeneveEthInnerL, cond := some (.litCmp (ff "inner" "dst") .eq (.ipv4 0xc0000201)) },
  packet := tunnelGeneveOpt 0x6558 (tunnelInnerEthTo 0xc0000202), expected := .reject }

-- A chain-end self edge after a group whose members are all the same protocol ----

def altMplsLabelsL (q : Quant) : List Layer :=
  [P "eth", .alt [{ name := "mpls", preds := [.cmp (f "label") .eq (.int 100)] },
                  { name := "mpls", preds := [.cmp (f "label") .eq (.int 200)] }], Pq "mpls" q, P "ipv4"]

vector edgeAltMplsSelfOptAbsent := {
  id := "edge-alt-mpls-self-opt-absent", ast := { layers := altMplsLabelsL .opt },
  packet := eth 0x8847 ++ mpls 100 1 ++ probe4, expected := .accept [] }
vector edgeAltMplsSelfOptPresent := {
  id := "edge-alt-mpls-self-opt-present", ast := { layers := altMplsLabelsL .opt },
  packet := eth 0x8847 ++ mpls 100 0 ++ mpls 5 1 ++ probe4, expected := .accept [] }
vector edgeAltMplsSelfOptMiss := {
  id := "edge-alt-mpls-self-opt-miss", ast := { layers := altMplsLabelsL .opt },
  packet := eth 0x8847 ++ mpls 200 0 ++ mpls 5 1 ++ probe4, expected := .reject,
  note := "the first member is committed on its dispatch (D-004), so its failed predicate rejects" }
vector edgeAltMplsSelfOptDeep := {
  id := "edge-alt-mpls-self-opt-deep", ast := { layers := altMplsLabelsL .opt },
  packet := eth 0x8847 ++ mpls 100 0 ++ mpls 5 0 ++ mpls 6 1 ++ probe4, expected := .reject }
vector edgeAltMplsSelfStar := {
  id := "edge-alt-mpls-self-star", ast := { layers := altMplsLabelsL .star },
  packet := eth 0x8847 ++ mpls 100 0 ++ mpls 5 0 ++ mpls 6 1 ++ probe4, expected := .accept [] }

def tunnelEdgeVectors : List Vector := [
  edgeGeneveNsh, edgeGeneveNshMiss, edgeNshNsh, edgeNshNshMiss,
  edgeGeneveMpls, edgeGeneveMplsMiss, edgeIpv4Mpls, edgeIpv4MplsMiss,
  edgeIpv6Mpls, edgeIpv6MplsMiss, edgeSrv6Mpls, edgeSrv6MplsMiss,
  edgeAhMpls, edgeAhMplsMiss, edgeUdpMpls, edgeUdpMplsMiss,
  edgeUdpGre, edgeUdpGreMiss, edgeNshPlus, edgeAltVlanMpls, edgeAltGeneveMpls,
  edgeAltVlanMplsOne, edgeAltVlanMplsTwo, edgeAltVlanMplsContinue,
  edgeAltVlanMplsEnded, edgeAltVlanMplsOpt, edgeAltVlanMplsStar,
  edgeAltVlanMplsMiss, edgeAltVlanMplsAbsent, edgeAltVlanMplsWrong,
  edgeAltGeneveMplsOne, edgeAltGeneveMplsTwo, edgeAltGeneveMplsContinue,
  edgeAltGeneveMplsEnded, edgeAltGeneveMplsOpt, edgeAltGeneveMplsStar,
  edgeAltGeneveMplsMiss, edgeAltGeneveMplsAbsent, edgeAltGeneveMplsWrong,
  edgeAltMplsMandatory, edgeAltMplsRangeShort, edgeAltMplsRangeFull, edgeAltMplsFirst,
  edgeAltMplsWhereMember, edgeAltMplsWhereMemberAbsent, edgeAltMplsWhereNotNext,
  edgeAltMplsWhereNotNextAbsent, edgeAltIpv4MplsPresent, edgeAltIpv4MplsAbsent,
  edgeAltIpv4MplsWrong, edgeAltIpv4MplsEnded, edgeAltThreeMplsVlan,
  edgeAltThreeMplsContinue, edgeAltThreeMplsEnded, edgeAltThreeMplsIpv4,
  edgeAltThreeMplsIpv4Miss, edgeAltTwoGroupsMplsSecond, edgeAltTwoGroupsMplsFirst,
  edgeAltTwoGroupsMplsEnded,
  edgeAltGeneveMplsIpv4Geneve, edgeAltGeneveMplsIpv4Mpls, edgeAltGeneveMplsIpv4Miss,
  edgeGeneveEth, edgeGeneveEthMiss, edgeGeneveEthDirectIp,
  edgeAltVxlanGeneveEthVxlan, edgeAltVxlanGeneveEthGeneve, edgeAltVxlanGeneveEthMiss,
  edgeAltGeneveVxlanEthVxlan, edgeAltGeneveVxlanEthGeneve, edgeAltGeneveVxlanEthMiss,
  edgeAltVxlanGeneveEthWhere, edgeAltVxlanGeneveEthWhereMiss,
  edgeAltMplsSelfOptAbsent, edgeAltMplsSelfOptPresent, edgeAltMplsSelfOptMiss,
  edgeAltMplsSelfOptDeep, edgeAltMplsSelfStar]

def protocolVectors : List Vector :=
  pfcpVectors ++ sctpVectors ++ arpVectors ++ nshVectors ++ erspanVectors ++ igmpVectors
    ++ ahVectors ++ pimVectors ++ vrrpVectors ++ rarpVectors ++ pppoeVectors ++ qinqStackVectors
    ++ wideFieldIntVectors ++ namedConstVectors ++ conformanceFixVectors
    ++ llcVectors ++ snapVectors ++ stpVectors ++ isisVectors
    ++ edgeExtVectors ++ lldpVectors ++ lacpVectors ++ bfdVectors
    ++ icmpAuxAndNatTVectors ++ quoteVectors
    ++ dnsVectors ++ wireguardVectors ++ ospfVectors ++ dhcpVectors ++ bgpVectors
    ++ quicVectors ++ espNullVectors ++ parentEdgeVectors ++ tunnelEdgeVectors

end Kunai
