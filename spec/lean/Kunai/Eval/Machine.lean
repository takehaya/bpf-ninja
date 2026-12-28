import Kunai.Eval.Core

/-!
# p4lite parser machine semantics (§14, small-step)

`ψ = ⟨s, π, α⟩` is `MState`: the current state index, the cursor (absolute
byte offset into the packet), the counters, and `α` as the list of extracted
aux views. One `step` executes a state's statements and its transition.
`run` iterates with two bounds: `MAX_DEPTH` counts loop iterations
(transitions to the same or an earlier state; exhausting it accepts, as the
implementation's `bpf_loop` cap does, D-026), and a structural fuel that only
guarantees termination.
-/
namespace Kunai

structure MState where
  state : Nat
  cursor : Nat
  counters : List (String × Nat) := []
  views : List AuxView := []
  patches : List (Nat × Nat) := []
  /-- Stacks that filled up inside the declared region: further entries
  were stepped over, not kept. -/
  truncated : List String := []
  /-- Where the declared region ends, once the walk has entered it and a
  counter measures it in bytes (`ProtoSpec.regionCounter`). -/
  regionEnd : Option Nat := none
  deriving Repr, BEq, DecidableEq

/-- Reasons a machine run stops without accepting. `regionFault` is a
reject reached once the walk entered the header-declared region
(`ProtoSpec.regionLoop`); `extractBody` skips it or rejects according to
the region's `on_fault` (D-029). It carries the region's end when a
counter gave one. -/
inductive MFail
  | reject
  | regionFault (regionEnd : Option Nat)
  | illTyped (reason : String)
  deriving Repr, BEq, DecidableEq

private def MState.counter (ψ : MState) (c : String) : Nat :=
  (ψ.counters.find? (·.1 == c)).map (·.2) |>.getD 0

private def MState.setCounter (ψ : MState) (c : String) (v : Nat) : MState :=
  { ψ with counters := (c, v) :: ψ.counters.filter (·.1 != c) }

/-- The most recent view of an out parameter (option or stack). -/
def latestView (views : List AuxView) (outParam : String) : Option AuxView :=
  (views.reverse.find? (·.outParam == outParam))

def stackViews (views : List AuxView) (stack : String) : List AuxView :=
  views.filter fun v => v.outParam == stack && v.stackIdx.isSome

private def byteAt (P : Packet) (off : Nat) : Except MFail Nat :=
  match readBytes P off 1 with
  | some b => pure b
  | none => throw .reject

private def viewByte (P : Packet) (views : List AuxView) (target : String) (byteOff : Nat) : Except MFail Nat :=
  match latestView views target with
  | some v => byteAt P (v.off + byteOff)
  | none => throw (.illTyped s!"parser reads {target} before extracting it")

/-- P-Extract / P-Extract-Stack / P-Extract-Stack-Full, plus the variable
tail and write-back annotations of the extracted header. -/
private def doExtract (P : Packet) (m : Machine) (layerOff : Nat) (inRegion : Bool) (ψ : MState) (e : Extract) : Except MFail MState := do
  let stackIdx ← if e.stackPush then
      let some sd := m.stack? e.outParam | throw (.illTyped s!"unknown stack {e.outParam}")
      let k := (stackViews ψ.views e.outParam).length
      if k ≥ sd.capacity then
        -- A full stack inside the header-declared region (the region's end
        -- is known) steps over the entry and remembers it was cut; outside
        -- one it is P-Extract-Stack-Full.
        if inRegion then
          if ψ.cursor + e.bytes > P.length then throw .reject
          return { ψ with cursor := ψ.cursor + e.bytes,
                          truncated := if ψ.truncated.contains e.outParam then ψ.truncated else ψ.truncated ++ [e.outParam] }
        throw .reject
      pure (some k)
    else pure none
  if ψ.cursor + e.bytes > P.length then throw .reject
  let mut view : AuxView := { outParam := e.outParam, header := e.header, stackIdx, off := ψ.cursor, len := e.bytes }
  let mut cursor := ψ.cursor + e.bytes
  if let some (_, t) := m.tails.find? (·.1 == e.header) then
    let b ← byteAt P (view.off + t.byteOff)
    let some extra := t.apply b | throw .reject
    if cursor + extra > P.length then throw .reject
    view := { view with len := view.len + extra }
    cursor := cursor + extra
  let mut patches := ψ.patches
  if let some (_, wb) := m.writebacks.find? (·.1 == e.header) then
    let v ← byteAt P (view.off + wb.sourceByteOff)
    patches := patches ++ [(layerOff + wb.parentByteOff, v)]   -- in order: the last extension wins
  pure { ψ with cursor, views := ψ.views ++ [view], patches }

private def doCounter (P : Packet) (layerOff : Nat) (ψ : MState) : CounterOp → Except MFail MState
  | .set c len => do
    let b ← byteAt P (layerOff + len.byteOff)
    match len.apply b with
    | some v => pure (ψ.setCounter c v)
    | none => throw .reject
  | .decLiteral c n => dec c n
  | .decField c target byteOff => do dec c (← viewByte P ψ.views target byteOff)
  | .decLookahead c byteOff => do dec c (← byteAt P (ψ.cursor + byteOff))
where
  dec (c : String) (n : Nat) : Except MFail MState :=
    let cur := ψ.counter c
    if n > cur then throw .reject else pure (ψ.setCounter c (cur - n))

private def doAdvance (P : Packet) (ψ : MState) : AdvanceOp → Except MFail MState
  | .literal n => adv n
  | .field target len => do
    let b ← viewByte P ψ.views target len.byteOff
    match len.apply b with
    | some n => adv n
    | none => throw .reject
  | .lookahead len => do
    let b ← byteAt P (ψ.cursor + len.byteOff)
    match len.apply b with
    -- D-028: a length-driven advance must move past the bytes it read,
    -- else the walk makes no progress (TLV length 0 or 1).
    | some n => if n ≤ len.byteOff then throw .reject else adv n
    | none => throw .reject
where
  adv (n : Nat) : Except MFail MState :=
    if ψ.cursor + n > P.length then throw .reject else pure { ψ with cursor := ψ.cursor + n }

inductive KeyVal
  | nat (n : Nat)
  | bool (b : Bool)
  deriving Repr, BEq, DecidableEq

/-- `eval-key` (§14.3). A lookahead past the end of the packet is
unreadable (`none`): it matches only wildcards, so `(true, _)` still ends a
walk whose counter is exhausted exactly at the packet end (D-033). -/
private def evalKey (P : Packet) (ψ : MState) : SelectKey → Except MFail (Option KeyVal)
  | .field target stackLast bitOff width => do
    let view? := if stackLast then (stackViews ψ.views target).getLast? else latestView ψ.views target
    let some v := view? | throw (.illTyped s!"select reads {target} before extracting it")
    match readBits (patched P ψ.patches) (v.off * 8 + bitOff) width with
    | some n => pure (some (.nat n))
    | none => throw .reject
  | .lookahead bits => pure ((readBits P (ψ.cursor * 8) bits).map .nat)
  | .counterIsZero c => pure (some (.bool (ψ.counter c == 0)))

private def valMatches : MatchVal → Option KeyVal → Bool
  | .wild, _ => true
  | .val n, some (.nat k) => n == k
  | .bool b, some (.bool k) => b == k
  | _, _ => false

/-- TLV option sighting (D-030): when the walk dispatches on a lookahead
kind byte — the matched case names that kind and leads to the option's state
(`(false, 5): parse_sack`), which advances by length — the option's view
starts at the cursor. An option whose state extracts it gets its view from
the extract. The same kind in a case that leads elsewhere, in another loop,
is not that option. A lookahead taken after the counter ran out
(`(true, _)`) sights nothing. The latest sighting wins. -/
private def sightOptions (m : Machine) (ψ : MState) (hit : SelectCase) (keys : List SelectKey) : MState :=
  (keys.zip hit.values).foldl (fun ψ (k, v) =>
    match k, v with
    | .lookahead _, .val n =>
      match m.options.find? fun o => o.kinds.contains n && o.state.any (hit.target == .state ·) with
      | some o =>
        let bytes := ((m.header? o.header).map (·.bytes)).getD 0
        { ψ with views := ψ.views ++ [{ outParam := o.outParam, header := o.header, off := ψ.cursor, len := bytes }] }
      | none => ψ
    | _, _ => ψ) ψ

/-- P-Trans-Select: the first case whose values all match wins. -/
private def selectTarget (P : Packet) (m : Machine) (ψ : MState) (s : Select) : Except MFail (MState × Target) := do
  let keys ← s.keys.mapM (evalKey P ψ)
  match s.cases.find? fun c => c.values.length == keys.length && (c.values.zip keys).all fun (v, k) => valMatches v k with
  | some c => pure (sightOptions m ψ c s.keys, c.target)
  | none => pure (ψ, s.default)

/-- One state: statements in the loader's order (extracts, counters,
advances), then the transition. -/
def step (P : Packet) (m : Machine) (layerOff : Nat) (inRegion : Bool) (ψ : MState) (s : ParseState) : Except MFail (MState × Target) := do
  let mut ψ := ψ
  for e in s.extracts do ψ ← doExtract P m layerOff inRegion ψ e
  for c in s.counters do ψ ← doCounter P layerOff ψ c
  for a in s.advances do ψ ← doAdvance P ψ a
  match s.trans with
  | .goto t => pure (ψ, t)
  | .select sel => selectTarget P m ψ sel

/-- The declared region starts at the cursor the walk first enters its loop
state with, and ends as many bytes further as its counter then holds
(D-029). A region that ends past the packet rejects. -/
private def enterRegion (P : Packet) (counter : Option String) (ψ : MState) : Except MFail MState :=
  match counter with
  | none => pure ψ
  | some c =>
    let e := ψ.cursor + ψ.counter c
    if e > P.length then throw .reject else pure { ψ with regionEnd := some e }

/-- Runs the machine from `layerOff`. `depth` is `MAX_DEPTH`: each transition
to the same or an earlier state consumes one, and exhausting it accepts
(D-026). `fuel` is a structural bound on state entries. -/
def run (P : Packet) (m : Machine) (layerOff : Nat) (region : Option Nat) (counter : Option String) :
    Bool → Nat → Nat → MState → Except MFail MState
  | _, 0, _, _ => throw (.illTyped "parser machine exceeded its step budget")
  | inRegion, fuel + 1, depth, ψ => do
    let some s := m.states[ψ.state]? | throw (.illTyped s!"parser state {ψ.state} does not exist")
    -- the walk is inside the declared region from the region's loop state on
    let ψ ← if !inRegion && region == some ψ.state then enterRegion P counter ψ else pure ψ
    let inRegion := inRegion || region == some ψ.state
    let fault : MFail := if inRegion then .regionFault ψ.regionEnd else .reject
    let (ψ', t) ← match step P m layerOff inRegion ψ s with
      | .ok r => pure r
      | .error .reject => throw fault
      | .error e => throw e
    match t with
    | .accept => pure ψ'
    | .reject => throw fault
    | .state i =>
      if i ≤ ψ.state then
        match depth with
        | 0 => pure ψ'
        | d + 1 => run P m layerOff region counter inRegion fuel d { ψ' with state := i }
      else run P m layerOff region counter inRegion fuel depth { ψ' with state := i }

/-- `aux-extract(p, π, P, α)` (§14.4) for a layer starting at `layerOff`. -/
def runMachine (P : Packet) (spec : ProtoSpec) (m : Machine) (layerOff : Nat) : Except MFail MState :=
  run P m layerOff spec.regionLoop spec.regionCounter false (m.states.length * (spec.maxDepth + 2) + 1) spec.maxDepth { state := m.entry, cursor := layerOff }

/-! A reject counts as a region fault only once the run has reached the
region's loop state (D-029). A fault in a state before it — a header the
parser itself refuses — stays a plain reject, so `extractBody` rejects the
packet. The bundled parsers never get there (their `requires` checks run
first), so this is pinned on a two-state machine. -/

private def twoStates (first : Trans) : Machine :=
  { states := [{ name := "start", extracts := [], counters := [], advances := [], trans := first },
               { name := "walk", extracts := [], counters := [], advances := [], trans := .goto .reject }],
    entry := 0, headers := [], stacks := [], tails := [], writebacks := [] }

private def failOf : Except MFail MState → Option MFail
  | .error f => some f
  | .ok _ => none

example : failOf (run [] (twoStates (.goto .reject)) 0 (some 1) none false 4 4 { state := 0, cursor := 0 }) = some .reject := by
  decide
example : failOf (run [] (twoStates (.goto (.state 1))) 0 (some 1) none false 4 4 { state := 0, cursor := 0 }) = some (.regionFault none) := by
  decide
example : failOf (run [] (twoStates (.goto (.state 1))) 0 none none false 4 4 { state := 0, cursor := 0 }) = some .reject := by
  decide

/-! A region counted in bytes ends where its counter says when the walk
enters it, whatever changed the counter or moved the cursor before. The
machine sets `c` from the first byte, extracts a two-byte header and walks
to a reject, so its region fault carries that end. With the header counted
in, 4 declared bytes end at offset 5; with the header left out, at 7. A
region that ends past the packet is not entered. -/

private def countedRegion (mid : List CounterOp) : Machine :=
  { states := [{ name := "start", extracts := [⟨"h", "h", 1, false⟩], counters := [.set "c" ⟨0, 255, 0, 1, 0, 0⟩], advances := [], trans := .goto (.state 1) },
               { name := "mid", extracts := [⟨"o", "o", 2, false⟩], counters := mid, advances := [], trans := .goto (.state 2) },
               { name := "walk", extracts := [], counters := [], advances := [], trans := .goto .reject }],
    entry := 0, headers := [], stacks := [], tails := [], writebacks := [] }

example : failOf (run [4, 1, 1, 1, 1, 1, 1] (countedRegion [.decLiteral "c" 2]) 0 (some 2) (some "c") false 4 4 { state := 0, cursor := 0 }) = some (.regionFault (some 5)) := by
  decide
example : failOf (run [4, 1, 1, 1, 1, 1, 1] (countedRegion []) 0 (some 2) (some "c") false 4 4 { state := 0, cursor := 0 }) = some (.regionFault (some 7)) := by
  decide
example : failOf (run [4, 1, 1, 1, 1, 1] (countedRegion []) 0 (some 2) (some "c") false 4 4 { state := 0, cursor := 0 }) = some .reject := by
  decide

/-! A full stack inside the declared region steps over the entry and
records the truncation; outside one it is P-Extract-Stack-Full. The bundled
vocabulary never fills a stack outside a region (the loader requires such a
stack to hold every push), so this is pinned on a one-entry stack. -/

private def pushTwice : Machine :=
  { states := [{ name := "start", extracts := [⟨"s", "e", 1, true⟩], counters := [], advances := [], trans := .goto (.state 1) },
               { name := "again", extracts := [⟨"s", "e", 1, true⟩], counters := [], advances := [], trans := .goto .accept }],
    entry := 0, headers := [⟨"e", [], 1⟩], stacks := [{ name := "s", header := "e", capacity := 1, elemBytes := 1 }],
    tails := [], writebacks := [] }

private def truncatedOf : Except MFail MState → Option (List String)
  | .ok ψ => some ψ.truncated
  | .error _ => none

example : failOf (run [1, 2] pushTwice 0 none none false 4 4 { state := 0, cursor := 0 }) = some .reject := by
  decide
example : truncatedOf (run [1, 2] pushTwice 0 (some 0) none false 4 4 { state := 0, cursor := 0 }) = some ["s"] := by
  decide

/-! An option that several kinds lead to and no state extracts (D-030) is
sighted at the cursor for each of them, the latest sighting last, and not
for a kind that only the default sends to its state. -/

private def twoKinds : Machine :=
  { states := [{ name := "walk", extracts := [], counters := [], advances := [],
                 trans := .select { keys := [.lookahead 8], cases := [⟨[.val 0], .accept⟩, ⟨[.val 2], .state 1⟩, ⟨[.val 3], .state 1⟩], default := .state 1 } },
               { name := "parse_a", extracts := [], counters := [], advances := [.lookahead ⟨1, 255, 0, 1, 0, 0⟩], trans := .goto (.state 0) }],
    entry := 0, headers := [⟨"a_h", [], 2⟩], options := [{ outParam := "a", header := "a_h", kinds := [2, 3], state := some 1 }], stacks := [],
    tails := [], writebacks := [] }

private def sightedAt : Except MFail MState → Option (List Nat)
  | .ok ψ => some (ψ.views.map (·.off))
  | .error _ => none

example : sightedAt (run [2, 2, 3, 3, 9, 4, 2, 0] twoKinds 0 none none false 9 9 { state := 0, cursor := 0 }) = some [0, 2] := by
  decide

/-- The same kinds lead to another state from the loop at 2. -/
private def otherLoop : Machine :=
  { twoKinds with
    states := twoKinds.states ++
      [{ name := "other", extracts := [], counters := [], advances := [],
         trans := .select { keys := [.lookahead 8], cases := [⟨[.val 2], .state 3⟩], default := .accept } },
       { name := "next", extracts := [], counters := [], advances := [.literal 1], trans := .goto (.state 2) }] }

example : sightedAt (run [2, 2, 0] otherLoop 0 none none false 9 9 { state := 2, cursor := 0 }) = some [] := by
  decide

end Kunai
