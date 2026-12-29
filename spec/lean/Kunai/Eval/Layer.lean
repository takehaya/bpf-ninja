import Kunai.Eval.Core
import Kunai.Eval.Machine
import Kunai.Eval.Where

/-!
# Layers and chains (§13.3–§13.5, plus alternation)

Behaviours the Markdown leaves open are marked `D-NNN` (see DECISIONS.md).
-/
namespace Kunai

inductive Disp
  | ok
  | miss
  | illTyped (reason : String)

def evalEdgePred (c : Ctx) (parent : Inst) (p : EdgePred) : Except String Bool :=
  match (c.V.proto? parent.proto).bind (·.field? p.field) |>.bind (readField c.P parent) with
  | some v =>
    .ok <| match p.op with
      | .range lo hi => lo ≤ v && v ≤ hi
      | .maskEq mask val => (v &&& mask) == val
      | .maskNe mask val => (v &&& mask) != val
  | none => .error s!"dispatch field {parent.proto}.{p.field} is not declared"

def evalEdgeClause (c : Ctx) (parent : Inst) : List EdgePred → Except String Bool
  | [] => .ok true
  | p :: ps => do
    if ← evalEdgePred c parent p then evalEdgeClause c parent ps else .ok false

def evalEdgeClauses (c : Ctx) (parent : Inst) : List (List EdgePred) → Disp
  | [] => .miss
  | cl :: cls =>
    match evalEdgeClause c parent cl with
    | .ok true => .ok
    | .ok false => evalEdgeClauses c parent cls
    | .error msg => .illTyped msg

/-- `parent_dispatch(p, σ, P)`: the previous instance's dispatch edge admits
`p`. The chain root has no parent. A self-chain ends after a header whose
`CHAIN_END` field matches (mpls `s == 1`). Every non-root layer needs an edge. On a
non-self NO_CHECK edge, the child can supply the probe (D-070). -/
def dispatch (c : Ctx) (st : State) (child : String) : Disp :=
  match st.insts.getLast? with
  | none => .ok
  | some parent =>
    match c.V.edge? child parent.proto with
    | none => .illTyped s!"no dispatch constant for {child} under {parent.proto}"
    | some edge =>
      let ended := parent.proto == child &&
        match c.V.proto? child with
        | some spec =>
          match spec.chainEnd with
          | some (f, v) => ((spec.field? f).bind (readField c.P parent)) == some v
          | none => false
        | none => false
      if ended then .miss else
      match edge.kind with
      | .clauses dnf => evalEdgeClauses c parent dnf
      | .noCheck =>
        match c.V.proto? child with
        | some spec =>
          if child == parent.proto || spec.requires.isEmpty then .ok
          else
            -- D-070: the declared edge uses the child's own check. A readable
            -- header that fails it is a miss; an unreadable one falls through to bounds.
            let probe : Inst := { proto := child, off := st.cursor, len := spec.fixedLen }
            let failed := spec.requires.any fun (f, vs) =>
              match (spec.field? f).bind (readField c.P probe) with
              | some n => !vs.contains n
              | none => false
            if failed then .miss else .ok
        | none => .illTyped s!"unknown protocol {child}"

/-- E-Pred-Cmp, plus `in [...]` (D-011) and `in @set` (D-036: membership in
the host-declared set, decided by the host's lookup after the filter). The
bracket field is read on the layer's own instance with the where rules: an
absent aux or stack entry makes the predicate false (D-027, D-031), and
the value seen is the one after write-back (D-032). -/
def evalPred (c : Ctx) (spec : ProtoSpec) (inst : Inst) : Predicate → Except Stop Bool
  | .cmp f op v => do
    let r ← resolveBracket c spec f
    match ← loadRefOn c [] inst r with
    | none => pure false
    | some n => Stop.ofExcept (cmpValue r.valueField n op v)
  | .inList f vs => do
    let r ← resolveBracket c spec f
    match ← loadRefOn c [] inst r with
    | none => pure false
    | some n => vs.anyM fun
      | .range lo hi => pure (lo ≤ n && n ≤ hi)
      | v => Stop.ofExcept (cmpValue r.valueField n .eq v)
  | .optionsValid _ => pure inst.optsValid
  | .inSet f name => do
    let r ← resolveBracket c spec f
    let some s := c.H.set? name | throw (.illTyped s!"undeclared set @{name}")
    match ← loadRefOn c [] inst r with
    | none => pure false
    | some n => pure (s.members.contains n)

/-- The header part of E-Layer-Proto-1: dispatch, bounds, self-validation,
declared length, and aux-extract give the new instance. Bracket predicates
play no part in it. -/
def extractBody (c : Ctx) (st : State) (name : String) (spec : ProtoSpec) :
    Except LayerFail (Nat × List AuxView × List (Nat × Nat) × Bool × List String) := do
  match dispatch c st name with
  | .miss => throw .dispMiss
  | .illTyped r => throw (.illTyped r)
  | .ok => pure ()
  -- [E-Layer-Proto-1-Fail-Bounds] on the fixed header
  if st.cursor + spec.fixedLen > c.P.length then throw .bounds
  let fixed : Inst := { proto := name, off := st.cursor, len := spec.fixedLen }
  -- Once dispatch succeeds, a failed parser check rejects even an optional
  -- layer (D-017). A NO_CHECK probe has already handled absence (D-070).
  for (f, vs) in spec.requires do
    match (spec.field? f).bind (readField c.P fixed) with
    | some n => if !vs.contains n then throw .pred
    | none => throw .pred
  -- total_bytes(p, P, π): declared header length (D-016: below the fixed header ⇒ reject)
  let len ← match spec.lenRule with
    | none => pure spec.fixedLen
    | some r =>
      match readBytes c.P (st.cursor + r.byteOff) 1 with
      | none => throw .bounds
      | some b =>
        match r.apply b with
        | some extra => pure (spec.fixedLen + extra)
        | none => throw .pred
  -- Flag-gated optional words (gre C/K/S, `<SELF>_OPT_TRIGGER_*`): each set
  -- flag adds its bytes after the fixed header, in declaration order.
  let len ← match spec.flagTriggers with
    | [] => pure len
    | ts =>
      match readBytes c.P (st.cursor + spec.flagsByteOff) 1 with
      | none => throw .bounds
      | some flags => pure (ts.foldl (fun acc t => if flags &&& t.bitMask != 0 then acc + t.lenBytes else acc) len)
  if st.cursor + len > c.P.length then throw .bounds
  -- aux-extract(p, π, P, α) (§14.4): the parser machine walks options,
  -- extension headers, and stacks. The layer spans the declared length,
  -- its declared region (`regionCounter`) or whatever the machine consumed,
  -- whichever is longest. ⊥ is Fail-Pred,
  -- except inside a header-declared region whose faults are skipped
  -- (`regionLoop`, D-029): the region's length is known and in the packet,
  -- so a walk that fails there leaves the layer with no aux headers, as if
  -- the region held none, and the chain goes on past the region.
  match spec.machine with
    | none => pure (len, [], [], true, [])
    | some m =>
      match runMachine c.P spec m st.cursor with
      | .ok ψ => pure (max len (max ψ.cursor (ψ.regionEnd.getD 0) - st.cursor), ψ.views, ψ.patches, true, ψ.truncated)
      | .error (.regionFault e) =>
        if spec.regionSkips then pure (max len (e.getD 0 - st.cursor), [], [], false, []) else throw .pred
      | .error .reject => throw .pred
      | .error (.illTyped r) => throw (.illTyped r)

/-- The instance a layer named `name` extracts at the cursor: its length,
aux views and write-backs come from `extractBody`. -/
def extractInst (c : Ctx) (st : State) (name : String) (spec : ProtoSpec) : Except LayerFail Inst := do
  let (len, aux, patches, optsValid, truncated) ← extractBody c st name spec
  pure { proto := name, off := st.cursor, len, aux, patches, optsValid, truncated }

/-- [E-Layer-Proto-1-Fail-Pred]: every bracket predicate holds on the new
instance. A field past the packet end is a bounds failure. -/
def checkPreds (c : Ctx) (spec : ProtoSpec) (inst : Inst) : List Predicate → Except LayerFail Unit
  | [] => pure ()
  | ρ :: ρs =>
    match evalPred c spec inst ρ with
    | .error .reject => throw .bounds
    | .error (.illTyped r) => throw (.illTyped r)
    | .ok false => throw .pred
    | .ok true => checkPreds c spec inst ρs

/-- `σ ⊕ inst`: the cursor moves past the instance, which joins `π` and,
when the layer is labelled, `Λ`. -/
def State.push (st : State) (label : Option String) (inst : Inst) : State :=
  { cursor := st.cursor + inst.len, insts := st.insts ++ [inst],
    labels := match label with | some l => (l, inst) :: st.labels | none => st.labels }

/-- E-Layer-Proto-1 and its three failure rules. -/
def extract (c : Ctx) (st : State) (p : ProtoLayer) : Except LayerFail State := do
  let some spec := c.V.proto? p.name | throw (.illTyped s!"unknown protocol {p.name}")
  let inst ← extractInst c st p.name spec
  checkPreds c spec inst p.preds
  pure (st.push p.label inst)

/-- The last extracted header of a chain-end protocol must carry the end
signal once the iteration bound is reached, else the stack is deeper than
the quantifier allows ([E-Quant-Range-Fail-Overrun], D-024). No-op for
protocols without `chainEnd`. -/
def chainEnded (c : Ctx) (p : ProtoLayer) (st : State) : Bool :=
  match c.V.proto? p.name with
  | some spec =>
    match spec.chainEnd, st.insts.getLast? with
    | some (f, v), some last => ((spec.field? f).bind (readField c.P last)) == some v
    | some _, none => false
    | none, _ => true
  | none => true

/-- E-Quant-Range-Step / E-Quant-Range-Fail: greedy, no backtracking (D-002).
Only a dispatch miss stops the iteration; a bounds failure (D-005) or a
predicate failure (D-001) fails the layer, exactly as for `?`. Reaching the
bound requires the chain-end signal (D-024). -/
def iterate (c : Ctx) (p : ProtoLayer) (n : Nat) : Nat → Nat → State → Except LayerFail State
  | 0, k, st =>
    if k < n then throw (.illTyped "iteration bound below the quantifier minimum")
    else if k > 0 && !chainEnded c p st then throw .pred
    else pure st
  | fuel + 1, k, st =>
    match extract c st p with
    | .ok st' => iterate c p n fuel (k + 1) st'
    | .error .dispMiss => if k < n then throw .dispMiss else pure st
    | .error e => throw e

/-- One optional extraction ([E-Quant-Optional]): skip on a dispatch miss
only (D-005); after an extraction the chain-end signal is required (D-024),
exactly as `{0,1}` (Laws.lean: opt_eq_range). -/
def extractOpt (c : Ctx) (st : State) (p : ProtoLayer) : Except LayerFail State :=
  match extract c st p with
  | .ok st' => if chainEnded c p st' then pure st' else throw .pred
  | .error .dispMiss => pure st
  | .error e => throw e

/-- `L(q)` for one protocol layer. -/
def evalProtoLayer (c : Ctx) (st : State) (p : ProtoLayer) : Except LayerFail State := do
  let some spec := c.V.proto? p.name | throw (.illTyped s!"unknown protocol {p.name}")
  let (n, m) := quantBounds p.quant
  match p.quant with
  | .one => extract c st p
  | .opt => extractOpt c st p
  | _ =>
    let fuel := m.getD spec.maxDepth
    if fuel > chainCap then throw (.illTyped s!"chain depth {fuel} exceeds {chainCap}")
    iterate c p n fuel 0 st

/-- E-Layer-Alt-First (D-004, D-010): the first alternative whose parent
dispatch matches is committed; alternatives need a field dispatch edge. -/
def evalAlt (c : Ctx) (st : State) : List ProtoLayer → Except LayerFail State
  | [] => throw .dispMiss
  | a :: rest => do
    let some parent := st.insts.getLast? | throw (.illTyped "alternation cannot be the first layer")
    if a.quant != .one then throw (.illTyped "alternatives cannot carry quantifiers")
    let some ⟨_, _, .clauses ..⟩ := c.V.edge? a.name parent.proto
      | throw (.illTyped s!"alternative {a.name} needs a field dispatch under {parent.proto}")
    match dispatch c st a.name with
    | .ok => extract c st a
    | .miss => evalAlt c st rest
    | .illTyped r => throw (.illTyped r)

/-- E-Chain-Empty / E-Chain-Cons / E-Chain-Fail. -/
def evalChain (c : Ctx) : List Layer → State → Except LayerFail State
  | [], st => pure st
  | .proto p :: rest, st => do
    if st.insts.isEmpty && (quantBounds p.quant).1 == 0 then
      throw (.illTyped "the first layer cannot be optional")
    evalChain c rest (← evalProtoLayer c st p)
  | .alt alts :: rest, st => do evalChain c rest (← evalAlt c st alts)

end Kunai
