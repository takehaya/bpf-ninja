import Kunai.Machine

/-!
# Vocabulary (protocol table) types

The data lives in `Kunai/VocabData.lean`, generated from
`pkg/kunai/protocols/*.p4` by `spec/lean/gen/vocab2lean` (`make lean-vocab`).
Primary header, length rule, self-validation, dispatch edges, and the p4lite
parser machine for aux headers (§14).
-/
namespace Kunai

structure FlagTrigger where
  name : String
  bitMask : Nat
  lenBytes : Nat
  deriving Repr, BEq, DecidableEq

structure ProtoSpec where
  name : String
  fields : List FieldSpec
  /-- Byte length of the fixed header (`SumBits / 8`). -/
  fixedLen : Nat
  /-- Declared total length minus the fixed header (udp-like trailers, srv6
  segments; a region counted in bytes declares its end by `regionCounter`):
  `vocab.HeaderLength`, applied to a byte of the primary header. -/
  lenRule : Option LenExpr := none
  /-- Self-validation of the start state (`select(version) { 4: …; default: reject }`):
  the field must take one of the listed values. -/
  requires : List (String × List Nat) := []
  /-- `<SELF>_CHAIN_END_<FIELD> = v`: a self-chain stops after a header whose field equals `v`. -/
  chainEnd : Option (String × Nat) := none
  /-- `<SELF>_MAX_DEPTH` (default 8): iteration bound for `+`, `*`, `{n,}` and the parser loop. -/
  maxDepth : Nat := 8
  /-- p4lite parser machine for aux headers; `none` for extract-and-accept parsers. -/
  machine : Option Machine := none
  /-- Reserved path segment for option lookups (`tcp.options.MSS.value`). -/
  optionSegment : String := "options"
  /-- The parser state that walks the header-declared region: a loop ending
  on `counter.is_zero()` for a counter the header seeds (D-029). The loop is
  closed (every other arm of its select returns to it, the exit arms are
  accept / reject), so "after entering it" and "inside the region" are the
  same, which is where the implementation catches a fault. `none` when the
  parser has no such region. -/
  regionLoop : Option Nat := none
  /-- The counter `regionLoop` ends on, when it measures what is left of the
  region in bytes: the region then ends that many bytes past the cursor the
  walk first reaches `regionLoop` with, and the layer ends no earlier. -/
  regionCounter : Option String := none
  /-- `@kunai_option_region[on_fault=skip]` (the default): a fault inside
  the region leaves the layer with no aux headers instead of rejecting. -/
  regionSkips : Bool := false
  flagsByteOff : Nat := 0
  flagTriggers : List FlagTrigger := []
  deriving Repr, BEq, DecidableEq

inductive EdgePredOp
  | range (lo hi : Nat)
  | maskEq (mask val : Nat)
  | maskNe (mask val : Nat)
  deriving Repr, BEq, DecidableEq

structure EdgePred where
  field : String
  op : EdgePredOp
  deriving Repr, BEq, DecidableEq

inductive EdgeKind
  | noCheck
  | clauses (dnf : List (List EdgePred))
  deriving Repr, BEq, DecidableEq

/-- `KUNAI_<CHILD>_<PARENT>_<FIELD> = v` (with `_ALT_*` folded into clauses),
`const bool KUNAI_<CHILD>_<PARENT> = <expr>;` (lowered to DNF clauses),
or `KUNAI_<CHILD>_<PARENT>_NO_CHECK`. -/
structure Edge where
  child : String
  parent : String
  kind : EdgeKind
  deriving Repr, BEq, DecidableEq

structure Vocab where
  protos : List ProtoSpec
  edges : List Edge
  deriving Repr, BEq, DecidableEq

def Vocab.proto? (V : Vocab) (name : String) : Option ProtoSpec :=
  V.protos.find? (·.name == name)

def Vocab.edge? (V : Vocab) (child parent : String) : Option Edge :=
  V.edges.find? fun e => e.child == child && e.parent == parent

/-- The rule `.valid` needs (D-029), in a where clause and a bracket alike:
the protocol declares an option region whose faults are skipped. `path` is
the written path before `.valid`, for the message. -/
def ProtoSpec.validRegionError? (p : ProtoSpec) (path : String) : Option String :=
  if p.regionLoop.isNone || !p.regionSkips then
    some s!"{p.name} has no option region whose faults are skipped; {path}.valid needs one (@kunai_option_region[on_fault=skip])"
  else none

def ProtoSpec.field? (p : ProtoSpec) (name : String) : Option FieldSpec :=
  p.fields.find? (·.name == name)

end Kunai
