import Std

/-! Independent bounded finite editorial assurance verifier model.
Natural-language extraction and source authenticity are outside this theorem boundary.
The CLI parses a bounded RPN representation of typed formulas for differential
checking; its parser and the Python AST decoder are not claimed formally verified.
-/
namespace AGT

abbrev World := List Bool

inductive Expr where
  | atom (i : Nat)
  | not (e : Expr)
  | and (a b : Expr)
  | or (a b : Expr)
  deriving DecidableEq, Repr

def Expr.eval : Expr → World → Bool
  | .atom i, w => w.getD i false
  | .not e, w => !(e.eval w)
  | .and a b, w => a.eval w && b.eval w
  | .or a b, w => a.eval w || b.eval w

def allWorlds : Nat → List World
  | 0 => [[]]
  | n+1 => (allWorlds n).map (false :: ·) ++ (allWorlds n).map (true :: ·)

theorem mem_allWorlds (n : Nat) (w : World) :
    w ∈ allWorlds n ↔ w.length = n := by
  induction n generalizing w with
  | zero =>
      simp [allWorlds]
  | succ n ih =>
      cases w with
      | nil => simp [allWorlds]
      | cons b rest =>
          cases b <;> simp [allWorlds, List.mem_map, ih]

def accepts (es : List Expr) (w : World) : Bool := es.all fun e => e.eval w

def possible (n : Nat) (base live : List Expr) : List World :=
  (allWorlds n).filter fun w => accepts base w && accepts live w

/-- Independent declarative meaning of a world admitted by the registry. -/
def Compatible (n : Nat) (base live : List Expr) (w : World) : Prop :=
  w.length = n ∧
    (∀ e ∈ base, e.eval w = true) ∧ (∀ e ∈ live, e.eval w = true)

theorem compatible_iff (n : Nat) (base live : List Expr) (w : World) :
    w ∈ possible n base live ↔ Compatible n base live w := by
  simp [possible, Compatible, mem_allWorlds, accepts, List.all_eq_true, Bool.and_eq_true]

inductive Verdict where
  | pass | fail | hold | inconsistent
  deriving DecidableEq, Repr

def classify (g d : Bool) : Verdict :=
  if g then (if d then .hold else .pass)
  else (if d then .fail else .inconsistent)

def verdict (worlds : List World) (q : Expr) : Verdict :=
  classify (worlds.any q.eval) (worlds.any fun w => !q.eval w)

def check (n : Nat) (base live : List Expr) (q : Expr) : Verdict :=
  verdict (possible n base live) q

theorem classify_pass_bits (g d : Bool) :
    classify g d = .pass ↔ g = true ∧ d = false := by cases g <;> cases d <;> decide

theorem classify_fail_bits (g d : Bool) :
    classify g d = .fail ↔ g = false ∧ d = true := by cases g <;> cases d <;> decide

theorem classify_hold_bits (g d : Bool) :
    classify g d = .hold ↔ g = true ∧ d = true := by cases g <;> cases d <;> decide

theorem classify_inconsistent_bits (g d : Bool) :
    classify g d = .inconsistent ↔ g = false ∧ d = false := by cases g <;> cases d <;> decide

theorem positive_exact (n : Nat) (base live : List Expr) (q : Expr) :
    (possible n base live).any q.eval = true ↔
      ∃ w, Compatible n base live w ∧ q.eval w = true := by
  simp [List.any_eq_true, compatible_iff]

theorem negative_exact (n : Nat) (base live : List Expr) (q : Expr) :
    (possible n base live).any (fun w => !q.eval w) = true ↔
      ∃ w, Compatible n base live w ∧ q.eval w = false := by
  simp [List.any_eq_true, compatible_iff, Bool.not_eq_true]

theorem false_eq_not_true (b : Bool) : b = false ↔ ¬ b = true := by
  cases b <;> decide

def G (n : Nat) (base live : List Expr) (q : Expr) : Prop :=
  ∃ w, Compatible n base live w ∧ q.eval w = true
def D (n : Nat) (base live : List Expr) (q : Expr) : Prop :=
  ∃ w, Compatible n base live w ∧ q.eval w = false

/-- Full four-way exactness over every compatible world, not a bounded test grid. -/
theorem finite_verdict_exact (n : Nat) (base live : List Expr) (q : Expr) :
    (check n base live q = .pass ↔ G n base live q ∧ ¬D n base live q) ∧
    (check n base live q = .fail ↔ ¬G n base live q ∧ D n base live q) ∧
    (check n base live q = .hold ↔ G n base live q ∧ D n base live q) ∧
    (check n base live q = .inconsistent ↔ ¬G n base live q ∧ ¬D n base live q) := by
  simp only [check, verdict, classify_pass_bits, classify_fail_bits,
    classify_hold_bits, classify_inconsistent_bits, false_eq_not_true,
    positive_exact, negative_exact, G, D]
  simp

theorem pass_is_nonvacuous (n : Nat) (base live : List Expr) (q : Expr) :
    check n base live q = .pass ↔
      (∃ w, Compatible n base live w) ∧ (∀ w, Compatible n base live w → q.eval w = true) := by
  rw [(finite_verdict_exact n base live q).1]
  unfold G D
  constructor
  · intro ⟨⟨w, hw, _⟩, hn⟩
    refine ⟨⟨w, hw⟩, ?_⟩
    intro v hv
    cases h : q.eval v with
    | true => rfl
    | false => exact False.elim (hn ⟨v, hv, h⟩)
  · intro ⟨⟨w, hw⟩, hall⟩
    exact ⟨⟨w, hw, hall w hw⟩, fun ⟨v, hv, hno⟩ => by
      have := hall v hv
      simp_all⟩

theorem fail_is_nonvacuous (n : Nat) (base live : List Expr) (q : Expr) :
    check n base live q = .fail ↔
      (∃ w, Compatible n base live w) ∧ (∀ w, Compatible n base live w → q.eval w = false) := by
  rw [(finite_verdict_exact n base live q).2.1]
  unfold G D
  constructor
  · intro ⟨hn, ⟨w, hw, _⟩⟩
    refine ⟨⟨w, hw⟩, ?_⟩
    intro v hv
    cases h : q.eval v with
    | false => rfl
    | true => exact False.elim (hn ⟨v, hv, h⟩)
  · intro ⟨⟨w, hw⟩, hall⟩
    exact ⟨fun ⟨v, hv, hy⟩ => by have := hall v hv; simp_all, ⟨w, hw, hall w hw⟩⟩

theorem inconsistent_iff_empty (n : Nat) (base live : List Expr) (q : Expr) :
    check n base live q = .inconsistent ↔ ¬ ∃ w, Compatible n base live w := by
  rw [(finite_verdict_exact n base live q).2.2.2]
  unfold G D
  constructor
  · intro ⟨ng, nd⟩ ⟨w, hw⟩
    cases h : q.eval w
    · exact nd ⟨w, hw, h⟩
    · exact ng ⟨w, hw, h⟩
  · intro h
    exact ⟨fun ⟨w, hw, _⟩ => h ⟨w, hw⟩, fun ⟨w, hw, _⟩ => h ⟨w, hw⟩⟩

/-- Canonical typed token transport; decoding arbitrary JSON is external. -/
inductive Token where
  | atom (i : Nat)
  | neg | conj | disj
  deriving DecidableEq, Repr

def tokens : Expr → List Token
  | .atom i => [.atom i]
  | .not e => tokens e ++ [.neg]
  | .and a b => tokens a ++ tokens b ++ [.conj]
  | .or a b => tokens a ++ tokens b ++ [.disj]

def runTokens : List Token → List Expr → Option (List Expr)
  | [], stack => some stack
  | .atom i :: rest, stack => runTokens rest (.atom i :: stack)
  | .neg :: rest, e :: stack => runTokens rest (.not e :: stack)
  | .conj :: rest, b :: a :: stack => runTokens rest (.and a b :: stack)
  | .disj :: rest, b :: a :: stack => runTokens rest (.or a b :: stack)
  | _, _ => none

theorem canonical_token_execution (e : Expr) (rest : List Token) (stack : List Expr) :
    runTokens (tokens e ++ rest) stack = runTokens rest (e :: stack) := by
  induction e generalizing rest stack with
  | atom i => rfl
  | not e ih => simp [tokens, List.append_assoc, ih, runTokens]
  | and a b ia ib => simp [tokens, List.append_assoc, ia, ib, runTokens]
  | or a b ia ib => simp [tokens, List.append_assoc, ia, ib, runTokens]

theorem canonical_tokens_injective (a b : Expr) (h : tokens a = tokens b) : a = b := by
  have ha := canonical_token_execution a [] []
  have hb := canonical_token_execution b [] []
  simp [runTokens] at ha hb
  rw [h] at ha
  exact (ha.symm.trans hb) |> Option.some.inj |> List.cons.inj |>.1

/-- Full fixed base, deliberately without current evidence. Nonempty requirement. -/
def equivalenceGate (n : Nat) (base : List Expr) (reference candidate : Expr) : Bool :=
  let worlds := possible n base []
  !worlds.isEmpty && worlds.all (fun w => decide (reference.eval w = candidate.eval w))

theorem accepted_rule_equivalence (n : Nat) (base : List Expr) (reference candidate : Expr) :
    equivalenceGate n base reference candidate = true ↔
      (∃ w, Compatible n base [] w) ∧
        ∀ w, Compatible n base [] w → reference.eval w = candidate.eval w := by
  simp [equivalenceGate, Bool.and_eq_true, List.all_eq_true, Bool.not_eq_true,
    List.isEmpty_eq_false_iff, ← compatible_iff]
  intro _
  constructor
  · exact List.exists_mem_of_ne_nil _
  · intro ⟨w, hm⟩ hn
    rw [hn] at hm
    simp at hm

/-- Removing live constraints cannot remove any admitted world. -/
theorem withdraw_world_inclusion (n : Nat) (base old remaining : List Expr)
    (hsub : remaining ⊆ old) (w : World) :
    Compatible n base old w → Compatible n base remaining w := by
  intro h
  exact ⟨h.1, h.2.1, fun e he => h.2.2 e (hsub he)⟩

theorem withdraw_preserves_possible_polarities (n : Nat) (base old remaining : List Expr)
    (hsub : remaining ⊆ old) (q : Expr) :
    (G n base old q → G n base remaining q) ∧ (D n base old q → D n base remaining q) := by
  constructor <;> intro ⟨w, hw, hq⟩ <;>
    exact ⟨w, withdraw_world_inclusion n base old remaining hsub w hw, hq⟩

theorem withdraw_pass_transition (n : Nat) (base old remaining : List Expr)
    (hsub : remaining ⊆ old) (q : Expr) (hp : check n base old q = .pass) :
    check n base remaining q = .pass ∨ check n base remaining q = .hold := by
  have hg := (withdraw_preserves_possible_polarities n base old remaining hsub q).1
    ((finite_verdict_exact n base old q).1.mp hp).1
  classical
  by_cases hd : D n base remaining q
  · exact Or.inr ((finite_verdict_exact n base remaining q).2.2.1.mpr ⟨hg, hd⟩)
  · exact Or.inl ((finite_verdict_exact n base remaining q).1.mpr ⟨hg, hd⟩)

theorem withdraw_fail_transition (n : Nat) (base old remaining : List Expr)
    (hsub : remaining ⊆ old) (q : Expr) (hp : check n base old q = .fail) :
    check n base remaining q = .fail ∨ check n base remaining q = .hold := by
  have hd := (withdraw_preserves_possible_polarities n base old remaining hsub q).2
    ((finite_verdict_exact n base old q).2.1.mp hp).2
  classical
  by_cases hg : G n base remaining q
  · exact Or.inr ((finite_verdict_exact n base remaining q).2.2.1.mpr ⟨hg, hd⟩)
  · exact Or.inl ((finite_verdict_exact n base remaining q).2.1.mpr ⟨hg, hd⟩)

theorem withdraw_hold_transition (n : Nat) (base old remaining : List Expr)
    (hsub : remaining ⊆ old) (q : Expr) (hp : check n base old q = .hold) :
    check n base remaining q = .hold := by
  have h := (finite_verdict_exact n base old q).2.2.1.mp hp
  have m := withdraw_preserves_possible_polarities n base old remaining hsub q
  exact (finite_verdict_exact n base remaining q).2.2.1.mpr ⟨m.1 h.1, m.2 h.2⟩

/-- Genuine AND→OR mutation: the same observed ¬C can appear to prove no
inputs if C's rule is changed from conjunction to disjunction. -/
def a : Expr := .atom 0
def b : Expr := .atom 1
def c : Expr := .atom 2
def iffExpr (x y : Expr) : Expr := .or (.and x y) (.and (.not x) (.not y))
def strict : Expr := .and (.not a) (.not b)
def refRule : Expr := iffExpr c (.and a b)
def mutatedRule : Expr := iffExpr c (.or a b)

theorem and_or_real_counterexample :
    check 3 [refRule] [.not c] strict = .hold ∧
    check 3 [mutatedRule] [.not c] strict = .pass ∧
    equivalenceGate 3 [] refRule mutatedRule = false := by decide

theorem closed_examples :
    check 2 [] [a] (.and a b) = .hold ∧
    check 2 [] [a] (.or a b) = .pass ∧
    check 2 [] [a, .not a] a = .inconsistent ∧
    check 2 [] [.not a] a = .fail ∧
    check 2 [] [a, a] a = .pass ∧
    check 2 [] [a] a = .pass ∧
    check 2 [] [] a = .hold ∧
    check 2 [] [] (.and a (.not a)) = .fail := by decide

/-! Portable receipt protocol — abstract public replay layer.
Booleans for schema validity, exact article binding, cryptographic signatures,
issuer/key trust, source grounding and coverage are external premises. This
model does not prove UTF-8/JSON/crypto, HTTP, key management, storage, clocks
or natural-language extraction. Status acceptance is only relative to a
supplied signed snapshot, time and known minimum sequence, not a proof of
global revocation absence or source freshness. -/

def Expr.inBounds (n : Nat) : Expr → Bool
  | .atom i => decide (i < n)
  | .not e => e.inBounds n
  | .and a b => a.inBounds n && b.inBounds n
  | .or a b => a.inBounds n && b.inBounds n

structure RuleReplay where
  atomCount : Nat
  reference : Expr
  candidate : Expr

/-- Recompute the two distinct checks used for a structured claim: semantic
equivalence on the full base, then implication conditioned by the reference.
Decoder/resource limits on the external AST are additional premises. -/
def replayRule (r : RuleReplay) : Bool :=
  decide (r.atomCount ≤ 12) &&
  r.reference.inBounds r.atomCount && r.candidate.inBounds r.atomCount &&
  equivalenceGate r.atomCount [] r.reference r.candidate &&
  decide (check r.atomCount [] [r.reference] r.candidate = .pass)

theorem replay_rule_sound (r : RuleReplay) (h : replayRule r = true) :
    r.atomCount ≤ 12 ∧
    r.reference.inBounds r.atomCount = true ∧ r.candidate.inBounds r.atomCount = true ∧
    (∃ w, Compatible r.atomCount [] [] w) ∧
    (∀ w, Compatible r.atomCount [] [] w →
      r.reference.eval w = r.candidate.eval w) ∧
    (∃ w, Compatible r.atomCount [] [r.reference] w) ∧
    (∀ w, Compatible r.atomCount [] [r.reference] w → r.candidate.eval w = true) := by
  have hh : r.atomCount ≤ 12 ∧
      r.reference.inBounds r.atomCount = true ∧ r.candidate.inBounds r.atomCount = true ∧
      equivalenceGate r.atomCount [] r.reference r.candidate = true ∧
      check r.atomCount [] [r.reference] r.candidate = .pass := by
    simpa [replayRule, Bool.and_eq_true, and_assoc] using h
  have eqv := (accepted_rule_equivalence r.atomCount [] r.reference r.candidate).mp hh.2.2.2.1
  have imp := (pass_is_nonvacuous r.atomCount [] [r.reference] r.candidate).mp hh.2.2.2.2
  exact ⟨hh.1, hh.2.1, hh.2.2.1, eqv.1, eqv.2, imp.1, imp.2⟩

/-- Enumerate atom occurrences. These indices represent the validated public
wire names p1..pN minus one, not natural-language propositions. -/
def Expr.atomIds : Expr → List Nat
  | .atom i => [i]
  | .not e => e.atomIds
  | .and a b => a.atomIds ++ b.atomIds
  | .or a b => a.atomIds ++ b.atomIds

theorem inBounds_iff (n : Nat) (e : Expr) :
    e.inBounds n = true ↔ ∀ i ∈ e.atomIds, i < n := by
  induction e with
  | atom i => simp [Expr.inBounds, Expr.atomIds]
  | not e h => simpa [Expr.inBounds, Expr.atomIds] using h
  | and a b ha hb =>
      simp [Expr.inBounds, Expr.atomIds, Bool.and_eq_true, ha, hb, List.mem_append]
      constructor
      · intro ⟨h1, h2⟩ i hi
        rcases hi with hi | hi
        · exact h1 i hi
        · exact h2 i hi
      · intro h
        exact ⟨fun i hi => h i (Or.inl hi), fun i hi => h i (Or.inr hi)⟩
  | or a b ha hb =>
      simp [Expr.inBounds, Expr.atomIds, Bool.and_eq_true, ha, hb, List.mem_append]
      constructor
      · intro ⟨h1, h2⟩ i hi
        rcases hi with hi | hi
        · exact h1 i hi
        · exact h2 i hi
      · intro h
        exact ⟨fun i hi => h i (Or.inl hi), fun i hi => h i (Or.inr hi)⟩

/-- The public wire's dense atom names and candidate subset are explicit
checks on canonical typed indices. Name parsing, label identity, AST shape and
size, and receipt-wide work limits remain external validation premises. -/
def denseAtomGate (r : RuleReplay) : Bool :=
  (List.range r.atomCount).all (fun i => r.reference.atomIds.contains i) &&
    r.candidate.atomIds.all (fun i => r.reference.atomIds.contains i)

def wireReplayRule (r : RuleReplay) : Bool := replayRule r && denseAtomGate r

/-- Accepted typed replay implies exact dense reference support and no
candidate atoms outside that support as well as the two semantic checks. -/
theorem wire_replay_sound (r : RuleReplay) (ok : wireReplayRule r = true) :
    replayRule r = true ∧
    (∀ i, i ∈ r.reference.atomIds ↔ i < r.atomCount) ∧
    (∀ i ∈ r.candidate.atomIds, i ∈ r.reference.atomIds) := by
  have h : replayRule r = true ∧
      (∀ i, i < r.atomCount → i ∈ r.reference.atomIds) ∧
      (∀ i ∈ r.candidate.atomIds, i ∈ r.reference.atomIds) := by
    simpa [wireReplayRule, denseAtomGate, Bool.and_eq_true, and_assoc,
      List.all_eq_true, List.mem_range] using ok
  have bounds := (inBounds_iff r.atomCount r.reference).mp (replay_rule_sound r h.1).2.1
  exact ⟨h.1, fun i => ⟨bounds i, h.2.1 i⟩, h.2.2⟩

theorem mutation_rejected : wireReplayRule ⟨3, refRule, mutatedRule⟩ = false := by decide

structure ClaimReplay where
  structured : Bool
  rules : List RuleReplay

def claimReplayGate (c : ClaimReplay) : Bool :=
  (if c.structured then !c.rules.isEmpty else c.rules.isEmpty) &&
    c.rules.all wireReplayRule

theorem required_formal_replay (c : ClaimReplay)
    (ok : claimReplayGate c = true) (required : c.structured = true) :
    c.rules ≠ [] ∧ ∀ r ∈ c.rules, wireReplayRule r = true := by
  simpa [claimReplayGate, required, Bool.and_eq_true, Bool.not_eq_true,
    List.isEmpty_eq_false_iff, List.all_eq_true] using ok


/-- A claim outside the structured track carries no finite replay result. -/
theorem nonstructured_without_rules (c : ClaimReplay)
    (ok : claimReplayGate c = true) (outside : c.structured = false) :
    c.rules = [] := by
  have h : c.rules.isEmpty = true ∧ c.rules.all wireReplayRule = true := by
    simpa [claimReplayGate, outside, Bool.and_eq_true] using ok
  cases hs : c.rules with
  | nil => rfl
  | cons r rs => simp [hs] at h

/-- Receipt lifecycle (not four-valued logical verdict). -/
inductive ReceiptState where
  | active | revoked | superseded | reviewRequired
  deriving DecidableEq, Repr

/-- Verification result (not the receipt's verdict and not its state).
A valid result means only valid relative to supplied inputs and snapshot. -/
inductive VerificationOutcome where
  | valid | invalid | unknown
  deriving DecidableEq, Repr

/-- Abstract equality of opaque IDs, digest and trusted issuer/key IDs. -/
structure ReceiptIdentity where
  articleId : Nat
  receiptId : Nat
  payloadDigest : Nat
  issuer : Nat
  keyId : Nat
  deriving DecidableEq, Repr

/-- Times are abstract ordered natural-number units. The adapter checks
wire format, positive bounded sequence, maximum snapshot TTL, and other
status schema requirements before providing this typed input. -/
structure StatusSnapshot where
  receipt : ReceiptIdentity
  signatureAndTrustOk : Bool
  state : ReceiptState
  sequence : Nat
  asOf : Nat
  validUntil : Nat

def statusGate (r : ReceiptIdentity) (issuedAt atTime : Nat)
    (minSequence : Option Nat) (s : StatusSnapshot) : Bool :=
  s.signatureAndTrustOk && decide (s.receipt = r) &&
  decide (s.sequence ≥ minSequence.getD 0) &&
  decide (issuedAt ≤ s.asOf) && decide (s.asOf ≤ atTime) &&
  decide (atTime < s.validUntil)

theorem status_gate_sound (r : ReceiptIdentity) (issuedAt atTime : Nat)
    (minSequence : Option Nat) (s : StatusSnapshot)
    (ok : statusGate r issuedAt atTime minSequence s = true) :
    s.signatureAndTrustOk = true ∧ s.receipt = r ∧
    minSequence.getD 0 ≤ s.sequence ∧ issuedAt ≤ s.asOf ∧
    s.asOf ≤ atTime ∧ atTime < s.validUntil := by
  simpa [statusGate, Bool.and_eq_true, and_assoc] using ok

def verifyStatus (r : ReceiptIdentity) (issuedAt atTime : Nat)
    (minSequence : Option Nat) (status : Option StatusSnapshot) : VerificationOutcome :=
  match status with
  | none => .unknown
  | some s =>
      if statusGate r issuedAt atTime minSequence s then
        if s.state = .active then .valid else .invalid
      else .unknown

theorem status_valid_iff (r : ReceiptIdentity) (issuedAt atTime : Nat)
    (minSequence : Option Nat) (status : Option StatusSnapshot) :
    verifyStatus r issuedAt atTime minSequence status = .valid ↔
      ∃ s, status = some s ∧ statusGate r issuedAt atTime minSequence s = true ∧
        s.state = .active := by
  cases status with
  | none => simp [verifyStatus]
  | some s =>
      by_cases h : statusGate r issuedAt atTime minSequence s = true <;>
        by_cases a : s.state = .active <;> simp [verifyStatus, h, a]

theorem missing_status_unknown (r : ReceiptIdentity) (issuedAt atTime : Nat)
    (minSequence : Option Nat) :
    verifyStatus r issuedAt atTime minSequence none = .unknown := by rfl

theorem expired_status_unknown (r : ReceiptIdentity) (issuedAt atTime : Nat)
    (minSequence : Option Nat) (s : StatusSnapshot)
    (expired : s.validUntil ≤ atTime) :
    verifyStatus r issuedAt atTime minSequence (some s) = .unknown := by
  simp [verifyStatus, statusGate, Nat.not_lt.mpr expired]

theorem rollback_status_unknown (r : ReceiptIdentity) (issuedAt atTime floor : Nat)
    (s : StatusSnapshot) (older : s.sequence < floor) :
    verifyStatus r issuedAt atTime (some floor) (some s) = .unknown := by
  simp [verifyStatus, statusGate, Nat.not_le.mpr older]

theorem nonactive_status_not_valid (r : ReceiptIdentity) (issuedAt atTime : Nat)
    (minSequence : Option Nat) (s : StatusSnapshot) (inactive : s.state ≠ .active) :
    verifyStatus r issuedAt atTime minSequence (some s) ≠ .valid := by
  intro h
  have hh := (status_valid_iff r issuedAt atTime minSequence (some s)).mp h
  rcases hh with ⟨other, heq, _, ha⟩
  exact inactive ((Option.some.inj heq) ▸ ha)

/-- The schemaAndCoverageOk flag denotes *all* external receipt structure
checks (not semantic completeness). Signature/trust and article matches
are supplied by external validators. -/
structure PublicationInput where
  receipt : ReceiptIdentity
  issuedAt : Nat
  result : Verdict
  demo : Bool
  signatureAndTrustOk : Bool
  schemaAndCoverageOk : Bool
  articleMatches : Option Bool
  claims : List ClaimReplay

def publicationReceiptGate (x : PublicationInput) : Bool :=
  x.signatureAndTrustOk && x.schemaAndCoverageOk && !x.demo &&
  decide (x.result = .pass) && !x.claims.isEmpty && x.claims.all claimReplayGate

def verifyPublication (x : PublicationInput) (atTime : Nat)
    (minSequence : Option Nat) (status : Option StatusSnapshot) : VerificationOutcome :=
  if publicationReceiptGate x then
    match x.articleMatches with
    | none => .unknown
    | some false => .invalid
    | some true => verifyStatus x.receipt x.issuedAt atTime minSequence status
  else .invalid

theorem publication_valid_iff (x : PublicationInput) (atTime : Nat)
    (minSequence : Option Nat) (status : Option StatusSnapshot) :
    verifyPublication x atTime minSequence status = .valid ↔
      publicationReceiptGate x = true ∧ x.articleMatches = some true ∧
      ∃ s, status = some s ∧ statusGate x.receipt x.issuedAt atTime minSequence s = true ∧
        s.state = .active := by
  by_cases h : publicationReceiptGate x = true
  · cases a : x.articleMatches with
    | none => simp [verifyPublication, h, a]
    | some b =>
        cases b <;> simp [verifyPublication, h, a, status_valid_iff]
  · simp [verifyPublication, h]

theorem publication_valid_requires_replay (x : PublicationInput) (atTime : Nat)
    (minSequence : Option Nat) (status : Option StatusSnapshot)
    (ok : verifyPublication x atTime minSequence status = .valid) :
    x.demo = false ∧ x.result = .pass ∧ x.articleMatches = some true ∧
    x.signatureAndTrustOk = true ∧ x.schemaAndCoverageOk = true ∧
    x.claims ≠ [] ∧ ∀ c ∈ x.claims, claimReplayGate c = true := by
  have hp := (publication_valid_iff x atTime minSequence status).mp ok
  have hg : x.signatureAndTrustOk = true ∧ x.schemaAndCoverageOk = true ∧
      x.demo = false ∧ x.result = .pass ∧ x.claims ≠ [] ∧
      ∀ c ∈ x.claims, claimReplayGate c = true := by
    simpa [publicationReceiptGate, Bool.and_eq_true, Bool.not_eq_true,
      List.isEmpty_eq_false_iff, List.all_eq_true, and_assoc] using hp.1
  exact ⟨hg.2.2.1, hg.2.2.2.1, hp.2.1, hg.1, hg.2.1, hg.2.2.2.2.1, hg.2.2.2.2.2⟩

theorem publication_without_status_not_valid (x : PublicationInput) (atTime : Nat)
    (minSequence : Option Nat) :
    verifyPublication x atTime minSequence none ≠ .valid := by
  simp [publication_valid_iff]

/-- Concrete regression examples for the public abstract replay gates. -/
def sampleIdentity : ReceiptIdentity := ⟨1, 2, 3, 4, 5⟩
def sampleStatus : StatusSnapshot := ⟨sampleIdentity, true, .active, 7, 12, 20⟩
def samplePublication : PublicationInput :=
  ⟨sampleIdentity, 10, .pass, false, true, true, some true,
    [⟨true, [⟨2, .and a b, .and a b⟩]⟩]⟩

theorem receipt_protocol_examples :
    wireReplayRule ⟨2, .and a b, .and a b⟩ = true ∧
    wireReplayRule ⟨2, .and a b, .or a b⟩ = false ∧
    wireReplayRule ⟨1, .and a (.not a), .and a (.not a)⟩ = false ∧
    wireReplayRule ⟨3, .and a b, .and a b⟩ = false ∧
    wireReplayRule ⟨2, a, .and a (.or a (.not b))⟩ = false ∧
    claimReplayGate ⟨true, []⟩ = false ∧
    claimReplayGate ⟨false, []⟩ = true ∧
    verifyPublication samplePublication 15 (some 7) (some sampleStatus) = .valid ∧
    verifyPublication {samplePublication with demo := true} 15 (some 7) (some sampleStatus) = .invalid ∧
    verifyPublication {samplePublication with articleMatches := none} 15 (some 7) (some sampleStatus) = .unknown ∧
    verifyPublication {samplePublication with articleMatches := some false} 15 (some 7) (some sampleStatus) = .invalid ∧
    verifyPublication samplePublication 20 (some 7) (some sampleStatus) = .unknown ∧
    verifyPublication samplePublication 15 (some 8) (some sampleStatus) = .unknown ∧
    verifyPublication samplePublication 15 (some 7)
      (some {sampleStatus with state := .revoked}) = .invalid ∧
    verifyPublication samplePublication 15 (some 7)
      (some {sampleStatus with asOf := 16}) = .unknown ∧
    verifyPublication samplePublication 15 (some 7)
      (some {sampleStatus with signatureAndTrustOk := false}) = .unknown ∧
    verifyPublication samplePublication 15 (some 7)
      (some {sampleStatus with receipt := {sampleIdentity with payloadDigest := 99}}) = .unknown ∧
    verifyPublication samplePublication 15 (some 7)
      (some {sampleStatus with state := .superseded}) = .invalid ∧
    verifyPublication samplePublication 15 (some 7)
      (some {sampleStatus with state := .reviewRequired}) = .invalid := by decide

#print axioms mem_allWorlds
#print axioms compatible_iff
#print axioms finite_verdict_exact
#print axioms pass_is_nonvacuous
#print axioms fail_is_nonvacuous
#print axioms inconsistent_iff_empty
#print axioms canonical_token_execution
#print axioms canonical_tokens_injective
#print axioms accepted_rule_equivalence
#print axioms withdraw_world_inclusion
#print axioms withdraw_preserves_possible_polarities
#print axioms withdraw_pass_transition
#print axioms withdraw_fail_transition
#print axioms withdraw_hold_transition
#print axioms and_or_real_counterexample
#print axioms closed_examples
#print axioms replay_rule_sound
#print axioms inBounds_iff
#print axioms wire_replay_sound
#print axioms mutation_rejected
#print axioms required_formal_replay
#print axioms nonstructured_without_rules
#print axioms status_gate_sound
#print axioms status_valid_iff
#print axioms missing_status_unknown
#print axioms expired_status_unknown
#print axioms rollback_status_unknown
#print axioms nonactive_status_not_valid
#print axioms publication_valid_iff
#print axioms publication_valid_requires_replay
#print axioms publication_without_status_not_valid
#print axioms receipt_protocol_examples

end AGT

/-! Executable reference CLI. Each input line:
 C|atom_count|base expressions separated by ;|live evidence expressions separated by ;|claim
 R|atom_count|base expressions separated by ;|candidate|reference
 P|atom_count||candidate|reference (public replay including dense atom domain)
 An expression is whitespace-separated RPN: i0 i1 and, i0 not, etc.
 Python's validated n-ary AST is translated to binary associative RPN. The
 conversion, this decoder and the transport are tested, not formally proved.
-/
namespace AGT

def parseRPN (n : Nat) (raw : String) : Option Expr := do
  if raw.length > 10000 then none else
  let toks := raw.trim.splitOn " "
  if toks.length > 512 then none else
  let program ← toks.mapM (fun token => do
    if token.startsWith "i" then
      let i ← (token.drop 1).toNat?
      if i < n then some (Token.atom i) else none
    else if token == "not" then some .neg
    else if token == "and" then some .conj
    else if token == "or" then some .disj
    else none)
  let stk ← runTokens program []
  match stk with
  | [e] => some e
  | _ => none

def parseMany (n : Nat) (raw : String) : Option (List Expr) :=
  if raw.isEmpty then some [] else
    let xs := raw.splitOn ";"
    if xs.length > 40 then none else xs.mapM (parseRPN n)

def verdictLabel : Verdict → String
  | .pass => "PASS"
  | .fail => "FAIL"
  | .hold => "HOLD"
  | .inconsistent => "INCONSISTENT"

def runLine (s : String) : Option String := do
  match s.splitOn "|" with
  | [mode, rawN, rawBase, rawInput, rawReference] =>
    let n ← rawN.toNat?
    if n > 12 then none else
    let base ← parseMany n rawBase
    let reference ← parseRPN n rawReference
    let baseWorlds := possible n base []
    if baseWorlds.isEmpty then none else
    if mode == "C" then
      let live ← parseMany n rawInput
      let worlds := possible n base live
      some (verdictLabel (check n base live reference) ++ " " ++
        toString baseWorlds.length ++ " " ++ toString worlds.length)
    else if mode == "R" then
      let candidate ← parseRPN n rawInput
      some ((if equivalenceGate n base reference candidate then "PASS" else "FAIL") ++ " " ++
        toString baseWorlds.length)
    else if mode == "P" then
      if !base.isEmpty then none else
      let candidate ← parseRPN n rawInput
      some (if wireReplayRule ⟨n, reference, candidate⟩ then "PASS" else "FAIL")
    else none
  | _ => none

end AGT

def main (args : List String) : IO UInt32 := do
  match args with
  | [inputPath] =>
      let data ← IO.FS.readFile inputPath
      for line in data.splitOn "\n" do
        if !line.trim.isEmpty then
          IO.println ("AGT_RESULT " ++ (AGT.runLine line.trim).getD "ERROR")
      return 0
  | _ =>
      IO.eprintln "Usage: lean --run lean/EditorialVerifier.lean input.txt"
      return 2

namespace AGTEvidence

/-- Abstract public annex coverage, relative only to declared IDs/locators. -/
def coverageGate (registered disclosed : List Nat) : Bool :=
  registered.all (fun i => disclosed.contains i) &&
    disclosed.all (fun i => registered.contains i)

theorem coverageGate_exact (registered disclosed : List Nat) :
    coverageGate registered disclosed = true ↔
      (∀ i ∈ registered, i ∈ disclosed) ∧ (∀ i ∈ disclosed, i ∈ registered) := by
  simp [coverageGate, Bool.and_eq_true, List.all_eq_true, List.contains_iff_mem]

theorem omitted_registered_rejected (registered disclosed : List Nat) (i : Nat)
    (h : i ∈ registered) (missing : i ∉ disclosed) :
    coverageGate registered disclosed = false := by
  cases hc : coverageGate registered disclosed with
  | false => rfl
  | true =>
    exact False.elim (missing ((coverageGate_exact registered disclosed).mp hc |>.1 i h))

/-- Exact order/count of signed locators is required. -/
def locatorGate (registered disclosed : List Nat) : Bool := registered == disclosed

theorem locatorGate_exact (registered disclosed : List Nat) :
    locatorGate registered disclosed = true ↔ registered = disclosed := by
  simp [locatorGate]

#print axioms coverageGate_exact
#print axioms omitted_registered_rejected
#print axioms locatorGate_exact

end AGTEvidence
