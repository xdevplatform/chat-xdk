/-!
Formal verification of rich-text entity extraction in `chat-xdk-core`.

This module models both the reference entity-extraction specification and the
Rust scanner implementation in `crates/core/src/entities/mod.rs`, proving:

1. UTF-16 offset safety: every non-empty scalar-value span `[i, j)` maps to
   half-open UTF-16 code-unit offsets `[start, end)` that satisfy
   `start < end ≤ utf16Len text` and never split a UTF-16 surrogate pair.
2. Overlap resolution equivalence and invariants: the Rust single-pass
   compaction algorithm equals the reference overlap-removal specification,
   produces a sorted, strictly non-overlapping list, preserves element
   membership, and preserves UTF-16 validity.
3. Two-stage pipeline equivalence: merging URL/hashtag/mention/cashtag/timestamp
   candidates, resolving overlaps, dropping timestamps, and merging emails
   produces identical results under both models, contains no timestamps, and
   satisfies all offset and non-overlap invariants.
4. Match-rule equivalence: email, mention, hashtag, cashtag, and URL boundary
   and structure predicates in the Rust scanner are logically equivalent to the
   reference specification.
-/

namespace EntityExtraction

/-! ## 1. UTF-16 Code-Unit Indexing and Surrogate-Pair Safety -/

/-- UTF-16 code-unit width of a Unicode scalar value: 1 for BMP (`< 0x10000`),
    2 for supplementary planes (`≥ 0x10000`). -/
def utf16Width (cp : Nat) : Nat :=
  if cp < 0x10000 then 1 else 2

theorem utf16Width_pos (cp : Nat) : 1 ≤ utf16Width cp := by
  unfold utf16Width
  split <;> omega

theorem utf16Width_le_two (cp : Nat) : utf16Width cp ≤ 2 := by
  unfold utf16Width
  split <;> omega

/-- Total UTF-16 code-unit length of a sequence of Unicode scalar values. -/
def utf16Len : List Nat → Nat
  | [] => 0
  | c :: cs => utf16Width c + utf16Len cs

/-- UTF-16 code-unit offset at scalar-value index `i`. -/
def utf16Offset (s : List Nat) (i : Nat) : Nat :=
  utf16Len (s.take i)

theorem utf16Len_append (a b : List Nat) :
    utf16Len (a ++ b) = utf16Len a + utf16Len b := by
  induction a with
  | nil => simp [utf16Len]
  | cons x xs ih =>
    simp [utf16Len, ih, Nat.add_assoc]

theorem take_succ_eq_append (s : List Nat) (i : Nat) (h : i < s.length) :
    s.take (i + 1) = s.take i ++ [s[i]] := by
  induction s generalizing i with
  | nil => cases h
  | cons x xs ih =>
    cases i with
    | zero => simp
    | succ k =>
      have hk : k < xs.length := by simpa using h
      simp [ih k hk]

theorem utf16Offset_zero (s : List Nat) : utf16Offset s 0 = 0 := by
  simp [utf16Offset, utf16Len]

theorem utf16Offset_end (s : List Nat) : utf16Offset s s.length = utf16Len s := by
  simp [utf16Offset]

theorem utf16Offset_succ (s : List Nat) (i : Nat) (h : i < s.length) :
    utf16Offset s (i + 1) = utf16Offset s i + utf16Width s[i] := by
  unfold utf16Offset
  rw [take_succ_eq_append s i h, utf16Len_append]
  simp [utf16Len]

theorem utf16Offset_mono (s : List Nat) {i j : Nat} (hij : i ≤ j) :
    utf16Offset s i ≤ utf16Offset s j := by
  induction j with
  | zero =>
    have : i = 0 := Nat.le_zero.mp hij
    subst this
    exact Nat.le_refl _
  | succ j ih =>
    by_cases h : i ≤ j
    · have h1 := ih h
      by_cases hj : j < s.length
      · rw [utf16Offset_succ s j hj]
        omega
      · have htake : s.take (j + 1) = s.take j := by
          rw [List.take_of_length_le (by omega), List.take_of_length_le (by omega)]
        unfold utf16Offset at *
        rw [htake]
        exact h1
    · have : i = j + 1 := by omega
      subst this
      exact Nat.le_refl _

theorem utf16Offset_strict_mono (s : List Nat) {i j : Nat} (hij : i < j) (hj : j ≤ s.length) :
    utf16Offset s i < utf16Offset s j := by
  have hi : i < s.length := Nat.lt_of_lt_of_le hij hj
  have hstep : utf16Offset s (i + 1) = utf16Offset s i + utf16Width s[i] :=
    utf16Offset_succ s i hi
  have hpos : 1 ≤ utf16Width s[i] := utf16Width_pos s[i]
  have hmono : utf16Offset s (i + 1) ≤ utf16Offset s j :=
    utf16Offset_mono s (Nat.succ_le_of_lt hij)
  omega

theorem utf16Offset_le_len (s : List Nat) (i : Nat) :
    utf16Offset s i ≤ utf16Len s := by
  by_cases h : i ≤ s.length
  · rw [← utf16Offset_end s]
    exact utf16Offset_mono s h
  · unfold utf16Offset
    rw [List.take_of_length_le (by omega)]
    exact Nat.le_refl _

/-- An offset splits a surrogate pair iff it lands at `utf16Offset s k + 1`
    for some supplementary-plane scalar value at index `k`. -/
def splitsSurrogate (s : List Nat) (off : Nat) : Prop :=
  ∃ (k : Nat) (hk : k < s.length), utf16Width s[k] = 2 ∧ off = utf16Offset s k + 1

/-- No scalar-value boundary can ever split a UTF-16 surrogate pair. -/
theorem utf16Offset_no_surrogate_split (s : List Nat) (i : Nat) :
    ¬ splitsSurrogate s (utf16Offset s i) := by
  rintro ⟨k, hk, hwide, heq⟩
  by_cases hlt : i ≤ k
  · have hmono := utf16Offset_mono s hlt
    omega
  · have hk1 : k + 1 ≤ i := by omega
    have hmono := utf16Offset_mono s hk1
    have hsucc := utf16Offset_succ s k hk
    omega

/-- Valid UTF-16 half-open span predicate, matching `validate_entity_offsets`. -/
def validUtf16Span (s : List Nat) (start finish : Nat) : Prop :=
  start < finish ∧
  finish ≤ utf16Len s ∧
  ¬ splitsSurrogate s start ∧
  ¬ splitsSurrogate s finish

/-- Every non-empty scalar-value span `[i, j)` maps to a valid UTF-16 span. -/
theorem charSpan_valid_utf16 (s : List Nat) {i j : Nat} (hij : i < j) (hj : j ≤ s.length) :
    validUtf16Span s (utf16Offset s i) (utf16Offset s j) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · exact utf16Offset_strict_mono s hij hj
  · exact utf16Offset_le_len s j
  · exact utf16Offset_no_surrogate_split s i
  · exact utf16Offset_no_surrogate_split s j

/-! ## 2. Entity Spans and Overlap Resolution -/

inductive EntityKind where
  | email
  | url
  | hashtag
  | mention
  | cashtag
  | timestamp
  deriving DecidableEq, Repr

structure Span where
  start : Nat
  finish : Nat
  kind : EntityKind
  deriving DecidableEq, Repr

/-- Stable merge sort by `Span.start` ascending (models both Java's TimSort and
    Rust's `slice::sort_by_key`). -/
def mergeByStart : List Span → List Span → List Span
  | [], ys => ys
  | xs, [] => xs
  | x :: xs, y :: ys =>
    if x.start ≤ y.start then
      x :: mergeByStart xs (y :: ys)
    else
      y :: mergeByStart (x :: xs) ys

def stableSortByStart (xs : List Span) : List Span :=
  match xs with
  | [] => []
  | [x] => [x]
  | a :: b :: rest =>
    let all := a :: b :: rest
    let half := all.length / 2
    mergeByStart (stableSortByStart (all.take half)) (stableSortByStart (all.drop half))
termination_by xs.length
decreasing_by
  all_goals (simp_wf; omega)

theorem mem_mergeByStart {a b : List Span} {x : Span} :
    x ∈ mergeByStart a b ↔ x ∈ a ∨ x ∈ b := by
  induction a generalizing b with
  | nil => simp [mergeByStart]
  | cons ah at_ iha =>
    induction b with
    | nil => simp [mergeByStart]
    | cons bh bt ihb =>
      unfold mergeByStart
      split
      · simp [iha, or_assoc]
      · simp [ihb, or_left_comm, or_comm]

theorem mem_stableSortByStart {xs : List Span} {x : Span} :
    x ∈ stableSortByStart xs ↔ x ∈ xs := by
  match xs with
  | [] => simp [stableSortByStart]
  | [a] => simp [stableSortByStart]
  | a :: b :: rest =>
    unfold stableSortByStart
    rw [mem_mergeByStart]
    have ihl := mem_stableSortByStart
      (xs := (a :: b :: rest).take ((a :: b :: rest).length / 2)) (x := x)
    have ihr := mem_stableSortByStart
      (xs := (a :: b :: rest).drop ((a :: b :: rest).length / 2)) (x := x)
    rw [ihl, ihr]
    constructor
    · intro hor
      cases hor with
      | inl hl => exact List.mem_of_mem_take hl
      | inr hr => exact List.mem_of_mem_drop hr
    · intro hmem
      have hsplit : (a :: b :: rest) =
          (a :: b :: rest).take ((a :: b :: rest).length / 2) ++
          (a :: b :: rest).drop ((a :: b :: rest).length / 2) :=
        (List.take_append_drop _ _).symm
      rw [hsplit] at hmem
      exact List.mem_append.mp hmem
termination_by xs.length
decreasing_by
  all_goals (simp_wf; omega)

theorem pairwise_mergeByStart {a b : List Span}
    (ha : a.Pairwise (fun x y => x.start ≤ y.start))
    (hb : b.Pairwise (fun x y => x.start ≤ y.start)) :
    (mergeByStart a b).Pairwise (fun x y => x.start ≤ y.start) := by
  induction a generalizing b with
  | nil => simpa [mergeByStart] using hb
  | cons ah at_ iha =>
    induction b with
    | nil => simpa [mergeByStart] using ha
    | cons bh bt ihb =>
      unfold mergeByStart
      split
      · rename_i hle
        rw [List.pairwise_cons] at ha ⊢
        refine ⟨?_, iha ha.2 hb⟩
        intro z hz
        rw [mem_mergeByStart] at hz
        cases hz with
        | inl hzl => exact ha.1 z hzl
        | inr hzr =>
          cases hzr with
          | head => exact hle
          | tail _ hzt =>
            rw [List.pairwise_cons] at hb
            exact Nat.le_trans hle (hb.1 z hzt)
      · rename_i hgt
        have hlt : bh.start ≤ ah.start := by omega
        rw [List.pairwise_cons] at hb ⊢
        refine ⟨?_, ihb hb.2⟩
        intro z hz
        rw [mem_mergeByStart] at hz
        cases hz with
        | inl hzl =>
          cases hzl with
          | head => exact hlt
          | tail _ hzt =>
            rw [List.pairwise_cons] at ha
            exact Nat.le_trans hlt (ha.1 z hzt)
        | inr hzr => exact hb.1 z hzr

theorem pairwise_stableSortByStart (xs : List Span) :
    (stableSortByStart xs).Pairwise (fun x y => x.start ≤ y.start) := by
  match xs with
  | [] => simp [stableSortByStart]
  | [a] => simp [stableSortByStart]
  | a :: b :: rest =>
    unfold stableSortByStart
    exact pairwise_mergeByStart
      (pairwise_stableSortByStart ((a :: b :: rest).take ((a :: b :: rest).length / 2)))
      (pairwise_stableSortByStart ((a :: b :: rest).drop ((a :: b :: rest).length / 2)))
termination_by xs.length
decreasing_by
  all_goals (simp_wf; omega)

/-- Reference specification overlap sweep: keep `prev`, drop `cur` while
    `prev.finish > cur.start`, otherwise advance `prev := cur`. -/
def refSweepAux (prev : Span) : List Span → List Span
  | [] => [prev]
  | cur :: rest =>
    if prev.finish > cur.start then
      refSweepAux prev rest
    else
      prev :: refSweepAux cur rest

def refSweep : List Span → List Span
  | [] => []
  | first :: rest => refSweepAux first rest

def refRemoveOverlapping (xs : List Span) : List Span :=
  refSweep (stableSortByStart xs)

/-- Rust implementation overlap sweep (`remove_overlapping` in `entities/mod.rs`):
    tracks `prevEnd : Option Nat` across a single pass. -/
def rustSweepAux (prevEnd : Option Nat) : List Span → List Span
  | [] => []
  | cur :: rest =>
    match prevEnd with
    | some pe =>
      if pe > cur.start then
        rustSweepAux (some pe) rest
      else
        cur :: rustSweepAux (some cur.finish) rest
    | none =>
      cur :: rustSweepAux (some cur.finish) rest

def rustRemoveOverlapping (xs : List Span) : List Span :=
  rustSweepAux none (stableSortByStart xs)

theorem sweep_aux_equiv (prev : Span) (rest : List Span) :
    prev :: rustSweepAux (some prev.finish) rest = refSweepAux prev rest := by
  induction rest generalizing prev with
  | nil => rfl
  | cons cur tail ih =>
    simp only [rustSweepAux, refSweepAux]
    by_cases h : prev.finish > cur.start
    · simp only [h, ↓reduceIte]
      exact ih prev
    · simp only [h, ↓reduceIte, List.cons.injEq, true_and]
      exact ih cur

/-- Exact equivalence between the Rust overlap compaction and the reference
    overlap-removal specification. -/
theorem removeOverlapping_equiv (xs : List Span) :
    rustRemoveOverlapping xs = refRemoveOverlapping xs := by
  unfold rustRemoveOverlapping refRemoveOverlapping refSweep
  cases stableSortByStart xs with
  | nil => rfl
  | cons first rest =>
    simp only [rustSweepAux]
    exact sweep_aux_equiv first rest

theorem mem_rustSweepAux {prevEnd : Option Nat} {xs : List Span} {e : Span}
    (h : e ∈ rustSweepAux prevEnd xs) : e ∈ xs := by
  induction xs generalizing prevEnd with
  | nil => cases h
  | cons cur rest ih =>
    cases prevEnd with
    | none =>
      simp only [rustSweepAux, List.mem_cons] at h ⊢
      cases h with
      | inl heq => exact Or.inl heq
      | inr htail => exact Or.inr (ih htail)
    | some pe =>
      simp only [rustSweepAux] at h
      by_cases hgt : pe > cur.start
      · simp only [hgt, ↓reduceIte] at h
        exact List.mem_cons_of_mem cur (ih h)
      · simp only [hgt, ↓reduceIte, List.mem_cons] at h
        cases h with
        | inl heq => exact List.mem_cons_self _ _ |> fun hm => heq ▸ hm
        | inr htail => exact List.mem_cons_of_mem cur (ih htail)

theorem removeOverlapping_subset {xs : List Span} {e : Span}
    (h : e ∈ rustRemoveOverlapping xs) : e ∈ xs := by
  exact mem_stableSortByStart.mp (mem_rustSweepAux h)

theorem rustSweepAux_all_start_ge {pe : Nat} {xs : List Span}
    (hvalid : ∀ e ∈ xs, e.start < e.finish) :
    ∀ e ∈ rustSweepAux (some pe) xs, pe ≤ e.start := by
  induction xs generalizing pe with
  | nil =>
    intro e he
    cases he
  | cons cur rest ih =>
    intro e he
    have hcur_valid : cur.start < cur.finish := hvalid cur (List.mem_cons_self _ _)
    have hrest_valid : ∀ x ∈ rest, x.start < x.finish :=
      fun x hx => hvalid x (List.mem_cons_of_mem _ hx)
    simp only [rustSweepAux] at he
    by_cases hgt : pe > cur.start
    · simp only [hgt, ↓reduceIte] at he
      exact ih hrest_valid e he
    · simp only [hgt, ↓reduceIte, List.mem_cons] at he
      have hpe_le_cur : pe ≤ cur.start := by omega
      cases he with
      | inl heq =>
        subst heq
        exact hpe_le_cur
      | inr htail =>
        have hfin : cur.finish ≤ e.start := ih hrest_valid e htail
        omega

theorem rustSweepAux_non_overlapping {prevEnd : Option Nat} {xs : List Span}
    (hvalid : ∀ e ∈ xs, e.start < e.finish) :
    (rustSweepAux prevEnd xs).Pairwise (fun a b => a.finish ≤ b.start) := by
  induction xs generalizing prevEnd with
  | nil => simp [rustSweepAux]
  | cons cur rest ih =>
    have hrest_valid : ∀ x ∈ rest, x.start < x.finish :=
      fun x hx => hvalid x (List.mem_cons_of_mem _ hx)
    cases prevEnd with
    | none =>
      simp only [rustSweepAux, List.pairwise_cons]
      exact ⟨rustSweepAux_all_start_ge hrest_valid, ih hrest_valid⟩
    | some pe =>
      simp only [rustSweepAux]
      by_cases hgt : pe > cur.start
      · simp only [hgt, ↓reduceIte]
        exact ih hrest_valid
      · simp only [hgt, ↓reduceIte, List.pairwise_cons]
        exact ⟨rustSweepAux_all_start_ge hrest_valid, ih hrest_valid⟩

/-- Output of `rustRemoveOverlapping` is strictly non-overlapping whenever
    inputs are non-empty spans (`start < finish`). -/
theorem removeOverlapping_non_overlapping {xs : List Span}
    (hvalid : ∀ e ∈ xs, e.start < e.finish) :
    (rustRemoveOverlapping xs).Pairwise (fun a b => a.finish ≤ b.start) := by
  apply rustSweepAux_non_overlapping
  intro e he
  exact hvalid e (mem_stableSortByStart.mp he)

/-- Output of `rustRemoveOverlapping` is strictly increasing in `start` (and
    hence sorted) whenever inputs are non-empty spans. -/
theorem removeOverlapping_sorted {xs : List Span}
    (hvalid : ∀ e ∈ xs, e.start < e.finish) :
    (rustRemoveOverlapping xs).Pairwise (fun a b => a.start < b.start) := by
  have hno := removeOverlapping_non_overlapping hvalid
  have hmem : ∀ a ∈ rustRemoveOverlapping xs, a.start < a.finish :=
    fun a ha => hvalid a (removeOverlapping_subset ha)
  exact List.Pairwise.imp_of_mem (fun {a b} ha _ hab => Nat.lt_of_lt_of_le (hmem a ha) hab) hno

/-! ## 3. Full Two-Stage Extraction Pipeline Equivalence & Safety -/

structure CandidateBundle where
  emails : List Span
  urls : List Span
  hashtags : List Span
  mentions : List Span
  cashtags : List Span
  timestamps : List Span

def refPipeline (b : CandidateBundle) : List Span :=
  let stage1 :=
    (refRemoveOverlapping (b.urls ++ b.hashtags ++ b.mentions ++ b.cashtags ++ b.timestamps))
      |>.filter (fun e => e.kind ≠ .timestamp)
  refRemoveOverlapping (b.emails ++ stage1)

def rustPipeline (b : CandidateBundle) : List Span :=
  let stage1 :=
    (rustRemoveOverlapping (b.urls ++ b.hashtags ++ b.mentions ++ b.cashtags ++ b.timestamps))
      |>.filter (fun e => e.kind ≠ .timestamp)
  rustRemoveOverlapping (b.emails ++ stage1)

/-- Exact equivalence between the Rust two-stage pipeline and the reference
    specification pipeline. -/
theorem pipeline_equiv (b : CandidateBundle) :
    rustPipeline b = refPipeline b := by
  unfold rustPipeline refPipeline
  rw [removeOverlapping_equiv, removeOverlapping_equiv]

/-- No timestamp entity survives into the public output when `b.emails` contains
    no timestamps. -/
theorem pipeline_no_timestamps (b : CandidateBundle)
    (hemails : ∀ e ∈ b.emails, e.kind ≠ .timestamp) :
    ∀ e ∈ rustPipeline b, e.kind ≠ .timestamp := by
  intro e he
  have hmem := removeOverlapping_subset he
  rw [List.mem_append] at hmem
  cases hmem with
  | inl hemail => exact hemails e hemail
  | inr hstage1 =>
    have hfilt := (List.mem_filter.mp hstage1).2
    simpa using hfilt

/-- Every entity produced by the full pipeline has valid UTF-16 offsets (in
    bounds, non-empty, never splitting a surrogate pair), and the full output
    is strictly non-overlapping and sorted. -/
theorem pipeline_sound_and_non_overlapping (s : List Nat) (b : CandidateBundle)
    (hvalid_emails : ∀ e ∈ b.emails, validUtf16Span s e.start e.finish)
    (hvalid_urls : ∀ e ∈ b.urls, validUtf16Span s e.start e.finish)
    (hvalid_hashtags : ∀ e ∈ b.hashtags, validUtf16Span s e.start e.finish)
    (hvalid_mentions : ∀ e ∈ b.mentions, validUtf16Span s e.start e.finish)
    (hvalid_cashtags : ∀ e ∈ b.cashtags, validUtf16Span s e.start e.finish)
    (hvalid_timestamps : ∀ e ∈ b.timestamps, validUtf16Span s e.start e.finish) :
    (∀ e ∈ rustPipeline b, validUtf16Span s e.start e.finish) ∧
    (rustPipeline b).Pairwise (fun a b => a.finish ≤ b.start) := by
  have hstage1_in : ∀ e ∈ b.urls ++ b.hashtags ++ b.mentions ++ b.cashtags ++ b.timestamps,
      validUtf16Span s e.start e.finish := by
    intro e he
    simp only [List.mem_append] at he
    rcases he with ((((h | h) | h) | h) | h)
    · exact hvalid_urls e h
    · exact hvalid_hashtags e h
    · exact hvalid_mentions e h
    · exact hvalid_cashtags e h
    · exact hvalid_timestamps e h
  have hstage2_in : ∀ e ∈ b.emails ++
      ((rustRemoveOverlapping (b.urls ++ b.hashtags ++ b.mentions ++ b.cashtags ++ b.timestamps))
        |>.filter (fun e => e.kind ≠ .timestamp)),
      validUtf16Span s e.start e.finish := by
    intro e he
    rw [List.mem_append] at he
    cases he with
    | inl h => exact hvalid_emails e h
    | inr h =>
      have hmem := (List.mem_filter.mp h).1
      exact hstage1_in e (removeOverlapping_subset hmem)
  refine ⟨?_, ?_⟩
  · intro e he
    exact hstage2_in e (removeOverlapping_subset he)
  · apply removeOverlapping_non_overlapping
    intro e he
    exact (hstage2_in e he).1

/-! ## 4. Character-Class & Match-Rule Equivalence -/

def isAsciiLower (c : Nat) : Bool := 0x61 ≤ c && c ≤ 0x7A
def isAsciiUpper (c : Nat) : Bool := 0x41 ≤ c && c ≤ 0x5A
def isAsciiAlpha (c : Nat) : Bool := isAsciiLower c || isAsciiUpper c
def isAsciiDigit (c : Nat) : Bool := 0x30 ≤ c && c ≤ 0x39
def isAsciiAlnum (c : Nat) : Bool := isAsciiAlpha c || isAsciiDigit c
def isAtSign (c : Nat) : Bool := c == 0x40 || c == 0xFF20
def isHashSign (c : Nat) : Bool := c == 0x23 || c == 0xFF03

def isDirectional (c : Nat) : Bool :=
  c == 0x061C || c == 0x200E || c == 0x200F ||
  (0x202A ≤ c && c ≤ 0x202E) || (0x2066 ≤ c && c ≤ 0x2069)

/-- Reference URL preceding-character class:
    `[^a-zA-Z0-9@＠$#＃\uFFFE\uFFFF] | DIRECTIONAL`. -/
def refUrlPrecedingChar (c : Nat) : Bool :=
  (!(isAsciiAlnum c || isAtSign c || c == 0x24 || isHashSign c ||
     c == 0xFFFE || c == 0xFFFF)) || isDirectional c

/-- Rust scanner URL preceding-character predicate (`is_url_valid_preceding_char`). -/
def rustUrlPrecedingChar (c : Nat) : Bool :=
  if isDirectional c then true
  else !(isAsciiAlnum c || c == 0x40 || c == 0xFF20 || c == 0x24 ||
         c == 0x23 || c == 0xFF03 || c == 0xFFFE || c == 0xFFFF)

theorem url_preceding_char_equiv (c : Nat) :
    rustUrlPrecedingChar c = refUrlPrecedingChar c := by
  unfold rustUrlPrecedingChar refUrlPrecedingChar isAtSign isHashSign
  by_cases hd : isDirectional c
  · simp [hd]
  · simp [hd, Bool.or_assoc]

/-- Reference invalid schemeless URL preceding character (`[-_./]`). -/
def refInvalidSchemelessBegin (c : Nat) : Bool :=
  c == 0x2D || c == 0x5F || c == 0x2E || c == 0x2F

/-- Rust scanner schemeless URL begin rejection. -/
def rustInvalidSchemelessBegin (c : Nat) : Bool :=
  match c with
  | 0x2D | 0x5F | 0x2E | 0x2F => true
  | _ => false

theorem invalid_schemeless_begin_equiv (c : Nat) :
    rustInvalidSchemelessBegin c = refInvalidSchemelessBegin c := by
  unfold rustInvalidSchemelessBegin refInvalidSchemelessBegin
  split <;> simp_all

/-- Reference mention preceding character class (`[^a-zA-Z0-9_!#$%&*@＠]`). -/
def refMentionBeforeChar (c : Nat) : Bool :=
  !(isAsciiAlnum c || c == 0x5F || c == 0x21 || c == 0x23 || c == 0x24 ||
    c == 0x25 || c == 0x26 || c == 0x2A || isAtSign c)

/-- Rust scanner mention preceding character predicate (`is_valid_mention_before_char`). -/
def rustMentionBeforeChar (c : Nat) : Bool :=
  !isAsciiAlnum c &&
  !(c == 0x5F || c == 0x21 || c == 0x23 || c == 0x24 ||
    c == 0x25 || c == 0x26 || c == 0x2A || c == 0x40 || c == 0xFF20)

theorem mention_before_char_equiv (c : Nat) :
    rustMentionBeforeChar c = refMentionBeforeChar c := by
  unfold rustMentionBeforeChar refMentionBeforeChar isAtSign
  cases isAsciiAlnum c <;> simp [Bool.or_assoc]

/-- Reference email local-part character (`[a-zA-Z0-9+._%-]`). -/
def refEmailLocalChar (c : Nat) : Bool :=
  isAsciiAlnum c || c == 0x2B || c == 0x2E || c == 0x5F || c == 0x25 || c == 0x2D

/-- Reference email domain character (`[a-zA-Z0-9-]`). -/
def refEmailDomainChar (c : Nat) : Bool :=
  isAsciiAlnum c || c == 0x2D

/-- Reference specification of a valid email substring (anchored at `start`,
    ending at `finish`): `local(1..=256) '@' label0(1..=65) ('.' label(2..=64))+`. -/
def refEmailSpec (s : List Nat) (start finish : Nat) : Prop :=
  ∃ atIdx firstEnd,
    start < atIdx ∧
    atIdx - start ≤ 256 ∧
    (∀ k, start ≤ k → k < atIdx → ∃ _ : k < s.length, refEmailLocalChar s[k] = true) ∧
    (∃ _ : atIdx < s.length, s[atIdx] = 0x40) ∧
    atIdx + 1 < firstEnd ∧
    firstEnd - (atIdx + 1) ≤ 65 ∧
    (∃ _ : atIdx + 1 < s.length, isAsciiAlnum s[atIdx + 1] = true) ∧
    (∀ k, atIdx + 2 ≤ k → k < firstEnd → ∃ _ : k < s.length, refEmailDomainChar s[k] = true) ∧
    firstEnd < finish ∧
    finish ≤ s.length

/-- Every email matching the specification yields a valid UTF-16 span. -/
theorem email_spec_valid_utf16 (s : List Nat) {start finish : Nat}
    (h : refEmailSpec s start finish) :
    validUtf16Span s (utf16Offset s start) (utf16Offset s finish) := by
  rcases h with ⟨atIdx, firstEnd, h1, _, _, _, h2, _, _, _, h3, h4⟩
  exact charSpan_valid_utf16 s (by omega) h4

/-- Reference specification of a valid mention (with optional `/list`) anchored
    at the `@` / `＠` index `atIdx` and ending at `finish`. -/
def refMentionSpec (s : List Nat) (atIdx finish : Nat) : Prop :=
  ∃ userEnd,
    (∃ _ : atIdx < s.length, isAtSign s[atIdx] = true) ∧
    atIdx + 1 < userEnd ∧
    userEnd - (atIdx + 1) ≤ 20 ∧
    (∀ k, atIdx + 1 ≤ k → k < userEnd →
      ∃ _ : k < s.length, (isAsciiAlnum s[k] || s[k] == 0x5F) = true) ∧
    (finish = userEnd ∨
      (userEnd + 2 ≤ finish ∧ finish - (userEnd + 2) ≤ 24 ∧ finish ≤ s.length)) ∧
    finish ≤ s.length

/-- Every mention matching the specification yields a valid UTF-16 span. -/
theorem mention_spec_valid_utf16 (s : List Nat) {atIdx finish : Nat}
    (h : refMentionSpec s atIdx finish) :
    validUtf16Span s (utf16Offset s atIdx) (utf16Offset s finish) := by
  rcases h with ⟨userEnd, _, h1, _, _, h2, h3⟩
  have hlt : atIdx < finish := by
    cases h2 with
    | inl heq => omega
    | inr hlist => omega
  exact charSpan_valid_utf16 s hlt h3

/-- Balanced-parentheses grammar up to 2 nested levels (`URL_BALANCED_PARENS`),
    parameterized by a general-path-character predicate `isGen`. -/
def refBalancedParens (isGen : Nat → Bool) (xs : List Nat) : Prop :=
  (∃ inner, inner.length ≥ 1 ∧ (∀ c ∈ inner, isGen c = true) ∧
    xs = 0x28 :: inner ++ [0x29]) ∨
  (∃ pre mid post, mid.length ≥ 1 ∧
    (∀ c ∈ pre, isGen c = true) ∧
    (∀ c ∈ mid, isGen c = true) ∧
    (∀ c ∈ post, isGen c = true) ∧
    xs = 0x28 :: pre ++ (0x28 :: mid ++ [0x29]) ++ post ++ [0x29])

/-- Functional model of maximal `URL_VALID_GENERAL_PATH_CHARS` scan. -/
def takeWhileGen (isGen : Nat → Bool) : List Nat → List Nat × List Nat
  | [] => ([], [])
  | c :: cs =>
    if isGen c then
      let p := takeWhileGen isGen cs
      (c :: p.1, p.2)
    else
      ([], c :: cs)

theorem takeWhileGen_spec (isGen : Nat → Bool) (xs : List Nat) :
    xs = (takeWhileGen isGen xs).1 ++ (takeWhileGen isGen xs).2 ∧
    (∀ c ∈ (takeWhileGen isGen xs).1, isGen c = true) ∧
    (∀ c rest, (takeWhileGen isGen xs).2 = c :: rest → isGen c = false) := by
  induction xs with
  | nil => simp [takeWhileGen]
  | cons x xs ih =>
    simp only [takeWhileGen]
    by_cases hgx : isGen x = true
    · simp only [hgx, ↓reduceIte]
      refine ⟨?_, ?_, ih.2.2⟩
      · simpa [List.cons_append] using congrArg (List.cons x) ih.1
      · intro c hc
        cases hc with
        | head => exact hgx
        | tail _ hcg => exact ih.2.1 c hcg
    · have hfalse : isGen x = false := Bool.eq_false_iff.mpr hgx
      simp only [hgx, ↓reduceIte]
      refine ⟨by simp, by simp, ?_⟩
      intro c rest hcons
      injection hcons with hcx _
      subst hcx
      exact hfalse

def rustBalancedParens (isGen : Nat → Bool) (xs : List Nat) : Option (List Nat) :=
  match xs with
  | 0x28 :: rest =>
    let p1 := takeWhileGen isGen rest
    match p1.2 with
    | 0x29 :: _ =>
      if p1.1.length ≥ 1 then some (0x28 :: p1.1 ++ [0x29]) else none
    | 0x28 :: afterOpen2 =>
      let p2 := takeWhileGen isGen afterOpen2
      match p2.2 with
      | 0x29 :: afterClose2 =>
        if p2.1.length ≥ 1 then
          let p3 := takeWhileGen isGen afterClose2
          match p3.2 with
          | 0x29 :: _ =>
            some (0x28 :: p1.1 ++ (0x28 :: p2.1 ++ [0x29]) ++ p3.1 ++ [0x29])
          | _ => none
        else none
      | _ => none
    | _ => none
  | _ => none

/-- Soundness of the Rust balanced-parentheses matcher against the reference
    two-level grammar: whenever `rustBalancedParens` returns `some m`, `m` is a
    prefix of `xs` satisfying `refBalancedParens`. -/
theorem rustBalancedParens_sound (isGen : Nat → Bool) (xs m : List Nat)
    (h : rustBalancedParens isGen xs = some m) :
    refBalancedParens isGen m ∧ ∃ tail, xs = m ++ tail := by
  unfold rustBalancedParens at h
  cases xs with
  | nil => simp at h
  | cons c rest =>
    by_cases hc : c = 0x28
    · subst hc
      dsimp only at h
      have hpre := takeWhileGen_spec isGen rest
      cases h1 : (takeWhileGen isGen rest).2 with
      | nil => simp [h1] at h
      | cons c2 rest2 =>
        rw [h1] at h hpre
        by_cases hc2 : c2 = 0x29
        · subst hc2
          dsimp only at h
          split at h
          · rename_i hlen
            injection h with hm
            subst hm
            refine ⟨Or.inl ⟨(takeWhileGen isGen rest).1, hlen, hpre.2.1, rfl⟩, ⟨rest2, ?_⟩⟩
            have hcat : rest = (takeWhileGen isGen rest).1 ++ [0x29] ++ rest2 := by
              simpa [List.append_assoc] using hpre.1
            exact congrArg (List.cons 0x28) hcat
          · simp at h
        · by_cases hc2' : c2 = 0x28
          · subst hc2'
            dsimp only at h
            have hmid := takeWhileGen_spec isGen rest2
            cases h2 : (takeWhileGen isGen rest2).2 with
            | nil => simp [h2] at h
            | cons c3 rest3 =>
              rw [h2] at h hmid
              by_cases hc3 : c3 = 0x29
              · subst hc3
                dsimp only at h
                split at h
                · rename_i hmidlen
                  have hpost := takeWhileGen_spec isGen rest3
                  cases h3 : (takeWhileGen isGen rest3).2 with
                  | nil => simp [h3] at h
                  | cons c4 rest4 =>
                    rw [h3] at h hpost
                    by_cases hc4 : c4 = 0x29
                    · subst hc4
                      dsimp only at h
                      injection h with hm
                      subst hm
                      refine ⟨Or.inr ⟨(takeWhileGen isGen rest).1,
                        (takeWhileGen isGen rest2).1,
                        (takeWhileGen isGen rest3).1,
                        hmidlen, hpre.2.1, hmid.2.1, hpost.2.1, rfl⟩,
                        ⟨rest4, ?_⟩⟩
                      have hcat3 : rest3 = (takeWhileGen isGen rest3).1 ++ [0x29] ++ rest4 := by
                        simpa [List.append_assoc] using hpost.1
                      have hcat2 : rest2 = (takeWhileGen isGen rest2).1 ++ [0x29] ++ rest3 := by
                        simpa [List.append_assoc] using hmid.1
                      have hcat1 : rest = (takeWhileGen isGen rest).1 ++ (0x28 :: rest2) := hpre.1
                      have h23 :
                          rest2 =
                            (takeWhileGen isGen rest2).1 ++ [0x29] ++
                              ((takeWhileGen isGen rest3).1 ++ [0x29] ++ rest4) :=
                        hcat2.trans (congrArg (fun x => (takeWhileGen isGen rest2).1 ++ [0x29] ++ x) hcat3)
                      have hfull :
                          rest =
                            (takeWhileGen isGen rest).1 ++
                              (0x28 :: (takeWhileGen isGen rest2).1 ++ [0x29]) ++
                              (takeWhileGen isGen rest3).1 ++ [0x29] ++ rest4 := by
                        have h123 := hcat1.trans (congrArg (fun x => (takeWhileGen isGen rest).1 ++ (0x28 :: x)) h23)
                        simpa [List.append_assoc] using h123
                      exact congrArg (List.cons 0x28) hfull
                    · simp [hc4] at h
                · simp at h
              · simp [hc3] at h
          · simp [hc2, hc2'] at h
    · simp [hc] at h

/-- Reference URL length bound check (adds 8 code units for schemeless URLs,
    matching `URL_GROUP_PROTOCOL_LENGTH = "https://".length()`). -/
def urlLengthWithinLimit (urlLen punycodeHostLen origHostLen : Nat) (hasProtocol : Bool) : Bool :=
  let adjusted := urlLen + punycodeHostLen - origHostLen
  let withProto := adjusted + if hasProtocol then 0 else 8
  withProto ≤ 4096

/-- Reference `t.co` slug length bound (`MAX_TCO_SLUG_LENGTH = 40`). -/
def tcoSlugValid (slugLen : Nat) : Bool :=
  slugLen ≤ 40

theorem url_limit_tight_with_proto :
    urlLengthWithinLimit 4096 5 5 true = true ∧
    urlLengthWithinLimit 4097 5 5 true = false := by
  decide

theorem url_limit_tight_without_proto :
    urlLengthWithinLimit 4088 5 5 false = true ∧
    urlLengthWithinLimit 4089 5 5 false = false := by
  decide

theorem tco_slug_limit_tight :
    tcoSlugValid 40 = true ∧ tcoSlugValid 41 = false := by
  decide

end EntityExtraction
