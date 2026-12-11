use crate::id_gen::IdGenerator;
use std::hash::Hash;

/// Fast non-cryptographic hasher for generic terminal types `T` in `term_to_id`.
///
/// Mixes input words with FxHash-style multiply-add and finalizes with a 1-multiply
/// avalanche so both the top 7 bits (SwissTable H2 tag) and low bits (H1 index)
/// are well distributed.
#[derive(Default, Clone, Copy)]
struct FastTermBuildHasher;

struct FastTermHasher(u64);

impl std::hash::BuildHasher for FastTermBuildHasher {
    type Hasher = FastTermHasher;

    #[inline(always)]
    fn build_hasher(&self) -> Self::Hasher {
        FastTermHasher(0)
    }
}

impl std::hash::Hasher for FastTermHasher {
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        let (chunks, remainder) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            let v = u64::from_ne_bytes(chunk);
            h = (h.rotate_left(5) ^ v).wrapping_mul(0x517C_C1B7_2722_0A95);
        }
        for &b in remainder {
            h = (h.rotate_left(5) ^ (b as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
        }
        self.0 = h;
    }

    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
    }

    #[inline(always)]
    fn write_u16(&mut self, i: u16) {
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
    }

    #[inline(always)]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
    }

    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517C_C1B7_2722_0A95);
    }

    #[inline(always)]
    fn write_usize(&mut self, i: usize) {
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
    }

    #[inline(always)]
    fn finish(&self) -> u64 {
        let x = self.0;
        x ^ (x >> 33)
    }
}

/// Sentinel index for an absent node or rule slot.
pub(crate) const NONE: u32 = u32::MAX;

/// Bit 31 distinguishes `RuleRef` (`>= RULE_REF_BIT`) from `Terminal` (`< RULE_REF_BIT`).
pub(crate) const RULE_REF_BIT: u32 = 0x8000_0000;

/// Bit 31 in `DigramTable` values tags a complete 2-symbol rule (`rule_id | COMPLETE_RULE_BIT`),
/// avoiding 4 node pointer chases in `get_complete_rule` on every rule reuse!
const COMPLETE_RULE_BIT: u32 = 0x8000_0000;

/// Special symbol tags at the top of the `u32` namespace.
pub(crate) const SYM_FREE: u32 = 0xFFFF_FFFB;
pub(crate) const SYM_RULE_HEAD: u32 = 0xFFFF_FFFC;
pub(crate) const SYM_RULE_TAIL: u32 = 0xFFFF_FFFD;
pub(crate) const SYM_DOC_HEAD: u32 = 0xFFFF_FFFE;
pub(crate) const SYM_DOC_TAIL: u32 = 0xFFFF_FFFF;

#[inline(always)]
pub(crate) fn is_sentinel(sym: u32) -> bool {
    sym >= SYM_RULE_HEAD
}

#[inline(always)]
pub(crate) fn is_rule_ref(sym: u32) -> bool {
    (RULE_REF_BIT..SYM_FREE).contains(&sym)
}

#[inline(always)]
pub(crate) fn rule_ref(rule_id: u32) -> u32 {
    rule_id | RULE_REF_BIT
}

#[inline(always)]
pub(crate) fn rule_id_of(sym: u32) -> u32 {
    sym & !RULE_REF_BIT
}

#[inline(always)]
pub(crate) fn pack_digram(s1: u32, s2: u32) -> u64 {
    ((s1 as u64) << 32) | (s2 as u64)
}

// ============================================================================
// Digram Table (SwissTable + Zero-Seed 1-Multiply 64-bit Hasher)
// ============================================================================

#[derive(Default, Clone, Copy)]
struct FastU64BuildHasher;

struct FastU64Hasher(u64);

impl std::hash::BuildHasher for FastU64BuildHasher {
    type Hasher = FastU64Hasher;

    #[inline(always)]
    fn build_hasher(&self) -> Self::Hasher {
        FastU64Hasher(0)
    }
}

impl std::hash::Hasher for FastU64Hasher {
    #[inline(always)]
    fn write(&mut self, _bytes: &[u8]) {
        unreachable!("FastU64Hasher is only used for u64 digram keys");
    }

    #[inline(always)]
    fn write_u64(&mut self, key: u64) {
        // 1-multiply Murmur3 avalanche: mixes all 64 bits (including bit 63 = RULE_REF_BIT)
        // into both the top 7 bits (SwissTable H2 tag) and low bits (H1 bucket index).
        let x = (key ^ (key >> 33)).wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        self.0 = x ^ (x >> 33);
    }

    #[inline(always)]
    fn finish(&self) -> u64 {
        self.0
    }
}

/// Digram table mapping packed `u64` digrams to `u32` node indices or tagged complete rules.
pub(crate) struct DigramTable {
    map: std::collections::HashMap<u64, u32, FastU64BuildHasher>,
}

impl DigramTable {
    fn new() -> Self {
        Self {
            map: std::collections::HashMap::with_hasher(FastU64BuildHasher),
        }
    }

    /// Looks up `key`. If absent, inserts `(key, val_if_vacant)` and returns `None`.
    /// If present, returns `Some(existing_val)` without modifying the table.
    #[inline]
    fn lookup_or_insert(&mut self, key: u64, val_if_vacant: u32) -> Option<u32> {
        use std::collections::hash_map::Entry;
        match self.map.entry(key) {
            Entry::Occupied(e) => Some(*e.get()),
            Entry::Vacant(e) => {
                e.insert(val_if_vacant);
                None
            }
        }
    }

    /// Inserts or overwrites `(key, val)`.
    #[inline]
    fn insert_overwrite(&mut self, key: u64, val: u32) {
        self.map.insert(key, val);
    }

    /// Inserts `(key, val)` only if `key` is currently absent.
    #[inline]
    fn insert_if_absent(&mut self, key: u64, val: u32) {
        self.map.entry(key).or_insert(val);
    }

    /// Removes `key` if and only if its stored value equals `expected_val`.
    #[inline]
    fn remove_if_eq(&mut self, key: u64, expected_val: u32) {
        use std::collections::hash_map::Entry;
        if let Entry::Occupied(e) = self.map.entry(key) {
            if *e.get() == expected_val {
                e.remove();
            }
        }
    }
}

/// Compact 12-byte doubly-linked list node stored in a flat `Vec<Node>` arena.
///
/// For `SYM_RULE_HEAD` nodes, `prev` stores the owning `rule_id` (since heads
/// have no predecessor in the list).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Node {
    pub sym: u32,
    pub prev: u32,
    pub next: u32,
}

/// Compact 16-byte per-rule metadata stored in a dense `Vec<RuleMeta>` indexed by `rule_id`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RuleMeta {
    /// Head node index (`NONE` when this rule slot is inactive/freed).
    pub head: u32,
    /// Tail node index.
    pub tail: u32,
    /// Number of active `RuleRef`s pointing to this rule.
    pub count: u32,
    /// Exact number of terminal symbols this rule expands to (`u32::MAX` on saturation).
    /// Invariant for the entire active lifetime of the rule!
    pub term_len: u32,
}

impl RuleMeta {
    const EMPTY: Self = Self {
        head: NONE,
        tail: NONE,
        count: 0,
        term_len: 0,
    };

    #[inline(always)]
    pub(crate) fn is_active(self) -> bool {
        self.head != NONE
    }
}

/// Minimum terminal length for a rule to enter speculative rule-replay.
const MIN_REPLAY_LEN: u32 = 8;

/// Maximum single-rule expansion length cached in `cache_terms`.
const MAX_SINGLE_RULE_CACHE_LEN: u32 = 262_144;

/// Number of candidate successor rules tracked per context (handles multi-way branches/switches).
/// With `PRED_WAYS = 8`, `RulePred` (`cands` + `first_syms`) is exactly 64 bytes (1 cache line).
const PRED_WAYS: usize = 8;

/// Compact 12-byte per-rule expansion cache slice metadata (kept separate from `RulePred`
/// so hot rule lookups stay tightly packed in L2 cache).
#[derive(Debug, Clone, Copy)]
pub(crate) struct RuleCacheEntry {
    /// Start index in `Grammar::cache_terms` (`NONE` if uncached).
    pub cache_start: u32,
    /// Number of terminals cached (`0` if uncached).
    pub cache_len: u32,
    /// Interned terminal ID of the first terminal in this rule (`NONE` when inactive).
    pub first_sym: u32,
}

impl RuleCacheEntry {
    const EMPTY: Self = Self {
        cache_start: NONE,
        cache_len: 0,
        first_sym: NONE,
    };
}

/// 64-byte (single cache line) multi-way next-rule transition predictor storing both
/// candidate rule IDs and their inline `first_sym` tags so non-matching candidates are
/// filtered in L1 without random pointer chases into `rule_cache`.
#[derive(Debug, Clone, Copy)]
struct RulePred {
    cands: [u32; PRED_WAYS],
    first_syms: [u32; PRED_WAYS],
}

impl RulePred {
    const EMPTY: Self = Self {
        cands: [NONE; PRED_WAYS],
        first_syms: [NONE; PRED_WAYS],
    };
}

/// Active speculative rule-replay cursor (in-flight when `offset > 0`).
///
/// While `offset > 0`, the grammar is untouched and `rule_id` is guaranteed active
/// and cached at `cache_terms[cache_start .. cache_start + cache_len]`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReplayCursor {
    pub tail: u32,
    pub rule_id: u32,
    pub cache_start: u32,
    pub cache_len: u32,
    pub offset: u32,
}

impl ReplayCursor {
    const IDLE: Self = Self {
        tail: NONE,
        rule_id: NONE,
        cache_start: 0,
        cache_len: 0,
        offset: 0,
    };
}

/// Generational identifier for an active shared grammar rule.
///
/// A `RuleKey` combines a rule's dense slot `id` with a monotonic per-slot
/// `generation`. Because Sequitur preserves a shared rule's expanded terminal
/// sequence for its entire active lifetime (internal rule refactoring changes
/// only how the body is encoded, never the string it expands to), a live
/// `RuleKey` uniquely and immutably identifies its expanded substring. If a
/// rule is retired and its slot `id` is later reused, its `generation`
/// increases so caches keyed on `RuleKey` never observe stale collisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleKey {
    id: u32,
    generation: u32,
}

impl RuleKey {
    #[inline(always)]
    pub(crate) const fn new(id: u32, generation: u32) -> Self {
        Self { id, generation }
    }

    /// Returns the dense rule slot ID.
    #[inline(always)]
    pub const fn id(self) -> u32 {
        self.id
    }

    /// Returns the monotonic generation for this rule slot.
    #[inline(always)]
    pub const fn generation(self) -> u32 {
        self.generation
    }

    /// Packs `(generation, id)` into a single `u64`.
    #[inline(always)]
    pub const fn as_u64(self) -> u64 {
        ((self.generation as u64) << 32) | (self.id as u64)
    }
}

/// A symbol reference in a grammar rule body or document sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SymbolRef {
    /// Interned terminal symbol ID (resolve to `&T` via `terminal(id)`).
    Terminal(u32),
    /// Reference to an active shared grammar rule.
    Rule(RuleKey),
}

/// Zero-allocation iterator over the top-level [`SymbolRef`] sequence of a
/// grammar rule body or document (including any uncommitted speculative replay
/// prefix for that document).
#[derive(Clone)]
pub struct ChainSymbolsIter<'a> {
    nodes: &'a [Node],
    rules: &'a [RuleMeta],
    rule_generations: &'a [u32],
    cur: u32,
    tail: u32,
    pending_node: u32,
    pending_tail: u32,
    pending_rem: u32,
}

impl<'a> ChainSymbolsIter<'a> {
    #[inline]
    fn from_committed(
        nodes: &'a [Node],
        rules: &'a [RuleMeta],
        rule_generations: &'a [u32],
        head: u32,
        tail: u32,
    ) -> Self {
        Self {
            nodes,
            rules,
            rule_generations,
            cur: nodes[head as usize].next,
            tail,
            pending_node: NONE,
            pending_tail: NONE,
            pending_rem: 0,
        }
    }

    #[inline]
    fn with_pending(mut self, cursor: ReplayCursor) -> Self {
        if cursor.offset != 0 && cursor.tail == self.tail {
            let meta = self.rules[cursor.rule_id as usize];
            self.pending_node = self.nodes[meta.head as usize].next;
            self.pending_tail = meta.tail;
            self.pending_rem = cursor.offset;
        }
        self
    }

    #[inline(always)]
    fn sym_to_ref(&self, sym: u32) -> SymbolRef {
        if sym < RULE_REF_BIT {
            SymbolRef::Terminal(sym)
        } else {
            let rid = rule_id_of(sym);
            SymbolRef::Rule(RuleKey::new(rid, self.rule_generations[rid as usize]))
        }
    }

    #[inline(always)]
    fn sym_term_len(&self, sym: u32) -> u32 {
        if sym < RULE_REF_BIT {
            1
        } else {
            self.rules[rule_id_of(sym) as usize].term_len
        }
    }
}

impl Iterator for ChainSymbolsIter<'_> {
    type Item = SymbolRef;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.cur != self.tail {
            let node = self.nodes[self.cur as usize];
            self.cur = node.next;
            return Some(self.sym_to_ref(node.sym));
        }

        while self.pending_rem > 0 && self.pending_node != self.pending_tail {
            let node = self.nodes[self.pending_node as usize];
            let sym = node.sym;
            let slen = self.sym_term_len(sym);
            if self.pending_rem >= slen {
                self.pending_rem -= slen;
                self.pending_node = node.next;
                return Some(self.sym_to_ref(sym));
            }
            // Descend into partially matched child rule.
            let child = self.rules[rule_id_of(sym) as usize];
            self.pending_node = self.nodes[child.head as usize].next;
            self.pending_tail = child.tail;
        }
        None
    }
}

/// Lightweight read-only view of the active rules in a [`Sequitur`](crate::Sequitur)
/// or [`SequiturDocuments`](crate::SequiturDocuments) grammar.
#[derive(Debug, Clone, Copy)]
pub struct RulesView<'a> {
    rules: &'a [RuleMeta],
    active_count: usize,
}

impl<'a> RulesView<'a> {
    #[inline]
    pub(crate) fn new(rules: &'a [RuleMeta], active_count: usize) -> Self {
        Self {
            rules,
            active_count,
        }
    }

    /// Returns the number of active rules.
    #[inline]
    pub fn len(&self) -> usize {
        self.active_count
    }

    /// Returns `true` if there are no active rules.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.active_count == 0
    }

    /// Returns `true` if `rule_id` is currently an active rule.
    #[inline]
    pub fn contains_key(&self, rule_id: &u32) -> bool {
        self.rules
            .get(*rule_id as usize)
            .is_some_and(|r| r.is_active())
    }

    /// Iterates over all active rule IDs.
    pub fn keys(&self) -> impl Iterator<Item = u32> + 'a {
        self.rules
            .iter()
            .enumerate()
            .filter_map(|(id, r)| r.is_active().then_some(id as u32))
    }
}

/// Core grammar storage shared between `Sequitur` and `SequiturDocuments`.
///
/// Uses a compact 12-byte flat `Vec<Node>` arena, interned `u32` terminals,
/// dense `Vec<RuleMeta>` rule storage, and a custom tombstone-free `DigramTable`
/// with tagged `COMPLETE_RULE_BIT` entries.
pub(crate) struct Grammar<T> {
    /// Arena of doubly-linked list nodes (12 bytes/node).
    pub nodes: Vec<Node>,

    /// LIFO free list of recycled node indices.
    free_nodes: Vec<u32>,

    /// Dense rule metadata table indexed directly by `rule_id`.
    pub rules: Vec<RuleMeta>,

    /// Monotonic per-slot generation counter indexed by `rule_id` (kept out of
    /// `RuleMeta` so the hot 16-byte metadata struct stays compact).
    pub rule_generations: Vec<u32>,

    /// Number of currently active rules in `rules`.
    pub active_rules: usize,

    /// Maps packed `(sym1, sym2)` digram key -> either `rule_id | COMPLETE_RULE_BIT`
    /// or `node_idx` of first occurrence.
    pub digram_index: DigramTable,

    /// Deduplicated terminal values indexed by terminal symbol ID (`0..RULE_REF_BIT`).
    pub terminals: Vec<T>,

    /// Lookup table mapping terminal values to their `u32` ID.
    term_to_id: std::collections::HashMap<T, u32, FastTermBuildHasher>,

    /// ID generator with reuse.
    pub id_gen: IdGenerator,

    // -- Speculative Rule-Replay Cache (Part b) --
    /// Compact 12-byte per-rule cache slice metadata, indexed by `rule_id`.
    pub(crate) rule_cache: Vec<RuleCacheEntry>,

    /// 64-byte single-cache-line per-rule transition predictors, indexed by `rule_id`.
    rule_preds: Vec<RulePred>,

    /// Flat contiguous arena storing materialized terminal expansions for hot rules.
    pub(crate) cache_terms: Vec<T>,

    /// Total cached elements belonging to retired rules (for bounded-memory resets).
    dead_cache_terms: usize,

    /// Maximum element budget for `cache_terms` (~32 MiB cap).
    max_cache_terms: usize,

    /// Multi-way predictor for the first rule of a new document (`SYM_DOC_HEAD`).
    doc_start_pred: RulePred,

    /// Per-terminal predictor for re-entering speculative replay right after a plain terminal.
    term_next_preds: Vec<RulePred>,

    /// Global 2-way fallback predictor: maps a terminal ID `t0` to `[longest, mru]` hot rules
    /// starting with `t0`, allowing immediate re-entry into replay after an unseen divergence.
    hot_rule_by_first_sym: Vec<[u32; 2]>,

    /// Active speculative replay cursor (`offset == 0` when idle).
    pub(crate) cursor: ReplayCursor,

    /// Reusable scratch buffer for two-phase O(log k) prefix commit.
    prefix_buf: Vec<u32>,

    /// Reusable stack for iterative rule materialization into `cache_terms`.
    expand_stack: Vec<u32>,

    /// Reusable L1-resident staging vector (up to 1024 elements, FastLanes vectorized
    /// execution style) used by `extend_values` to feed contiguous slices into the
    /// auto-vectorized rule matcher.
    stage_buf: Vec<T>,
}

impl<T> Grammar<T> {
    /// Creates a new empty grammar.
    pub fn new() -> Self {
        let elem_size = std::mem::size_of::<T>().max(1);
        let max_cache_terms = ((32 * 1024 * 1024) / elem_size).clamp(4096, 8_388_608);
        Self {
            nodes: Vec::new(),
            free_nodes: Vec::new(),
            rules: Vec::new(),
            rule_generations: Vec::new(),
            active_rules: 0,
            digram_index: DigramTable::new(),
            terminals: Vec::new(),
            term_to_id: std::collections::HashMap::with_hasher(FastTermBuildHasher),
            id_gen: IdGenerator::new(),
            rule_cache: Vec::new(),
            rule_preds: Vec::new(),
            cache_terms: Vec::new(),
            dead_cache_terms: 0,
            max_cache_terms,
            doc_start_pred: RulePred::EMPTY,
            term_next_preds: Vec::new(),
            hot_rule_by_first_sym: Vec::new(),
            cursor: ReplayCursor::IDLE,
            prefix_buf: Vec::new(),
            expand_stack: Vec::new(),
            stage_buf: Vec::new(),
        }
    }

    /// Returns a lightweight view of all active rules.
    #[inline]
    pub fn rules_view(&self) -> RulesView<'_> {
        RulesView::new(&self.rules, self.active_rules)
    }

    /// Returns the live [`RuleKey`] for `rule_id`, if active.
    #[inline]
    pub fn rule_key(&self, rule_id: u32) -> Option<RuleKey> {
        let meta = self.rules.get(rule_id as usize)?;
        meta.is_active()
            .then(|| RuleKey::new(rule_id, self.rule_generations[rule_id as usize]))
    }

    /// Returns `true` if `key` refers to a currently active rule of the same generation.
    #[inline]
    pub fn is_rule_live(&self, key: RuleKey) -> bool {
        self.rules.get(key.id as usize).is_some_and(|m| {
            m.is_active() && self.rule_generations[key.id as usize] == key.generation
        })
    }

    /// Returns the expanded terminal length of a live rule.
    #[inline]
    pub fn rule_term_len(&self, key: RuleKey) -> Option<u32> {
        self.is_rule_live(key)
            .then(|| self.rules[key.id as usize].term_len)
    }

    /// Returns the reference count of a live rule.
    #[inline]
    pub fn rule_ref_count(&self, key: RuleKey) -> Option<u32> {
        self.is_rule_live(key)
            .then(|| self.rules[key.id as usize].count)
    }

    /// Iterates the symbols in a live rule's body.
    #[inline]
    pub fn rule_symbols(&self, key: RuleKey) -> Option<ChainSymbolsIter<'_>> {
        if !self.is_rule_live(key) {
            return None;
        }
        let meta = self.rules[key.id as usize];
        Some(ChainSymbolsIter::from_committed(
            &self.nodes,
            &self.rules,
            &self.rule_generations,
            meta.head,
            meta.tail,
        ))
    }

    /// Iterates the symbols in a chain `(head, tail)`, including any uncommitted
    /// speculative replay prefix ending at `tail`.
    #[inline]
    pub fn chain_symbols(&self, head: u32, tail: u32) -> ChainSymbolsIter<'_> {
        ChainSymbolsIter::from_committed(
            &self.nodes,
            &self.rules,
            &self.rule_generations,
            head,
            tail,
        )
        .with_pending(self.cursor)
    }

    /// Iterates [`RuleKey`]s of all currently active rules, optionally skipping `skip_id`.
    pub fn active_rule_keys(&self, skip_id: Option<u32>) -> impl Iterator<Item = RuleKey> + '_ {
        self.rules
            .iter()
            .zip(self.rule_generations.iter())
            .enumerate()
            .filter_map(move |(id, (meta, &generation))| {
                let id_u32 = id as u32;
                if meta.is_active() && skip_id != Some(id_u32) {
                    Some(RuleKey::new(id_u32, generation))
                } else {
                    None
                }
            })
    }

    /// Returns the number of terminal symbols represented by `sym`.
    #[inline(always)]
    fn sym_term_len(&self, sym: u32) -> u32 {
        if sym < RULE_REF_BIT {
            1
        } else {
            self.rules[rule_id_of(sym) as usize].term_len
        }
    }

    /// Returns any uncommitted speculative replay terminals pending at `tail`.
    #[inline]
    pub fn pending_slice_for(&self, tail: u32) -> &[T] {
        if self.cursor.offset != 0 && self.cursor.tail == tail {
            let start = self.cursor.cache_start as usize;
            let end = start + self.cursor.offset as usize;
            &self.cache_terms[start..end]
        } else {
            &[]
        }
    }

    /// Bulk-decompresses a sequence starting at `start` (followed by `pending`)
    /// into `out`, copying materialized hot-rule slices via `extend_from_slice`.
    pub fn decode_chain_into(&self, start: u32, pending: &[T], out: &mut Vec<T>)
    where
        T: Clone,
    {
        const INLINE_CAP: usize = 32;
        let mut inline_stack = [0u32; INLINE_CAP];
        let mut inline_len = 0usize;
        let mut overflow_stack: Vec<u32> = Vec::new();

        let nodes = &self.nodes;
        let rules = &self.rules;
        let rule_cache = &self.rule_cache;
        let cache_terms = &self.cache_terms;
        let terminals = &self.terminals;
        let mut idx = start;

        while idx != NONE {
            let node = nodes[idx as usize];
            let sym = node.sym;
            if sym < RULE_REF_BIT {
                out.push(terminals[sym as usize].clone());
                idx = node.next;
            } else if !is_sentinel(sym) {
                let rid = rule_id_of(sym) as usize;
                let entry = rule_cache[rid];
                if entry.cache_len != 0 {
                    let cs = entry.cache_start as usize;
                    let ce = cs + entry.cache_len as usize;
                    out.extend_from_slice(&cache_terms[cs..ce]);
                    idx = node.next;
                } else {
                    if inline_len < INLINE_CAP {
                        inline_stack[inline_len] = node.next;
                        inline_len += 1;
                    } else {
                        overflow_stack.push(node.next);
                    }
                    let head = rules[rid].head;
                    idx = nodes[head as usize].next;
                }
            } else if sym == SYM_RULE_TAIL || sym == SYM_DOC_TAIL {
                if let Some(resume) = overflow_stack.pop() {
                    idx = resume;
                } else if inline_len > 0 {
                    inline_len -= 1;
                    idx = inline_stack[inline_len];
                } else {
                    break;
                }
            } else {
                idx = node.next;
            }
        }

        if !pending.is_empty() {
            out.extend_from_slice(pending);
        }
    }

    /// Counts how many grammar symbols a pending speculative replay at `tail` would emit.
    pub fn pending_symbol_count_for(&self, tail: u32) -> usize {
        if self.cursor.offset == 0 || self.cursor.tail != tail {
            return 0;
        }
        let mut rem = self.cursor.offset;
        let mut cur_rule = self.cursor.rule_id;
        let mut count = 0usize;
        'outer: while rem > 0 {
            let meta = self.rules[cur_rule as usize];
            let mut node_idx = self.nodes[meta.head as usize].next;
            while node_idx != meta.tail {
                let sym = self.nodes[node_idx as usize].sym;
                let slen = self.sym_term_len(sym);
                if rem >= slen {
                    count += 1;
                    rem -= slen;
                    if rem == 0 {
                        break 'outer;
                    }
                    node_idx = self.nodes[node_idx as usize].next;
                } else {
                    cur_rule = rule_id_of(sym);
                    continue 'outer;
                }
            }
            break;
        }
        count
    }

    /// Allocates a node in the flat arena, reusing a freed slot if available.
    #[inline(always)]
    pub fn alloc_node(&mut self, sym: u32, prev: u32, next: u32) -> u32 {
        let node = Node { sym, prev, next };
        if let Some(idx) = self.free_nodes.pop() {
            self.nodes[idx as usize] = node;
            idx
        } else {
            let idx = self.nodes.len() as u32;
            debug_assert!(idx < COMPLETE_RULE_BIT, "Node arena exceeded 2^31 capacity");
            self.nodes.push(node);
            idx
        }
    }

    /// Returns a node slot to the free list.
    #[inline(always)]
    pub fn free_node(&mut self, idx: u32) {
        self.nodes[idx as usize] = Node {
            sym: SYM_FREE,
            prev: NONE,
            next: NONE,
        };
        self.free_nodes.push(idx);
    }

    /// Creates a new empty rule with the next available ID and returns `(rule_id, head, tail)`.
    pub fn create_empty_rule(&mut self) -> (u32, u32, u32) {
        let rule_id = self.id_gen.get();
        let tail = self.alloc_node(SYM_RULE_TAIL, NONE, NONE);
        let head = self.alloc_node(SYM_RULE_HEAD, rule_id, tail);
        self.nodes[tail as usize].prev = head;

        let idx = rule_id as usize;
        if idx >= self.rules.len() {
            self.rules.resize(idx + 1, RuleMeta::EMPTY);
            self.rule_generations.resize(idx + 1, 0);
            self.rule_cache.resize(idx + 1, RuleCacheEntry::EMPTY);
            self.rule_preds.resize(idx + 1, RulePred::EMPTY);
        }
        self.rule_generations[idx] = self.rule_generations[idx].wrapping_add(1);
        self.rules[idx] = RuleMeta {
            head,
            tail,
            count: 0,
            term_len: 0,
        };
        self.rule_cache[idx] = RuleCacheEntry::EMPTY;
        self.rule_preds[idx] = RulePred::EMPTY;
        self.active_rules += 1;
        (rule_id, head, tail)
    }

    /// Creates a new empty document sequence and returns `(head, tail)`.
    pub fn create_empty_document(&mut self) -> (u32, u32) {
        let tail = self.alloc_node(SYM_DOC_TAIL, NONE, NONE);
        let head = self.alloc_node(SYM_DOC_HEAD, NONE, tail);
        self.nodes[tail as usize].prev = head;
        (head, tail)
    }

    /// Splices `syms` directly between empty sentinels `head` and `tail`.
    fn splice_fresh_chain(&mut self, head: u32, tail: u32, syms: &[u32]) {
        if syms.is_empty() {
            return;
        }
        let mut prev = head;
        for &sym in syms {
            let node = self.alloc_node(sym, prev, tail);
            self.nodes[prev as usize].next = node;
            prev = node;
        }
        self.nodes[tail as usize].prev = prev;
    }

    /// Expands a RePair symbol slice into Sequitur symbols (`terminal_id` or
    /// `rule_ref(seq_rid)`), iteratively inlining any RePair rule mapped to `NONE`.
    fn expand_repair_syms(
        syms: &[u32],
        num_terms: u32,
        repair_rules: &[(u32, u32)],
        repair_to_seq: &[u32],
        stack: &mut Vec<u32>,
        out: &mut Vec<u32>,
    ) {
        out.clear();
        stack.clear();
        for &s in syms.iter().rev() {
            stack.push(s);
        }
        while let Some(s) = stack.pop() {
            if s < num_terms {
                out.push(s);
            } else {
                let r = (s - num_terms) as usize;
                let mapped = repair_to_seq[r];
                if mapped != NONE {
                    out.push(rule_ref(mapped));
                } else {
                    let (l, r_sym) = repair_rules[r];
                    stack.push(r_sym);
                    stack.push(l);
                }
            }
        }
    }
}

impl<T: Hash + Eq + Clone> Grammar<T> {
    /// Builds an invariant-valid `Grammar<T>` from an offline RePair grammar
    /// (`terminals`, `repair_rules`, `sequences`), inlining rules with `count < 2`
    /// to enforce Rule Utility, indexing all digrams (and repairing any boundary
    /// collisions to enforce Digram Uniqueness), and pre-warming the speculative
    /// rule-replay predictors.
    ///
    /// - When `has_root_rule_0` is `true`, `sequences` must contain 1 slice (loaded
    ///   into Rule 0) and the returned `Vec` contains `[(rule_0_head, rule_0_tail)]`.
    /// - When `has_root_rule_0` is `false`, each slice in `sequences` becomes an
    ///   independent `SYM_DOC_HEAD..SYM_DOC_TAIL` document chain.
    pub(crate) fn from_repair_parts(
        terminals: Vec<T>,
        repair_rules: &[(u32, u32)],
        sequences: &[&[u32]],
        has_root_rule_0: bool,
    ) -> (Self, Vec<(u32, u32)>) {
        let mut grammar = Self::new();
        let num_terms = terminals.len() as u32;

        // 1. Intern terminals in exact index order 0..num_terms.
        grammar.terminals.reserve(terminals.len());
        grammar.term_to_id.reserve(terminals.len());
        grammar
            .term_next_preds
            .resize(terminals.len(), RulePred::EMPTY);
        grammar
            .hot_rule_by_first_sym
            .resize(terminals.len(), [NONE; 2]);
        for (idx, val) in terminals.into_iter().enumerate() {
            grammar.terminals.push(val.clone());
            grammar.term_to_id.insert(val, idx as u32);
        }

        // 2. Count exact reference counts of RePair rules across sequences + rules,
        //    cascade-pruning any dead (`count == 0`) rules in reverse topological order.
        let num_repair_rules = repair_rules.len();
        let mut ref_count = vec![0u32; num_repair_rules];
        for seq in sequences {
            for &s in *seq {
                if s >= num_terms {
                    ref_count[(s - num_terms) as usize] += 1;
                }
            }
        }
        for &(l, r) in repair_rules {
            if l >= num_terms {
                ref_count[(l - num_terms) as usize] += 1;
            }
            if r >= num_terms {
                ref_count[(r - num_terms) as usize] += 1;
            }
        }
        for i in (0..num_repair_rules).rev() {
            if ref_count[i] == 0 {
                let (l, r) = repair_rules[i];
                if l >= num_terms {
                    ref_count[(l - num_terms) as usize] =
                        ref_count[(l - num_terms) as usize].saturating_sub(1);
                }
                if r >= num_terms {
                    ref_count[(r - num_terms) as usize] =
                        ref_count[(r - num_terms) as usize].saturating_sub(1);
                }
            }
        }

        // Bottom-up exact `term_len` and `first_sym` for every RePair rule (DAG order).
        let mut repair_term_len = vec![0u32; num_repair_rules];
        let mut repair_first_sym = vec![NONE; num_repair_rules];
        for (i, &(l, r)) in repair_rules.iter().enumerate() {
            let ll = if l < num_terms {
                1
            } else {
                repair_term_len[(l - num_terms) as usize]
            };
            let lr = if r < num_terms {
                1
            } else {
                repair_term_len[(r - num_terms) as usize]
            };
            repair_term_len[i] = ll.saturating_add(lr);
            repair_first_sym[i] = if l < num_terms {
                l
            } else {
                repair_first_sym[(l - num_terms) as usize]
            };
        }

        // 3. Allocate Rule 0 (for Sequitur), surviving rules (`ref_count >= 2`),
        //    and document sentinels (for SequiturDocuments).
        let mut chain_endpoints = Vec::with_capacity(sequences.len());
        if has_root_rule_0 {
            debug_assert_eq!(sequences.len(), 1);
            let (r0, head, tail) = grammar.create_empty_rule();
            debug_assert_eq!(r0, 0);
            chain_endpoints.push((head, tail));
        }

        let mut repair_to_seq = vec![NONE; num_repair_rules];
        let mut surviving_rules = Vec::new();
        for (i, &cnt) in ref_count.iter().enumerate() {
            if cnt >= 2 {
                let (seq_rid, head, tail) = grammar.create_empty_rule();
                grammar.rules[seq_rid as usize].count = cnt;
                grammar.rules[seq_rid as usize].term_len = repair_term_len[i];
                grammar.rule_cache[seq_rid as usize].first_sym = repair_first_sym[i];
                repair_to_seq[i] = seq_rid;
                surviving_rules.push((i, seq_rid, head, tail, false));
            }
        }

        if !has_root_rule_0 {
            for _ in sequences {
                chain_endpoints.push(grammar.create_empty_document());
            }
        }

        // 4. Expand each surviving rule body and document sequence, inlining all
        //    `count == 1` RePair rules so Rule Utility holds immediately.
        let mut stack = Vec::new();
        let mut expanded = Vec::new();
        for (repair_idx, _seq_rid, head, tail, is_two_sym) in &mut surviving_rules {
            let (l, r) = repair_rules[*repair_idx];
            Self::expand_repair_syms(
                &[l, r],
                num_terms,
                repair_rules,
                &repair_to_seq,
                &mut stack,
                &mut expanded,
            );
            *is_two_sym = expanded.len() == 2;
            grammar.splice_fresh_chain(*head, *tail, &expanded);
        }

        for (seq, &(head, tail)) in sequences.iter().zip(&chain_endpoints) {
            Self::expand_repair_syms(
                seq,
                num_terms,
                repair_rules,
                &repair_to_seq,
                &mut stack,
                &mut expanded,
            );
            grammar.splice_fresh_chain(head, tail, &expanded);
        }

        // 5. Populate `digram_index` (2-symbol complete rules first so `COMPLETE_RULE_BIT`
        //    is immediately active) and resolve any rare digram collisions caused by inlining.
        let mut pending_checks = Vec::new();
        for &(_repair_idx, seq_rid, head, _tail, is_two_sym) in &surviving_rules {
            if !is_two_sym {
                continue;
            }
            let first = grammar.nodes[head as usize].next;
            let second = grammar.nodes[first as usize].next;
            let key = pack_digram(
                grammar.nodes[first as usize].sym,
                grammar.nodes[second as usize].sym,
            );
            if grammar
                .digram_index
                .lookup_or_insert(key, seq_rid | COMPLETE_RULE_BIT)
                .is_some()
            {
                pending_checks.push(first);
            }
        }

        let mut index_chain = |grammar: &mut Self, head: u32, tail: u32| {
            let mut cur = grammar.nodes[head as usize].next;
            while cur != tail {
                let next = grammar.nodes[cur as usize].next;
                if next == tail {
                    break;
                }
                let s1 = grammar.nodes[cur as usize].sym;
                let s2 = grammar.nodes[next as usize].sym;
                let key = pack_digram(s1, s2);
                if let Some(existing) = grammar.digram_index.lookup_or_insert(key, cur) {
                    let is_self_overlap = existing == cur
                        || (existing & COMPLETE_RULE_BIT == 0
                            && (grammar.nodes[existing as usize].next == cur || next == existing));
                    if !is_self_overlap {
                        pending_checks.push(cur);
                    }
                }
                cur = next;
            }
        };

        for &(_repair_idx, _seq_rid, head, tail, is_two_sym) in &surviving_rules {
            if !is_two_sym {
                index_chain(&mut grammar, head, tail);
            }
        }
        for &(head, tail) in &chain_endpoints {
            index_chain(&mut grammar, head, tail);
        }

        for node_idx in pending_checks {
            if grammar.nodes[node_idx as usize].sym != SYM_FREE {
                grammar.check(node_idx);
            }
        }

        // 6. Pre-warm speculative rule-replay predictors from the loaded grammar so
        //    online fuzzing hits the FastLanes replay path from execution #1.
        grammar.warm_predictors(&chain_endpoints);

        (grammar, chain_endpoints)
    }

    /// Pre-warms `hot_rule_by_first_sym`, `doc_start_pred`, `rule_preds`, and
    /// `term_next_preds` from already-loaded rule bodies and document/root chains
    /// (used after RePair seeding).
    fn warm_predictors(&mut self, chains: &[(u32, u32)]) {
        // 1. Seed global 2-way `hot_rule_by_first_sym`:
        //    slot[0] = longest active rule (`>= MIN_REPLAY_LEN`) starting with `fs`
        //    slot[1] = highest-count distinct active rule starting with `fs`.
        let mut best_count = vec![0u32; self.terminals.len()];
        for (rid, meta) in self.rules.iter().enumerate() {
            if !meta.is_active() || meta.count < 2 {
                continue;
            }
            if !(MIN_REPLAY_LEN..=MAX_SINGLE_RULE_CACHE_LEN).contains(&meta.term_len) {
                continue;
            }
            let fs = self.rule_cache[rid].first_sym;
            if fs == NONE {
                continue;
            }
            let rid_u32 = rid as u32;
            let slot = &mut self.hot_rule_by_first_sym[fs as usize];
            let s0 = slot[0];
            if s0 == NONE || meta.term_len > self.rules[s0 as usize].term_len {
                if s0 != NONE {
                    let s0_cnt = self.rules[s0 as usize].count;
                    if s0_cnt >= best_count[fs as usize] {
                        slot[1] = s0;
                        best_count[fs as usize] = s0_cnt;
                    }
                }
                slot[0] = rid_u32;
            } else if s0 != rid_u32 && meta.count >= best_count[fs as usize] {
                slot[1] = rid_u32;
                best_count[fs as usize] = meta.count;
            }
        }

        // 2. Seed internal transitions from active rule bodies first so sub-rules
        //    entered mid-trace after a mutation still have warm predictors.
        for rid in 0..self.rules.len() {
            let meta = self.rules[rid];
            if !meta.is_active() {
                continue;
            }
            let mut cur = self.nodes[meta.head as usize].next;
            let mut prev_sym = SYM_RULE_HEAD;
            while cur != meta.tail {
                let sym = self.nodes[cur as usize].sym;
                if is_rule_ref(sym) {
                    let child_rid = rule_id_of(sym);
                    let term_len = self.rules[child_rid as usize].term_len;
                    if (MIN_REPLAY_LEN..=MAX_SINGLE_RULE_CACHE_LEN).contains(&term_len) {
                        let fs = self.rule_cache[child_rid as usize].first_sym;
                        if fs != NONE {
                            if is_rule_ref(prev_sym) {
                                Self::insert_pred(
                                    &mut self.rule_preds[rule_id_of(prev_sym) as usize],
                                    child_rid,
                                    fs,
                                );
                            } else if prev_sym < RULE_REF_BIT {
                                Self::insert_pred(
                                    &mut self.term_next_preds[prev_sym as usize],
                                    child_rid,
                                    fs,
                                );
                            }
                            let lp = &mut self.rule_preds[child_rid as usize];
                            if lp.cands[0] == NONE {
                                lp.cands[0] = child_rid;
                                lp.first_syms[0] = fs;
                            }
                        }
                    }
                }
                prev_sym = sym;
                cur = self.nodes[cur as usize].next;
            }
        }

        // 3. Seed top-level transitions across loaded document/root chains (higher MRU
        //    priority than internal rule transitions). Count document-start rule
        //    frequencies so the most common entry rules occupy the top slots of `doc_start_pred`.
        let mut doc_start_counts: std::collections::HashMap<u32, u32, FastTermBuildHasher> =
            std::collections::HashMap::with_hasher(FastTermBuildHasher);

        for &(head, tail) in chains {
            let mut cur = self.nodes[head as usize].next;
            let mut prev_sym = self.nodes[head as usize].sym;
            while cur != tail {
                let sym = self.nodes[cur as usize].sym;
                if is_rule_ref(sym) {
                    let rid = rule_id_of(sym);
                    let term_len = self.rules[rid as usize].term_len;
                    if (MIN_REPLAY_LEN..=MAX_SINGLE_RULE_CACHE_LEN).contains(&term_len) {
                        let fs = self.rule_cache[rid as usize].first_sym;
                        if fs != NONE {
                            if is_rule_ref(prev_sym) {
                                Self::insert_pred(
                                    &mut self.rule_preds[rule_id_of(prev_sym) as usize],
                                    rid,
                                    fs,
                                );
                            } else if prev_sym < RULE_REF_BIT {
                                Self::insert_pred(
                                    &mut self.term_next_preds[prev_sym as usize],
                                    rid,
                                    fs,
                                );
                            } else if prev_sym == SYM_DOC_HEAD {
                                *doc_start_counts.entry(rid).or_insert(0) += 1;
                            }
                            let lp = &mut self.rule_preds[rid as usize];
                            if lp.cands[0] == NONE {
                                lp.cands[0] = rid;
                                lp.first_syms[0] = fs;
                            }
                        }
                    }
                }
                prev_sym = sym;
                cur = self.nodes[cur as usize].next;
            }
        }

        if !doc_start_counts.is_empty() {
            let mut starts: Vec<(u32, u32)> = doc_start_counts.into_iter().collect();
            // Sort ascending by (count, term_len) so inserting in order puts the
            // most frequent (and longest on ties) entry rules in MRU slots 0..PRED_WAYS.
            starts.sort_unstable_by_key(|&(rid, cnt)| (cnt, self.rules[rid as usize].term_len));
            for (rid, _cnt) in starts {
                let fs = self.rule_cache[rid as usize].first_sym;
                if fs != NONE {
                    Self::insert_pred(&mut self.doc_start_pred, rid, fs);
                }
            }
        }
    }

    /// Pushes a single terminal value `value` onto sequence ending at `tail`,
    /// using the speculative rule-replay fast path for cache hits.
    #[inline]
    pub fn push_value(&mut self, tail: u32, value: T) {
        // Ultra-hot cache-hit path: actively matching a cached rule's terminal slice.
        if self.cursor.offset != 0 {
            if self.cursor.tail == tail {
                let idx = (self.cursor.cache_start + self.cursor.offset) as usize;
                if self.cache_terms[idx] == value {
                    self.cursor.offset += 1;
                    if self.cursor.offset == self.cursor.cache_len {
                        self.finish_replay_match(tail);
                    }
                    return;
                }
                self.abort_replay_and_push(tail, value);
                return;
            }
            self.flush_replay();
        }

        self.push_value_idle(tail, value);
    }

    /// Appends all values from `iter` onto `tail` by staging chunks into an
    /// L1-resident vector buffer (up to 1024 elements, FastLanes vectorized
    /// execution style) and feeding each contiguous chunk into the
    /// auto-vectorized slice matcher, then flushes any partial replay match.
    ///
    /// Produces the exact same grammar state as calling [`push_value`](Self::push_value)
    /// for each element followed by [`flush_replay`](Self::flush_replay).
    pub fn extend_values<I: IntoIterator<Item = T>>(&mut self, tail: u32, iter: I) -> usize {
        if self.cursor.offset != 0 && self.cursor.tail != tail {
            self.flush_replay();
        }
        let mut iter = iter.into_iter();
        let chunk_cap = crate::fastlanes::vector_chunk_len::<T>();
        let mut buf = std::mem::take(&mut self.stage_buf);
        let (lower, upper) = iter.size_hint();
        let initial_cap = upper.unwrap_or(lower).min(chunk_cap);
        if buf.capacity() < initial_cap {
            buf.reserve(initial_cap - buf.capacity());
        }

        let mut added = 0usize;
        loop {
            buf.clear();
            buf.extend(iter.by_ref().take(chunk_cap));
            if buf.is_empty() {
                break;
            }
            added += buf.len();
            self.extend_slice_inner(tail, &buf);
            if buf.len() < chunk_cap {
                break;
            }
            if buf.capacity() < chunk_cap {
                buf.reserve(chunk_cap - buf.capacity());
            }
        }

        buf.clear();
        self.stage_buf = buf;
        self.flush_replay();
        added
    }

    /// Appends all elements of `input` onto `tail` using FastLanes-style
    /// auto-vectorized full-rule slice matching, then flushes any partial replay match.
    ///
    /// Produces the exact same grammar state as calling [`push_value`](Self::push_value)
    /// for each element followed by [`flush_replay`](Self::flush_replay).
    pub fn extend_slice(&mut self, tail: u32, input: &[T]) {
        if self.cursor.offset != 0 && self.cursor.tail != tail {
            self.flush_replay();
        }
        self.extend_slice_inner(tail, input);
        self.flush_replay();
    }

    /// Core vectorized slice ingestion loop (does not flush an in-flight replay
    /// match at the end of `input`, allowing seamless matching across staged chunks).
    fn extend_slice_inner(&mut self, tail: u32, input: &[T]) {
        let mut pos = 0usize;
        let total = input.len();

        while pos < total {
            if self.cursor.offset != 0 {
                let start = self.cursor.cache_start as usize;
                let len = self.cursor.cache_len as usize;
                let off = self.cursor.offset as usize;
                let rem_rule = len - off;
                let rem_input = total - pos;
                let cmp_len = rem_rule.min(rem_input);

                let expected = &self.cache_terms[start + off..start + off + cmp_len];
                let actual = &input[pos..pos + cmp_len];

                let matched = crate::fastlanes::first_mismatch(actual, expected);
                pos += matched;
                if matched == cmp_len {
                    if cmp_len == rem_rule {
                        self.finish_replay_match(tail);
                    } else {
                        self.cursor.offset = (off + cmp_len) as u32;
                    }
                } else {
                    self.cursor.offset = (off + matched) as u32;
                    let mismatch = input[pos].clone();
                    pos += 1;
                    self.abort_replay_and_push(tail, mismatch);
                }
                continue;
            }

            if self.try_start_replay_from_slice(tail, input, &mut pos) {
                continue;
            }

            let val = input[pos].clone();
            pos += 1;
            let sym = self.intern(val);
            if self.try_start_fallback_from_slice(tail, sym, input, &mut pos) {
                continue;
            }
            self.append_symbol(tail, sym);
            self.learn_from_tail(tail);
        }
    }

    /// Returns a shared reference to the 64-byte transition predictor for `prev_sym`, if any.
    #[inline(always)]
    fn pred_for(&self, prev_sym: u32) -> Option<&RulePred> {
        if is_rule_ref(prev_sym) {
            Some(&self.rule_preds[rule_id_of(prev_sym) as usize])
        } else if prev_sym < RULE_REF_BIT {
            Some(&self.term_next_preds[prev_sym as usize])
        } else if prev_sym == SYM_DOC_HEAD {
            Some(&self.doc_start_pred)
        } else {
            None
        }
    }

    /// Tries to enter speculative rule-replay directly from `input[*pos..]` without
    /// cloning `input[*pos]`. When `pos + 1 < input.len()`, pre-verifies `input[*pos + 1]`
    /// before committing to a candidate rule so 1-symbol false starts never enter the
    /// cold abort path.
    #[inline]
    fn try_start_replay_from_slice(&mut self, tail: u32, input: &[T], pos: &mut usize) -> bool {
        let p = *pos;
        let prev = self.nodes[tail as usize].prev;
        let prev_sym = self.nodes[prev as usize].sym;

        let Some(pred_ref) = self.pred_for(prev_sym) else {
            return false;
        };
        if pred_ref.cands[0] == NONE {
            return false;
        }
        let pred = *pred_ref;

        let has_next = p + 1 < input.len();
        let cur_val = &input[p];
        for i in 0..PRED_WAYS {
            let cand = pred.cands[i];
            if cand == NONE {
                break;
            }
            let fs = pred.first_syms[i];
            if self.terminals[fs as usize] == *cur_val {
                let mut meta = self.rule_cache[cand as usize];
                if meta.first_sym == fs {
                    if meta.cache_len == 0 {
                        if !self.materialize_rule(cand) {
                            continue;
                        }
                        meta = self.rule_cache[cand as usize];
                    }
                    if has_next {
                        if self.cache_terms[meta.cache_start as usize + 1] != input[p + 1] {
                            continue;
                        }
                        self.cursor = ReplayCursor {
                            tail,
                            rule_id: cand,
                            cache_start: meta.cache_start,
                            cache_len: meta.cache_len,
                            offset: 2,
                        };
                        *pos = p + 2;
                        return true;
                    }
                    self.cursor = ReplayCursor {
                        tail,
                        rule_id: cand,
                        cache_start: meta.cache_start,
                        cache_len: meta.cache_len,
                        offset: 1,
                    };
                    *pos = p + 1;
                    return true;
                }
            }
        }
        false
    }

    /// Checks the global 2-way hot-rule re-entry table for `sym`, using 2-symbol
    /// lookahead when available to reject false starts immediately.
    #[inline]
    fn try_start_fallback_from_slice(
        &mut self,
        tail: u32,
        sym: u32,
        input: &[T],
        pos: &mut usize,
    ) -> bool {
        let fallbacks = self.hot_rule_by_first_sym[sym as usize];
        if fallbacks[0] == NONE {
            return false;
        }
        let next_pos = *pos;
        let has_next = next_pos < input.len();
        for fallback in fallbacks {
            if fallback == NONE {
                break;
            }
            let mut meta = self.rule_cache[fallback as usize];
            if meta.first_sym == sym {
                if meta.cache_len == 0 {
                    if !self.materialize_rule(fallback) {
                        continue;
                    }
                    meta = self.rule_cache[fallback as usize];
                }
                if has_next {
                    if self.cache_terms[meta.cache_start as usize + 1] != input[next_pos] {
                        continue;
                    }
                    self.cursor = ReplayCursor {
                        tail,
                        rule_id: fallback,
                        cache_start: meta.cache_start,
                        cache_len: meta.cache_len,
                        offset: 2,
                    };
                    *pos = next_pos + 1;
                    return true;
                }
                self.cursor = ReplayCursor {
                    tail,
                    rule_id: fallback,
                    cache_start: meta.cache_start,
                    cache_len: meta.cache_len,
                    offset: 1,
                };
                return true;
            }
        }
        false
    }

    /// Handles a push when the speculative replay cursor is idle (`offset == 0`).
    #[inline]
    fn push_value_idle(&mut self, tail: u32, value: T) {
        let prev = self.nodes[tail as usize].prev;
        let prev_sym = self.nodes[prev as usize].sym;

        // Zero-copy 4-byte fast check before loading the 64-byte `RulePred`.
        if let Some(pred_ref) = self.pred_for(prev_sym) {
            if pred_ref.cands[0] != NONE {
                let pred = *pred_ref;
                for i in 0..PRED_WAYS {
                    let cand = pred.cands[i];
                    if cand == NONE {
                        break;
                    }
                    let fs = pred.first_syms[i];
                    if self.terminals[fs as usize] == value {
                        let meta = self.rule_cache[cand as usize];
                        if meta.first_sym == fs {
                            if meta.cache_len != 0 {
                                self.cursor = ReplayCursor {
                                    tail,
                                    rule_id: cand,
                                    cache_start: meta.cache_start,
                                    cache_len: meta.cache_len,
                                    offset: 1,
                                };
                                return;
                            }
                            if self.materialize_rule(cand) {
                                let meta = self.rule_cache[cand as usize];
                                self.cursor = ReplayCursor {
                                    tail,
                                    rule_id: cand,
                                    cache_start: meta.cache_start,
                                    cache_len: meta.cache_len,
                                    offset: 1,
                                };
                                return;
                            }
                        }
                    }
                }
            }
        }

        // Cache miss on context predictor: intern `value` and check global 2-way hot-rule
        // re-entry table before falling back to standard Sequitur `append_symbol`.
        let sym = self.intern(value);
        let fallbacks = self.hot_rule_by_first_sym[sym as usize];
        for fallback in fallbacks {
            if fallback == NONE {
                break;
            }
            let meta = self.rule_cache[fallback as usize];
            if meta.first_sym == sym {
                if meta.cache_len != 0 {
                    self.cursor = ReplayCursor {
                        tail,
                        rule_id: fallback,
                        cache_start: meta.cache_start,
                        cache_len: meta.cache_len,
                        offset: 1,
                    };
                    return;
                }
                if self.materialize_rule(fallback) {
                    let meta = self.rule_cache[fallback as usize];
                    self.cursor = ReplayCursor {
                        tail,
                        rule_id: fallback,
                        cache_start: meta.cache_start,
                        cache_len: meta.cache_len,
                        offset: 1,
                    };
                    return;
                }
            }
        }
        self.append_symbol(tail, sym);
        self.learn_from_tail(tail);
    }

    /// Commits a completely matched rule `cursor.rule_id` as a single `RuleRef`!
    #[inline]
    fn finish_replay_match(&mut self, tail: u32) {
        let matched_rule = self.cursor.rule_id;
        self.cursor = ReplayCursor::IDLE;

        self.rules[matched_rule as usize].count += 1;
        self.append_symbol(tail, rule_ref(matched_rule));
        self.learn_from_tail(tail);
    }

    /// Attempts zero-rollback switching to another cached candidate rule that shares the
    /// exact matched prefix `0..k` AND matches `value` at index `k`.
    /// Falls back to O(log k) prefix commit + idle push if no sibling candidate matches.
    #[cold]
    fn abort_replay_and_push(&mut self, tail: u32, value: T) {
        let k = self.cursor.offset as usize;
        let active_rule = self.cursor.rule_id;
        let active_start = self.cursor.cache_start as usize;
        let active_first_sym = self.rule_cache[active_rule as usize].first_sym;

        // Gather context candidates (grammar is unmodified since entering `active_rule`).
        let prev = self.nodes[tail as usize].prev;
        let prev_sym = self.nodes[prev as usize].sym;
        if let Some(pred_ref) = self.pred_for(prev_sym) {
            // FastLanes 8-lane branchless SIMD filter across `first_syms` in one cache line!
            let mut mask = crate::fastlanes::match_lanes_8(&pred_ref.first_syms, active_first_sym);
            if mask != 0 {
                let cands = pred_ref.cands;
                while mask != 0 {
                    let i = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    let cand = cands[i];
                    if cand == NONE || cand == active_rule {
                        continue;
                    }
                    let mut meta = self.rule_cache[cand as usize];
                    if meta.first_sym == active_first_sym
                        && self.rules[cand as usize].term_len as usize > k
                    {
                        if meta.cache_len == 0 {
                            if !self.materialize_rule_no_reset(cand) {
                                continue;
                            }
                            meta = self.rule_cache[cand as usize];
                        }
                        let cs = meta.cache_start as usize;
                        if self.cache_terms[cs + k] == value
                            && (k <= 1
                                || (self.cache_terms[cs + k - 1]
                                    == self.cache_terms[active_start + k - 1]
                                    && crate::fastlanes::first_mismatch(
                                        &self.cache_terms[cs..cs + k],
                                        &self.cache_terms[active_start..active_start + k],
                                    ) == k))
                        {
                            let new_off = (k + 1) as u32;
                            self.cursor = ReplayCursor {
                                tail,
                                rule_id: cand,
                                cache_start: meta.cache_start,
                                cache_len: meta.cache_len,
                                offset: new_off,
                            };
                            if new_off == meta.cache_len {
                                self.finish_replay_match(tail);
                            }
                            return;
                        }
                    }
                }
            }
        }

        // Also check the 2-way global fallback table for `active_first_sym`.
        let fallbacks = self.hot_rule_by_first_sym[active_first_sym as usize];
        for cand in fallbacks {
            if cand == NONE {
                break;
            }
            if cand == active_rule {
                continue;
            }
            let mut meta = self.rule_cache[cand as usize];
            if meta.first_sym == active_first_sym && self.rules[cand as usize].term_len as usize > k
            {
                if meta.cache_len == 0 {
                    if !self.materialize_rule_no_reset(cand) {
                        continue;
                    }
                    meta = self.rule_cache[cand as usize];
                }
                let cs = meta.cache_start as usize;
                if self.cache_terms[cs + k] == value
                    && (k <= 1
                        || (self.cache_terms[cs + k - 1] == self.cache_terms[active_start + k - 1]
                            && crate::fastlanes::first_mismatch(
                                &self.cache_terms[cs..cs + k],
                                &self.cache_terms[active_start..active_start + k],
                            ) == k))
                {
                    let new_off = (k + 1) as u32;
                    self.cursor = ReplayCursor {
                        tail,
                        rule_id: cand,
                        cache_start: meta.cache_start,
                        cache_len: meta.cache_len,
                        offset: new_off,
                    };
                    if new_off == meta.cache_len {
                        self.finish_replay_match(tail);
                    }
                    return;
                }
            }
        }

        self.flush_replay();
        self.push_value_idle(tail, value);
    }

    /// Commits any in-flight speculative replay prefix into the grammar in O(log k) time.
    #[inline]
    pub fn flush_replay(&mut self) {
        if self.cursor.offset == 0 {
            return;
        }
        let tail = self.cursor.tail;
        let rule_id = self.cursor.rule_id;
        let k = self.cursor.offset;
        self.cursor = ReplayCursor::IDLE;

        if k == 1 {
            let first_sym = self.rule_cache[rule_id as usize].first_sym;
            self.append_symbol(tail, first_sym);
        } else {
            self.commit_rule_prefix(tail, rule_id, k);
        }
        self.learn_from_tail(tail);
    }

    /// Two-phase O(log k) prefix commit: collects maximal complete sub-rule symbols
    /// covering the first `k` terminals of `rule_id`, pre-increments their refcounts
    /// so no rule can be retired mid-commit, then appends each symbol via `append_symbol`.
    fn commit_rule_prefix(&mut self, tail: u32, rule_id: u32, k: u32) {
        self.prefix_buf.clear();
        let mut rem = k;
        let mut cur_rule = rule_id;
        'outer: while rem > 0 {
            let meta = self.rules[cur_rule as usize];
            let mut node_idx = self.nodes[meta.head as usize].next;
            while node_idx != meta.tail {
                let sym = self.nodes[node_idx as usize].sym;
                let slen = self.sym_term_len(sym);
                if rem >= slen {
                    self.prefix_buf.push(sym);
                    rem -= slen;
                    if rem == 0 {
                        break 'outer;
                    }
                    node_idx = self.nodes[node_idx as usize].next;
                } else {
                    debug_assert!(is_rule_ref(sym));
                    cur_rule = rule_id_of(sym);
                    continue 'outer;
                }
            }
            unreachable!(
                "commit_rule_prefix: remaining {} exceeded rule {} expansion",
                rem, cur_rule
            );
        }

        // Phase 2a: Pre-increment refcounts of all RuleRefs in `prefix_buf`.
        let n = self.prefix_buf.len();
        for i in 0..n {
            let sym = self.prefix_buf[i];
            if is_rule_ref(sym) {
                self.rules[rule_id_of(sym) as usize].count += 1;
            }
        }
        // Phase 2b: Emit each symbol into `tail`.
        for i in 0..n {
            let sym = self.prefix_buf[i];
            self.append_symbol(tail, sym);
        }
    }

    /// Updates transition predictors based on the symbol currently sitting right before `tail`.
    #[inline]
    fn learn_from_tail(&mut self, tail: u32) {
        let last = self.nodes[tail as usize].prev;
        let last_sym = self.nodes[last as usize].sym;
        if !is_rule_ref(last_sym) {
            return;
        }
        let last_rid = rule_id_of(last_sym);
        let term_len = self.rules[last_rid as usize].term_len;
        if !(MIN_REPLAY_LEN..=MAX_SINGLE_RULE_CACHE_LEN).contains(&term_len) {
            return;
        }

        let fs = self.rule_cache[last_rid as usize].first_sym;
        if fs == NONE {
            return;
        }
        let before = self.nodes[last as usize].prev;
        let before_sym = self.nodes[before as usize].sym;

        if is_rule_ref(before_sym) {
            let before_rid = rule_id_of(before_sym);
            Self::insert_pred(&mut self.rule_preds[before_rid as usize], last_rid, fs);
        } else if before_sym < RULE_REF_BIT {
            Self::insert_pred(&mut self.term_next_preds[before_sym as usize], last_rid, fs);
        } else if before_sym == SYM_DOC_HEAD {
            Self::insert_pred(&mut self.doc_start_pred, last_rid, fs);
        }

        // Seed self-loop prediction for periodic sequences (e.g., loops, repeating blocks)
        // when `last_rid` has no outgoing transition yet.
        let last_pred = &mut self.rule_preds[last_rid as usize];
        if last_pred.cands[0] == NONE {
            last_pred.cands[0] = last_rid;
            last_pred.first_syms[0] = fs;
        }

        // Register genuinely reused, substantial rules in the global 2-way re-entry table:
        // slot[0] tracks the longest active hot rule (best compression & longest runs),
        // slot[1] tracks the most recently used distinct hot rule (temporal locality + switch partner).
        if term_len >= 16 && self.rules[last_rid as usize].count >= 3 {
            let slot = &mut self.hot_rule_by_first_sym[fs as usize];
            let s0 = slot[0];
            if s0 == NONE
                || !self.rules[s0 as usize].is_active()
                || term_len >= self.rules[s0 as usize].term_len
            {
                if s0 != last_rid && s0 != NONE && self.rules[s0 as usize].is_active() {
                    slot[1] = s0;
                }
                slot[0] = last_rid;
            } else if s0 != last_rid {
                slot[1] = last_rid;
            }
        }
    }

    #[inline(always)]
    fn insert_pred(pred: &mut RulePred, rid: u32, first_sym: u32) {
        if pred.cands[0] == rid {
            pred.first_syms[0] = first_sym;
            return;
        }
        // Move `rid` to MRU position 0 using FastLanes branchless 8-lane match mask.
        let mask = crate::fastlanes::match_lanes_8(&pred.cands, rid);
        let pos = if mask != 0 {
            mask.trailing_zeros() as usize
        } else {
            PRED_WAYS - 1
        };
        pred.cands.copy_within(0..pos, 1);
        pred.first_syms.copy_within(0..pos, 1);
        pred.cands[0] = rid;
        pred.first_syms[0] = first_sym;
    }

    /// Lazily flattens `rule_id`'s terminal expansion into `cache_terms`, reusing
    /// already-cached child rules via fast slice copies (`extend_from_within`).
    #[cold]
    fn materialize_rule(&mut self, rule_id: u32) -> bool {
        debug_assert_eq!(self.cursor.offset, 0);
        self.materialize_rule_inner(rule_id, true)
    }

    /// Materializes `rule_id` without resetting `cache_terms`, safe while `cursor.offset > 0`.
    #[cold]
    fn materialize_rule_no_reset(&mut self, rule_id: u32) -> bool {
        self.materialize_rule_inner(rule_id, false)
    }

    fn materialize_rule_inner(&mut self, rule_id: u32, allow_reset: bool) -> bool {
        let meta = self.rules[rule_id as usize];
        if !meta.is_active()
            || meta.term_len < MIN_REPLAY_LEN
            || meta.term_len > MAX_SINGLE_RULE_CACHE_LEN
        {
            return false;
        }
        let needed = meta.term_len as usize;
        if self.cache_terms.len() + needed > self.max_cache_terms {
            if !allow_reset {
                return false;
            }
            // Reclaim arena when over budget so memory remains strictly bounded.
            self.cache_terms.clear();
            self.dead_cache_terms = 0;
            for entry in &mut self.rule_cache {
                entry.cache_start = NONE;
                entry.cache_len = 0;
            }
            if needed > self.max_cache_terms {
                return false;
            }
        }

        let start = self.cache_terms.len() as u32;
        self.cache_terms.reserve(needed);

        // Iterative expansion into `cache_terms` with child-cache `extend_from_within` shortcut.
        self.expand_stack.clear();
        let mut cur = self.nodes[meta.head as usize].next;
        loop {
            let node = self.nodes[cur as usize];
            let sym = node.sym;
            if sym < RULE_REF_BIT {
                self.cache_terms.push(self.terminals[sym as usize].clone());
                cur = node.next;
            } else if !is_sentinel(sym) {
                let child_id = rule_id_of(sym);
                let child_cache = self.rule_cache[child_id as usize];
                if child_cache.cache_len != 0 {
                    let cs = child_cache.cache_start as usize;
                    let ce = cs + child_cache.cache_len as usize;
                    self.cache_terms.extend_from_within(cs..ce);
                    cur = node.next;
                } else {
                    self.expand_stack.push(node.next);
                    let child_head = self.rules[child_id as usize].head;
                    cur = self.nodes[child_head as usize].next;
                }
            } else if sym == SYM_RULE_TAIL {
                match self.expand_stack.pop() {
                    Some(resume) => cur = resume,
                    None => break,
                }
            } else {
                cur = node.next;
            }
        }

        let actual_len = (self.cache_terms.len() as u32) - start;
        debug_assert_eq!(actual_len, meta.term_len);

        let entry = &mut self.rule_cache[rule_id as usize];
        entry.cache_start = start;
        entry.cache_len = actual_len;
        true
    }
    /// Interns a terminal value into its compact `u32` ID.
    #[inline]
    pub fn intern(&mut self, value: T) -> u32 {
        if let Some(&id) = self.term_to_id.get(&value) {
            return id;
        }
        let id = self.terminals.len() as u32;
        debug_assert!(id < RULE_REF_BIT, "Terminal alphabet exceeded 2^31");
        self.terminals.push(value.clone());
        self.term_next_preds.push(RulePred::EMPTY);
        self.hot_rule_by_first_sym.push([NONE; 2]);
        self.term_to_id.insert(value, id);
        id
    }

    /// Appends an already-interned symbol `sym` right before `tail` and enforces
    /// Sequitur constraints.
    ///
    /// Uses an iterative in-place tail-reduction fast path: when `(prev, sym)` (and
    /// subsequent cascading pairs at the tail) match an existing complete 2-symbol rule,
    /// reductions happen in registers without allocating/freeing transient nodes or
    /// recursing into `substitute`.
    #[inline]
    pub fn append_symbol(&mut self, tail: u32, mut sym: u32) {
        let mut prev = self.nodes[tail as usize].prev;
        let mut prev_sym = self.nodes[prev as usize].sym;
        if is_sentinel(prev_sym) {
            let new_node = self.alloc_node(sym, prev, tail);
            self.nodes[prev as usize].next = new_node;
            self.nodes[tail as usize].prev = new_node;
            return;
        }

        let mut spare_node = NONE;
        loop {
            let key = pack_digram(prev_sym, sym);
            let existing = {
                use std::collections::hash_map::Entry;
                match self.digram_index.map.entry(key) {
                    Entry::Vacant(e) => {
                        let new_node = if spare_node != NONE {
                            let idx = spare_node;
                            self.nodes[idx as usize] = Node {
                                sym,
                                prev,
                                next: tail,
                            };
                            idx
                        } else if let Some(idx) = self.free_nodes.pop() {
                            self.nodes[idx as usize] = Node {
                                sym,
                                prev,
                                next: tail,
                            };
                            idx
                        } else {
                            let idx = self.nodes.len() as u32;
                            debug_assert!(idx < COMPLETE_RULE_BIT);
                            self.nodes.push(Node {
                                sym,
                                prev,
                                next: tail,
                            });
                            idx
                        };
                        self.nodes[prev as usize].next = new_node;
                        self.nodes[tail as usize].prev = new_node;
                        e.insert(prev);
                        return;
                    }
                    Entry::Occupied(e) => *e.get(),
                }
            };

            // Fast path: `(prev_sym, sym)` matches a complete 2-symbol rule!
            if existing & COMPLETE_RULE_BIT != 0 {
                let rule_id = existing & !COMPLETE_RULE_BIT;
                let pp = self.nodes[prev as usize].prev;
                let pp_sym = self.nodes[pp as usize].sym;

                if !is_sentinel(pp_sym) {
                    self.digram_index
                        .remove_if_eq(pack_digram(pp_sym, prev_sym), pp);
                    if pp_sym == prev_sym {
                        let ppp = self.nodes[pp as usize].prev;
                        if ppp != NONE && self.nodes[ppp as usize].sym == pp_sym {
                            self.digram_index
                                .insert_if_absent(pack_digram(pp_sym, pp_sym), ppp);
                        }
                    }
                }

                let dec1 = self.decrement_if_rule(prev_sym);
                let dec2 = self.decrement_if_rule(sym);
                self.rules[rule_id as usize].count += 1;
                let new_sym = rule_ref(rule_id);

                if dec1.is_some() || dec2.is_some() {
                    if spare_node != NONE {
                        self.free_node(spare_node);
                    }
                    self.nodes[prev as usize] = Node {
                        sym: new_sym,
                        prev: pp,
                        next: tail,
                    };
                    self.nodes[pp as usize].next = prev;
                    self.nodes[tail as usize].prev = prev;
                    if let Some(sub1) = dec1 {
                        self.maybe_expand_child_in_rule(rule_id, sub1);
                    }
                    if let Some(sub2) = dec2 {
                        self.maybe_expand_child_in_rule(rule_id, sub2);
                    }
                    let cur_prev = self.nodes[prev as usize].prev;
                    if !self.check(cur_prev) {
                        self.check(prev);
                    }
                    return;
                }

                if is_sentinel(pp_sym) {
                    if spare_node != NONE {
                        self.free_node(spare_node);
                    }
                    self.nodes[prev as usize] = Node {
                        sym: new_sym,
                        prev: pp,
                        next: tail,
                    };
                    self.nodes[pp as usize].next = prev;
                    self.nodes[tail as usize].prev = prev;
                    return;
                }

                if spare_node != NONE {
                    self.free_node(spare_node);
                }
                spare_node = prev;
                prev = pp;
                prev_sym = pp_sym;
                sym = new_sym;
                continue;
            }

            // Non-complete digram hit: materialize `sym` right before `tail`.
            let new_node = if spare_node != NONE {
                self.nodes[spare_node as usize] = Node {
                    sym,
                    prev,
                    next: tail,
                };
                spare_node
            } else {
                self.alloc_node(sym, prev, tail)
            };
            self.nodes[prev as usize].next = new_node;
            self.nodes[tail as usize].prev = new_node;

            if existing == prev
                || self.nodes[existing as usize].next == prev
                || new_node == existing
            {
                return;
            }
            self.create_rule_for_pair(prev, existing, prev_sym, sym, key);
            return;
        }
    }

    // ========================================================================
    // Digram Operations
    // ========================================================================

    /// Returns the `DigramTable` value representing the digram `(first, second)`:
    /// `rule_id | COMPLETE_RULE_BIT` if `(first, second)` is a complete 2-symbol rule
    /// (excluding Rule 0 if `Sequitur` root), or `first` otherwise.
    #[inline(always)]
    fn digram_entry_val(&self, first: u32, second: u32) -> u32 {
        let prev = self.nodes[first as usize].prev;
        if self.nodes[prev as usize].sym == SYM_RULE_HEAD {
            let after_second = self.nodes[second as usize].next;
            if self.nodes[after_second as usize].sym == SYM_RULE_TAIL {
                let rule_id = self.nodes[prev as usize].prev;
                // Note: Rule 0 in `Sequitur` has `count == 0` (root sequence), never reusable as a rule!
                if self.rules[rule_id as usize].count > 0 {
                    return rule_id | COMPLETE_RULE_BIT;
                }
            }
        }
        first
    }

    /// Removes the digram starting at `first` from `digram_index` if it points to `first`
    /// (or to `CompleteRule(rule_id)` when `(first, second)` is a complete 2-symbol rule).
    #[inline]
    fn delete_digram(&mut self, first: u32) {
        let s1 = self.nodes[first as usize].sym;
        if is_sentinel(s1) {
            return;
        }
        let second = self.nodes[first as usize].next;
        if second == NONE {
            return;
        }
        let s2 = self.nodes[second as usize].sym;
        if is_sentinel(s2) {
            return;
        }
        let key = pack_digram(s1, s2);
        let expected = self.digram_entry_val(first, second);
        self.digram_index.remove_if_eq(key, expected);
    }

    /// If `prev` and `prev.prev` both have symbol `removed_sym`, `(prev.prev, prev)`
    /// was previously suppressed by the overlap with `(prev, removed)`; restore it
    /// in `digram_index` now that `(prev, removed)` has been deleted.
    #[inline]
    fn recover_left_triple_sym(&mut self, prev: u32, ps: u32, removed_sym: u32) {
        if ps == removed_sym && !is_sentinel(ps) {
            let pp = self.nodes[prev as usize].prev;
            if pp != NONE && self.nodes[pp as usize].sym == ps {
                let val = self.digram_entry_val(pp, prev);
                self.digram_index.insert_if_absent(pack_digram(ps, ps), val);
            }
        }
    }

    #[inline]
    fn recover_left_triple(&mut self, prev: u32, removed_sym: u32) {
        let ps = self.nodes[prev as usize].sym;
        self.recover_left_triple_sym(prev, ps, removed_sym);
    }

    /// Symmetric triple-overlap recovery on the right side of a deleted symbol.
    #[inline]
    fn recover_right_triple_sym(&mut self, after: u32, as_: u32, removed_sym: u32) {
        if as_ == removed_sym && !is_sentinel(as_) {
            let an = self.nodes[after as usize].next;
            if an != NONE && self.nodes[an as usize].sym == as_ {
                let val = self.digram_entry_val(after, an);
                self.digram_index
                    .insert_if_absent(pack_digram(as_, as_), val);
            }
        }
    }

    #[inline]
    fn recover_right_triple(&mut self, after: u32, removed_sym: u32) {
        let as_ = self.nodes[after as usize].sym;
        self.recover_right_triple_sym(after, as_, removed_sym);
    }

    // ========================================================================
    // Core Sequitur Engine (Nevill-Manning & Witten)
    // ========================================================================

    /// Checks the digram `(first, first.next)` against `digram_index`.
    ///
    /// Returns `true` if a substitution occurred, or `false` if unique/skipped.
    #[inline]
    pub fn check(&mut self, first: u32) -> bool {
        let s1 = self.nodes[first as usize].sym;
        if is_sentinel(s1) {
            return false;
        }
        let second = self.nodes[first as usize].next;
        let s2 = self.nodes[second as usize].sym;
        if is_sentinel(s2) {
            return false;
        }
        self.check_digram::<true>(first, second, s1, s2)
    }

    /// Core digram check with pre-loaded symbols `s1`, `s2`.
    /// When `MAY_BE_COMPLETE` is `false`, skips the `digram_entry_val` pointer chases.
    #[inline]
    fn check_digram<const MAY_BE_COMPLETE: bool>(
        &mut self,
        first: u32,
        second: u32,
        s1: u32,
        s2: u32,
    ) -> bool {
        let key = pack_digram(s1, s2);
        let new_val = if MAY_BE_COMPLETE {
            self.digram_entry_val(first, second)
        } else {
            first
        };
        let Some(existing) = self.digram_index.lookup_or_insert(key, new_val) else {
            return false;
        };

        // Fast path: existing entry is a complete 2-symbol rule (`COMPLETE_RULE_BIT`).
        if existing & COMPLETE_RULE_BIT != 0 {
            let rule_id = existing & !COMPLETE_RULE_BIT;
            if MAY_BE_COMPLETE
                && self.rules[rule_id as usize].head == self.nodes[first as usize].prev
            {
                return false;
            }
            self.substitute(first, rule_id);
            return true;
        }

        if existing == first {
            return false;
        }
        // Overlap check (`x x x`): do not match digrams sharing a node.
        if self.nodes[existing as usize].next == first || second == existing {
            return false;
        }

        // If `first` itself is a complete 2-symbol rule, promote it instead of creating a duplicate!
        if MAY_BE_COMPLETE && new_val & COMPLETE_RULE_BIT != 0 {
            let rule_id = new_val & !COMPLETE_RULE_BIT;
            self.digram_index.insert_overwrite(key, new_val);
            self.substitute(existing, rule_id);
            return false;
        }

        self.create_rule_for_pair(first, existing, s1, s2, key);
        true
    }

    /// Creates a new rule `R -> s1 s2` and substitutes both occurrences.
    fn create_rule_for_pair(
        &mut self,
        new_first: u32,
        existing_first: u32,
        s1: u32,
        s2: u32,
        key: u64,
    ) {
        let term_len = self.sym_term_len(s1).saturating_add(self.sym_term_len(s2));
        let first_sym = if s1 < RULE_REF_BIT {
            s1
        } else {
            self.rule_cache[rule_id_of(s1) as usize].first_sym
        };
        let (rule_id, head, tail) = self.create_empty_rule();
        self.rules[rule_id as usize].term_len = term_len;
        self.rule_cache[rule_id as usize].first_sym = first_sym;
        let r_first = self.alloc_node(s1, head, NONE);
        let r_second = self.alloc_node(s2, r_first, tail);
        self.nodes[head as usize].next = r_first;
        self.nodes[r_first as usize].next = r_second;
        self.nodes[tail as usize].prev = r_second;

        // Point digram index directly to `CompleteRule(rule_id)`!
        self.digram_index
            .insert_overwrite(key, rule_id | COMPLETE_RULE_BIT);

        // Increment refcounts for the new rule's body.
        self.increment_if_rule(s1);
        self.increment_if_rule(s2);

        // Substitute `existing_first` first (since `rule_id` is brand new, its boundary
        // digrams cannot match anything yet and won't disturb `new_first`), then `new_first`.
        self.substitute(existing_first, rule_id);
        self.substitute(new_first, rule_id);
    }

    /// Replaces the digram `(first, first.next)` with `RuleRef(rule_id)` in-place,
    /// maintains rule utility, and recursively checks newly formed boundary digrams.
    fn substitute(&mut self, first: u32, rule_id: u32) {
        let first_node = self.nodes[first as usize];
        let s1 = first_node.sym;
        let prev = first_node.prev;
        let second = first_node.next;

        let second_node = self.nodes[second as usize];
        let s2 = second_node.sym;
        let after = second_node.next;

        let prev_sym = self.nodes[prev as usize].sym;
        let after_sym = self.nodes[after as usize].sym;

        // Clean the two adjacent digrams broken by removing `(first, second)`.
        // Note: neither `(prev, first)` nor `(second, after)` can be a complete 2-symbol rule
        // (the sequence has at least 3 symbols), and `(first, second)` itself is already
        // mapped to `CompleteRule(rule_id)` in `digram_index`, never to `first`.
        if !is_sentinel(prev_sym) {
            self.digram_index
                .remove_if_eq(pack_digram(prev_sym, s1), prev);
        }
        if !is_sentinel(after_sym) {
            self.digram_index
                .remove_if_eq(pack_digram(s2, after_sym), second);
        }

        // Restore any triple-overlap digram exposed on either side.
        self.recover_left_triple_sym(prev, prev_sym, s1);
        self.recover_right_triple_sym(after, after_sym, s2);

        // Decrement refcounts of the removed symbols; remember any that hit 1.
        let dec1 = self.decrement_if_rule(s1);
        let dec2 = self.decrement_if_rule(s2);

        // Reuse `first` node in-place as `RuleRef(rule_id)`, free `second`.
        let new_sym = rule_ref(rule_id);
        self.nodes[first as usize] = Node {
            sym: new_sym,
            prev,
            next: after,
        };
        self.nodes[prev as usize].next = first;
        self.nodes[after as usize].prev = first;
        self.free_node(second);

        self.rules[rule_id as usize].count += 1;

        // Enforce Rule Utility on any sub-rule inside `rule_id` whose count hit 1.
        if dec1.is_some() || dec2.is_some() {
            if let Some(sub1) = dec1 {
                self.maybe_expand_child_in_rule(rule_id, sub1);
            }
            if let Some(sub2) = dec2 {
                self.maybe_expand_child_in_rule(rule_id, sub2);
            }
            // Reload `prev` from `first` in case expansion inside `rule_id` cascaded.
            let cur_prev = self.nodes[first as usize].prev;
            if !self.check(cur_prev) {
                self.check(first);
            }
            return;
        }

        // Fast path (no sub-rule expanded): `prev_sym`, `new_sym`, and `after_sym` are live.
        let left_substituted = if !is_sentinel(prev_sym) {
            if after_sym == SYM_RULE_TAIL {
                self.check_digram::<true>(prev, first, prev_sym, new_sym)
            } else {
                self.check_digram::<false>(prev, first, prev_sym, new_sym)
            }
        } else {
            false
        };
        if !left_substituted && !is_sentinel(after_sym) {
            if prev_sym == SYM_RULE_HEAD {
                self.check_digram::<true>(first, after, new_sym, after_sym);
            } else {
                self.check_digram::<false>(first, after, new_sym, after_sym);
            }
        }
    }

    /// If `sub_id` is still active with `count == 1`, locates its unique reference
    /// inside `owner_rule_id` and expands it inline.
    #[cold]
    fn maybe_expand_child_in_rule(&mut self, owner_rule_id: u32, sub_id: u32) {
        let sub_meta = self.rules[sub_id as usize];
        if !sub_meta.is_active() || sub_meta.count != 1 {
            return;
        }
        let owner = self.rules[owner_rule_id as usize];
        if !owner.is_active() {
            return;
        }
        let target_sym = rule_ref(sub_id);

        let first_in_owner = self.nodes[owner.head as usize].next;
        if self.nodes[first_in_owner as usize].sym == target_sym {
            self.expand_rule_at(first_in_owner, sub_id);
            return;
        }
        let last_in_owner = self.nodes[owner.tail as usize].prev;
        if self.nodes[last_in_owner as usize].sym == target_sym {
            self.expand_rule_at(last_in_owner, sub_id);
            return;
        }

        let mut cur = first_in_owner;
        while cur != owner.tail {
            if self.nodes[cur as usize].sym == target_sym {
                self.expand_rule_at(cur, sub_id);
                return;
            }
            cur = self.nodes[cur as usize].next;
        }
    }

    /// Expands a 1-use rule `sub_id` inline at `ref_node` and deletes `sub_id`.
    #[cold]
    fn expand_rule_at(&mut self, ref_node: u32, sub_id: u32) {
        let sub_meta = self.rules[sub_id as usize];
        debug_assert!(sub_meta.is_active() && sub_meta.count == 1);

        let sub_head = sub_meta.head;
        let sub_tail = sub_meta.tail;
        let sub_first = self.nodes[sub_head as usize].next;
        let sub_last = self.nodes[sub_tail as usize].prev;
        let was_two_symbol = self.nodes[sub_first as usize].next == sub_last;

        let prev = self.nodes[ref_node as usize].prev;
        let after = self.nodes[ref_node as usize].next;
        let ref_sym = self.nodes[ref_node as usize].sym;

        // Clean digrams around `ref_node`.
        self.delete_digram(prev);
        self.delete_digram(ref_node);
        self.recover_left_triple(prev, ref_sym);
        self.recover_right_triple(after, ref_sym);

        // If `sub_id` was a 2-symbol complete rule, downgrade its digram index entry
        // from `CompleteRule(sub_id)` to ordinary `NodeIdx(sub_first)` before retiring `sub_id`.
        if was_two_symbol {
            let s1 = self.nodes[sub_first as usize].sym;
            let s2 = self.nodes[sub_last as usize].sym;
            let key = pack_digram(s1, s2);
            self.digram_index.insert_overwrite(key, sub_first);
        }

        // Retire `sub_id`, invalidate its replay cache/predictor, and free its nodes.
        self.rules[sub_id as usize] = RuleMeta::EMPTY;
        let old_cache_len = self.rule_cache[sub_id as usize].cache_len;
        self.dead_cache_terms += old_cache_len as usize;
        self.rule_cache[sub_id as usize] = RuleCacheEntry::EMPTY;
        self.rule_preds[sub_id as usize] = RulePred::EMPTY;
        self.active_rules -= 1;
        self.id_gen.free(sub_id);
        self.free_node(sub_head);
        self.free_node(sub_tail);
        self.free_node(ref_node);

        // Splice `[sub_first ..= sub_last]` directly between `prev` and `after`.
        self.nodes[sub_first as usize].prev = prev;
        self.nodes[sub_last as usize].next = after;
        self.nodes[prev as usize].next = sub_first;
        self.nodes[after as usize].prev = sub_last;

        // Check both newly formed boundary digrams.
        self.check(prev);
        if self.nodes[sub_last as usize].sym != SYM_FREE
            && self.nodes[sub_last as usize].next == after
        {
            self.check(sub_last);
        }
    }

    // ========================================================================
    // Reference Count Helpers
    // ========================================================================

    #[inline(always)]
    fn increment_if_rule(&mut self, sym: u32) {
        if is_rule_ref(sym) {
            let rid = rule_id_of(sym);
            self.rules[rid as usize].count += 1;
        }
    }

    /// Decrements the rule refcount if `sym` is a `RuleRef`.
    /// Returns `Some(rule_id)` ONLY if the count dropped to `1`.
    #[inline(always)]
    fn decrement_if_rule(&mut self, sym: u32) -> Option<u32> {
        if is_rule_ref(sym) {
            let rid = rule_id_of(sym);
            let r = &mut self.rules[rid as usize];
            debug_assert!(r.count > 0, "Cannot decrement rule count below 0");
            r.count -= 1;
            if r.count == 1 {
                return Some(rid);
            }
        }
        None
    }
}

impl<T> Default for Grammar<T> {
    fn default() -> Self {
        Self::new()
    }
}
