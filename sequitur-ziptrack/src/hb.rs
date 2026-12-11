//! Vector-clock-accelerated ZipTrack Happens-Before race detection over
//! Sequitur grammars with a persistent rule-keyed KV store for cross-execution
//! memoization.
//!
//! Combines the compositional `Before` / `BL` / `BFWr` / `BFRd` grammar summary
//! framework of Kini, Mathur, and Viswanathan (ESEC/FSE 2018) with FastTrack
//! relative vector-clock deltas so that applying a cached rule summary `S` into
//! any prefix state takes `O(|S|)` time — touching ONLY the variables and
//! synchronization entities actually accessed inside `[[S]]`, never scanning
//! untouched variables in the prefix!
//!
//! Special fast paths:
//! 1. **Sync-free rule summaries** (no `Acquire`/`Release`/`Fork`/`Join` inside
//!    `[[S]]`, >95% of real-world grammar rules): zero vector-clock joins or
//!    timestamp shifts — each unique variable written/read in `[[S]]` is checked
//!    against `C[t]` in `O(1)`.
//! 2. **Small-rule inline expansion**: tiny rules with `term_len < min_cache_len`
//!    avoid heap-allocating summary entries and stream straight into the running
//!    FastTrack state.
//! 3. **Cross-execution rule KV store**: live [`RuleKey`]s in [`SequiturDocuments`]
//!    immutably identify their expanded substring across subsequent executions, so
//!    [`HbZipTrackAnalyzer`] reuses cached [`HbChunkSummary`] entries across the
//!    entire fuzzing campaign.

use crate::event::{EntitySet, EventOp, LockId, ThreadId, TraceEvent, VarId};
use crate::oracle::{ReadState, VectorClock};
use ahash::{AHashMap, AHashSet};
use sequitur_rs::{RuleKey, SequiturDocuments, SymbolRef};
use std::hash::Hash;
use std::sync::Arc;

/// Default minimum expanded terminal length for caching a rule in the KV store.
/// Tiny 2–3 event rules are faster to stream inline than to allocate an `Arc`
/// summary for, while larger rules amortize across intra- and cross-execution reuse.
pub const DEFAULT_MIN_CACHE_TERM_LEN: u32 = 4;

/// Compositional Happens-Before summary for a grammar rule `[[R]]`.
///
/// Stored flat (zero `HashMap`s inside the cached object) in the persistent
/// `RuleKey -> Arc<HbChunkSummary>` KV store.
#[derive(Clone, Debug)]
pub struct HbChunkSummary {
    /// Expanded terminal event count `|[[R]]|`.
    pub term_len: u32,
    /// True iff `[[R]]` contains no `Acquire`, `Release`, `Fork`, or `Join`.
    pub is_sync_free: bool,
    /// Sorted unique variables with an HB-race internal to `[[R]]`.
    pub raced_vars: Vec<VarId>,
    /// Sync-free fast path: unique writes `(var, writer_tid)`.
    pub sync_free_writes: Vec<(VarId, ThreadId)>,
    /// Sync-free fast path: unique reads `(var, reader_tid)` for vars not written in `R`.
    pub sync_free_reads: Vec<(VarId, ThreadId)>,
    /// General path (`!is_sync_free`): `BFWr_R(x)`.
    pub bf_wr: Vec<(VarId, EntitySet)>,
    /// General path (`!is_sync_free`): `BFRd_R(t, x)`.
    pub bf_rd: Vec<(VarId, ThreadId, EntitySet)>,
    /// General path: `BL_R(t)` for every thread with an event or fork in `R`.
    pub bl_threads: Vec<(ThreadId, EntitySet)>,
    /// General path: `BL_R(l)` for every lock released in `R`.
    pub bl_locks: Vec<(LockId, EntitySet)>,
    /// General path: internal post-`R` thread vector clocks `C_internal[t]`.
    pub(crate) post_thread_vc: Vec<(ThreadId, VectorClock)>,
    /// General path: internal post-`R` fork vector clocks for children forked
    /// inside `R` that have not yet executed inside `R`.
    pub(crate) post_fork_vc: Vec<(ThreadId, VectorClock)>,
    /// General path: internal post-`R` lock vector clocks `L_internal[l]`.
    pub(crate) post_lock_vc: Vec<(LockId, VectorClock)>,
    /// General path: internal last write epoch `(var, writer_tid, local_clk)`.
    pub post_writes: Vec<(VarId, ThreadId, u32)>,
    /// General path: internal post-write read state `(var, ReadState)`.
    pub(crate) post_reads: Vec<(VarId, ReadState)>,
    /// General path: child threads joined inside `R`.
    pub joined_threads: Vec<ThreadId>,
    /// General path: all threads that executed inside `R` (need `base[t]` captured).
    pub active_threads: Vec<ThreadId>,
}

impl HbChunkSummary {
    /// Returns `true` if this rule chunk contains at least one HB-race.
    #[inline]
    pub fn has_race(&self) -> bool {
        !self.raced_vars.is_empty()
    }
}

/// Combined per-variable shadow state (`write_epoch` + `read_state`) stored in a
/// single hash entry to halve hash lookups on every read and write.
#[derive(Clone, Debug)]
struct VarShadow {
    /// `(writer_tid, write_clk)` when `write_clk != 0`; `0` means no write yet.
    write_tid: ThreadId,
    write_clk: u32,
    /// Post-write read state (`None` if no reads since last write).
    read: Option<ReadState>,
}

impl VarShadow {
    #[inline(always)]
    fn from_write(tid: ThreadId, clk: u32) -> Self {
        Self {
            write_tid: tid,
            write_clk: clk,
            read: None,
        }
    }

    #[inline(always)]
    fn from_read(tid: ThreadId, clk: u32) -> Self {
        Self {
            write_tid: 0,
            write_clk: 0,
            read: Some(ReadState::Epoch(tid, clk)),
        }
    }
}

/// Running FastTrack + optional `Before`/`BL` accumulator used both to evaluate
/// top-level documents (`TRACK_SUMMARY = false`) and to build cached
/// [`HbChunkSummary`] objects for rules (`TRACK_SUMMARY = true`).
struct HbRunner<const TRACK_SUMMARY: bool> {
    /// Dense thread vector clocks indexed by `ThreadId` (O(1) array indexing!).
    thread_vc: Vec<Option<VectorClock>>,
    /// Dense pending fork clocks for children not yet started.
    fork_vc: Vec<Option<VectorClock>>,
    /// Lock vector clocks (only locks actually released so far).
    lock_vc: AHashMap<LockId, VectorClock>,
    /// Combined per-variable write epoch & read state (1 lookup per access!).
    var_shadow: AHashMap<VarId, VarShadow>,
    /// Variables with a detected HB-race.
    raced_vars: AHashSet<VarId>,
    /// True while no sync op has been seen yet.
    sync_free: bool,
    /// Only used when `TRACK_SUMMARY = true`:
    bl_threads: AHashMap<ThreadId, EntitySet>,
    bl_locks: AHashMap<LockId, EntitySet>,
    bf_wr: AHashMap<VarId, EntitySet>,
    bf_rd: AHashMap<VarId, Vec<(ThreadId, EntitySet)>>,
    joined_threads: AHashSet<ThreadId>,
    /// Reusable scratch buffers during general rule application (zero per-rule allocs!).
    base_scratch: Vec<u32>,
    new_t_vcs_scratch: Vec<(ThreadId, VectorClock)>,
    new_f_vcs_scratch: Vec<(ThreadId, VectorClock)>,
    new_l_vcs_scratch: Vec<(LockId, VectorClock)>,
}

impl<const TRACK_SUMMARY: bool> HbRunner<TRACK_SUMMARY> {
    fn new() -> Self {
        Self {
            thread_vc: Vec::new(),
            fork_vc: Vec::new(),
            lock_vc: AHashMap::default(),
            var_shadow: AHashMap::default(),
            raced_vars: AHashSet::default(),
            sync_free: true,
            bl_threads: AHashMap::default(),
            bl_locks: AHashMap::default(),
            bf_wr: AHashMap::default(),
            bf_rd: AHashMap::default(),
            joined_threads: AHashSet::default(),
            base_scratch: Vec::new(),
            new_t_vcs_scratch: Vec::new(),
            new_f_vcs_scratch: Vec::new(),
            new_l_vcs_scratch: Vec::new(),
        }
    }

    fn reset(&mut self) {
        for slot in &mut self.thread_vc {
            *slot = None;
        }
        for slot in &mut self.fork_vc {
            *slot = None;
        }
        if TRACK_SUMMARY {
            // Avoid O(max_rule_capacity) bucket-clearing overhead on thousands of small rules!
            if self.var_shadow.capacity() > 256 {
                self.var_shadow = AHashMap::default();
            } else {
                self.var_shadow.clear();
            }
            if self.lock_vc.capacity() > 64 {
                self.lock_vc = AHashMap::default();
            } else {
                self.lock_vc.clear();
            }
            if self.bf_wr.capacity() > 256 {
                self.bf_wr = AHashMap::default();
            } else {
                self.bf_wr.clear();
            }
            if self.bf_rd.capacity() > 256 {
                self.bf_rd = AHashMap::default();
            } else {
                self.bf_rd.clear();
            }
            self.bl_threads.clear();
            self.bl_locks.clear();
            self.joined_threads.clear();
        } else {
            self.lock_vc.clear();
            self.var_shadow.clear();
        }
        self.raced_vars.clear();
        self.sync_free = true;
    }

    #[inline(always)]
    fn ensure_thread_vc_fields<'a>(
        thread_vc: &'a mut Vec<Option<VectorClock>>,
        fork_vc: &mut [Option<VectorClock>],
        tid: ThreadId,
    ) -> &'a mut VectorClock {
        let idx = tid as usize;
        if idx >= thread_vc.len() {
            thread_vc.resize(idx + 1, None);
        }
        let slot = &mut thread_vc[idx];
        if slot.is_none() {
            let mut vc = VectorClock::default();
            vc.set(tid, 1);
            if idx < fork_vc.len() {
                if let Some(fvc) = fork_vc[idx].take() {
                    vc.join(&fvc);
                }
            }
            *slot = Some(vc);
        } else if idx < fork_vc.len() && fork_vc[idx].is_some() {
            if let Some(fvc) = fork_vc[idx].take() {
                slot.as_mut().unwrap().join(&fvc);
            }
        }
        slot.as_mut().unwrap()
    }

    #[inline(always)]
    fn ensure_thread_vc(&mut self, tid: ThreadId) -> &mut VectorClock {
        Self::ensure_thread_vc_fields(&mut self.thread_vc, &mut self.fork_vc, tid)
    }

    #[inline]
    fn vc_pre_thread(&self, tid: ThreadId) -> Option<&VectorClock> {
        let idx = tid as usize;
        if idx < self.thread_vc.len() {
            if let Some(vc) = self.thread_vc[idx].as_ref() {
                return Some(vc);
            }
        }
        if idx < self.fork_vc.len() {
            return self.fork_vc[idx].as_ref();
        }
        None
    }

    #[inline]
    fn join_before_vc(&self, bf: &EntitySet) -> VectorClock {
        let mut out = VectorClock::default();
        bf.for_each_thread(|t| {
            if let Some(vc) = self.vc_pre_thread(t) {
                out.join(vc);
            }
        });
        bf.for_each_lock(|l| {
            if let Some(lvc) = self.lock_vc.get(&l) {
                out.join(lvc);
            }
        });
        out
    }

    #[inline]
    fn compose_before_entity(&self, set: &EntitySet) -> EntitySet {
        let mut out = set.clone();
        set.for_each_thread(|t| {
            if let Some(bl_t) = self.bl_threads.get(&t) {
                out.union_with(bl_t);
            }
        });
        set.for_each_lock(|l| {
            if let Some(bl_l) = self.bl_locks.get(&l) {
                out.union_with(bl_l);
            }
        });
        out
    }

    #[inline]
    fn current_bl_for_thread(&self, t: ThreadId) -> EntitySet {
        let mut b = self
            .bl_threads
            .get(&t)
            .cloned()
            .unwrap_or_else(EntitySet::empty);
        b.insert_thread(t);
        b
    }

    /// Streams a single raw terminal event directly into the running state.
    #[inline]
    fn apply_event(&mut self, ev: TraceEvent) {
        let t = ev.tid();
        match ev.op() {
            EventOp::Read => {
                let x = ev.target();
                let c_t = Self::ensure_thread_vc_fields(&mut self.thread_vc, &mut self.fork_vc, t);
                let t_clk = c_t.get(t);
                let mut raced = false;
                match self.var_shadow.get_mut(&x) {
                    None => {
                        self.var_shadow.insert(x, VarShadow::from_read(t, t_clk));
                    }
                    Some(sh) => {
                        if sh.write_clk != 0
                            && sh.write_tid != t
                            && sh.write_clk > c_t.get(sh.write_tid)
                        {
                            raced = true;
                        } else {
                            match &mut sh.read {
                                None => {
                                    sh.read = Some(ReadState::Epoch(t, t_clk));
                                }
                                Some(ReadState::Epoch(rt, rc)) => {
                                    if *rt == t {
                                        *rc = t_clk;
                                    } else if *rc <= c_t.get(*rt) {
                                        *rt = t;
                                        *rc = t_clk;
                                    } else {
                                        let mut vc = VectorClock::default();
                                        vc.set(*rt, *rc);
                                        vc.set(t, t_clk);
                                        sh.read = Some(ReadState::Vector(vc));
                                    }
                                }
                                Some(ReadState::Vector(rvc)) => {
                                    rvc.set(t, t_clk);
                                }
                            }
                        }
                    }
                }
                if raced {
                    self.raced_vars.insert(x);
                }
                if TRACK_SUMMARY {
                    let before = self.current_bl_for_thread(t);
                    let list = self.bf_rd.entry(x).or_default();
                    if !list.iter().any(|(dt, _)| *dt == t) {
                        list.push((t, before.clone()));
                    }
                    self.bl_threads.insert(t, before);
                }
            }
            EventOp::Write => {
                let x = ev.target();
                let c_t = Self::ensure_thread_vc_fields(&mut self.thread_vc, &mut self.fork_vc, t);
                let t_clk = c_t.get(t);
                let mut raced = false;
                match self.var_shadow.get_mut(&x) {
                    None => {
                        self.var_shadow.insert(x, VarShadow::from_write(t, t_clk));
                    }
                    Some(sh) => {
                        if sh.write_clk != 0
                            && sh.write_tid != t
                            && sh.write_clk > c_t.get(sh.write_tid)
                        {
                            raced = true;
                        } else if let Some(rs) = &sh.read {
                            raced = match rs {
                                ReadState::Epoch(rt, rc) => *rt != t && *rc > c_t.get(*rt),
                                ReadState::Vector(rvc) => !rvc.leq(c_t),
                            };
                        }
                        sh.write_tid = t;
                        sh.write_clk = t_clk;
                        sh.read = None;
                    }
                }
                if raced {
                    self.raced_vars.insert(x);
                }

                if TRACK_SUMMARY {
                    let before = self.current_bl_for_thread(t);
                    self.bf_wr.entry(x).or_insert_with(|| before.clone());
                    self.bl_threads.insert(t, before);
                }
            }
            EventOp::Acquire => {
                self.sync_free = false;
                let l = ev.target();
                let lvc_opt = self.lock_vc.get(&l).cloned();
                let c_t = self.ensure_thread_vc(t);
                if let Some(lvc) = lvc_opt {
                    c_t.join(&lvc);
                }
                if TRACK_SUMMARY {
                    let mut before = self.current_bl_for_thread(t);
                    before.insert_lock(l);
                    if let Some(bl_l) = self.bl_locks.get(&l) {
                        before.union_with(bl_l);
                    }
                    self.bl_threads.insert(t, before);
                }
            }
            EventOp::Release => {
                self.sync_free = false;
                let l = ev.target();
                let snap = {
                    let c_t = self.ensure_thread_vc(t);
                    let s = c_t.clone();
                    c_t.increment(t);
                    s
                };
                self.lock_vc.entry(l).or_default().join(&snap);
                if TRACK_SUMMARY {
                    let before = self.current_bl_for_thread(t);
                    self.bl_threads.insert(t, before.clone());
                    self.bl_locks.insert(l, before);
                }
            }
            EventOp::Fork => {
                self.sync_free = false;
                let child = ev.child_tid();
                let snap = {
                    let c_t = self.ensure_thread_vc(t);
                    let s = c_t.clone();
                    c_t.increment(t);
                    s
                };
                let cidx = child as usize;
                if cidx < self.thread_vc.len() && self.thread_vc[cidx].is_some() {
                    self.thread_vc[cidx].as_mut().unwrap().join(&snap);
                } else {
                    if cidx >= self.fork_vc.len() {
                        self.fork_vc.resize(cidx + 1, None);
                    }
                    self.fork_vc[cidx]
                        .get_or_insert_with(VectorClock::default)
                        .join(&snap);
                }
                if TRACK_SUMMARY {
                    let before = self.current_bl_for_thread(t);
                    self.bl_threads.insert(t, before.clone());
                    self.bl_threads.insert(child, before);
                }
            }
            EventOp::Join => {
                self.sync_free = false;
                let child = ev.child_tid();
                let cidx = child as usize;
                let child_snap = if cidx < self.thread_vc.len() && self.thread_vc[cidx].is_some() {
                    let cvc = self.thread_vc[cidx].as_mut().unwrap();
                    let s = cvc.clone();
                    cvc.increment(child);
                    Some(s)
                } else if cidx < self.fork_vc.len() {
                    self.fork_vc[cidx].clone()
                } else {
                    None
                };
                let c_t = self.ensure_thread_vc(t);
                if let Some(cs) = child_snap {
                    c_t.join(&cs);
                }
                if TRACK_SUMMARY {
                    self.joined_threads.insert(child);
                    let mut before = self.current_bl_for_thread(t);
                    before.insert_thread(child);
                    if let Some(bl_c) = self.bl_threads.get(&child) {
                        before.union_with(bl_c);
                    }
                    self.bl_threads.insert(t, before);
                }
            }
        }
    }

    /// Applies a precomputed cached [`HbChunkSummary`] in `O(|summary|)` time
    /// without decompressing its terminal events and without scanning untouched
    /// variables in `self`.
    fn apply_summary(&mut self, s: &HbChunkSummary) {
        for &v in &s.raced_vars {
            self.raced_vars.insert(v);
        }

        if s.is_sync_free {
            self.apply_sync_free_summary(s);
            return;
        }

        self.sync_free = false;

        // 1. Cross-race check (prefix vs S) using S.bf_wr and S.bf_rd.
        //    1-entry MRU cache avoids recomputing `join_before_vc` when adjacent
        //    variables share the exact same `Before` entity set (the common case!).
        let mut mru_bf: Option<(&EntitySet, VectorClock)> = None;

        for (x, bf) in &s.bf_wr {
            if self.raced_vars.contains(x) {
                continue;
            }
            let Some(sh) = self.var_shadow.get(x) else {
                continue;
            };
            let vc = match mru_bf {
                Some((prev_bf, ref prev_vc)) if prev_bf == bf => prev_vc,
                _ => {
                    let computed = self.join_before_vc(bf);
                    mru_bf = Some((bf, computed));
                    &mru_bf.as_ref().unwrap().1
                }
            };
            if sh.write_clk != 0 && sh.write_clk > vc.get(sh.write_tid) {
                self.raced_vars.insert(*x);
                continue;
            }
            if let Some(rs) = &sh.read {
                let raced = match rs {
                    ReadState::Epoch(rt, rc) => *rc > vc.get(*rt),
                    ReadState::Vector(rvc) => !rvc.leq(vc),
                };
                if raced {
                    self.raced_vars.insert(*x);
                }
            }
        }

        for (x, _t, bf) in &s.bf_rd {
            if self.raced_vars.contains(x) {
                continue;
            }
            let Some(sh) = self.var_shadow.get(x) else {
                continue;
            };
            if sh.write_clk == 0 {
                continue;
            }
            let vc = match mru_bf {
                Some((prev_bf, ref prev_vc)) if prev_bf == bf => prev_vc,
                _ => {
                    let computed = self.join_before_vc(bf);
                    mru_bf = Some((bf, computed));
                    &mru_bf.as_ref().unwrap().1
                }
            };
            if sh.write_clk > vc.get(sh.write_tid) {
                self.raced_vars.insert(*x);
            }
        }

        // 2. If building a parent rule summary, update BFWr/BFRd/BL using OLD self.bl_*.
        if TRACK_SUMMARY {
            for (x, bf) in &s.bf_wr {
                if !self.bf_wr.contains_key(x) {
                    let composed = self.compose_before_entity(bf);
                    self.bf_wr.insert(*x, composed);
                }
            }
            for (x, t, bf) in &s.bf_rd {
                let already = self
                    .bf_rd
                    .get(x)
                    .is_some_and(|dst| dst.iter().any(|(dt, _)| dt == t));
                if !already {
                    let composed = self.compose_before_entity(bf);
                    self.bf_rd.entry(*x).or_default().push((*t, composed));
                }
            }
            let mut new_bl_t = Vec::with_capacity(s.bl_threads.len());
            for (t, bl_c) in &s.bl_threads {
                new_bl_t.push((*t, self.compose_before_entity(bl_c)));
            }
            let mut new_bl_l = Vec::with_capacity(s.bl_locks.len());
            for (l, bl_c) in &s.bl_locks {
                new_bl_l.push((*l, self.compose_before_entity(bl_c)));
            }
            for (t, v) in new_bl_t {
                self.bl_threads.insert(t, v);
            }
            for (l, v) in new_bl_l {
                self.bl_locks.insert(l, v);
            }
            for &child in &s.joined_threads {
                self.joined_threads.insert(child);
            }
        }

        // 3. Snapshot `base[t]` for every thread active inside `s`.
        let max_tid = s
            .active_threads
            .iter()
            .copied()
            .max()
            .map_or(0, |m| m as usize + 1);
        if self.base_scratch.len() < max_tid {
            self.base_scratch.resize(max_tid, 0);
        }
        for &t in &s.active_threads {
            let idx = t as usize;
            self.base_scratch[idx] = if idx < self.thread_vc.len() {
                self.thread_vc[idx].as_ref().map_or(0, |vc| vc.get(t))
            } else {
                0
            };
        }

        // Helper to compute `join_before_vc(bl) ⊔ shift(internal_vc, base)`.
        let shift_and_join = |this: &Self, int_vc: &VectorClock, bl: &EntitySet| -> VectorClock {
            let mut out = this.join_before_vc(bl);
            int_vc.for_each_nonzero(|u, tau| {
                let b = this.base_scratch.get(u as usize).copied().unwrap_or(0);
                out.set_max(u, b + tau);
            });
            out
        };

        // 4. Compute all post-`s` vector clocks from pre-`s` snapshot before committing.
        let mut new_t_vcs = std::mem::take(&mut self.new_t_vcs_scratch);
        let mut new_f_vcs = std::mem::take(&mut self.new_f_vcs_scratch);
        let mut new_l_vcs = std::mem::take(&mut self.new_l_vcs_scratch);
        new_t_vcs.clear();
        new_f_vcs.clear();
        new_l_vcs.clear();

        for (t, int_vc) in &s.post_thread_vc {
            let bl = find_thread_bl(&s.bl_threads, *t);
            new_t_vcs.push((*t, shift_and_join(self, int_vc, bl)));
        }
        for (child, int_fvc) in &s.post_fork_vc {
            let bl = find_thread_bl(&s.bl_threads, *child);
            new_f_vcs.push((*child, shift_and_join(self, int_fvc, bl)));
        }
        for (l, int_lvc) in &s.post_lock_vc {
            let bl = find_lock_bl(&s.bl_locks, *l);
            new_l_vcs.push((*l, shift_and_join(self, int_lvc, bl)));
        }

        // Commit thread, fork, and lock clocks.
        for (t, vc) in new_t_vcs.drain(..) {
            let idx = t as usize;
            if idx >= self.thread_vc.len() {
                self.thread_vc.resize(idx + 1, None);
            }
            self.thread_vc[idx] = Some(vc);
            if idx < self.fork_vc.len() {
                self.fork_vc[idx] = None;
            }
        }
        for (child, fvc) in new_f_vcs.drain(..) {
            let idx = child as usize;
            if idx < self.thread_vc.len() && self.thread_vc[idx].is_some() {
                self.thread_vc[idx].as_mut().unwrap().join(&fvc);
            } else {
                if idx >= self.fork_vc.len() {
                    self.fork_vc.resize(idx + 1, None);
                }
                self.fork_vc[idx]
                    .get_or_insert_with(VectorClock::default)
                    .join(&fvc);
            }
        }
        for (l, lvc) in new_l_vcs.drain(..) {
            // Join into lock_vc so sequential releases without intermediate acquires
            // (e.g., atomic releases) preserve HB transitivity.
            self.lock_vc.entry(l).or_default().join(&lvc);
        }
        self.new_t_vcs_scratch = new_t_vcs;
        self.new_f_vcs_scratch = new_f_vcs;
        self.new_l_vcs_scratch = new_l_vcs;
        // Any thread that ran in prefix and was joined in `s` without running in `s`
        // gets its clock incremented (matching FastTrack `Join`).
        for &child in &s.joined_threads {
            let ran_in_s = s.post_thread_vc.iter().any(|(t, _)| *t == child);
            if !ran_in_s {
                let idx = child as usize;
                if idx < self.thread_vc.len() {
                    if let Some(cvc) = self.thread_vc[idx].as_mut() {
                        cvc.increment(child);
                    }
                }
            }
        }

        // 5. Commit write epochs and read states (ONLY variables in `s`!).
        for &(x, wt, w_tau) in &s.post_writes {
            let b = self.base_scratch.get(wt as usize).copied().unwrap_or(0);
            self.var_shadow
                .insert(x, VarShadow::from_write(wt, b + w_tau));
        }

        for (x, rs_int) in &s.post_reads {
            match rs_int {
                ReadState::Epoch(rt, r_tau) => {
                    let b = self.base_scratch.get(*rt as usize).copied().unwrap_or(0);
                    let shifted_clk = b + *r_tau;
                    match self.var_shadow.get_mut(x) {
                        None => {
                            self.var_shadow
                                .insert(*x, VarShadow::from_read(*rt, shifted_clk));
                        }
                        Some(sh) => match &mut sh.read {
                            None => {
                                sh.read = Some(ReadState::Epoch(*rt, shifted_clk));
                            }
                            Some(ReadState::Epoch(old_rt, old_rc)) => {
                                if *old_rt == *rt {
                                    *old_rc = shifted_clk;
                                } else {
                                    let mut vc = VectorClock::default();
                                    vc.set(*old_rt, *old_rc);
                                    vc.set(*rt, shifted_clk);
                                    sh.read = Some(ReadState::Vector(vc));
                                }
                            }
                            Some(ReadState::Vector(rvc)) => {
                                rvc.set_max(*rt, shifted_clk);
                            }
                        },
                    }
                }
                ReadState::Vector(int_rvc) => {
                    let mut shifted = VectorClock::default();
                    int_rvc.for_each_nonzero(|rt, r_tau| {
                        let b = self.base_scratch.get(rt as usize).copied().unwrap_or(0);
                        shifted.set_max(rt, b + r_tau);
                    });
                    match self.var_shadow.get_mut(x) {
                        None => {
                            self.var_shadow.insert(
                                *x,
                                VarShadow {
                                    write_tid: 0,
                                    write_clk: 0,
                                    read: Some(ReadState::Vector(shifted)),
                                },
                            );
                        }
                        Some(sh) => match &mut sh.read {
                            None => {
                                sh.read = Some(ReadState::Vector(shifted));
                            }
                            Some(ReadState::Epoch(old_rt, old_rc)) => {
                                shifted.set_max(*old_rt, *old_rc);
                                sh.read = Some(ReadState::Vector(shifted));
                            }
                            Some(ReadState::Vector(rvc)) => {
                                rvc.join(&shifted);
                            }
                        },
                    }
                }
            }
        }
    }

    /// Ultra-fast path for sync-free rules: no thread clocks change, no shifts,
    /// no EntitySet joins — just O(1) FastTrack checks per unique variable in `s`.
    #[inline]
    fn apply_sync_free_summary(&mut self, s: &HbChunkSummary) {
        for &(x, t) in &s.sync_free_writes {
            let c_t = Self::ensure_thread_vc_fields(&mut self.thread_vc, &mut self.fork_vc, t);
            let t_clk = c_t.get(t);
            let mut raced = false;
            match self.var_shadow.get_mut(&x) {
                None => {
                    self.var_shadow.insert(x, VarShadow::from_write(t, t_clk));
                }
                Some(sh) => {
                    if sh.write_clk != 0
                        && sh.write_tid != t
                        && sh.write_clk > c_t.get(sh.write_tid)
                    {
                        raced = true;
                    } else if let Some(rs) = &sh.read {
                        raced = match rs {
                            ReadState::Epoch(rt, rc) => *rt != t && *rc > c_t.get(*rt),
                            ReadState::Vector(rvc) => !rvc.leq(c_t),
                        };
                    }
                    sh.write_tid = t;
                    sh.write_clk = t_clk;
                    sh.read = None;
                }
            }
            if raced {
                self.raced_vars.insert(x);
            }

            if TRACK_SUMMARY {
                let before = self.current_bl_for_thread(t);
                self.bf_wr.entry(x).or_insert_with(|| before.clone());
                self.bl_threads.insert(t, before);
            }
        }

        for &(x, t) in &s.sync_free_reads {
            let c_t = Self::ensure_thread_vc_fields(&mut self.thread_vc, &mut self.fork_vc, t);
            let t_clk = c_t.get(t);
            let mut raced = false;
            match self.var_shadow.get_mut(&x) {
                None => {
                    self.var_shadow.insert(x, VarShadow::from_read(t, t_clk));
                }
                Some(sh) => {
                    if sh.write_clk != 0
                        && sh.write_tid != t
                        && sh.write_clk > c_t.get(sh.write_tid)
                    {
                        raced = true;
                    } else {
                        match &mut sh.read {
                            None => {
                                sh.read = Some(ReadState::Epoch(t, t_clk));
                            }
                            Some(ReadState::Epoch(rt, rc)) => {
                                if *rt == t {
                                    *rc = t_clk;
                                } else if *rc <= c_t.get(*rt) {
                                    *rt = t;
                                    *rc = t_clk;
                                } else {
                                    let mut vc = VectorClock::default();
                                    vc.set(*rt, *rc);
                                    vc.set(t, t_clk);
                                    sh.read = Some(ReadState::Vector(vc));
                                }
                            }
                            Some(ReadState::Vector(rvc)) => {
                                rvc.set(t, t_clk);
                            }
                        }
                    }
                }
            }
            if raced {
                self.raced_vars.insert(x);
            }
            if TRACK_SUMMARY {
                let before = self.current_bl_for_thread(t);
                let list = self.bf_rd.entry(x).or_default();
                if !list.iter().any(|(dt, _)| *dt == t) {
                    list.push((t, before.clone()));
                }
                self.bl_threads.insert(t, before);
            }
        }
    }

    /// Freezes a `TRACK_SUMMARY = true` builder into a compact flat [`HbChunkSummary`].
    fn finish_summary(&mut self, term_len: u32) -> HbChunkSummary {
        let mut raced_vars: Vec<VarId> = self.raced_vars.iter().copied().collect();
        raced_vars.sort_unstable();

        if self.sync_free {
            let mut sync_free_writes = Vec::new();
            let mut sync_free_reads = Vec::new();
            for (&x, sh) in &self.var_shadow {
                if sh.write_clk != 0 {
                    sync_free_writes.push((x, sh.write_tid));
                } else if let Some(rs) = &sh.read {
                    match rs {
                        ReadState::Epoch(t, _) => sync_free_reads.push((x, *t)),
                        ReadState::Vector(rvc) => {
                            rvc.for_each_nonzero(|t, _| {
                                sync_free_reads.push((x, t));
                            });
                        }
                    }
                }
            }
            return HbChunkSummary {
                term_len,
                is_sync_free: true,
                raced_vars,
                sync_free_writes,
                sync_free_reads,
                bf_wr: Vec::new(),
                bf_rd: Vec::new(),
                bl_threads: Vec::new(),
                bl_locks: Vec::new(),
                post_thread_vc: Vec::new(),
                post_fork_vc: Vec::new(),
                post_lock_vc: Vec::new(),
                post_writes: Vec::new(),
                post_reads: Vec::new(),
                joined_threads: Vec::new(),
                active_threads: Vec::new(),
            };
        }

        let bf_wr: Vec<(VarId, EntitySet)> = self.bf_wr.drain().collect();
        let mut bf_rd = Vec::new();
        for (x, list) in self.bf_rd.drain() {
            for (t, es) in list {
                bf_rd.push((x, t, es));
            }
        }
        let bl_threads: Vec<(ThreadId, EntitySet)> = self.bl_threads.drain().collect();
        let bl_locks: Vec<(LockId, EntitySet)> = self.bl_locks.drain().collect();

        let mut post_thread_vc = Vec::new();
        let mut active_threads = Vec::new();
        for (i, slot) in self.thread_vc.iter_mut().enumerate() {
            if let Some(vc) = slot.take() {
                let tid = i as ThreadId;
                active_threads.push(tid);
                post_thread_vc.push((tid, vc));
            }
        }
        let mut post_fork_vc = Vec::new();
        for (i, slot) in self.fork_vc.iter_mut().enumerate() {
            if let Some(vc) = slot.take() {
                post_fork_vc.push((i as ThreadId, vc));
            }
        }
        let post_lock_vc: Vec<(LockId, VectorClock)> = self.lock_vc.drain().collect();
        let mut post_writes = Vec::new();
        let mut post_reads = Vec::new();
        for (x, sh) in self.var_shadow.drain() {
            if sh.write_clk != 0 {
                post_writes.push((x, sh.write_tid, sh.write_clk));
            }
            if let Some(rs) = sh.read {
                post_reads.push((x, rs));
            }
        }
        let joined_threads: Vec<ThreadId> = self.joined_threads.drain().collect();

        HbChunkSummary {
            term_len,
            is_sync_free: false,
            raced_vars,
            sync_free_writes: Vec::new(),
            sync_free_reads: Vec::new(),
            bf_wr,
            bf_rd,
            bl_threads,
            bl_locks,
            post_thread_vc,
            post_fork_vc,
            post_lock_vc,
            post_writes,
            post_reads,
            joined_threads,
            active_threads,
        }
    }
}

#[inline]
fn find_thread_bl(bl_threads: &[(ThreadId, EntitySet)], target: ThreadId) -> &EntitySet {
    for (t, es) in bl_threads {
        if *t == target {
            return es;
        }
    }
    static EMPTY: EntitySet = EntitySet::empty();
    &EMPTY
}

#[inline]
fn find_lock_bl(bl_locks: &[(LockId, EntitySet)], target: LockId) -> &EntitySet {
    for (l, es) in bl_locks {
        if *l == target {
            return es;
        }
    }
    static EMPTY: EntitySet = EntitySet::empty();
    &EMPTY
}

/// Result and cache-efficiency metrics from analyzing one compressed document.
#[derive(Debug, Clone)]
pub struct HbAnalysisReport {
    /// True if at least one Happens-Before data race was detected.
    pub has_race: bool,
    /// Sorted unique variable IDs with detected HB-races.
    pub raced_vars: Vec<VarId>,
    /// Number of rule lookups served directly from the rule KV store (hits).
    pub rule_cache_hits: usize,
    /// Number of rule summaries freshly computed and inserted into the KV store (misses).
    pub rule_cache_misses: usize,
    /// Number of top-level symbols in this document's compressed sequence.
    pub top_level_symbols: usize,
    /// Number of raw terminal events processed directly (not via a cached summary).
    pub terminals_processed: usize,
    /// Number of cached rule summary applications performed for this document.
    pub compositions: usize,
}

impl HbAnalysisReport {
    /// Percentage of rule lookups served from the KV store (`0.0..=100.0`).
    pub fn cache_hit_rate_pct(&self) -> f64 {
        let total = self.rule_cache_hits + self.rule_cache_misses;
        if total == 0 {
            0.0
        } else {
            (self.rule_cache_hits as f64 / total as f64) * 100.0
        }
    }
}

/// Cumulative statistics for an [`HbZipTrackAnalyzer`] across executions.
#[derive(Debug, Clone, Default)]
pub struct AnalyzerStats {
    pub executions_analyzed: usize,
    pub total_rule_cache_hits: usize,
    pub total_rule_cache_misses: usize,
    pub total_rules_pruned: usize,
    pub current_store_entries: usize,
    pub total_terminals_processed: usize,
    pub total_compositions: usize,
}

impl AnalyzerStats {
    pub fn overall_cache_hit_rate_pct(&self) -> f64 {
        let total = self.total_rule_cache_hits + self.total_rule_cache_misses;
        if total == 0 {
            0.0
        } else {
            (self.total_rule_cache_hits as f64 / total as f64) * 100.0
        }
    }
}

/// Incremental ZipTrack Happens-Before race detector backed by a persistent
/// rule-keyed KV store (`RuleKey -> Arc<HbChunkSummary>`).
///
/// Reusing the same `HbZipTrackAnalyzer` across successive executions in a
/// [`SequiturDocuments`] shares computed race-detection summaries for every
/// rule that appears in previous executions.
pub struct HbZipTrackAnalyzer {
    /// Persistent rule-keyed KV store: `RuleKey` -> exact `HbChunkSummary`.
    store: AHashMap<RuleKey, Arc<HbChunkSummary>>,
    /// Minimum expanded terminal length to cache a rule in `store`.
    min_cache_term_len: u32,
    /// Cumulative telemetry across all analyzed documents.
    stats: AnalyzerStats,
    /// Reusable top-level document runner (avoids reallocating maps per execution!).
    doc_runner: HbRunner<false>,
    /// Reusable rule summary builder.
    rule_runner: HbRunner<true>,
    /// Reusable inline expansion stack for small rules (`term_len < min_cache_term_len`).
    expand_stack: Vec<SymbolRef>,
    /// Reusable scratch buffer for top-level document symbols.
    top_syms_buf: Vec<SymbolRef>,
    /// Reusable scratch buffer for rule body symbols.
    rule_body_buf: Vec<SymbolRef>,
    /// Reusable DFS postorder work stack.
    work_stack: Vec<(RuleKey, bool)>,
}

impl Default for HbZipTrackAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl HbZipTrackAnalyzer {
    /// Creates a new analyzer with default rule caching threshold ([`DEFAULT_MIN_CACHE_TERM_LEN`]).
    pub fn new() -> Self {
        Self::with_min_cache_len(DEFAULT_MIN_CACHE_TERM_LEN)
    }

    /// Creates a new analyzer caching all rules with `term_len >= min_cache_term_len`.
    pub fn with_min_cache_len(min_cache_term_len: u32) -> Self {
        Self {
            store: AHashMap::default(),
            min_cache_term_len,
            stats: AnalyzerStats::default(),
            doc_runner: HbRunner::new(),
            rule_runner: HbRunner::new(),
            expand_stack: Vec::new(),
            top_syms_buf: Vec::new(),
            rule_body_buf: Vec::new(),
            work_stack: Vec::new(),
        }
    }

    /// Returns cumulative statistics across all executions analyzed so far.
    pub fn stats(&self) -> AnalyzerStats {
        let mut s = self.stats.clone();
        s.current_store_entries = self.store.len();
        s
    }

    /// Returns the number of rule summaries currently held in the KV store.
    pub fn store_len(&self) -> usize {
        self.store.len()
    }

    /// Looks up a cached summary in the rule KV store.
    pub fn get_cached(&self, key: RuleKey) -> Option<&Arc<HbChunkSummary>> {
        self.store.get(&key)
    }

    /// Evicts retired rules from the KV store to bound memory over long fuzzing runs.
    pub fn prune_dead_rules<DocId: Hash + Eq + Clone>(
        &mut self,
        docs: &SequiturDocuments<TraceEvent, DocId>,
    ) -> usize {
        let before = self.store.len();
        self.store.retain(|&rk, _| docs.is_rule_live(rk));
        let pruned = before - self.store.len();
        self.stats.total_rules_pruned += pruned;
        pruned
    }

    #[inline]
    fn should_cache_rule<DocId: Hash + Eq + Clone>(
        &self,
        docs: &SequiturDocuments<TraceEvent, DocId>,
        rk: RuleKey,
    ) -> bool {
        docs.rule_term_len(rk)
            .is_some_and(|len| len >= self.min_cache_term_len)
    }

    /// Analyzes document `doc_id` directly over its compressed SLP representation
    /// in `docs`, populating and reusing the persistent rule KV store.
    ///
    /// Returns `None` if `doc_id` does not exist in `docs`.
    pub fn analyze_document<DocId: Hash + Eq + Clone>(
        &mut self,
        docs: &SequiturDocuments<TraceEvent, DocId>,
        doc_id: &DocId,
    ) -> Option<HbAnalysisReport> {
        self.top_syms_buf.clear();
        self.top_syms_buf.extend(docs.document_symbols(doc_id)?);
        let top_level_symbols = self.top_syms_buf.len();

        let mut report = HbAnalysisReport {
            has_race: false,
            raced_vars: Vec::new(),
            rule_cache_hits: 0,
            rule_cache_misses: 0,
            top_level_symbols,
            terminals_processed: 0,
            compositions: 0,
        };

        if self.top_syms_buf.is_empty() {
            self.stats.executions_analyzed += 1;
            return Some(report);
        }

        // 1. Bottom-up populate every reachable uncached rule with `term_len >= min_cache_term_len`.
        self.work_stack.clear();
        for &sym in &self.top_syms_buf {
            if let SymbolRef::Rule(rk) = sym {
                if self.should_cache_rule(docs, rk) && !self.store.contains_key(&rk) {
                    self.work_stack.push((rk, false));
                }
            }
        }

        while let Some((rk, children_ready)) = self.work_stack.pop() {
            if self.store.contains_key(&rk) {
                continue;
            }
            if !children_ready {
                self.work_stack.push((rk, true));
                if let Some(body) = docs.rule_symbols(rk) {
                    for sym in body {
                        if let SymbolRef::Rule(child) = sym {
                            if self.should_cache_rule(docs, child)
                                && !self.store.contains_key(&child)
                            {
                                self.work_stack.push((child, false));
                            }
                        }
                    }
                }
            } else {
                let term_len = docs.rule_term_len(rk).unwrap_or(0);
                self.rule_body_buf.clear();
                self.rule_body_buf.extend(
                    docs.rule_symbols(rk)
                        .expect("live RuleKey must have rule_symbols"),
                );
                self.rule_runner.reset();
                Self::run_symbols_into(
                    docs,
                    &self.store,
                    &mut self.rule_runner,
                    &mut self.expand_stack,
                    &self.rule_body_buf,
                    &mut report,
                );
                let summary = self.rule_runner.finish_summary(term_len);
                self.store.insert(rk, Arc::new(summary));
                report.rule_cache_misses += 1;
            }
        }

        // 2. Run top-level document spine using the persistent KV store and reusable `doc_runner`.
        self.doc_runner.reset();
        Self::run_symbols_into(
            docs,
            &self.store,
            &mut self.doc_runner,
            &mut self.expand_stack,
            &self.top_syms_buf,
            &mut report,
        );

        let mut raced: Vec<VarId> = self.doc_runner.raced_vars.iter().copied().collect();
        raced.sort_unstable();
        report.has_race = !raced.is_empty();
        report.raced_vars = raced;
        report.rule_cache_hits = report
            .rule_cache_hits
            .saturating_sub(report.rule_cache_misses);

        self.stats.executions_analyzed += 1;
        self.stats.total_rule_cache_hits += report.rule_cache_hits;
        self.stats.total_rule_cache_misses += report.rule_cache_misses;
        self.stats.total_terminals_processed += report.terminals_processed;
        self.stats.total_compositions += report.compositions;

        if self.store.len() > docs.rules().len().saturating_mul(2).saturating_add(4096) {
            self.prune_dead_rules(docs);
        }

        Some(report)
    }

    fn run_symbols_into<const TRACK: bool, DocId: Hash + Eq + Clone>(
        docs: &SequiturDocuments<TraceEvent, DocId>,
        store: &AHashMap<RuleKey, Arc<HbChunkSummary>>,
        runner: &mut HbRunner<TRACK>,
        expand_stack: &mut Vec<SymbolRef>,
        syms: &[SymbolRef],
        report: &mut HbAnalysisReport,
    ) {
        for &sym in syms {
            match sym {
                SymbolRef::Terminal(tid) => {
                    let ev = *docs.terminal(tid).unwrap();
                    runner.apply_event(ev);
                    report.terminals_processed += 1;
                }
                SymbolRef::Rule(rk) => {
                    if let Some(summary) = store.get(&rk) {
                        report.rule_cache_hits += 1;
                        report.compositions += 1;
                        runner.apply_summary(summary);
                    } else {
                        // Small rule below caching threshold: expand inline without heap alloc.
                        expand_stack.clear();
                        expand_stack.push(SymbolRef::Rule(rk));
                        while let Some(s) = expand_stack.pop() {
                            match s {
                                SymbolRef::Terminal(tid) => {
                                    runner.apply_event(*docs.terminal(tid).unwrap());
                                    report.terminals_processed += 1;
                                }
                                SymbolRef::Rule(sub_rk) => {
                                    if let Some(sub_sum) = store.get(&sub_rk) {
                                        report.rule_cache_hits += 1;
                                        report.compositions += 1;
                                        runner.apply_summary(sub_sum);
                                    } else if let Some(body) = docs.rule_symbols(sub_rk) {
                                        let start = expand_stack.len();
                                        expand_stack.extend(body);
                                        expand_stack[start..].reverse();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
