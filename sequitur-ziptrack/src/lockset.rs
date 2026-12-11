//! ZipTrack LockSet (Eraser) violation detection over Sequitur grammars with a
//! persistent rule-keyed KV store for cross-execution memoization.
//!
//! Implements Section 4 (Equations 10–14) of:
//! Dileep Kini, Umang Mathur, and Mahesh Viswanathan,
//! *"Data Race Detection on Compressed Traces"* (ESEC/FSE 2018),
//! including full support for reentrant locks.

use crate::event::{EventOp, LockId, LockSetBits, ThreadId, TraceEvent, VarId};
use ahash::{AHashMap, AHashSet};
use sequitur_rs::{RuleKey, SequiturDocuments, SymbolRef};
use std::hash::Hash;
use std::sync::Arc;

/// Per-thread lockset summary for a variable inside a chunk `[[D]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadVarLockSet {
    /// True iff every access to `x` by this thread in `[[D]]` is a read (`Λ ∈ LockSet`).
    pub only_reads: bool,
    /// Intersection of real locks held during every access to `x` by this thread in `[[D]]`.
    pub locks: LockSetBits,
}

/// Compositional LockSet summary for a grammar chunk `[[D]]` (Section 4 of Kini et al.).
#[derive(Clone, Debug, Default)]
pub struct LockSetChunkSummary {
    /// `OpenAcq_D(t, l)` > 0: unmatched acquires of lock `l` by thread `t`.
    pub open_acq: AHashMap<(ThreadId, LockId), u32>,
    /// `OpenRel_D(t, l)` > 0: unmatched releases of lock `l` by thread `t`.
    pub open_rel: AHashMap<(ThreadId, LockId), u32>,
    /// For each accessed variable `x`, per-thread `LockSet_D(t, x)` (for threads that access `x`).
    pub var_locksets: AHashMap<VarId, Vec<(ThreadId, ThreadVarLockSet)>>,
}

impl LockSetChunkSummary {
    /// Computes the exact `LockSetChunkSummary` for a contiguous slice of
    /// terminal events in a single linear pass.
    pub fn from_terminals(events: &[TraceEvent]) -> Self {
        let mut summary = Self::default();
        if events.is_empty() {
            return summary;
        }
        // Track per-(thread, lock) unmatched acquires and releases while scanning left-to-right.
        // At any point, `cur_acq` = currently open acquires (matched by earlier acqs in slice),
        // and we also remember for each access which locks were held due to earlier acqs.
        // Wait: an unmatched release *later* in the same slice also protects earlier accesses
        // of the same thread (Lemma 4.1)! So we track `(open_rel_total)` and compose or do
        // a fast two-step pass:
        //   Pass 1 (forward): compute `open_acq`, `open_rel`, and held-from-earlier-acq per access.
        //   Notice for any access at index `i` of thread `t`, lock `l` protects it inside the slice
        //   iff EITHER (a) `t` acquired `l` more times than released before `i` (`cur_depth > 0`),
        //   OR (b) `t` releases `l` more times than acquired AFTER `i` (`rem_unmatched_rel > 0`).
        //   Equivalently, if we know the final `open_rel(t, l)` for the whole slice, any lock `l`
        //   with `cur_depth(t, l)` computed starting from `initial_depth(t, l) = open_rel(t, l)`
        //   has `depth > 0` at index `i` IFF `l` protects event `i` in `[[events]]`!!
        //
        // Let's verify that!
        //   Suppose thread `t` has unmatched releases `R = OpenRel(t, l)` in `events`.
        //   That means `t` entered `events` holding `l` at least `R` times (each unmatched release
        //   had its matching acquire *before* `events`!).
        //   Starting `depth = R` at the beginning of `events`:
        //   - Before the `R`-th unmatched release, `depth >= 1` -> `l` protects all events before it!
        //   - After the `R`-th unmatched release, `depth == 0` -> `l` does NOT protect subsequent
        //     events unless re-acquired!
        //   - At the end of `events`, `depth == OpenAcq(t, l)`!
        //   EXACT!! Two O(k) passes over `events`, zero intermediate allocations!

        // Pass 1: compute exact `open_acq` and `open_rel` for `events`.
        let mut cur_acq: AHashMap<(ThreadId, LockId), u32> = AHashMap::default();
        let mut open_rel: AHashMap<(ThreadId, LockId), u32> = AHashMap::default();
        for &ev in events {
            let t = ev.tid();
            match ev.op() {
                EventOp::Acquire => {
                    *cur_acq.entry((t, ev.target())).or_insert(0) += 1;
                }
                EventOp::Release => {
                    let l = ev.target();
                    let acq_cnt = cur_acq.entry((t, l)).or_insert(0);
                    if *acq_cnt > 0 {
                        *acq_cnt -= 1;
                    } else {
                        *open_rel.entry((t, l)).or_insert(0) += 1;
                    }
                }
                _ => {}
            }
        }
        cur_acq.retain(|_, v| *v > 0);
        open_rel.retain(|_, v| *v > 0);

        // Pass 2: simulate with initial depth = `open_rel(t, l)`.
        let mut depth: AHashMap<(ThreadId, LockId), u32> = open_rel.clone();
        let mut held: AHashMap<ThreadId, LockSetBits> = AHashMap::default();
        for (&(t, l), &cnt) in &depth {
            if cnt > 0 {
                held.entry(t).or_default().insert(l);
            }
        }

        for &ev in events {
            let t = ev.tid();
            match ev.op() {
                EventOp::Acquire => {
                    let l = ev.target();
                    let d = depth.entry((t, l)).or_insert(0);
                    *d += 1;
                    if *d == 1 {
                        held.entry(t).or_default().insert(l);
                    }
                }
                EventOp::Release => {
                    let l = ev.target();
                    if let Some(d) = depth.get_mut(&(t, l)) {
                        if *d > 0 {
                            *d -= 1;
                            if *d == 0 {
                                let mut rebuilt = LockSetBits::empty();
                                for (&(th, lk), &c) in &depth {
                                    if th == t && c > 0 {
                                        rebuilt.insert(lk);
                                    }
                                }
                                held.insert(t, rebuilt);
                            }
                        }
                    }
                }
                EventOp::Read | EventOp::Write => {
                    let x = ev.target();
                    let is_read = ev.op() == EventOp::Read;
                    let h = held.get(&t).cloned().unwrap_or_else(LockSetBits::empty);
                    let list = summary.var_locksets.entry(x).or_default();
                    if let Some((_, entry)) = list.iter_mut().find(|(dt, _)| *dt == t) {
                        entry.only_reads &= is_read;
                        entry.locks.intersect_with(&h);
                    } else {
                        list.push((
                            t,
                            ThreadVarLockSet {
                                only_reads: is_read,
                                locks: h,
                            },
                        ));
                    }
                }
                EventOp::Fork | EventOp::Join => {}
            }
        }

        summary.open_acq = cur_acq;
        summary.open_rel = open_rel;
        summary
    }

    /// Composes `self` (chunk `B`) with `right` (chunk `C`) in place according
    /// to Equations (12), (13), and (14) of Kini et al. (2018).
    pub fn compose_assign(&mut self, right: &LockSetChunkSummary) {
        // Compute per-thread extra protecting locks across the B-C boundary (Lemma 4.1):
        //   extra_b[t] = { l | OpenRel_C(t, l) > OpenAcq_B(t, l) }
        //   extra_c[t] = { l | OpenAcq_B(t, l) > OpenRel_C(t, l) }
        let mut extra_b: AHashMap<ThreadId, LockSetBits> = AHashMap::default();
        for (&(t, l), &rel_c) in &right.open_rel {
            let acq_b = self.open_acq.get(&(t, l)).copied().unwrap_or(0);
            if rel_c > acq_b {
                extra_b.entry(t).or_default().insert(l);
            }
        }

        let mut extra_c: AHashMap<ThreadId, LockSetBits> = AHashMap::default();
        for (&(t, l), &acq_b) in &self.open_acq {
            let rel_c = right.open_rel.get(&(t, l)).copied().unwrap_or(0);
            if acq_b > rel_c {
                extra_c.entry(t).or_default().insert(l);
            }
        }

        // Equation (12): update existing B entries with `extra_b` (only if `extra_b` non-empty).
        if !extra_b.is_empty() {
            for list_b in self.var_locksets.values_mut() {
                for (t, entry_b) in list_b.iter_mut() {
                    if let Some(eb) = extra_b.get(t) {
                        entry_b.locks.union_with(eb);
                    }
                }
            }
        }

        // Merge C entries into `self.var_locksets` (intersecting when both B and C access `(t, x)`).
        for (&x, list_c) in &right.var_locksets {
            let dst = self.var_locksets.entry(x).or_default();
            for (t, entry_c) in list_c {
                let mut c_locks = entry_c.locks.clone();
                if let Some(ec) = extra_c.get(t) {
                    c_locks.union_with(ec);
                }
                if let Some((_, existing)) = dst.iter_mut().find(|(dt, _)| dt == t) {
                    existing.only_reads &= entry_c.only_reads;
                    existing.locks.intersect_with(&c_locks);
                } else {
                    dst.push((
                        *t,
                        ThreadVarLockSet {
                            only_reads: entry_c.only_reads,
                            locks: c_locks,
                        },
                    ));
                }
            }
        }

        // Equations (13) and (14): update OpenAcq_A and OpenRel_A.
        let mut keys: AHashSet<(ThreadId, LockId)> = AHashSet::default();
        keys.extend(self.open_acq.keys().copied());
        keys.extend(self.open_rel.keys().copied());
        keys.extend(right.open_acq.keys().copied());
        keys.extend(right.open_rel.keys().copied());

        let mut new_acq = AHashMap::default();
        let mut new_rel = AHashMap::default();
        for key in keys {
            let acq_b = self.open_acq.get(&key).copied().unwrap_or(0);
            let rel_b = self.open_rel.get(&key).copied().unwrap_or(0);
            let acq_c = right.open_acq.get(&key).copied().unwrap_or(0);
            let rel_c = right.open_rel.get(&key).copied().unwrap_or(0);

            let acq_a = acq_c + acq_b.saturating_sub(rel_c);
            let rel_a = rel_b + rel_c.saturating_sub(acq_b);
            if acq_a > 0 {
                new_acq.insert(key, acq_a);
            }
            if rel_a > 0 {
                new_rel.insert(key, rel_a);
            }
        }
        self.open_acq = new_acq;
        self.open_rel = new_rel;
    }

    /// Evaluates the Eraser lockset discipline over this complete trace summary,
    /// returning the sorted unique list of violating variables.
    pub fn violated_vars(&self) -> Vec<VarId> {
        let mut violated = Vec::new();
        for (&x, list) in &self.var_locksets {
            if list.len() <= 1 {
                continue;
            }
            if list.iter().all(|(_, e)| e.only_reads) {
                continue;
            }
            let mut common = list[0].1.locks.clone();
            for (_, e) in &list[1..] {
                common.intersect_with(&e.locks);
                if common.is_empty() {
                    break;
                }
            }
            if common.is_empty() {
                violated.push(x);
            }
        }
        violated.sort_unstable();
        violated
    }
}

/// Result and cache-efficiency metrics from LockSet analysis on one document.
#[derive(Debug, Clone)]
pub struct LockSetAnalysisReport {
    pub has_violation: bool,
    pub violated_vars: Vec<VarId>,
    pub rule_cache_hits: usize,
    pub rule_cache_misses: usize,
    pub top_level_symbols: usize,
}

/// Incremental ZipTrack LockSet analyzer backed by a persistent rule-keyed KV store.
pub struct LockSetZipTrackAnalyzer {
    store: AHashMap<RuleKey, Arc<LockSetChunkSummary>>,
    term_buf: Vec<TraceEvent>,
}

impl Default for LockSetZipTrackAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl LockSetZipTrackAnalyzer {
    pub fn new() -> Self {
        Self {
            store: AHashMap::default(),
            term_buf: Vec::new(),
        }
    }

    pub fn store_len(&self) -> usize {
        self.store.len()
    }

    pub fn prune_dead_rules<DocId: Hash + Eq + Clone>(
        &mut self,
        docs: &SequiturDocuments<TraceEvent, DocId>,
    ) -> usize {
        let before = self.store.len();
        self.store.retain(|&rk, _| docs.is_rule_live(rk));
        before - self.store.len()
    }

    /// Analyzes document `doc_id` directly over its compressed SLP representation,
    /// reusing cached rule summaries from previous executions.
    pub fn analyze_document<DocId: Hash + Eq + Clone>(
        &mut self,
        docs: &SequiturDocuments<TraceEvent, DocId>,
        doc_id: &DocId,
    ) -> Option<LockSetAnalysisReport> {
        let top_syms: Vec<SymbolRef> = docs.document_symbols(doc_id)?.collect();
        let mut report = LockSetAnalysisReport {
            has_violation: false,
            violated_vars: Vec::new(),
            rule_cache_hits: 0,
            rule_cache_misses: 0,
            top_level_symbols: top_syms.len(),
        };

        if top_syms.is_empty() {
            return Some(report);
        }

        let mut work_stack: Vec<(RuleKey, bool)> = Vec::new();
        for &sym in &top_syms {
            if let SymbolRef::Rule(rk) = sym {
                if !self.store.contains_key(&rk) {
                    work_stack.push((rk, false));
                }
            }
        }

        while let Some((rk, ready)) = work_stack.pop() {
            if self.store.contains_key(&rk) {
                continue;
            }
            if !ready {
                work_stack.push((rk, true));
                if let Some(body) = docs.rule_symbols(rk) {
                    for sym in body {
                        if let SymbolRef::Rule(child) = sym {
                            if !self.store.contains_key(&child) {
                                work_stack.push((child, false));
                            }
                        }
                    }
                }
            } else {
                let body: Vec<SymbolRef> = docs.rule_symbols(rk).unwrap().collect();
                let summary = self.compose_symbol_slice(docs, &body, &mut report);
                self.store.insert(rk, Arc::new(summary));
                report.rule_cache_misses += 1;
            }
        }

        let doc_summary = self.compose_symbol_slice(docs, &top_syms, &mut report);
        let violated = doc_summary.violated_vars();
        report.has_violation = !violated.is_empty();
        report.violated_vars = violated;

        if self.store.len() > docs.rules().len().saturating_mul(2).saturating_add(4096) {
            self.prune_dead_rules(docs);
        }

        Some(report)
    }

    fn compose_symbol_slice<DocId: Hash + Eq + Clone>(
        &mut self,
        docs: &SequiturDocuments<TraceEvent, DocId>,
        syms: &[SymbolRef],
        report: &mut LockSetAnalysisReport,
    ) -> LockSetChunkSummary {
        let mut acc: Option<LockSetChunkSummary> = None;
        let mut i = 0;

        while i < syms.len() {
            match syms[i] {
                SymbolRef::Terminal(_) => {
                    self.term_buf.clear();
                    while i < syms.len() {
                        if let SymbolRef::Terminal(tid) = syms[i] {
                            self.term_buf.push(*docs.terminal(tid).unwrap());
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    let run_summary = LockSetChunkSummary::from_terminals(&self.term_buf);
                    match &mut acc {
                        None => acc = Some(run_summary),
                        Some(left) => left.compose_assign(&run_summary),
                    }
                }
                SymbolRef::Rule(rk) => {
                    let rule_summary = self.store.get(&rk).unwrap();
                    report.rule_cache_hits += 1;
                    match &mut acc {
                        None => acc = Some((**rule_summary).clone()),
                        Some(left) => left.compose_assign(rule_summary),
                    }
                    i += 1;
                }
            }
        }

        acc.unwrap_or_default()
    }
}
