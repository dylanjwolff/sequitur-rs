//! Uncompressed reference race detectors (FastTrack HB and Eraser LockSet).
//!
//! Used both as exact differential-testing oracles for the compressed ZipTrack
//! engines and as performance baselines when measuring ZipTrack speedups.

use crate::event::{EventOp, LockId, LockSetBits, ThreadId, TraceEvent, VarId};
use ahash::{AHashMap, AHashSet};

/// Vector clock mapping dense thread IDs to logical timestamps.
///
/// Stores threads `0..8` inline in a fixed `[u32; 8]` array (32 bytes, zero heap
/// allocations and auto-vectorized joins for the 99% case of `<= 8` threads),
/// spilling higher thread IDs into an optional boxed `Vec<u32>`.
#[derive(Clone, Debug, Default)]
pub(crate) struct VectorClock {
    inline: [u32; 8],
    // Intentionally boxed so the common-case (<=8 threads) VectorClock stays 40 bytes.
    #[allow(clippy::box_collection)]
    overflow: Option<Box<Vec<u32>>>,
}

impl VectorClock {
    #[inline(always)]
    pub fn get(&self, tid: ThreadId) -> u32 {
        let idx = tid as usize;
        if idx < 8 {
            self.inline[idx]
        } else {
            self.overflow
                .as_ref()
                .and_then(|v| v.get(idx - 8).copied())
                .unwrap_or(0)
        }
    }

    #[inline(always)]
    pub fn set(&mut self, tid: ThreadId, val: u32) {
        let idx = tid as usize;
        if idx < 8 {
            self.inline[idx] = val;
        } else {
            self.set_overflow(idx - 8, val);
        }
    }

    #[cold]
    fn set_overflow(&mut self, off: usize, val: u32) {
        let v = self.overflow.get_or_insert_with(Default::default);
        if off >= v.len() {
            v.resize(off + 1, 0);
        }
        v[off] = val;
    }

    #[inline(always)]
    pub fn set_max(&mut self, tid: ThreadId, val: u32) {
        let idx = tid as usize;
        if idx < 8 {
            if val > self.inline[idx] {
                self.inline[idx] = val;
            }
        } else {
            let cur = self.get(tid);
            if val > cur {
                self.set_overflow(idx - 8, val);
            }
        }
    }

    #[inline(always)]
    pub fn increment(&mut self, tid: ThreadId) -> u32 {
        let idx = tid as usize;
        if idx < 8 {
            self.inline[idx] += 1;
            self.inline[idx]
        } else {
            let next = self.get(tid) + 1;
            self.set_overflow(idx - 8, next);
            next
        }
    }

    #[inline(always)]
    pub fn join(&mut self, other: &Self) {
        for i in 0..8 {
            if other.inline[i] > self.inline[i] {
                self.inline[i] = other.inline[i];
            }
        }
        if let Some(ov) = other.overflow.as_ref() {
            self.join_overflow(ov);
        }
    }

    #[cold]
    fn join_overflow(&mut self, other_ov: &[u32]) {
        let dst = self.overflow.get_or_insert_with(Default::default);
        if other_ov.len() > dst.len() {
            dst.resize(other_ov.len(), 0);
        }
        for (d, &s) in dst.iter_mut().zip(other_ov.iter()) {
            if s > *d {
                *d = s;
            }
        }
    }

    #[inline]
    pub fn for_each_nonzero(&self, mut f: impl FnMut(ThreadId, u32)) {
        for (i, &v) in self.inline.iter().enumerate() {
            if v != 0 {
                f(i as ThreadId, v);
            }
        }
        if let Some(ov) = self.overflow.as_ref() {
            for (i, &v) in ov.iter().enumerate() {
                if v != 0 {
                    f((i + 8) as ThreadId, v);
                }
            }
        }
    }

    #[inline(always)]
    pub fn leq(&self, other: &Self) -> bool {
        for i in 0..8 {
            if self.inline[i] > other.inline[i] {
                return false;
            }
        }
        if let Some(ov) = self.overflow.as_ref() {
            for (i, &v) in ov.iter().enumerate() {
                if v != 0 && v > other.get((i + 8) as ThreadId) {
                    return false;
                }
            }
        }
        true
    }
}

/// FastTrack read state for a variable: either a single epoch `(tid, clock)` or
/// a full vector clock once concurrent reads occur.
#[derive(Clone, Debug)]
pub(crate) enum ReadState {
    Epoch(ThreadId, u32),
    Vector(VectorClock),
}

/// Result of running an uncompressed or compressed race detector on a trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleRaceResult {
    /// True if at least one race / violation was detected.
    pub has_race: bool,
    /// Sorted unique list of variables with detected races / violations.
    pub raced_vars: Vec<VarId>,
}

/// Exact uncompressed Happens-Before race detector using the FastTrack algorithm
/// (Flanagan & Freund, PLDI 2009) over Definition 2.2 of Kini et al. (ESEC/FSE 2018).
///
/// Handles arbitrary thread IDs, reentrant locks, forks, and joins, and collects
/// all variables exhibiting an HB-race.
pub fn detect_hb_races_fasttrack(events: &[TraceEvent]) -> OracleRaceResult {
    let mut thread_vc: AHashMap<ThreadId, VectorClock> = AHashMap::default();
    let mut lock_vc: AHashMap<LockId, VectorClock> = AHashMap::default();
    // Vector clock of the fork(child) event, joined on child's first event.
    let mut fork_vc: AHashMap<ThreadId, VectorClock> = AHashMap::default();
    // Write state: last write epoch `(tid, clock)`. Note: if a variable already
    // raced on a write-write conflict we record it in `raced_vars` and still
    // advance the write state.
    let mut write_epoch: AHashMap<VarId, (ThreadId, u32)> = AHashMap::default();
    let mut read_state: AHashMap<VarId, ReadState> = AHashMap::default();
    let mut raced_vars: AHashSet<VarId> = AHashSet::default();

    #[inline]
    fn ensure_thread<'a>(
        tid: ThreadId,
        thread_vc: &'a mut AHashMap<ThreadId, VectorClock>,
        fork_vc: &mut AHashMap<ThreadId, VectorClock>,
    ) -> &'a mut VectorClock {
        let vc = thread_vc.entry(tid).or_insert_with(|| {
            let mut v = VectorClock::default();
            v.set(tid, 1);
            v
        });
        if let Some(fvc) = fork_vc.remove(&tid) {
            vc.join(&fvc);
        }
        vc
    }

    for &ev in events {
        let t = ev.tid();
        match ev.op() {
            EventOp::Read => {
                let x = ev.target();
                let c_t = ensure_thread(t, &mut thread_vc, &mut fork_vc);
                let t_clock = c_t.get(t);
                if let Some(&(wt, wc)) = write_epoch.get(&x) {
                    if wt != t && wc > c_t.get(wt) {
                        raced_vars.insert(x);
                    }
                }
                match read_state.get_mut(&x) {
                    None => {
                        read_state.insert(x, ReadState::Epoch(t, t_clock));
                    }
                    Some(ReadState::Epoch(rt, rc)) => {
                        if *rt == t {
                            *rc = t_clock;
                        } else if *rc <= c_t.get(*rt) {
                            *rt = t;
                            *rc = t_clock;
                        } else {
                            let mut vc = VectorClock::default();
                            vc.set(*rt, *rc);
                            vc.set(t, t_clock);
                            read_state.insert(x, ReadState::Vector(vc));
                        }
                    }
                    Some(ReadState::Vector(rvc)) => {
                        rvc.set(t, t_clock);
                    }
                }
            }
            EventOp::Write => {
                let x = ev.target();
                let c_t = ensure_thread(t, &mut thread_vc, &mut fork_vc);
                let t_clock = c_t.get(t);
                if let Some(&(wt, wc)) = write_epoch.get(&x) {
                    if wt != t && wc > c_t.get(wt) {
                        raced_vars.insert(x);
                    }
                }
                match read_state.get(&x) {
                    None => {}
                    Some(ReadState::Epoch(rt, rc)) => {
                        if *rt != t && *rc > c_t.get(*rt) {
                            raced_vars.insert(x);
                        }
                    }
                    Some(ReadState::Vector(rvc)) => {
                        if !rvc.leq(c_t) {
                            raced_vars.insert(x);
                        }
                    }
                }
                write_epoch.insert(x, (t, t_clock));
            }
            EventOp::Acquire => {
                let l = ev.target();
                let c_t = ensure_thread(t, &mut thread_vc, &mut fork_vc);
                if let Some(lvc) = lock_vc.get(&l) {
                    c_t.join(lvc);
                }
            }
            EventOp::Release => {
                let l = ev.target();
                let c_t = ensure_thread(t, &mut thread_vc, &mut fork_vc);
                // Join into lock_vc (not overwrite!) so release-acquire on atomics
                // or multiple releases before an acquire preserve HB transitivity
                // matching Definition 2.2(2): e_i = rel(l) <_tr e_{i+1} = acq(l).
                let lvc = lock_vc.entry(l).or_default();
                lvc.join(c_t);
                c_t.increment(t);
            }
            EventOp::Fork => {
                let child = ev.child_tid();
                let c_t = ensure_thread(t, &mut thread_vc, &mut fork_vc);
                let snapshot = c_t.clone();
                c_t.increment(t);
                // If child already has a VC entry, join immediately; otherwise stash in fork_vc.
                if let Some(child_vc) = thread_vc.get_mut(&child) {
                    child_vc.join(&snapshot);
                } else {
                    fork_vc.entry(child).or_default().join(&snapshot);
                }
            }
            EventOp::Join => {
                let child = ev.child_tid();
                // Pull child's clock (or its fork clock if child executed 0 events).
                let child_snapshot = if let Some(cvc) = thread_vc.get_mut(&child) {
                    let s = cvc.clone();
                    cvc.increment(child);
                    Some(s)
                } else {
                    fork_vc.get(&child).cloned()
                };
                let c_t = ensure_thread(t, &mut thread_vc, &mut fork_vc);
                if let Some(cs) = child_snapshot {
                    c_t.join(&cs);
                }
            }
        }
    }

    let mut vars: Vec<VarId> = raced_vars.into_iter().collect();
    vars.sort_unstable();
    OracleRaceResult {
        has_race: !vars.is_empty(),
        raced_vars: vars,
    }
}

/// Exact uncompressed Eraser LockSet violation detector (Section 2 & 4 of Kini et al., 2018),
/// supporting reentrant locks.
pub fn detect_lockset_violations_eraser(events: &[TraceEvent]) -> OracleRaceResult {
    // Reentrant lock count per (thread, lock).
    let mut lock_depth: AHashMap<(ThreadId, LockId), u32> = AHashMap::default();
    // Currently held locks per thread.
    let mut held_by_thread: AHashMap<ThreadId, LockSetBits> = AHashMap::default();
    // Per (var, thread) -> (only_reads, intersection of locks held on all accesses).
    let mut var_accesses: AHashMap<VarId, AHashMap<ThreadId, (bool, LockSetBits)>> =
        AHashMap::default();

    for &ev in events {
        let t = ev.tid();
        match ev.op() {
            EventOp::Acquire => {
                let l = ev.target();
                let cnt = lock_depth.entry((t, l)).or_insert(0);
                *cnt += 1;
                if *cnt == 1 {
                    held_by_thread.entry(t).or_default().insert(l);
                }
            }
            EventOp::Release => {
                let l = ev.target();
                if let Some(cnt) = lock_depth.get_mut(&(t, l)) {
                    if *cnt > 0 {
                        *cnt -= 1;
                        if *cnt == 0 {
                            // Rebuild held set for thread t (small number of held locks).
                            let mut rebuilt = LockSetBits::empty();
                            for (&(th, lk), &c) in &lock_depth {
                                if th == t && c > 0 {
                                    rebuilt.insert(lk);
                                }
                            }
                            held_by_thread.insert(t, rebuilt);
                        }
                    }
                }
            }
            EventOp::Read | EventOp::Write => {
                let x = ev.target();
                let is_read = ev.op() == EventOp::Read;
                let held = held_by_thread
                    .get(&t)
                    .cloned()
                    .unwrap_or_else(LockSetBits::empty);
                let per_var = var_accesses.entry(x).or_default();
                per_var
                    .entry(t)
                    .and_modify(|(only_reads, ls)| {
                        *only_reads &= is_read;
                        ls.intersect_with(&held);
                    })
                    .or_insert((is_read, held));
            }
            EventOp::Fork | EventOp::Join => {}
        }
    }

    let mut violated = Vec::new();
    for (x, per_thread) in var_accesses {
        if per_thread.len() <= 1 {
            continue;
        }
        if per_thread.values().all(|(only_reads, _)| *only_reads) {
            continue;
        }
        let mut iter = per_thread.values();
        let mut common = iter.next().unwrap().1.clone();
        for (_, ls) in iter {
            common.intersect_with(ls);
            if common.is_empty() {
                break;
            }
        }
        if common.is_empty() {
            violated.push(x);
        }
    }
    violated.sort_unstable();
    OracleRaceResult {
        has_race: !violated.is_empty(),
        raced_vars: violated,
    }
}
