//! Compact trace event representation and fast synchronization entity bitsets.

use std::fmt;

/// Compact logical thread identifier (dense per execution: `0` = main thread).
pub type ThreadId = u16;

/// Interned shared memory variable identifier.
pub type VarId = u32;

/// Interned lock / synchronization object identifier.
pub type LockId = u32;

/// Operation tag carried by a [`TraceEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EventOp {
    /// Non-atomic memory read `r(x)`.
    Read = 0,
    /// Non-atomic memory write `w(x)`.
    Write = 1,
    /// Lock acquire `acq(l)` (or atomic acquire / cond wait wake).
    Acquire = 2,
    /// Lock release `rel(l)` (or atomic release / cond signal).
    Release = 3,
    /// Thread creation `fork(child_tid)`.
    Fork = 4,
    /// Thread join `join(child_tid)`.
    Join = 5,
}

impl EventOp {
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Read),
            1 => Some(Self::Write),
            2 => Some(Self::Acquire),
            3 => Some(Self::Release),
            4 => Some(Self::Fork),
            5 => Some(Self::Join),
            _ => None,
        }
    }
}

/// Compact 8-byte execution trace event `<tid : op(target)>`.
///
/// Bit layout (LSB to MSB):
/// - bits `0..32`: `target` (`VarId`, `LockId`, or child `ThreadId` zero-extended)
/// - bits `32..48`: `tid` (`ThreadId`)
/// - bits `48..52`: `op` (`EventOp as u8`)
/// - bits `52..64`: reserved (0)
///
/// Packing into a single `u64` keeps `SequiturDocuments<TraceEvent, u64>` cache-friendly
/// and allows FastLanes auto-vectorized slice matching to run directly on `&[TraceEvent]`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(transparent)]
pub struct TraceEvent(u64);

impl TraceEvent {
    #[inline(always)]
    const fn pack(op: EventOp, tid: ThreadId, target: u32) -> Self {
        Self(((op as u64) << 48) | ((tid as u64) << 32) | (target as u64))
    }

    /// Creates a read event `<tid : r(var)>`.
    #[inline(always)]
    pub const fn read(tid: ThreadId, var: VarId) -> Self {
        Self::pack(EventOp::Read, tid, var)
    }

    /// Creates a write event `<tid : w(var)>`.
    #[inline(always)]
    pub const fn write(tid: ThreadId, var: VarId) -> Self {
        Self::pack(EventOp::Write, tid, var)
    }

    /// Creates a lock acquire event `<tid : acq(lock)>`.
    #[inline(always)]
    pub const fn acquire(tid: ThreadId, lock: LockId) -> Self {
        Self::pack(EventOp::Acquire, tid, lock)
    }

    /// Creates a lock release event `<tid : rel(lock)>`.
    #[inline(always)]
    pub const fn release(tid: ThreadId, lock: LockId) -> Self {
        Self::pack(EventOp::Release, tid, lock)
    }

    /// Creates a thread fork event `<tid : fork(child)>`.
    #[inline(always)]
    pub const fn fork(tid: ThreadId, child: ThreadId) -> Self {
        Self::pack(EventOp::Fork, tid, child as u32)
    }

    /// Creates a thread join event `<tid : join(child)>`.
    #[inline(always)]
    pub const fn join(tid: ThreadId, child: ThreadId) -> Self {
        Self::pack(EventOp::Join, tid, child as u32)
    }

    /// Returns the raw packed `u64` representation.
    #[inline(always)]
    pub const fn to_raw(self) -> u64 {
        self.0
    }

    /// Reconstructs a `TraceEvent` from a raw packed `u64`, validating the op tag.
    #[inline(always)]
    pub const fn from_raw(raw: u64) -> Option<Self> {
        let op_bits = ((raw >> 48) & 0xF) as u8;
        if raw >> 52 != 0 {
            return None;
        }
        match EventOp::from_u8(op_bits) {
            Some(_) => Some(Self(raw)),
            None => None,
        }
    }

    /// Returns the operation kind.
    #[inline(always)]
    pub const fn op(self) -> EventOp {
        match ((self.0 >> 48) & 0xF) as u8 {
            0 => EventOp::Read,
            1 => EventOp::Write,
            2 => EventOp::Acquire,
            3 => EventOp::Release,
            4 => EventOp::Fork,
            _ => EventOp::Join,
        }
    }

    /// Returns the performing thread ID.
    #[inline(always)]
    pub const fn tid(self) -> ThreadId {
        ((self.0 >> 32) & 0xFFFF) as ThreadId
    }

    /// Returns the 32-bit target payload (`VarId`, `LockId`, or `child ThreadId`).
    #[inline(always)]
    pub const fn target(self) -> u32 {
        (self.0 & 0xFFFF_FFFF) as u32
    }

    /// Returns the child thread ID for `Fork` / `Join` events.
    #[inline(always)]
    pub const fn child_tid(self) -> ThreadId {
        (self.0 & 0xFFFF) as ThreadId
    }
}

impl fmt::Debug for TraceEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = self.tid();
        let x = self.target();
        match self.op() {
            EventOp::Read => write!(f, "<{t}: r({x})>"),
            EventOp::Write => write!(f, "<{t}: w({x})>"),
            EventOp::Acquire => write!(f, "<{t}: acq({x})>"),
            EventOp::Release => write!(f, "<{t}: rel({x})>"),
            EventOp::Fork => write!(f, "<{t}: fork({x})>"),
            EventOp::Join => write!(f, "<{t}: join({x})>"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
struct EntityOverflow {
    threads_hi: Vec<ThreadId>,
    locks_hi: Vec<LockId>,
}

/// Compact set of synchronization entities (threads and locks) used in
/// ZipTrack's `Before`, `BL`, `BFRd`, `BFWr` sets.
///
/// - Threads `< 64` and locks `< 64` live in two `u64` bitmasks (0 heap allocs).
/// - Up to 4 arbitrary lock IDs `>= 64` ALSO live inline in `inline_locks_hi`
///   (0 heap allocs even when a program has hundreds/thousands of mutexes!).
/// - Larger sets spill cleanly into a sorted boxed `EntityOverflow`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct EntitySet {
    threads_lo: u64,
    locks_lo: u64,
    inline_locks_hi: [LockId; 4],
    inline_locks_len: u8,
    overflow: Option<Box<EntityOverflow>>,
}

impl EntitySet {
    /// Creates an empty entity set.
    #[inline(always)]
    pub const fn empty() -> Self {
        Self {
            threads_lo: 0,
            locks_lo: 0,
            inline_locks_hi: [0; 4],
            inline_locks_len: 0,
            overflow: None,
        }
    }

    /// Creates a singleton set containing only thread `t`.
    #[inline(always)]
    pub fn singleton_thread(t: ThreadId) -> Self {
        let mut s = Self::empty();
        s.insert_thread(t);
        s
    }

    /// Returns `true` if the set contains no threads and no locks.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.threads_lo == 0
            && self.locks_lo == 0
            && self.inline_locks_len == 0
            && self
                .overflow
                .as_ref()
                .is_none_or(|o| o.threads_hi.is_empty() && o.locks_hi.is_empty())
    }

    /// Returns `true` if the set contains only `{ Thread(t) }` (or is empty).
    #[inline(always)]
    pub fn is_subset_of_thread(&self, t: ThreadId) -> bool {
        if self.locks_lo != 0 || self.inline_locks_len != 0 {
            return false;
        }
        if t < 64 {
            let allowed = 1u64 << t;
            (self.threads_lo & !allowed) == 0
                && self
                    .overflow
                    .as_ref()
                    .is_none_or(|o| o.threads_hi.is_empty() && o.locks_hi.is_empty())
        } else {
            self.threads_lo == 0
                && self.overflow.as_ref().is_none_or(|o| {
                    o.locks_hi.is_empty()
                        && (o.threads_hi.is_empty()
                            || (o.threads_hi.len() == 1 && o.threads_hi[0] == t))
                })
        }
    }

    /// Returns `true` if the set contains only `{ Lock(l) }` (or is empty).
    #[inline(always)]
    pub fn is_subset_of_lock(&self, l: LockId) -> bool {
        if self.threads_lo != 0 {
            return false;
        }
        if l < 64 {
            let allowed = 1u64 << l;
            self.inline_locks_len == 0
                && (self.locks_lo & !allowed) == 0
                && self
                    .overflow
                    .as_ref()
                    .is_none_or(|o| o.threads_hi.is_empty() && o.locks_hi.is_empty())
        } else {
            self.locks_lo == 0
                && (self.inline_locks_len == 0
                    || (self.inline_locks_len == 1 && self.inline_locks_hi[0] == l))
                && self.overflow.as_ref().is_none_or(|o| {
                    o.threads_hi.is_empty()
                        && (o.locks_hi.is_empty() || (o.locks_hi.len() == 1 && o.locks_hi[0] == l))
                })
        }
    }

    /// Inserts thread `t`.
    #[inline(always)]
    pub fn insert_thread(&mut self, t: ThreadId) {
        if t < 64 {
            self.threads_lo |= 1u64 << t;
        } else {
            self.insert_thread_hi(t);
        }
    }

    #[cold]
    fn insert_thread_hi(&mut self, t: ThreadId) {
        let ov = self.overflow.get_or_insert_with(Default::default);
        if let Err(pos) = ov.threads_hi.binary_search(&t) {
            ov.threads_hi.insert(pos, t);
        }
    }

    /// Inserts lock `l`.
    #[inline(always)]
    pub fn insert_lock(&mut self, l: LockId) {
        if l < 64 {
            self.locks_lo |= 1u64 << l;
        } else {
            self.insert_lock_hi(l);
        }
    }

    #[inline]
    fn insert_lock_hi(&mut self, l: LockId) {
        let len = self.inline_locks_len as usize;
        if self.overflow.as_ref().is_none_or(|o| o.locks_hi.is_empty()) {
            let slice = &self.inline_locks_hi[..len];
            for &existing in slice {
                if existing == l {
                    return;
                }
            }
            if len < 4 {
                // Keep inline array sorted for O(1) Eq comparison!
                let mut pos = len;
                while pos > 0 && self.inline_locks_hi[pos - 1] > l {
                    self.inline_locks_hi[pos] = self.inline_locks_hi[pos - 1];
                    pos -= 1;
                }
                self.inline_locks_hi[pos] = l;
                self.inline_locks_len = (len + 1) as u8;
                return;
            }
            // Spill all 4 inline locks + `l` into sorted overflow vec.
            let ov = self.overflow.get_or_insert_with(Default::default);
            ov.locks_hi.extend_from_slice(&self.inline_locks_hi);
            self.inline_locks_hi = [0; 4];
            self.inline_locks_len = 0;
            if let Err(pos) = ov.locks_hi.binary_search(&l) {
                ov.locks_hi.insert(pos, l);
            }
        } else {
            let ov = self.overflow.get_or_insert_with(Default::default);
            if let Err(pos) = ov.locks_hi.binary_search(&l) {
                ov.locks_hi.insert(pos, l);
            }
        }
    }

    /// Returns `true` if thread `t` is in the set.
    #[inline(always)]
    pub fn contains_thread(&self, t: ThreadId) -> bool {
        if t < 64 {
            (self.threads_lo & (1u64 << t)) != 0
        } else {
            self.overflow
                .as_ref()
                .is_some_and(|o| o.threads_hi.binary_search(&t).is_ok())
        }
    }

    /// Returns `true` if lock `l` is in the set.
    #[inline(always)]
    pub fn contains_lock(&self, l: LockId) -> bool {
        if l < 64 {
            (self.locks_lo & (1u64 << l)) != 0
        } else if self.inline_locks_len > 0 {
            self.inline_locks_hi[..self.inline_locks_len as usize]
                .binary_search(&l)
                .is_ok()
        } else {
            self.overflow
                .as_ref()
                .is_some_and(|o| o.locks_hi.binary_search(&l).is_ok())
        }
    }

    /// Computes `self |= other`.
    #[inline(always)]
    pub fn union_with(&mut self, other: &Self) {
        self.threads_lo |= other.threads_lo;
        self.locks_lo |= other.locks_lo;
        if other.inline_locks_len > 0 {
            for &l in &other.inline_locks_hi[..other.inline_locks_len as usize] {
                self.insert_lock_hi(l);
            }
        }
        if let Some(other_ov) = other.overflow.as_ref() {
            self.union_overflow(other_ov);
        }
    }

    #[cold]
    fn union_overflow(&mut self, other_ov: &EntityOverflow) {
        if other_ov.threads_hi.is_empty() && other_ov.locks_hi.is_empty() {
            return;
        }
        let ov = self.overflow.get_or_insert_with(Default::default);
        if !other_ov.threads_hi.is_empty() {
            merge_sorted_dedup(&mut ov.threads_hi, &other_ov.threads_hi);
        }
        if !other_ov.locks_hi.is_empty() {
            if self.inline_locks_len > 0 {
                let len = self.inline_locks_len as usize;
                merge_sorted_dedup(&mut ov.locks_hi, &self.inline_locks_hi[..len]);
                self.inline_locks_hi = [0; 4];
                self.inline_locks_len = 0;
            }
            merge_sorted_dedup(&mut ov.locks_hi, &other_ov.locks_hi);
        }
    }

    /// Returns `true` if `self ∩ other == ∅`.
    #[inline(always)]
    pub fn is_disjoint(&self, other: &Self) -> bool {
        if (self.threads_lo & other.threads_lo) != 0 || (self.locks_lo & other.locks_lo) != 0 {
            return false;
        }
        let a_locks: &[LockId] = if self.inline_locks_len > 0 {
            &self.inline_locks_hi[..self.inline_locks_len as usize]
        } else if let Some(ov) = self.overflow.as_ref() {
            &ov.locks_hi
        } else {
            &[]
        };
        let b_locks: &[LockId] = if other.inline_locks_len > 0 {
            &other.inline_locks_hi[..other.inline_locks_len as usize]
        } else if let Some(ov) = other.overflow.as_ref() {
            &ov.locks_hi
        } else {
            &[]
        };
        if !a_locks.is_empty() && !b_locks.is_empty() && !sorted_slices_disjoint(a_locks, b_locks) {
            return false;
        }
        match (self.overflow.as_ref(), other.overflow.as_ref()) {
            (Some(a), Some(b)) => sorted_slices_disjoint(&a.threads_hi, &b.threads_hi),
            _ => true,
        }
    }

    /// Visits every thread in the set.
    #[inline(always)]
    pub fn for_each_thread(&self, mut f: impl FnMut(ThreadId)) {
        let mut m = self.threads_lo;
        while m != 0 {
            let tz = m.trailing_zeros() as ThreadId;
            m &= m - 1;
            f(tz);
        }
        if let Some(ov) = self.overflow.as_ref() {
            for &t in &ov.threads_hi {
                f(t);
            }
        }
    }

    /// Visits every lock in the set.
    #[inline(always)]
    pub fn for_each_lock(&self, mut f: impl FnMut(LockId)) {
        let mut m = self.locks_lo;
        while m != 0 {
            let tz = m.trailing_zeros() as LockId;
            m &= m - 1;
            f(tz);
        }
        if self.inline_locks_len > 0 {
            for &l in &self.inline_locks_hi[..self.inline_locks_len as usize] {
                f(l);
            }
        } else if let Some(ov) = self.overflow.as_ref() {
            for &l in &ov.locks_hi {
                f(l);
            }
        }
    }
}

/// Compact set of lock IDs used by the LockSet (Eraser) algorithm.
///
/// Inline `u64` bitmask for locks `0..64` plus sorted overflow `Vec<LockId>`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct LockSetBits {
    lo: u64,
    // Intentionally boxed so the common-case (<64 locks) struct is 16 bytes instead of 32.
    #[allow(clippy::box_collection)]
    hi: Option<Box<Vec<LockId>>>,
}

impl LockSetBits {
    #[inline(always)]
    pub const fn empty() -> Self {
        Self { lo: 0, hi: None }
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.lo == 0 && self.hi.as_ref().is_none_or(|v| v.is_empty())
    }

    #[inline(always)]
    pub fn insert(&mut self, l: LockId) {
        if l < 64 {
            self.lo |= 1u64 << l;
        } else {
            let v = self.hi.get_or_insert_with(Default::default);
            if let Err(pos) = v.binary_search(&l) {
                v.insert(pos, l);
            }
        }
    }

    #[inline(always)]
    pub fn union_with(&mut self, other: &Self) {
        self.lo |= other.lo;
        if let Some(ov) = other.hi.as_ref() {
            if !ov.is_empty() {
                let v = self.hi.get_or_insert_with(Default::default);
                merge_sorted_dedup(v, ov);
            }
        }
    }

    #[inline(always)]
    pub fn intersect_with(&mut self, other: &Self) {
        self.lo &= other.lo;
        match (self.hi.as_mut(), other.hi.as_ref()) {
            (Some(a), Some(b)) => {
                intersect_sorted_in_place(a, b);
                if a.is_empty() {
                    self.hi = None;
                }
            }
            (Some(_), None) => {
                self.hi = None;
            }
            _ => {}
        }
    }
}

fn merge_sorted_dedup<T: Copy + Ord>(dst: &mut Vec<T>, src: &[T]) {
    if src.is_empty() {
        return;
    }
    if dst.is_empty() {
        dst.extend_from_slice(src);
        return;
    }
    let mut out = Vec::with_capacity(dst.len() + src.len());
    let (mut i, mut j) = (0, 0);
    while i < dst.len() && j < src.len() {
        match dst[i].cmp(&src[j]) {
            std::cmp::Ordering::Less => {
                out.push(dst[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(src[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                out.push(dst[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&dst[i..]);
    out.extend_from_slice(&src[j..]);
    *dst = out;
}

fn intersect_sorted_in_place<T: Copy + Ord>(dst: &mut Vec<T>, src: &[T]) {
    let mut out_idx = 0;
    let (mut i, mut j) = (0, 0);
    while i < dst.len() && j < src.len() {
        match dst[i].cmp(&src[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                dst[out_idx] = dst[i];
                out_idx += 1;
                i += 1;
                j += 1;
            }
        }
    }
    dst.truncate(out_idx);
}

fn sorted_slices_disjoint<T: Ord>(a: &[T], b: &[T]) -> bool {
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => return false,
        }
    }
    true
}
