//! RePair grammar compression algorithm.
//!
//! RePair (Recursive Pairing) is an offline dictionary-based grammar compression
//! algorithm originally introduced by N. J. Larsson and A. Moffat (2000). It
//! repeatedly finds the most frequent pair of adjacent symbols in the sequence
//! and replaces all non-overlapping occurrences with a new non-terminal rule,
//! continuing until no pair occurs more than once.
//!
//! This implementation achieves O(n) expected time and O(n) space complexity
//! following Larsson & Moffat's algorithm (modeled after `CristobalM/RePairCompression`):
//! - Contiguous sequence array with O(1) null-threading across deleted slots
//! - Doubly-linked occurrence threads per distinct pair
//! - `O(sqrt(n))`-bucket priority queue (O(1) buckets for frequencies `< sqrt(n)`
//!   and a sorted top bucket for frequencies `>= sqrt(n)`)
//! - Flat straight-line program (SLP) storage for compact memory and fast iteration
//!
//! # Example
//!
//! ```
//! use sequitur_rs::Repair;
//!
//! let mut repair = Repair::new();
//! repair.extend("abcabcabcabc".chars());
//! repair.compress();
//!
//! // Reconstructs the original sequence
//! let reconstructed: String = repair.iter().collect();
//! assert_eq!(reconstructed, "abcabcabcabc");
//! ```

use ahash::AHashMap as HashMap;
use std::hash::Hash;

/// Sentinel value marking a deleted (empty) slot in the sequence array
/// or an absent link in doubly-linked lists.
const NONE: u32 = u32::MAX;

/// Sentinel barrier separating independent documents inside `RepairCoder` so
/// no pair rule can ever cross a document boundary.
const DOC_BOUNDARY: u32 = u32::MAX - 1;

#[inline(always)]
fn pack_pair(left: u32, right: u32) -> u64 {
    ((left as u64) << 32) | (right as u64)
}

#[derive(Default, Clone, Copy)]
struct FastPairBuildHasher;

struct FastPairHasher(u64);

impl std::hash::BuildHasher for FastPairBuildHasher {
    type Hasher = FastPairHasher;

    #[inline(always)]
    fn build_hasher(&self) -> Self::Hasher {
        FastPairHasher(0)
    }
}

impl std::hash::Hasher for FastPairHasher {
    #[inline(always)]
    fn write(&mut self, _bytes: &[u8]) {
        unreachable!("FastPairHasher is only used for packed u64 pair keys");
    }

    #[inline(always)]
    fn write_u64(&mut self, key: u64) {
        let x = (key ^ (key >> 33)).wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        self.0 = x ^ (x >> 33);
    }

    #[inline(always)]
    fn finish(&self) -> u64 {
        self.0
    }
}

/// Links stored alongside each position in the sequence array.
///
/// - For active entries (`values[pos] != NONE`): doubly-linked list pointers
///   (`left` = previous occurrence, `right` = next occurrence) threading all
///   occurrences of the pair `(values[pos], values[get_right(pos)])`.
/// - For deleted entries (`values[pos] == NONE`): null-threading skip pointers
///   stored at the endpoints of each maximal contiguous run `[start..=end]` of
///   deleted entries:
///   - `connectors[start].left` points to the active entry to the right of the run.
///   - `connectors[end].right` points to the active entry to the left of the run.
#[derive(Debug, Clone, Copy)]
struct Connector {
    left: u32,
    right: u32,
}

impl Connector {
    const NONE: Self = Self {
        left: NONE,
        right: NONE,
    };
}

/// Record tracking a unique adjacent symbol pair, its occurrence thread,
/// and its intrusive doubly-linked list pointers in the priority queue.
#[derive(Debug, Clone, Copy)]
struct Record {
    left_sym: u32,
    right_sym: u32,
    first_pos: u32,
    last_pos: u32,
    frequency: u32,
    pq_prev: u32,
    pq_next: u32,
    in_pq: bool,
}

impl Record {
    fn new(left_sym: u32, right_sym: u32) -> Self {
        Self {
            left_sym,
            right_sym,
            first_pos: NONE,
            last_pos: NONE,
            frequency: 0,
            pq_prev: NONE,
            pq_next: NONE,
            in_pq: false,
        }
    }
}

/// Larsson & Moffat `O(sqrt(n))`-bucket priority queue.
///
/// Only tracks pairs with `frequency >= 2`:
/// - Buckets `0 .. top_bucket` store unsorted doubly-linked lists for exact
///   frequencies `2 .. top_bucket + 2` (O(1) insert/remove/update).
/// - Bucket `top_bucket` stores a descending-sorted doubly-linked list for all
///   pairs with `frequency >= top_bucket + 2` (at most `sqrt(n)` pairs can
///   simultaneously belong to this bucket, keeping total work O(n)).
struct PriorityQueue {
    /// Head `RecordId` (or `NONE`) for each frequency bucket.
    buckets: Vec<u32>,
    /// Index of the highest (sorted) bucket (`buckets.len() - 1`).
    top_bucket: usize,
    /// Highest currently non-empty bucket index, or `None` when empty.
    active_bucket: Option<usize>,
}

impl PriorityQueue {
    fn new(seq_len: usize) -> Self {
        // sqrt(n) buckets, clamped to at least 2 so bucket 0 is exact freq == 2
        // and top_bucket >= 1 holds freq >= top_bucket + 2.
        let sqrt_size = ((seq_len as f64).sqrt().ceil() as usize).max(2);
        Self {
            buckets: vec![NONE; sqrt_size],
            top_bucket: sqrt_size - 1,
            active_bucket: None,
        }
    }

    #[inline]
    fn bucket_of(&self, freq: u32) -> usize {
        debug_assert!(freq >= 2);
        ((freq - 2) as usize).min(self.top_bucket)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.active_bucket.is_none()
    }

    /// Inserts a record (which must have `frequency >= 2` and `!in_pq`) into the PQ.
    fn insert(&mut self, rec_id: u32, records: &mut [Record]) {
        let freq = records[rec_id as usize].frequency;
        debug_assert!(freq >= 2);
        debug_assert!(!records[rec_id as usize].in_pq);

        let b = self.bucket_of(freq);
        if b < self.top_bucket {
            self.insert_head(rec_id, b, records);
        } else {
            self.insert_sorted_top(rec_id, records);
        }
        records[rec_id as usize].in_pq = true;

        self.active_bucket = Some(self.active_bucket.map_or(b, |a| a.max(b)));
    }

    #[inline]
    fn insert_head(&mut self, rec_id: u32, bucket: usize, records: &mut [Record]) {
        let old_head = self.buckets[bucket];
        records[rec_id as usize].pq_prev = NONE;
        records[rec_id as usize].pq_next = old_head;
        if old_head != NONE {
            records[old_head as usize].pq_prev = rec_id;
        }
        self.buckets[bucket] = rec_id;
    }

    fn insert_sorted_top(&mut self, rec_id: u32, records: &mut [Record]) {
        let freq = records[rec_id as usize].frequency;
        let top = self.top_bucket;
        let mut curr = self.buckets[top];
        let mut prev = NONE;

        while curr != NONE && records[curr as usize].frequency > freq {
            prev = curr;
            curr = records[curr as usize].pq_next;
        }

        records[rec_id as usize].pq_prev = prev;
        records[rec_id as usize].pq_next = curr;

        if prev == NONE {
            self.buckets[top] = rec_id;
        } else {
            records[prev as usize].pq_next = rec_id;
        }

        if curr != NONE {
            records[curr as usize].pq_prev = rec_id;
        }
    }

    /// Unlinks `rec_id` from `bucket`. Does not adjust `active_bucket`.
    #[inline]
    fn disconnect(&mut self, rec_id: u32, bucket: usize, records: &mut [Record]) {
        debug_assert!(records[rec_id as usize].in_pq);
        let prev = records[rec_id as usize].pq_prev;
        let next = records[rec_id as usize].pq_next;

        records[rec_id as usize].pq_prev = NONE;
        records[rec_id as usize].pq_next = NONE;
        records[rec_id as usize].in_pq = false;

        if prev == NONE {
            self.buckets[bucket] = next;
        } else {
            records[prev as usize].pq_next = next;
        }

        if next != NONE {
            records[next as usize].pq_prev = prev;
        }
    }

    /// Scans downward from `start_bucket` to locate the next non-empty bucket.
    #[inline]
    fn refresh_active_downward(&mut self, mut b: usize) {
        loop {
            if self.buckets[b] != NONE {
                self.active_bucket = Some(b);
                return;
            }
            if b == 0 {
                self.active_bucket = None;
                return;
            }
            b -= 1;
        }
    }

    /// Pops and returns the `RecordId` with the global maximum frequency (`>= 2`).
    fn pop_max(&mut self, records: &mut [Record]) -> Option<u32> {
        let b = self.active_bucket?;
        let head = self.buckets[b];
        debug_assert!(head != NONE);
        self.disconnect(head, b, records);
        if self.buckets[b] == NONE {
            self.refresh_active_downward(b);
        }
        Some(head)
    }

    /// Updates PQ placement after `records[rec_id].frequency` increased from `old_freq` to `old_freq + 1`.
    fn on_increase_frequency(&mut self, rec_id: u32, old_freq: u32, records: &mut [Record]) {
        let new_freq = old_freq + 1;
        debug_assert_eq!(records[rec_id as usize].frequency, new_freq);

        if new_freq < 2 {
            return;
        }
        if new_freq == 2 {
            self.insert(rec_id, records);
            return;
        }

        let old_b = self.bucket_of(old_freq);
        if old_b < self.top_bucket {
            self.disconnect(rec_id, old_b, records);
            self.insert(rec_id, records);
            return;
        }

        // Already in `top_bucket`: bubble left toward head while predecessor has lower frequency.
        let prev = records[rec_id as usize].pq_prev;
        if prev == NONE || records[prev as usize].frequency >= new_freq {
            return;
        }

        let top = self.top_bucket;
        let mut curr = prev;
        let mut last = prev;
        self.disconnect(rec_id, top, records);

        while curr != NONE && records[curr as usize].frequency < new_freq {
            last = curr;
            curr = records[curr as usize].pq_prev;
        }

        records[rec_id as usize].in_pq = true;
        records[rec_id as usize].pq_prev = curr;
        records[rec_id as usize].pq_next = last;
        records[last as usize].pq_prev = rec_id;

        if curr == NONE {
            self.buckets[top] = rec_id;
        } else {
            records[curr as usize].pq_next = rec_id;
        }
    }

    /// Updates PQ placement after `records[rec_id].frequency` decreased from `old_freq` to `old_freq - 1`.
    fn on_decrease_frequency(&mut self, rec_id: u32, old_freq: u32, records: &mut [Record]) {
        if old_freq < 2 {
            return;
        }
        let new_freq = old_freq - 1;
        debug_assert_eq!(records[rec_id as usize].frequency, new_freq);

        let old_b = self.bucket_of(old_freq);
        if new_freq < 2 {
            self.disconnect(rec_id, old_b, records);
            if self.active_bucket == Some(old_b) && self.buckets[old_b] == NONE {
                self.refresh_active_downward(old_b);
            }
            return;
        }

        let new_b = self.bucket_of(new_freq);
        if old_b < self.top_bucket || new_b < self.top_bucket {
            self.disconnect(rec_id, old_b, records);
            self.insert(rec_id, records);
            if self.active_bucket == Some(old_b) && self.buckets[old_b] == NONE {
                // `new_b == old_b - 1` now contains `rec_id`, so it is guaranteed non-empty.
                self.active_bucket = Some(new_b);
            }
            return;
        }

        // Still in `top_bucket`: bubble right toward tail while successor has higher frequency.
        let next = records[rec_id as usize].pq_next;
        if next == NONE || records[next as usize].frequency <= new_freq {
            return;
        }

        let top = self.top_bucket;
        let mut curr = next;
        let mut last = next;
        self.disconnect(rec_id, top, records);

        while curr != NONE && records[curr as usize].frequency > new_freq {
            last = curr;
            curr = records[curr as usize].pq_next;
        }

        records[rec_id as usize].in_pq = true;
        records[rec_id as usize].pq_prev = last;
        records[rec_id as usize].pq_next = curr;
        records[last as usize].pq_next = rec_id;

        if curr != NONE {
            records[curr as usize].pq_prev = rec_id;
        }
    }
}

/// Internal O(n) RePair encoder operating directly on integer symbol IDs.
struct RepairCoder {
    values: Vec<u32>,
    connectors: Vec<Connector>,
    records: Vec<Record>,
    free_records: Vec<u32>,
    pair_map: std::collections::HashMap<u64, u32, FastPairBuildHasher>,
    pq: PriorityQueue,
    rules: Vec<(u32, u32)>,
    next_symbol: u32,
}

impl RepairCoder {
    fn new(values: Vec<u32>, first_rule_symbol: u32) -> Self {
        let n = values.len();
        let connectors = vec![Connector::NONE; n];
        let pq = PriorityQueue::new(n);

        let mut coder = Self {
            values,
            connectors,
            records: Vec::new(),
            free_records: Vec::new(),
            pair_map: std::collections::HashMap::with_hasher(FastPairBuildHasher),
            pq,
            rules: Vec::new(),
            next_symbol: first_rule_symbol,
        };
        coder.init_structures();
        coder
    }

    /// Scans the initial sequence left-to-right, threading all pairs and
    /// populating the priority queue in deterministic order.
    fn init_structures(&mut self) {
        let n = self.values.len();
        if n < 2 {
            return;
        }

        for pos in 0..(n - 1) {
            let left_sym = self.values[pos];
            let right_sym = self.values[pos + 1];
            if left_sym == DOC_BOUNDARY || right_sym == DOC_BOUNDARY {
                continue;
            }
            let rec_id = self.get_or_create_record(left_sym, right_sym);
            self.append_occurrence(rec_id, pos as u32);
        }

        // Insert into PQ in deterministic creation order (0..records.len()).
        for rec_id in 0..(self.records.len() as u32) {
            if self.records[rec_id as usize].frequency >= 2 {
                self.pq.insert(rec_id, &mut self.records);
            }
        }
    }

    /// Runs RePair compression to completion and returns `(compressed_sequence, rules)`.
    fn run(mut self) -> (Vec<u32>, Vec<(u32, u32)>) {
        while !self.pq.is_empty() {
            self.step();
        }
        let compressed = self.flatten_compressed();
        (compressed, self.rules)
    }

    #[inline]
    fn alloc_record(&mut self, left_sym: u32, right_sym: u32) -> u32 {
        let rec = Record::new(left_sym, right_sym);
        if let Some(id) = self.free_records.pop() {
            self.records[id as usize] = rec;
            id
        } else {
            let id = self.records.len() as u32;
            self.records.push(rec);
            id
        }
    }

    #[inline]
    fn get_or_create_record(&mut self, left_sym: u32, right_sym: u32) -> u32 {
        let key = pack_pair(left_sym, right_sym);
        if let Some(&rec_id) = self.pair_map.get(&key) {
            rec_id
        } else {
            let rec_id = self.alloc_record(left_sym, right_sym);
            self.pair_map.insert(key, rec_id);
            rec_id
        }
    }

    /// Appends `pos` to the tail of `rec_id`'s doubly-linked occurrence list.
    #[inline]
    fn append_occurrence(&mut self, rec_id: u32, pos: u32) {
        let rec = &mut self.records[rec_id as usize];
        let last = rec.last_pos;
        if last == NONE {
            rec.first_pos = pos;
            self.connectors[pos as usize] = Connector::NONE;
        } else {
            self.connectors[last as usize].right = pos;
            self.connectors[pos as usize] = Connector {
                left: last,
                right: NONE,
            };
        }
        rec.last_pos = pos;
        rec.frequency += 1;
    }

    /// Unlinks `pos` from `rec_id`'s doubly-linked occurrence list.
    #[inline]
    fn unlink_occurrence(&mut self, rec_id: u32, pos: u32) {
        let conn = self.connectors[pos as usize];
        self.connectors[pos as usize] = Connector::NONE;

        let rec = &mut self.records[rec_id as usize];
        if conn.left == NONE {
            debug_assert_eq!(rec.first_pos, pos);
            rec.first_pos = conn.right;
        } else {
            self.connectors[conn.left as usize].right = conn.right;
        }

        if conn.right == NONE {
            debug_assert_eq!(rec.last_pos, pos);
            rec.last_pos = conn.left;
        } else {
            self.connectors[conn.right as usize].left = conn.left;
        }

        debug_assert!(rec.frequency > 0);
        rec.frequency -= 1;
    }

    /// Returns the nearest active position strictly to the left of `pos`, or `NONE`.
    #[inline]
    fn get_left(&self, pos: u32) -> u32 {
        if pos == 0 || pos == NONE {
            return NONE;
        }
        let p = pos - 1;
        if self.values[p as usize] != NONE {
            p
        } else {
            self.connectors[p as usize].right
        }
    }

    /// Returns the nearest active position strictly to the right of `pos`, or `NONE`.
    #[inline]
    fn get_right(&self, pos: u32) -> u32 {
        if pos == NONE {
            return NONE;
        }
        let p = pos + 1;
        if (p as usize) >= self.values.len() {
            return NONE;
        }
        if self.values[p as usize] != NONE {
            p
        } else {
            self.connectors[p as usize].left
        }
    }

    /// Performs one RePair substitution step for the most frequent pair.
    fn step(&mut self) {
        let Some(rec_id) = self.pq.pop_max(&mut self.records) else {
            return;
        };

        let rec = self.records[rec_id as usize];
        self.pair_map
            .remove(&pack_pair(rec.left_sym, rec.right_sym));
        self.free_records.push(rec_id);

        // Guard against a single overlapping triple like `aaa` where `left == right`
        // and `frequency == 2` only yields 1 non-overlapping replacement.
        // Because RePair only ever introduces strictly newer symbol IDs, this pair
        // can never gain new occurrences later, so skipping and removing it is safe.
        if rec.left_sym == rec.right_sym && rec.frequency == 2 {
            let first = rec.first_pos;
            let second = self.connectors[first as usize].right;
            if second == NONE || self.get_right(first) == second {
                self.connectors[first as usize] = Connector::NONE;
                if second != NONE {
                    self.connectors[second as usize] = Connector::NONE;
                }
                return;
            }
        }

        let new_symbol = self.next_symbol;
        self.next_symbol += 1;
        self.rules.push((rec.left_sym, rec.right_sym));

        let mut pos = rec.first_pos;
        let mut replaced_count = 0u32;

        while pos != NONE {
            let mut next_pos = self.connectors[pos as usize].right;
            let other_pos = self.get_right(pos);
            debug_assert!(other_pos != NONE);

            // If this pair overlaps with the next occurrence (e.g., `aaaa`),
            // skip the consumed second position in the thread.
            if next_pos == other_pos {
                next_pos = self.connectors[other_pos as usize].right;
            }

            let left_pos = self.get_left(pos);
            let right_pos = self.get_right(other_pos);

            // Decrement frequencies of broken neighbor pairs.
            // Note: `(rec.left_sym, rec.right_sym)` is already removed from `pair_map`,
            // so overlapping identical pairs are safely ignored.
            if left_pos != NONE {
                self.decrease_frequency(left_pos, pos);
            }
            if right_pos != NONE {
                self.decrease_frequency(other_pos, right_pos);
            }

            // Replace `(pos, other_pos)` with `new_symbol` at `pos` and delete `other_pos`.
            self.replace_pair(pos, other_pos, new_symbol);
            replaced_count += 1;

            // `pos` is now detached from the old pair thread; clear before re-threading.
            self.connectors[pos as usize] = Connector::NONE;

            // Register newly formed neighbor pairs `(left_pos, pos)` and `(pos, right_pos)`.
            if left_pos != NONE {
                self.increase_frequency(left_pos, pos);
            }
            if right_pos != NONE {
                self.increase_frequency(pos, right_pos);
            }

            pos = next_pos;
        }

        debug_assert!(
            replaced_count >= 2,
            "Every created rule must replace at least 2 non-overlapping occurrences"
        );
    }

    /// Replaces `values[left_pos]` with `new_symbol`, marks `values[right_pos]`
    /// as deleted (`NONE`), and updates O(1) null-threading skip pointers.
    #[inline]
    fn replace_pair(&mut self, left_pos: u32, right_pos: u32, new_symbol: u32) {
        let after_pos = self.get_right(right_pos);

        self.values[left_pos as usize] = new_symbol;
        self.values[right_pos as usize] = NONE;

        // The maximal contiguous deleted run containing `right_pos` is now
        // `[left_pos + 1 ..= run_end]`, bounded on the left by `left_pos` and
        // on the right by `after_pos`.
        let run_start = left_pos + 1;
        let run_end = if after_pos != NONE {
            after_pos - 1
        } else {
            (self.values.len() - 1) as u32
        };

        self.connectors[run_start as usize].left = after_pos;
        self.connectors[run_end as usize].right = left_pos;
    }

    /// Decrements frequency and unlinks `left_pos` for the pair `(values[left_pos], values[right_pos])`.
    fn decrease_frequency(&mut self, left_pos: u32, right_pos: u32) {
        let left_sym = self.values[left_pos as usize];
        let right_sym = self.values[right_pos as usize];
        debug_assert!(left_sym != NONE && right_sym != NONE);
        if left_sym == DOC_BOUNDARY || right_sym == DOC_BOUNDARY {
            return;
        }

        let key = pack_pair(left_sym, right_sym);
        let Some(&rec_id) = self.pair_map.get(&key) else {
            return;
        };

        let old_freq = self.records[rec_id as usize].frequency;
        self.unlink_occurrence(rec_id, left_pos);
        self.pq
            .on_decrease_frequency(rec_id, old_freq, &mut self.records);

        if self.records[rec_id as usize].frequency == 0 {
            self.pair_map.remove(&key);
            self.free_records.push(rec_id);
        }
    }

    /// Increments frequency and threads `left_pos` for the newly formed pair
    /// `(values[left_pos], values[right_pos])`.
    fn increase_frequency(&mut self, left_pos: u32, right_pos: u32) {
        let left_sym = self.values[left_pos as usize];
        let right_sym = self.values[right_pos as usize];
        debug_assert!(left_sym != NONE && right_sym != NONE);
        if left_sym == DOC_BOUNDARY || right_sym == DOC_BOUNDARY {
            return;
        }

        let rec_id = self.get_or_create_record(left_sym, right_sym);
        let old_freq = self.records[rec_id as usize].frequency;
        self.append_occurrence(rec_id, left_pos);
        self.pq
            .on_increase_frequency(rec_id, old_freq, &mut self.records);
    }

    /// Walks active positions from index 0 using `get_right` to collect the
    /// final compressed sequence.
    fn flatten_compressed(&self) -> Vec<u32> {
        if self.values.is_empty() {
            return Vec::new();
        }
        debug_assert!(self.values[0] != NONE);

        let mut result = Vec::new();
        let mut pos = 0u32;
        while pos != NONE {
            result.push(self.values[pos as usize]);
            pos = self.get_right(pos);
        }
        result
    }
}

/// Main RePair grammar compressor.
///
/// Compresses input sequences in batch using the O(n) Larsson & Moffat RePair
/// algorithm. Symbols are buffered via [`push`](Self::push) / [`extend`](Self::extend),
/// compressed via [`compress`](Self::compress), and reconstructed lazily via
/// [`iter`](Self::iter).
///
/// Grammar representation:
/// - Terminal symbols have IDs `0 .. self.first_rule_symbol()`, indexing into
///   [`terminals`](Self::terminals).
/// - Non-terminal rule symbols have IDs `first_rule_symbol + i`, indexing into
///   [`rules`](Self::rules)`[i] = (left_sym, right_sym)`.
/// - The top-level start sequence (Rule 0) is stored in
///   [`compressed_sequence`](Self::compressed_sequence).
pub struct Repair<T> {
    /// Top-level sequence of symbol IDs (uncompressed terminals before `compress()`,
    /// compressed terminals + rule IDs after `compress()`).
    pub(crate) sequence: Vec<u32>,

    /// Production rules `(left_sym, right_sym)` where rule `i` has symbol ID
    /// `first_rule_symbol() + i`.
    pub(crate) rules: Vec<(u32, u32)>,

    /// Deduplicated terminal values indexed by `0 .. values_dedup.len()`.
    pub(crate) values_dedup: Vec<T>,

    /// Lookup table mapping terminal values to their index in `values_dedup`.
    value_to_index: HashMap<T, u32>,

    /// Number of original input values added.
    length: usize,

    /// Whether [`compress`](Self::compress) has been executed.
    compressed: bool,
}

impl<T: Hash + Eq + Clone> Repair<T> {
    /// Creates a new empty `Repair` instance.
    pub fn new() -> Self {
        Self {
            sequence: Vec::new(),
            rules: Vec::new(),
            values_dedup: Vec::new(),
            value_to_index: HashMap::default(),
            length: 0,
            compressed: false,
        }
    }

    /// Gets or creates a terminal index for `value`.
    #[inline]
    fn get_or_create_value_index(&mut self, value: T) -> u32 {
        if let Some(&index) = self.value_to_index.get(&value) {
            index
        } else {
            let index = self.values_dedup.len() as u32;
            assert!(index < DOC_BOUNDARY, "Too many distinct terminal symbols");
            self.values_dedup.push(value.clone());
            self.value_to_index.insert(value, index);
            index
        }
    }

    /// Appends a value to the input sequence before compression.
    ///
    /// # Panics
    ///
    /// Panics if [`compress`](Self::compress) has already been called.
    pub fn push(&mut self, value: T) {
        assert!(
            !self.compressed,
            "Cannot add values after compression has been performed"
        );
        assert!(
            self.sequence.len() < (NONE as usize),
            "Sequence length exceeds u32 capacity"
        );

        let index = self.get_or_create_value_index(value);
        self.sequence.push(index);
        self.length += 1;
    }

    /// Extends the input sequence with multiple values before compression.
    ///
    /// # Panics
    ///
    /// Panics if [`compress`](Self::compress) has already been called.
    pub fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        assert!(
            !self.compressed,
            "Cannot add values after compression has been performed"
        );
        let iter = iter.into_iter();
        let (lower, _) = iter.size_hint();
        self.sequence.reserve(lower);
        for value in iter {
            assert!(
                self.sequence.len() < (DOC_BOUNDARY as usize),
                "Sequence length exceeds u32 capacity"
            );
            let index = self.get_or_create_value_index(value);
            self.sequence.push(index);
            self.length += 1;
        }
    }

    /// Extends the input sequence from a contiguous slice before compression.
    ///
    /// # Panics
    ///
    /// Panics if [`compress`](Self::compress) has already been called.
    pub fn extend_from_slice(&mut self, slice: &[T]) {
        assert!(
            !self.compressed,
            "Cannot add values after compression has been performed"
        );
        assert!(
            self.sequence.len().saturating_add(slice.len()) <= (DOC_BOUNDARY as usize),
            "Sequence length exceeds u32 capacity"
        );
        self.sequence.reserve(slice.len());
        for value in slice {
            let index = if let Some(&idx) = self.value_to_index.get(value) {
                idx
            } else {
                self.get_or_create_value_index(value.clone())
            };
            self.sequence.push(index);
        }
        self.length += slice.len();
    }

    /// Performs O(n) RePair compression on the buffered sequence.
    ///
    /// Calling `compress()` more than once is a no-op (idempotent).
    pub fn compress(&mut self) {
        if self.compressed {
            return;
        }

        if self.length >= 2 {
            let first_rule_symbol = self.first_rule_symbol();
            let input_values = std::mem::take(&mut self.sequence);
            let coder = RepairCoder::new(input_values, first_rule_symbol);
            let (compressed_seq, rules) = coder.run();
            self.sequence = compressed_seq;
            self.rules = rules;
        }

        // Terminal lookup map is no longer needed once compressed.
        self.value_to_index.clear();
        self.value_to_index.shrink_to_fit();
        self.compressed = true;
    }
}

impl<T> Repair<T> {
    /// Returns the number of original input values added to the sequence.
    pub fn len(&self) -> usize {
        self.length
    }

    /// Returns `true` if no values have been added.
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Returns `true` if [`compress`](Self::compress) has been performed.
    pub fn is_compressed(&self) -> bool {
        self.compressed
    }

    /// Returns the first non-terminal (rule) symbol ID.
    ///
    /// Symbol IDs `< first_rule_symbol()` are terminal indices into [`terminals`](Self::terminals);
    /// symbol IDs `>= first_rule_symbol()` reference `rules()[sym - first_rule_symbol()]`.
    #[inline]
    pub fn first_rule_symbol(&self) -> u32 {
        self.values_dedup.len() as u32
    }

    /// Returns the deduplicated terminal alphabet indexed by terminal symbol IDs.
    pub fn terminals(&self) -> &[T] {
        &self.values_dedup
    }

    /// Returns the top-level symbol sequence (Rule 0).
    pub fn compressed_sequence(&self) -> &[u32] {
        &self.sequence
    }

    /// Returns the generated pair production rules `(left_sym, right_sym)`.
    ///
    /// Rule `i` corresponds to symbol ID `self.first_rule_symbol() + i as u32`.
    pub fn rules(&self) -> &[(u32, u32)] {
        &self.rules
    }

    /// Returns compression statistics.
    ///
    /// For apples-to-apples comparison with [`Sequitur::stats`](crate::Sequitur::stats):
    /// - `num_rules` counts the root sequence (Rule 0) plus all pair rules (`1 + self.rules.len()`).
    /// - `grammar_symbols` counts all symbols in the root sequence plus 2 symbols per pair rule.
    pub fn stats(&self) -> RepairStats {
        let total_symbols = self.sequence.len() + self.rules.len() * 2;

        RepairStats {
            input_length: self.length,
            grammar_symbols: total_symbols,
            num_rules: 1 + self.rules.len(),
            compressed: self.compressed,
        }
    }
}

impl<T: Hash + Eq + Clone> Default for Repair<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Statistics about RePair compression.
#[derive(Debug, Clone, Copy)]
pub struct RepairStats {
    /// Number of input symbols added.
    pub input_length: usize,
    /// Total symbols in the grammar (root sequence + 2 per pair rule).
    pub grammar_symbols: usize,
    /// Number of rules including Rule 0 (root sequence).
    pub num_rules: usize,
    /// Whether compression has been performed.
    pub compressed: bool,
}

impl RepairStats {
    /// Returns the compression ratio as a percentage (`grammar_symbols / input_length * 100`).
    ///
    /// Lower is better. 100% means no net reduction.
    pub fn compression_ratio(&self) -> f64 {
        if self.input_length == 0 {
            0.0
        } else {
            (self.grammar_symbols as f64 / self.input_length as f64) * 100.0
        }
    }
}

/// Owned raw components extracted from [`RepairDocuments`].
pub(crate) struct RepairDocumentsParts<T, DocId> {
    pub terminals: Vec<T>,
    pub rules: Vec<(u32, u32)>,
    pub docs: Vec<(DocId, Vec<u32>, usize)>,
}

/// Multi-document offline RePair grammar compressor.
///
/// Compresses a collection of independent documents (such as traces from an
/// initial fuzzing corpus) into a shared straight-line program using O(n)
/// Larsson & Moffat RePair, inserting internal boundary barriers so no rule
/// ever crosses document boundaries.
///
/// The resulting grammar can be serialized or converted directly into a live
/// [`SequiturDocuments`](crate::SequiturDocuments) via
/// [`SequiturDocuments::from_repair_documents`](crate::SequiturDocuments::from_repair_documents)
/// for online continuation during fuzzing.
pub struct RepairDocuments<T, DocId> {
    pub(crate) docs: Vec<(DocId, Vec<u32>, usize)>,
    doc_index: HashMap<DocId, usize>,
    pub(crate) rules: Vec<(u32, u32)>,
    pub(crate) values_dedup: Vec<T>,
    value_to_index: HashMap<T, u32>,
    total_length: usize,
    compressed: bool,
}

impl<T: Hash + Eq + Clone, DocId: Hash + Eq + Clone> RepairDocuments<T, DocId> {
    /// Creates a new empty `RepairDocuments` instance.
    pub fn new() -> Self {
        Self {
            docs: Vec::new(),
            doc_index: HashMap::default(),
            rules: Vec::new(),
            values_dedup: Vec::new(),
            value_to_index: HashMap::default(),
            total_length: 0,
            compressed: false,
        }
    }

    /// Reconstructs a pre-compressed `RepairDocuments` from its validated raw parts
    /// (for example, loaded from disk).
    pub fn from_parts(
        terminals: Vec<T>,
        rules: Vec<(u32, u32)>,
        documents: Vec<(DocId, Vec<u32>, usize)>,
    ) -> Result<Self, &'static str> {
        let num_terms = terminals.len();
        if num_terms >= DOC_BOUNDARY as usize {
            return Err("too many terminal symbols");
        }
        let total_syms = num_terms
            .checked_add(rules.len())
            .ok_or("symbol count overflow")?;
        if total_syms >= DOC_BOUNDARY as usize {
            return Err("symbol namespace overflow");
        }

        // Validate acyclicity: rule `i` (symbol `num_terms + i`) may only reference `< num_terms + i`.
        for (i, &(l, r)) in rules.iter().enumerate() {
            let max_allowed = (num_terms + i) as u32;
            if l >= max_allowed || r >= max_allowed {
                return Err("rule contains out-of-range or cyclic symbol reference");
            }
        }

        let mut doc_index = HashMap::default();
        doc_index.reserve(documents.len());
        let mut total_length = 0usize;
        for (idx, (doc_id, seq, orig_len)) in documents.iter().enumerate() {
            if doc_index.insert(doc_id.clone(), idx).is_some() {
                return Err("duplicate document ID");
            }
            for &sym in seq {
                if (sym as usize) >= total_syms {
                    return Err("document contains out-of-range symbol reference");
                }
            }
            total_length = total_length
                .checked_add(*orig_len)
                .ok_or("total document length overflow")?;
        }

        Ok(Self {
            docs: documents,
            doc_index,
            rules,
            values_dedup: terminals,
            value_to_index: HashMap::default(),
            total_length,
            compressed: true,
        })
    }

    #[inline]
    fn get_or_create_doc(&mut self, doc_id: DocId) -> usize {
        if let Some(&idx) = self.doc_index.get(&doc_id) {
            idx
        } else {
            let idx = self.docs.len();
            self.docs.push((doc_id.clone(), Vec::new(), 0));
            self.doc_index.insert(doc_id, idx);
            idx
        }
    }

    #[inline]
    fn get_or_create_value_index(&mut self, value: T) -> u32 {
        if let Some(&index) = self.value_to_index.get(&value) {
            index
        } else {
            let index = self.values_dedup.len() as u32;
            assert!(index < DOC_BOUNDARY, "Too many distinct terminal symbols");
            self.values_dedup.push(value.clone());
            self.value_to_index.insert(value, index);
            index
        }
    }

    /// Appends a single symbol to `doc_id` before compression.
    ///
    /// # Panics
    ///
    /// Panics if [`compress`](Self::compress) has already been called.
    pub fn push_to_document(&mut self, doc_id: DocId, value: T) {
        assert!(
            !self.compressed,
            "Cannot add values after compression has been performed"
        );
        let doc_idx = self.get_or_create_doc(doc_id);
        let sym = self.get_or_create_value_index(value);
        self.docs[doc_idx].1.push(sym);
        self.docs[doc_idx].2 += 1;
        self.total_length += 1;
    }

    /// Extends `doc_id` with an iterator of values before compression.
    ///
    /// # Panics
    ///
    /// Panics if [`compress`](Self::compress) has already been called.
    pub fn extend_document<I: IntoIterator<Item = T>>(&mut self, doc_id: DocId, iter: I) {
        assert!(
            !self.compressed,
            "Cannot add values after compression has been performed"
        );
        let doc_idx = self.get_or_create_doc(doc_id);
        let iter = iter.into_iter();
        let (lower, _) = iter.size_hint();
        self.docs[doc_idx].1.reserve(lower);
        let mut added = 0usize;
        for value in iter {
            let sym = self.get_or_create_value_index(value);
            self.docs[doc_idx].1.push(sym);
            added += 1;
        }
        self.docs[doc_idx].2 += added;
        self.total_length += added;
    }

    /// Extends `doc_id` from a contiguous slice before compression.
    ///
    /// # Panics
    ///
    /// Panics if [`compress`](Self::compress) has already been called.
    pub fn extend_document_from_slice(&mut self, doc_id: DocId, slice: &[T]) {
        assert!(
            !self.compressed,
            "Cannot add values after compression has been performed"
        );
        let doc_idx = self.get_or_create_doc(doc_id);
        self.docs[doc_idx].1.reserve(slice.len());
        for value in slice {
            let sym = if let Some(&idx) = self.value_to_index.get(value) {
                idx
            } else {
                self.get_or_create_value_index(value.clone())
            };
            self.docs[doc_idx].1.push(sym);
        }
        self.docs[doc_idx].2 += slice.len();
        self.total_length += slice.len();
    }

    /// Runs O(n) multi-document RePair compression across all buffered documents.
    ///
    /// Calling `compress()` more than once is a no-op (idempotent).
    pub fn compress(&mut self) {
        if self.compressed {
            return;
        }

        if self.total_length >= 2 && !self.docs.is_empty() {
            let total_with_barriers = self.total_length + self.docs.len();
            assert!(
                total_with_barriers < (DOC_BOUNDARY as usize),
                "Combined corpus length exceeds u32 capacity"
            );

            let mut flat = Vec::with_capacity(total_with_barriers);
            for (_, seq, _) in &self.docs {
                flat.extend_from_slice(seq);
                flat.push(DOC_BOUNDARY);
            }

            let first_rule_symbol = self.first_rule_symbol();
            let coder = RepairCoder::new(flat, first_rule_symbol);
            let (compressed_flat, rules) = coder.run();

            let mut doc_idx = 0usize;
            for (_, seq, _) in &mut self.docs {
                seq.clear();
            }
            for sym in compressed_flat {
                if sym == DOC_BOUNDARY {
                    doc_idx += 1;
                } else {
                    self.docs[doc_idx].1.push(sym);
                }
            }
            debug_assert_eq!(doc_idx, self.docs.len());
            self.rules = rules;
        }

        self.value_to_index.clear();
        self.value_to_index.shrink_to_fit();
        self.compressed = true;
    }

    /// Returns an iterator reconstructing the original sequence for `doc_id`.
    pub fn iter_document(&self, doc_id: &DocId) -> Option<RepairDocumentIter<'_, T>> {
        let &idx = self.doc_index.get(doc_id)?;
        let (_, ref seq, orig_len) = self.docs[idx];
        Some(RepairDocumentIter {
            sequence: seq,
            rules: &self.rules,
            values_dedup: &self.values_dedup,
            first_rule_symbol: self.first_rule_symbol(),
            seq_idx: 0,
            stack: Vec::new(),
            remaining: orig_len,
        })
    }
}

impl<T, DocId> RepairDocuments<T, DocId> {
    /// Returns the total original input length across all documents.
    pub fn total_len(&self) -> usize {
        self.total_length
    }

    /// Returns the number of documents.
    pub fn num_documents(&self) -> usize {
        self.docs.len()
    }

    /// Returns `true` if [`compress`](Self::compress) has been executed.
    pub fn is_compressed(&self) -> bool {
        self.compressed
    }

    /// Returns the first non-terminal (rule) symbol ID.
    #[inline]
    pub fn first_rule_symbol(&self) -> u32 {
        self.values_dedup.len() as u32
    }

    /// Returns the deduplicated terminal alphabet.
    pub fn terminals(&self) -> &[T] {
        &self.values_dedup
    }

    /// Returns the shared pair production rules `(left_sym, right_sym)`.
    pub fn rules(&self) -> &[(u32, u32)] {
        &self.rules
    }

    /// Returns all `(doc_id, compressed_sequence, original_len)` document entries.
    pub fn documents(&self) -> &[(DocId, Vec<u32>, usize)] {
        &self.docs
    }

    /// Consumes `self` into its raw terminals, pair rules, and document sequences.
    pub(crate) fn into_parts(self) -> RepairDocumentsParts<T, DocId> {
        RepairDocumentsParts {
            terminals: self.values_dedup,
            rules: self.rules,
            docs: self.docs,
        }
    }

    /// Returns overall compression statistics across all documents and shared rules.
    pub fn stats(&self) -> RepairDocumentsStats {
        let doc_syms: usize = self.docs.iter().map(|(_, s, _)| s.len()).sum();
        let total_grammar_symbols = doc_syms + self.rules.len() * 2;
        RepairDocumentsStats {
            total_input_length: self.total_length,
            total_grammar_symbols,
            num_rules: self.rules.len(),
            num_documents: self.docs.len(),
            compressed: self.compressed,
        }
    }
}

impl<T: Hash + Eq + Clone, DocId: Hash + Eq + Clone> Default for RepairDocuments<T, DocId> {
    fn default() -> Self {
        Self::new()
    }
}

/// Statistics for multi-document [`RepairDocuments`] compression.
#[derive(Debug, Clone, Copy)]
pub struct RepairDocumentsStats {
    /// Total original symbols across all documents.
    pub total_input_length: usize,
    /// Total grammar symbols (all document sequences + 2 symbols per pair rule).
    pub total_grammar_symbols: usize,
    /// Number of shared pair rules.
    pub num_rules: usize,
    /// Number of documents.
    pub num_documents: usize,
    /// Whether compression has been performed.
    pub compressed: bool,
}

impl RepairDocumentsStats {
    /// Returns the compression ratio as a percentage (`total_grammar_symbols / total_input_length * 100`).
    pub fn compression_ratio(&self) -> f64 {
        if self.total_input_length == 0 {
            0.0
        } else {
            (self.total_grammar_symbols as f64 / self.total_input_length as f64) * 100.0
        }
    }
}

/// Iterator reconstructing a single document from [`RepairDocuments`].
pub struct RepairDocumentIter<'a, T> {
    sequence: &'a [u32],
    rules: &'a [(u32, u32)],
    values_dedup: &'a [T],
    first_rule_symbol: u32,
    seq_idx: usize,
    stack: Vec<u32>,
    remaining: usize,
}

impl<'a, T> Iterator for RepairDocumentIter<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let mut sym = match self.stack.pop() {
            Some(s) => s,
            None => {
                if self.seq_idx >= self.sequence.len() {
                    return None;
                }
                let s = self.sequence[self.seq_idx];
                self.seq_idx += 1;
                s
            }
        };

        while sym >= self.first_rule_symbol {
            let rule_idx = (sym - self.first_rule_symbol) as usize;
            let (left, right) = self.rules[rule_idx];
            self.stack.push(right);
            sym = left;
        }

        self.remaining -= 1;
        Some(&self.values_dedup[sym as usize])
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<T> ExactSizeIterator for RepairDocumentIter<'_, T> {}
impl<T> std::iter::FusedIterator for RepairDocumentIter<'_, T> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new() {
        let repair = Repair::<char>::new();
        assert_eq!(repair.len(), 0);
        assert!(repair.is_empty());
        assert_eq!(repair.rules().len(), 0);
        assert_eq!(repair.stats().num_rules, 1); // Rule 0
        assert!(!repair.is_compressed());
    }

    #[test]
    fn test_push_single() {
        let mut repair = Repair::new();
        repair.push('a');
        assert_eq!(repair.len(), 1);
        assert!(!repair.is_empty());
    }

    #[test]
    fn test_push_multiple() {
        let mut repair = Repair::new();
        repair.push('a');
        repair.push('b');
        repair.push('c');
        assert_eq!(repair.len(), 3);
    }

    #[test]
    fn test_extend() {
        let mut repair = Repair::new();
        repair.extend(vec!['a', 'b', 'c']);
        assert_eq!(repair.len(), 3);
    }

    #[test]
    fn test_compress_no_repetition() {
        let mut repair = Repair::new();
        repair.extend("abc".chars());
        repair.compress();
        assert!(repair.is_compressed());
        assert_eq!(repair.rules().len(), 0);
        assert_eq!(repair.stats().num_rules, 1);
    }

    #[test]
    fn test_compress_triple_same_skips_useless_rule() {
        let mut repair = Repair::new();
        repair.extend("aaa".chars());
        repair.compress();
        assert!(repair.is_compressed());
        assert_eq!(repair.rules().len(), 0);
        assert_eq!(repair.compressed_sequence().len(), 3);
        let result: String = repair.iter().collect();
        assert_eq!(result, "aaa");
    }

    #[test]
    fn test_compress_quadruple_same() {
        let mut repair = Repair::new();
        repair.extend("aaaa".chars());
        repair.compress();
        assert_eq!(repair.rules().len(), 1);
        assert_eq!(repair.compressed_sequence().len(), 2);
        let result: String = repair.iter().collect();
        assert_eq!(result, "aaaa");
    }

    #[test]
    fn test_compress_simple_repetition() {
        let mut repair = Repair::new();
        repair.extend("abab".chars());
        repair.compress();
        assert!(repair.is_compressed());
        assert_eq!(repair.rules().len(), 1);
        assert_eq!(repair.compressed_sequence().len(), 2);
    }

    #[test]
    fn test_compress_nested() {
        let mut repair = Repair::new();
        repair.extend("abcabcabcabc".chars());
        repair.compress();
        assert!(repair.is_compressed());
        assert!(
            repair.rules().len() >= 2,
            "Should create rules for nested patterns"
        );
        let result: String = repair.iter().collect();
        assert_eq!(result, "abcabcabcabc");
    }

    #[test]
    fn test_stats() {
        let mut repair = Repair::new();
        repair.extend("abab".chars());
        repair.compress();

        let stats = repair.stats();
        assert_eq!(stats.input_length, 4);
        assert_eq!(stats.num_rules, 2); // Rule 0 + 1 pair rule
        assert_eq!(stats.grammar_symbols, 4); // 2 in Rule 0 + 2 in Rule 1
        assert!(stats.compressed);
    }

    #[test]
    #[should_panic(expected = "Cannot add values after compression")]
    fn test_push_after_compress_panics() {
        let mut repair = Repair::new();
        repair.push('a');
        repair.compress();
        repair.push('b');
    }
}
