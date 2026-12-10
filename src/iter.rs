use crate::grammar::{
    is_rule_ref, is_sentinel, rule_id_of, Grammar, NONE, RULE_REF_BIT, SYM_DOC_TAIL, SYM_RULE_TAIL,
};
use crate::sequitur::Sequitur;

const INLINE_STACK_CAP: usize = 32;

/// Iterator that reconstructs the original sequence by expanding rules.
///
/// Uses a zero-allocation inline stack for rule nesting up to depth 32
/// (sufficient for inputs of billions of symbols) with heap overflow fallback,
/// and streams materialized hot-rule slices directly from `cache_terms`
/// (FastLanes-style vectorized/fused slice emission without per-symbol pointer
/// chasing).
pub struct SequiturIter<'a, T> {
    grammar: &'a Grammar<T>,
    active_slice: &'a [T],
    slice_pos: usize,
    next_node: u32,
    remaining: usize,
    pending: &'a [T],
    inline_stack: [u32; INLINE_STACK_CAP],
    inline_len: usize,
    overflow_stack: Vec<u32>,
}

impl<'a, T> SequiturIter<'a, T> {
    pub(crate) fn new(sequitur: &'a Sequitur<T>) -> Self {
        let rule_0_head = sequitur.grammar.rules[0].head;
        let start = sequitur.grammar.nodes[rule_0_head as usize].next;
        let pending = sequitur.grammar.pending_slice_for(sequitur.sequence_end);

        Self {
            grammar: &sequitur.grammar,
            active_slice: &[],
            slice_pos: 0,
            next_node: start,
            remaining: sequitur.len(),
            pending,
            inline_stack: [0; INLINE_STACK_CAP],
            inline_len: 0,
            overflow_stack: Vec::new(),
        }
    }

    #[inline(always)]
    fn push_stack(&mut self, val: u32) {
        if self.inline_len < INLINE_STACK_CAP {
            self.inline_stack[self.inline_len] = val;
            self.inline_len += 1;
        } else {
            self.overflow_stack.push(val);
        }
    }

    #[inline(always)]
    fn pop_stack(&mut self) -> Option<u32> {
        if !self.overflow_stack.is_empty() {
            self.overflow_stack.pop()
        } else if self.inline_len > 0 {
            self.inline_len -= 1;
            Some(self.inline_stack[self.inline_len])
        } else {
            None
        }
    }

    /// Advances to the next terminal or cached rule slice and yields its first element.
    #[cold]
    fn next_chunk(&mut self) -> Option<&'a T> {
        let nodes = &self.grammar.nodes;
        let rules = &self.grammar.rules;
        let rule_cache = &self.grammar.rule_cache;
        let cache_terms = &self.grammar.cache_terms;
        let terminals = &self.grammar.terminals;
        let mut idx = self.next_node;

        while idx != NONE {
            let node = nodes[idx as usize];
            let sym = node.sym;
            if sym < RULE_REF_BIT {
                self.next_node = node.next;
                self.remaining -= 1;
                return Some(&terminals[sym as usize]);
            }
            if !is_sentinel(sym) {
                debug_assert!(is_rule_ref(sym));
                let rid = rule_id_of(sym) as usize;
                let entry = rule_cache[rid];
                if entry.cache_len != 0 {
                    let start = entry.cache_start as usize;
                    let end = start + entry.cache_len as usize;
                    let slice = &cache_terms[start..end];
                    self.active_slice = slice;
                    self.slice_pos = 1;
                    self.next_node = node.next;
                    self.remaining -= 1;
                    return Some(&slice[0]);
                }
                self.push_stack(node.next);
                let head = rules[rid].head;
                idx = nodes[head as usize].next;
            } else if sym == SYM_RULE_TAIL {
                match self.pop_stack() {
                    Some(resume_idx) => idx = resume_idx,
                    None => {
                        self.next_node = NONE;
                        break;
                    }
                }
            } else if sym == SYM_DOC_TAIL {
                self.next_node = NONE;
                break;
            } else {
                // RuleHead or DocHead
                idx = node.next;
            }
        }

        if !self.pending.is_empty() {
            let slice = self.pending;
            self.pending = &[];
            self.active_slice = slice;
            self.slice_pos = 1;
            self.remaining -= 1;
            return Some(&slice[0]);
        }

        None
    }
}

impl<'a, T> Iterator for SequiturIter<'a, T> {
    type Item = &'a T;

    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        if self.slice_pos < self.active_slice.len() {
            let item = &self.active_slice[self.slice_pos];
            self.slice_pos += 1;
            self.remaining -= 1;
            return Some(item);
        }
        self.next_chunk()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }

    fn fold<B, F>(mut self, mut accum: B, mut f: F) -> B
    where
        F: FnMut(B, Self::Item) -> B,
    {
        if self.slice_pos < self.active_slice.len() {
            for item in &self.active_slice[self.slice_pos..] {
                accum = f(accum, item);
            }
        }

        let nodes = &self.grammar.nodes;
        let rules = &self.grammar.rules;
        let rule_cache = &self.grammar.rule_cache;
        let cache_terms = &self.grammar.cache_terms;
        let terminals = &self.grammar.terminals;
        let mut idx = self.next_node;

        while idx != NONE {
            let node = nodes[idx as usize];
            let sym = node.sym;
            if sym < RULE_REF_BIT {
                accum = f(accum, &terminals[sym as usize]);
                idx = node.next;
            } else if !is_sentinel(sym) {
                let rid = rule_id_of(sym) as usize;
                let entry = rule_cache[rid];
                if entry.cache_len != 0 {
                    let start = entry.cache_start as usize;
                    let end = start + entry.cache_len as usize;
                    for item in &cache_terms[start..end] {
                        accum = f(accum, item);
                    }
                    idx = node.next;
                } else {
                    self.push_stack(node.next);
                    let head = rules[rid].head;
                    idx = nodes[head as usize].next;
                }
            } else if sym == SYM_RULE_TAIL {
                match self.pop_stack() {
                    Some(resume_idx) => idx = resume_idx,
                    None => break,
                }
            } else if sym == SYM_DOC_TAIL {
                break;
            } else {
                idx = node.next;
            }
        }

        for item in self.pending {
            accum = f(accum, item);
        }
        accum
    }
}

impl<'a, T> ExactSizeIterator for SequiturIter<'a, T> {}

impl<T> Sequitur<T> {
    /// Returns an iterator over the reconstructed sequence.
    pub fn iter(&self) -> SequiturIter<'_, T> {
        SequiturIter::new(self)
    }

    /// Bulk-decompresses the entire sequence into `out`, copying materialized
    /// hot-rule slices directly via `extend_from_slice` (`memcpy`).
    pub fn decode_into(&self, out: &mut Vec<T>)
    where
        T: Clone,
    {
        out.reserve(self.len());
        let rule_0_head = self.grammar.rules[0].head;
        let start = self.grammar.nodes[rule_0_head as usize].next;
        let pending = self.grammar.pending_slice_for(self.sequence_end);
        self.grammar.decode_chain_into(start, pending, out);
    }
}

impl<'a, T> IntoIterator for &'a Sequitur<T> {
    type Item = &'a T;
    type IntoIter = SequiturIter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_iter_empty() {
        let seq = Sequitur::<char>::new();
        let collected: Vec<&char> = seq.iter().collect();
        assert_eq!(collected.len(), 0);
    }

    #[test]
    fn test_iter_single() {
        let mut seq = Sequitur::new();
        seq.push('a');
        let collected: Vec<&char> = seq.iter().collect();
        assert_eq!(collected, vec![&'a']);
    }

    #[test]
    fn test_iter_multiple() {
        let mut seq = Sequitur::new();
        seq.extend(vec!['a', 'b', 'c']);
        let collected: Vec<&char> = seq.iter().collect();
        assert_eq!(collected, vec![&'a', &'b', &'c']);
    }

    #[test]
    fn test_iter_with_repetition() {
        let mut seq = Sequitur::new();
        seq.extend(vec!['a', 'b', 'a', 'b']);
        let collected: Vec<&char> = seq.iter().collect();
        assert_eq!(collected, vec![&'a', &'b', &'a', &'b']);
    }

    #[test]
    fn test_into_iterator() {
        let mut seq = Sequitur::new();
        seq.extend(vec![1, 2, 3]);
        let collected: Vec<&i32> = (&seq).into_iter().collect();
        assert_eq!(collected, vec![&1, &2, &3]);
    }
}
