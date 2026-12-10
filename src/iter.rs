use crate::grammar::{
    is_rule_ref, is_sentinel, rule_id_of, Grammar, NONE, RULE_REF_BIT, SYM_DOC_TAIL, SYM_RULE_TAIL,
};
use crate::sequitur::Sequitur;

const INLINE_STACK_CAP: usize = 32;

/// Iterator that reconstructs the original sequence by expanding rules.
///
/// Uses a zero-allocation inline stack for rule nesting up to depth 32
/// (sufficient for inputs of billions of symbols) with heap overflow fallback.
pub struct SequiturIter<'a, T> {
    grammar: &'a Grammar<T>,
    current: u32,
    remaining: usize,
    pending: &'a [T],
    pending_pos: usize,
    inline_stack: [u32; INLINE_STACK_CAP],
    inline_len: usize,
    overflow_stack: Vec<u32>,
}

impl<'a, T> SequiturIter<'a, T> {
    pub(crate) fn new(sequitur: &'a Sequitur<T>) -> Self {
        let rule_0_head = sequitur.grammar.rules[0].head;
        let start = sequitur.grammar.nodes[rule_0_head as usize].next;
        let pending = sequitur.grammar.pending_slice_for(sequitur.sequence_end);

        let mut iter = Self {
            grammar: &sequitur.grammar,
            current: NONE,
            remaining: sequitur.len(),
            pending,
            pending_pos: 0,
            inline_stack: [0; INLINE_STACK_CAP],
            inline_len: 0,
            overflow_stack: Vec::new(),
        };
        iter.current = iter.resolve_forward(start);
        iter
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

    /// Resolves forward iteratively through rules to find the next terminal node.
    #[inline]
    fn resolve_forward(&mut self, mut idx: u32) -> u32 {
        let nodes = &self.grammar.nodes;
        let rules = &self.grammar.rules;
        loop {
            let node = nodes[idx as usize];
            let sym = node.sym;
            if sym < RULE_REF_BIT {
                return idx;
            }
            if !is_sentinel(sym) {
                debug_assert!(is_rule_ref(sym));
                self.push_stack(node.next);
                let head = rules[rule_id_of(sym) as usize].head;
                idx = nodes[head as usize].next;
            } else if sym == SYM_RULE_TAIL {
                match self.pop_stack() {
                    Some(resume_idx) => idx = resume_idx,
                    None => return NONE,
                }
            } else if sym == SYM_DOC_TAIL {
                return NONE;
            } else {
                // RuleHead or DocHead
                idx = node.next;
            }
        }
    }
}

impl<'a, T> Iterator for SequiturIter<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let cur = self.current;
        if cur == NONE {
            if self.pending_pos < self.pending.len() {
                let item = &self.pending[self.pending_pos];
                self.pending_pos += 1;
                self.remaining -= 1;
                return Some(item);
            }
            return None;
        }

        let node = self.grammar.nodes[cur as usize];
        let value = &self.grammar.terminals[node.sym as usize];
        self.remaining -= 1;

        let next_idx = node.next;
        // Fast path: if next node is already a terminal, avoid calling resolve_forward!
        let next_sym = self.grammar.nodes[next_idx as usize].sym;
        if next_sym < RULE_REF_BIT {
            self.current = next_idx;
        } else {
            self.current = self.resolve_forward(next_idx);
        }

        Some(value)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }

    fn fold<B, F>(mut self, mut accum: B, mut f: F) -> B
    where
        F: FnMut(B, Self::Item) -> B,
    {
        if self.current != NONE {
            let nodes = &self.grammar.nodes;
            let rules = &self.grammar.rules;
            let terminals = &self.grammar.terminals;
            let mut node = nodes[self.current as usize];
            'outer: loop {
                accum = f(accum, &terminals[node.sym as usize]);
                let mut next_idx = node.next;
                loop {
                    let next_node = nodes[next_idx as usize];
                    let sym = next_node.sym;
                    if sym < RULE_REF_BIT {
                        node = next_node;
                        break;
                    }
                    if !is_sentinel(sym) {
                        self.push_stack(next_node.next);
                        let head = rules[rule_id_of(sym) as usize].head;
                        next_idx = nodes[head as usize].next;
                    } else if sym == SYM_RULE_TAIL {
                        match self.pop_stack() {
                            Some(resume_idx) => next_idx = resume_idx,
                            None => break 'outer,
                        }
                    } else if sym == SYM_DOC_TAIL {
                        break 'outer;
                    } else {
                        next_idx = next_node.next;
                    }
                }
            }
        }
        for item in &self.pending[self.pending_pos..] {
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
