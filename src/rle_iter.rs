use crate::rle_grammar::RleGrammar;
use crate::rle_sequitur::SequiturRle;
use crate::symbol::Symbol;
use slotmap::DefaultKey;
use std::hash::Hash;

const INLINE_STACK_CAP: usize = 32;

/// Iterator that reconstructs the original sequence from RLE-Sequitur.
///
/// Expands run-length encoded symbols during iteration using a zero-allocation
/// inline stack, a cached `&'a T` run reference (zero SlotMap lookups inside a
/// run), and fused `fold()` run emission.
pub struct RleSequiturIter<'a, T> {
    grammar: &'a RleGrammar<T>,
    next_key: Option<DefaultKey>,
    /// Cached reference to the active terminal value being repeated.
    current_val: Option<&'a T>,
    /// Remaining count for `current_val`.
    remaining_run: u32,
    /// Inline stack for tracking rule expansion (overflows to heap if depth > 32).
    inline_stack: [StackEntry; INLINE_STACK_CAP],
    inline_len: usize,
    overflow_stack: Vec<StackEntry>,
}

/// Stack entry for tracking position during rule expansion.
#[derive(Clone, Copy, Default)]
struct StackEntry {
    key: DefaultKey,
    /// Cached first symbol key inside the rule so repeating runs skip `rule_index` lookups.
    rule_first: DefaultKey,
    /// Remaining run count when we descended into a rule.
    remaining_run: u32,
}

impl<'a, T: Hash + Eq + Clone> RleSequiturIter<'a, T> {
    pub(crate) fn new(sequitur: &'a SequiturRle<T>) -> Self {
        let rule_0_head = *sequitur.rules().get(&0).expect("Rule 0 should exist");
        let start = sequitur.grammar.symbols[rule_0_head].next;

        Self {
            grammar: &sequitur.grammar,
            next_key: start,
            current_val: None,
            remaining_run: 0,
            inline_stack: [StackEntry::default(); INLINE_STACK_CAP],
            inline_len: 0,
            overflow_stack: Vec::new(),
        }
    }

    #[inline(always)]
    fn push_stack(&mut self, entry: StackEntry) {
        if self.inline_len < INLINE_STACK_CAP {
            self.inline_stack[self.inline_len] = entry;
            self.inline_len += 1;
        } else {
            self.overflow_stack.push(entry);
        }
    }

    #[inline(always)]
    fn pop_stack(&mut self) -> Option<StackEntry> {
        if !self.overflow_stack.is_empty() {
            self.overflow_stack.pop()
        } else if self.inline_len > 0 {
            self.inline_len -= 1;
            Some(self.inline_stack[self.inline_len])
        } else {
            None
        }
    }

    /// Resolves forward to the next terminal run and yields its first element.
    #[cold]
    fn next_run(&mut self) -> Option<&'a T> {
        let mut key = self.next_key?;
        loop {
            let node = &self.grammar.symbols[key];
            match &node.symbol {
                Symbol::Value(v) => {
                    self.next_key = node.next;
                    self.current_val = Some(v);
                    self.remaining_run = node.run - 1;
                    return Some(v);
                }

                Symbol::RuleRef { rule_id } => {
                    let rule_head = *self
                        .grammar
                        .rule_index
                        .get(rule_id)
                        .expect("Rule should exist");
                    let rule_first = self.grammar.symbols[rule_head]
                        .next
                        .expect("Rule should have content");
                    self.push_stack(StackEntry {
                        key,
                        rule_first,
                        remaining_run: node.run,
                    });
                    key = rule_first;
                }

                Symbol::RuleHead { .. } | Symbol::DocHead { .. } => {
                    key = node.next?;
                }

                Symbol::RuleTail => {
                    if let Some(mut entry) = self.pop_stack() {
                        entry.remaining_run -= 1;
                        if entry.remaining_run > 0 {
                            let rf = entry.rule_first;
                            self.push_stack(entry);
                            key = rf;
                            continue;
                        }
                        if let Some(next) = self.grammar.symbols[entry.key].next {
                            key = next;
                            continue;
                        }
                    }
                    self.next_key = None;
                    self.current_val = None;
                    self.remaining_run = 0;
                    return None;
                }

                Symbol::DocTail => {
                    self.next_key = None;
                    self.current_val = None;
                    self.remaining_run = 0;
                    return None;
                }
            }
        }
    }
}

impl<'a, T: Hash + Eq + Clone> Iterator for RleSequiturIter<'a, T> {
    type Item = &'a T;

    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining_run > 0 {
            self.remaining_run -= 1;
            return self.current_val;
        }
        self.next_run()
    }

    fn fold<B, F>(mut self, mut accum: B, mut f: F) -> B
    where
        F: FnMut(B, Self::Item) -> B,
    {
        if self.remaining_run > 0 {
            if let Some(val) = self.current_val {
                for _ in 0..self.remaining_run {
                    accum = f(accum, val);
                }
            }
        }
        let Some(mut key) = self.next_key else {
            return accum;
        };
        let symbols = &self.grammar.symbols;
        let rule_index = &self.grammar.rule_index;
        loop {
            let node = &symbols[key];
            match &node.symbol {
                Symbol::Value(v) => {
                    for _ in 0..node.run {
                        accum = f(accum, v);
                    }
                    match node.next {
                        Some(n) => key = n,
                        None => break,
                    }
                }
                Symbol::RuleRef { rule_id } => {
                    let rule_head = *rule_index.get(rule_id).expect("Rule should exist");
                    let rule_first = symbols[rule_head].next.expect("Rule should have content");
                    self.push_stack(StackEntry {
                        key,
                        rule_first,
                        remaining_run: node.run,
                    });
                    key = rule_first;
                }
                Symbol::RuleHead { .. } | Symbol::DocHead { .. } => match node.next {
                    Some(n) => key = n,
                    None => break,
                },
                Symbol::RuleTail => {
                    if let Some(mut entry) = self.pop_stack() {
                        entry.remaining_run -= 1;
                        if entry.remaining_run > 0 {
                            let rf = entry.rule_first;
                            self.push_stack(entry);
                            key = rf;
                            continue;
                        }
                        if let Some(next) = symbols[entry.key].next {
                            key = next;
                            continue;
                        }
                    }
                    break;
                }
                Symbol::DocTail => break,
            }
        }
        accum
    }
}

impl<T: Hash + Eq + Clone> SequiturRle<T> {
    /// Returns an iterator over the reconstructed sequence.
    pub fn iter(&self) -> RleSequiturIter<'_, T> {
        RleSequiturIter::new(self)
    }
}

impl<'a, T: Hash + Eq + Clone> IntoIterator for &'a SequiturRle<T> {
    type Item = &'a T;
    type IntoIter = RleSequiturIter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_iter_empty() {
        let seq = SequiturRle::<char>::new();
        let collected: Vec<&char> = seq.iter().collect();
        assert_eq!(collected.len(), 0);
    }

    #[test]
    fn test_iter_single() {
        let mut seq = SequiturRle::new();
        seq.push('a');
        let collected: Vec<&char> = seq.iter().collect();
        assert_eq!(collected, vec![&'a']);
    }

    #[test]
    fn test_iter_run() {
        let mut seq = SequiturRle::new();
        seq.push('a');
        seq.push('a');
        seq.push('a');

        let collected: Vec<char> = seq.iter().copied().collect();
        assert_eq!(collected, vec!['a', 'a', 'a']);
    }

    #[test]
    fn test_iter_multiple() {
        let mut seq = SequiturRle::new();
        seq.extend(vec!['a', 'b', 'c']);
        let collected: Vec<&char> = seq.iter().collect();
        assert_eq!(collected, vec![&'a', &'b', &'c']);
    }

    #[test]
    fn test_iter_with_repetition() {
        let mut seq = SequiturRle::new();
        seq.extend(vec!['a', 'b', 'a', 'b']);
        let collected: Vec<&char> = seq.iter().collect();
        assert_eq!(collected, vec![&'a', &'b', &'a', &'b']);
    }

    #[test]
    fn test_iter_long_run() {
        let mut seq = SequiturRle::new();
        for _ in 0..10 {
            seq.push('x');
        }

        let collected: Vec<char> = seq.iter().copied().collect();
        assert_eq!(collected, vec!['x'; 10]);
    }

    #[test]
    fn test_iter_mixed_runs() {
        let mut seq = SequiturRle::new();

        // aaabbbccc
        for _ in 0..3 {
            seq.push('a');
        }
        for _ in 0..3 {
            seq.push('b');
        }
        for _ in 0..3 {
            seq.push('c');
        }

        let collected: String = seq.iter().collect();
        assert_eq!(collected, "aaabbbccc");
    }

    #[test]
    fn test_into_iterator() {
        let mut seq = SequiturRle::new();
        seq.extend(vec![1, 2, 3]);
        let collected: Vec<&i32> = (&seq).into_iter().collect();
        assert_eq!(collected, vec![&1, &2, &3]);
    }
}
