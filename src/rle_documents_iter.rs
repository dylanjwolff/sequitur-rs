use crate::rle_documents::SequiturDocumentsRle;
use crate::rle_grammar::RleGrammar;
use crate::symbol::Symbol;
use slotmap::DefaultKey;
use std::hash::Hash;

const INLINE_STACK_CAP: usize = 32;

/// Iterator over a single document in SequiturDocumentsRle.
///
/// Expands RuleRefs and run-length encoding during iteration using a
/// zero-allocation inline stack, a cached `&'a T` run reference, and fused
/// `fold()` run emission.
pub struct RleDocumentIter<'a, T, DocId> {
    grammar: &'a RleGrammar<T>,
    next_key: Option<DefaultKey>,
    current_val: Option<&'a T>,
    /// Remaining count for `current_val`
    remaining_run: u32,
    /// Inline stack for tracking rule expansion
    inline_stack: [StackEntry; INLINE_STACK_CAP],
    inline_len: usize,
    overflow_stack: Vec<StackEntry>,
    _doc_id: std::marker::PhantomData<DocId>,
}

/// Stack entry for tracking position during rule expansion.
#[derive(Clone, Copy, Default)]
struct StackEntry {
    key: DefaultKey,
    rule_first: DefaultKey,
    /// Remaining run count when we descended into a rule
    remaining_run: u32,
}

impl<'a, T: Hash + Eq + Clone, DocId: Hash + Eq + Clone> RleDocumentIter<'a, T, DocId> {
    /// Creates a new iterator for the specified document.
    pub(crate) fn new(
        sequitur: &'a SequiturDocumentsRle<T, DocId>,
        doc_id: &DocId,
    ) -> Option<Self> {
        let doc_info = sequitur.documents.get(doc_id)?;
        let start = sequitur.grammar.symbols[doc_info.head].next;

        Some(Self {
            grammar: &sequitur.grammar,
            next_key: start,
            current_val: None,
            remaining_run: 0,
            inline_stack: [StackEntry::default(); INLINE_STACK_CAP],
            inline_len: 0,
            overflow_stack: Vec::new(),
            _doc_id: std::marker::PhantomData,
        })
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
                    if let Some(entry) = self.pop_stack() {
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
            }
        }
    }
}

impl<'a, T: Hash + Eq + Clone, DocId: Hash + Eq + Clone> Iterator
    for RleDocumentIter<'a, T, DocId>
{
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
                Symbol::DocTail => {
                    if let Some(entry) = self.pop_stack() {
                        if let Some(next) = symbols[entry.key].next {
                            key = next;
                            continue;
                        }
                    }
                    break;
                }
            }
        }
        accum
    }
}

impl<T: Hash + Eq + Clone, DocId: Hash + Eq + Clone> SequiturDocumentsRle<T, DocId> {
    /// Returns an iterator over the values in a specific document.
    ///
    /// Returns `None` if the document doesn't exist.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sequitur_rs::SequiturDocumentsRle;
    ///
    /// let mut docs = SequiturDocumentsRle::new();
    /// docs.extend_document("doc1", vec!['a', 'b', 'c']);
    ///
    /// let text: String = docs.iter_document(&"doc1").unwrap().collect();
    /// assert_eq!(text, "abc");
    /// ```
    pub fn iter_document(&self, doc_id: &DocId) -> Option<RleDocumentIter<'_, T, DocId>> {
        RleDocumentIter::new(self, doc_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_iter_simple() {
        let mut docs = SequiturDocumentsRle::new();
        docs.extend_document(1, vec!['a', 'b', 'c']);

        let result: Vec<_> = docs.iter_document(&1).unwrap().copied().collect();
        assert_eq!(result, vec!['a', 'b', 'c']);
    }

    #[test]
    fn test_iter_nonexistent() {
        let docs = SequiturDocumentsRle::<char, u32>::new();
        assert!(docs.iter_document(&999).is_none());
    }

    #[test]
    fn test_iter_with_runs() {
        let mut docs = SequiturDocumentsRle::new();
        docs.extend_document(1, vec!['a', 'a', 'a', 'b', 'b']);

        let result: Vec<_> = docs.iter_document(&1).unwrap().copied().collect();
        assert_eq!(result, vec!['a', 'a', 'a', 'b', 'b']);
    }

    #[test]
    fn test_iter_multiple_documents() {
        let mut docs = SequiturDocumentsRle::new();
        docs.extend_document("a", vec!['x', 'y', 'z']);
        docs.extend_document("b", vec!['1', '2', '3']);

        let a_result: String = docs.iter_document(&"a").unwrap().collect();
        let b_result: String = docs.iter_document(&"b").unwrap().collect();

        assert_eq!(a_result, "xyz");
        assert_eq!(b_result, "123");
    }

    #[test]
    fn test_iter_with_shared_patterns() {
        let mut docs = SequiturDocumentsRle::new();

        docs.extend_document(1, vec!['a', 'b', 'a', 'b']);
        docs.extend_document(2, vec!['a', 'b', 'c']);

        let result1: Vec<_> = docs.iter_document(&1).unwrap().copied().collect();
        let result2: Vec<_> = docs.iter_document(&2).unwrap().copied().collect();

        assert_eq!(result1, vec!['a', 'b', 'a', 'b']);
        assert_eq!(result2, vec!['a', 'b', 'c']);
    }

    #[test]
    fn test_iter_long_runs() {
        let mut docs = SequiturDocumentsRle::new();

        // Add a long run
        for _ in 0..100 {
            docs.push_to_document(1, 'x');
        }

        let result: Vec<_> = docs.iter_document(&1).unwrap().copied().collect();
        assert_eq!(result.len(), 100);
        assert!(result.iter().all(|&c| c == 'x'));
    }

    #[test]
    fn test_iter_documents_with_runs() {
        let mut docs = SequiturDocumentsRle::new();

        // Document 1: "aaabbb"
        docs.extend_document(1, "aaabbb".chars());

        // Document 2: "aaaccc"
        docs.extend_document(2, "aaaccc".chars());

        let result1: String = docs.iter_document(&1).unwrap().collect();
        let result2: String = docs.iter_document(&2).unwrap().collect();

        assert_eq!(result1, "aaabbb");
        assert_eq!(result2, "aaaccc");
    }
}
