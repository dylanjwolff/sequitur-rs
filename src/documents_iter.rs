use crate::documents::SequiturDocuments;
use crate::grammar::{
    is_rule_ref, is_sentinel, rule_id_of, Grammar, NONE, RULE_REF_BIT, SYM_DOC_TAIL, SYM_RULE_TAIL,
};
use std::hash::Hash;

const INLINE_STACK_CAP: usize = 32;

/// Iterator over a single document's reconstructed sequence.
///
/// Independently decompresses one document from the shared grammar without
/// touching other documents. Uses a zero-allocation inline stack for rule nesting
/// up to depth 32 with heap overflow fallback.
pub struct DocumentIter<'a, T, DocId> {
    grammar: &'a Grammar<T>,
    current: u32,
    remaining: usize,
    pending: &'a [T],
    pending_pos: usize,
    inline_stack: [u32; INLINE_STACK_CAP],
    inline_len: usize,
    overflow_stack: Vec<u32>,
    _phantom: std::marker::PhantomData<DocId>,
}

impl<'a, T: Hash + Eq + Clone, DocId: Hash + Eq + Clone> DocumentIter<'a, T, DocId> {
    pub(crate) fn new(docs: &'a SequiturDocuments<T, DocId>, doc_id: &DocId) -> Option<Self> {
        let &idx = docs.documents.get(doc_id)?;
        let doc_info = docs.doc_infos[idx];
        let start = docs.grammar.nodes[doc_info.head as usize].next;
        let pending = docs.grammar.pending_slice_for(doc_info.tail);

        let mut iter = Self {
            grammar: &docs.grammar,
            current: NONE,
            remaining: doc_info.length,
            pending,
            pending_pos: 0,
            inline_stack: [0; INLINE_STACK_CAP],
            inline_len: 0,
            overflow_stack: Vec::new(),
            _phantom: std::marker::PhantomData,
        };
        iter.current = iter.resolve_forward(start);
        Some(iter)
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
            } else if sym == SYM_RULE_TAIL || sym == SYM_DOC_TAIL {
                match self.pop_stack() {
                    Some(resume_idx) => idx = resume_idx,
                    None => return NONE,
                }
            } else {
                // RuleHead or DocHead
                idx = node.next;
            }
        }
    }
}

impl<'a, T: Hash + Eq + Clone, DocId: Hash + Eq + Clone> Iterator for DocumentIter<'a, T, DocId> {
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
                    } else if sym == SYM_RULE_TAIL || sym == SYM_DOC_TAIL {
                        match self.pop_stack() {
                            Some(resume_idx) => next_idx = resume_idx,
                            None => break 'outer,
                        }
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

impl<'a, T: Hash + Eq + Clone, DocId: Hash + Eq + Clone> ExactSizeIterator
    for DocumentIter<'a, T, DocId>
{
}

impl<T: Hash + Eq + Clone, DocId: Hash + Eq + Clone> SequiturDocuments<T, DocId> {
    /// Returns an iterator over the reconstructed sequence for a specific document.
    ///
    /// Returns `None` if the document doesn't exist.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sequitur_rs::SequiturDocuments;
    ///
    /// let mut docs = SequiturDocuments::new();
    /// docs.extend_document("doc1", "hello".chars());
    ///
    /// let text: String = docs.iter_document(&"doc1").unwrap().collect();
    /// assert_eq!(text, "hello");
    /// ```
    pub fn iter_document(&self, doc_id: &DocId) -> Option<DocumentIter<'_, T, DocId>> {
        DocumentIter::new(self, doc_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_iter_simple() {
        let mut docs = SequiturDocuments::new();
        docs.extend_document(1, vec!['a', 'b', 'c']);

        let result: Vec<char> = docs.iter_document(&1).unwrap().copied().collect();
        assert_eq!(result, vec!['a', 'b', 'c']);
    }

    #[test]
    fn test_iter_nonexistent() {
        let docs = SequiturDocuments::<char, u32>::new();
        assert!(docs.iter_document(&999).is_none());
    }

    #[test]
    fn test_iter_multiple_documents() {
        let mut docs = SequiturDocuments::new();
        docs.extend_document("doc1", "hello world".chars());
        docs.extend_document("doc2", "foo bar".chars());

        let text1: String = docs.iter_document(&"doc1").unwrap().collect();
        let text2: String = docs.iter_document(&"doc2").unwrap().collect();

        assert_eq!(text1, "hello world");
        assert_eq!(text2, "foo bar");
    }

    #[test]
    fn test_iter_with_shared_patterns_simple() {
        let mut docs = SequiturDocuments::new();
        docs.extend_document(1, "abab".chars());
        docs.extend_document(2, "abab".chars());

        let text1: String = docs.iter_document(&1).unwrap().collect();
        let text2: String = docs.iter_document(&2).unwrap().collect();

        assert_eq!(text1, "abab");
        assert_eq!(text2, "abab");
    }

    #[test]
    fn test_iter_with_shared_patterns() {
        let mut docs = SequiturDocuments::new();
        docs.extend_document(1, "the quick brown fox".chars());
        docs.extend_document(2, "the quick red dog".chars());
        docs.extend_document(3, "the lazy brown cat".chars());

        let text1: String = docs.iter_document(&1).unwrap().collect();
        let text2: String = docs.iter_document(&2).unwrap().collect();
        let text3: String = docs.iter_document(&3).unwrap().collect();

        assert_eq!(text1, "the quick brown fox");
        assert_eq!(text2, "the quick red dog");
        assert_eq!(text3, "the lazy brown cat");
        assert!(!docs.rules().is_empty());
    }
}
