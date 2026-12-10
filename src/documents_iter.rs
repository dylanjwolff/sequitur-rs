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
/// up to depth 32 with heap overflow fallback, and streams materialized hot-rule
/// slices directly from `cache_terms`.
pub struct DocumentIter<'a, T, DocId> {
    grammar: &'a Grammar<T>,
    active_slice: &'a [T],
    slice_pos: usize,
    next_node: u32,
    remaining: usize,
    pending: &'a [T],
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

        Some(Self {
            grammar: &docs.grammar,
            active_slice: &[],
            slice_pos: 0,
            next_node: start,
            remaining: doc_info.length,
            pending,
            inline_stack: [0; INLINE_STACK_CAP],
            inline_len: 0,
            overflow_stack: Vec::new(),
            _phantom: std::marker::PhantomData,
        })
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
            } else if sym == SYM_RULE_TAIL || sym == SYM_DOC_TAIL {
                match self.pop_stack() {
                    Some(resume_idx) => idx = resume_idx,
                    None => {
                        self.next_node = NONE;
                        break;
                    }
                }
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

impl<'a, T: Hash + Eq + Clone, DocId: Hash + Eq + Clone> Iterator for DocumentIter<'a, T, DocId> {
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
            } else if sym == SYM_RULE_TAIL || sym == SYM_DOC_TAIL {
                match self.pop_stack() {
                    Some(resume_idx) => idx = resume_idx,
                    None => break,
                }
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

    /// Bulk-decompresses a specific document into `out`, copying materialized
    /// hot-rule slices directly via `extend_from_slice` (`memcpy`).
    ///
    /// Returns `true` if the document exists, or `false` if absent.
    pub fn decode_document_into(&self, doc_id: &DocId, out: &mut Vec<T>) -> bool {
        let Some(&idx) = self.documents.get(doc_id) else {
            return false;
        };
        let doc_info = self.doc_infos[idx];
        out.reserve(doc_info.length);
        let start = self.grammar.nodes[doc_info.head as usize].next;
        let pending = self.grammar.pending_slice_for(doc_info.tail);
        self.grammar.decode_chain_into(start, pending, out);
        true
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
