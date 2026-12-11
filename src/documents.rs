use crate::grammar::{ChainSymbolsIter, Grammar, RuleKey, RulesView};
use crate::repair::RepairDocuments;
use ahash::AHashMap as HashMap;
use std::hash::Hash;

/// Per-document metadata tracking the document's symbol sequence.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DocumentInfo {
    /// Node index of the `SYM_DOC_HEAD` sentinel for this document
    pub(crate) head: u32,
    /// Node index of the `SYM_DOC_TAIL` sentinel for this document
    pub(crate) tail: u32,
    /// Number of values in this document
    pub(crate) length: usize,
}

/// Multi-document Sequitur compression with shared grammar.
///
/// Multiple documents share the same underlying grammar (rules and digram index),
/// allowing efficient compression of related content (e.g., news articles on the same topic).
/// Each document can be decompressed independently without iterating over the entire grammar.
///
/// # Type Parameters
///
/// * `T` - The terminal symbol type (must be Hash + Eq + Clone)
/// * `DocId` - The document identifier type (must be Hash + Eq + Clone)
///
/// # Example
///
/// ```rust
/// use sequitur_rs::SequiturDocuments;
///
/// let mut docs = SequiturDocuments::<char, String>::new();
///
/// // Add multiple related articles
/// docs.push_to_document("article1".to_string(), 'T');
/// docs.push_to_document("article1".to_string(), 'h');
/// docs.push_to_document("article1".to_string(), 'e');
///
/// docs.push_to_document("article2".to_string(), 'T');
/// docs.push_to_document("article2".to_string(), 'h');
/// docs.push_to_document("article2".to_string(), 'e');
///
/// // Grammar is shared, each document can be iterated independently
/// let text1: String = docs.iter_document(&"article1".to_string()).unwrap().collect();
/// let text2: String = docs.iter_document(&"article2".to_string()).unwrap().collect();
/// ```
pub struct SequiturDocuments<T, DocId> {
    /// Core grammar storage (shared implementation with `Sequitur`)
    pub(crate) grammar: Grammar<T>,

    /// Dense per-document metadata storage indexed by dense doc index.
    pub(crate) doc_infos: Vec<DocumentInfo>,

    /// Map from `DocId` to index into `doc_infos`.
    pub(crate) documents: HashMap<DocId, usize>,

    /// Single-entry MRU cache `(doc_id, doc_idx)` avoiding a hash lookup on
    /// repeated `push_to_document` calls to the same document.
    last_doc: Option<(DocId, usize)>,
}

impl<T: Hash + Eq + Clone, DocId: Hash + Eq + Clone> SequiturDocuments<T, DocId> {
    /// Creates a new empty `SequiturDocuments` instance.
    ///
    /// No documents or rules exist initially. The grammar is built incrementally
    /// as documents are added.
    pub fn new() -> Self {
        Self {
            grammar: Grammar::new(),
            doc_infos: Vec::new(),
            documents: HashMap::default(),
            last_doc: None,
        }
    }

    /// Builds a live online [`SequiturDocuments`] grammar initialized from an
    /// offline [`RepairDocuments`] corpus (compressing `repair_docs` first if
    /// not yet compressed).
    ///
    /// Ideal for fuzzing workflows: compress traces from an initial seed corpus
    /// offline with RePair (achieving a globally better rule dictionary), load
    /// the resulting grammar into `SequiturDocuments` with pre-warmed replay
    /// predictors, and continue compressing incoming fuzzing executions online.
    pub fn from_repair_documents(mut repair_docs: RepairDocuments<T, DocId>) -> Self {
        if !repair_docs.is_compressed() {
            repair_docs.compress();
        }
        let parts = repair_docs.into_parts();
        let seq_refs: Vec<&[u32]> = parts
            .docs
            .iter()
            .map(|(_, seq, _)| seq.as_slice())
            .collect();
        let (grammar, endpoints) =
            Grammar::from_repair_parts(parts.terminals, &parts.rules, &seq_refs, false);

        let mut doc_infos = Vec::with_capacity(parts.docs.len());
        let mut documents = HashMap::default();
        documents.reserve(parts.docs.len());
        for (idx, ((doc_id, _seq, orig_len), (head, tail))) in
            parts.docs.into_iter().zip(endpoints).enumerate()
        {
            doc_infos.push(DocumentInfo {
                head,
                tail,
                length: orig_len,
            });
            documents.insert(doc_id, idx);
        }

        Self {
            grammar,
            doc_infos,
            documents,
            last_doc: None,
        }
    }

    /// Resolves `doc_id` to its dense index in `doc_infos`, creating the document if absent.
    #[inline]
    fn resolve_or_create_doc(&mut self, doc_id: DocId) -> usize {
        if let Some((ref last_id, idx)) = self.last_doc {
            if *last_id == doc_id {
                return idx;
            }
        }
        let idx = match self.documents.get(&doc_id) {
            Some(&idx) => idx,
            None => self.create_document(doc_id.clone()),
        };
        self.last_doc = Some((doc_id, idx));
        idx
    }

    /// Adds a value to the specified document.
    ///
    /// If the document doesn't exist, it is created automatically.
    /// This triggers the Sequitur algorithm to maintain grammar constraints
    /// across all documents.
    ///
    /// # Arguments
    ///
    /// * `doc_id` - Identifier for the document
    /// * `value` - Value to append to the document
    ///
    /// # Example
    ///
    /// ```rust
    /// use sequitur_rs::SequiturDocuments;
    ///
    /// let mut docs = SequiturDocuments::<char, u32>::new();
    /// docs.push_to_document(1, 'a');
    /// docs.push_to_document(1, 'b');
    /// docs.push_to_document(2, 'a');  // Creates new document
    /// ```
    #[inline]
    pub fn push_to_document(&mut self, doc_id: DocId, value: T) {
        let idx = self.resolve_or_create_doc(doc_id);
        let doc_info = &mut self.doc_infos[idx];
        doc_info.length += 1;
        let tail = doc_info.tail;

        self.grammar.push_value(tail, value);
    }

    /// Extends the document with multiple values.
    ///
    /// # Arguments
    ///
    /// * `doc_id` - Identifier for the document
    /// * `iter` - Iterator of values to append
    pub fn extend_document<I: IntoIterator<Item = T>>(&mut self, doc_id: DocId, iter: I) {
        let idx = self.resolve_or_create_doc(doc_id);
        let tail = self.doc_infos[idx].tail;
        let added = self.grammar.extend_values(tail, iter);
        self.doc_infos[idx].length += added;
    }

    /// Extends the document from a contiguous slice using vectorized full-rule matching.
    pub fn extend_document_from_slice(&mut self, doc_id: DocId, slice: &[T]) {
        let idx = self.resolve_or_create_doc(doc_id);
        let tail = self.doc_infos[idx].tail;
        self.grammar.extend_slice(tail, slice);
        self.doc_infos[idx].length += slice.len();
    }

    /// Commits any in-flight speculative rule-replay match into the shared grammar.
    #[inline]
    pub fn flush(&mut self) {
        self.grammar.flush_replay();
    }

    /// Returns the number of values in a document.
    ///
    /// Returns `None` if the document doesn't exist.
    pub fn document_len(&self, doc_id: &DocId) -> Option<usize> {
        self.documents
            .get(doc_id)
            .map(|&idx| self.doc_infos[idx].length)
    }

    /// Returns true if the document exists and is empty.
    ///
    /// Returns `None` if the document doesn't exist.
    pub fn document_is_empty(&self, doc_id: &DocId) -> Option<bool> {
        self.documents
            .get(doc_id)
            .map(|&idx| self.doc_infos[idx].length == 0)
    }

    /// Returns an iterator over all document IDs.
    pub fn document_ids(&self) -> impl Iterator<Item = &DocId> {
        self.documents.keys()
    }

    /// Returns the number of documents.
    pub fn num_documents(&self) -> usize {
        self.doc_infos.len()
    }

    /// Returns a lightweight view of the shared rule index.
    pub fn rules(&self) -> RulesView<'_> {
        self.grammar.rules_view()
    }

    /// Iterates the top-level [`SymbolRef`](crate::SymbolRef) sequence of a
    /// document (including any uncommitted speculative replay prefix).
    ///
    /// Returns `None` if `doc_id` does not exist.
    pub fn document_symbols(&self, doc_id: &DocId) -> Option<ChainSymbolsIter<'_>> {
        let &idx = self.documents.get(doc_id)?;
        let doc_info = self.doc_infos[idx];
        Some(self.grammar.chain_symbols(doc_info.head, doc_info.tail))
    }

    /// Iterates the [`SymbolRef`](crate::SymbolRef) sequence of a live shared rule.
    pub fn rule_symbols(&self, key: RuleKey) -> Option<ChainSymbolsIter<'_>> {
        self.grammar.rule_symbols(key)
    }

    /// Returns the live [`RuleKey`] for `rule_id`, if active.
    #[inline]
    pub fn rule_key(&self, rule_id: u32) -> Option<RuleKey> {
        self.grammar.rule_key(rule_id)
    }

    /// Returns `true` if `key` refers to a currently active shared rule.
    ///
    /// While a rule key remains live, its expanded terminal sequence is
    /// guaranteed never to change.
    #[inline]
    pub fn is_rule_live(&self, key: RuleKey) -> bool {
        self.grammar.is_rule_live(key)
    }

    /// Returns the expanded terminal length of a live shared rule.
    #[inline]
    pub fn rule_term_len(&self, key: RuleKey) -> Option<u32> {
        self.grammar.rule_term_len(key)
    }

    /// Returns the current reference count of a live shared rule.
    #[inline]
    pub fn rule_ref_count(&self, key: RuleKey) -> Option<u32> {
        self.grammar.rule_ref_count(key)
    }

    /// Resolves an interned terminal ID (from [`SymbolRef::Terminal`](crate::SymbolRef::Terminal))
    /// back to its terminal value `&T`.
    #[inline]
    pub fn terminal(&self, term_id: u32) -> Option<&T> {
        self.grammar.terminals.get(term_id as usize)
    }

    /// Returns the number of distinct interned terminals in the grammar.
    #[inline]
    pub fn num_terminals(&self) -> usize {
        self.grammar.terminals.len()
    }

    /// Iterates [`RuleKey`]s of all currently active shared rules.
    pub fn active_rule_keys(&self) -> impl Iterator<Item = RuleKey> + '_ {
        self.grammar.active_rule_keys(None)
    }

    /// Returns compression statistics for a specific document.
    ///
    /// Returns `None` if the document doesn't exist.
    pub fn document_stats(&self, doc_id: &DocId) -> Option<DocumentStats> {
        let &idx = self.documents.get(doc_id)?;
        let doc_info = self.doc_infos[idx];

        let mut doc_symbols = self.grammar.pending_symbol_count_for(doc_info.tail);
        let mut cur = self.grammar.nodes[doc_info.head as usize].next;
        while cur != doc_info.tail {
            doc_symbols += 1;
            cur = self.grammar.nodes[cur as usize].next;
        }

        Some(DocumentStats {
            input_length: doc_info.length,
            document_symbols: doc_symbols,
        })
    }

    /// Returns overall compression statistics across all documents.
    pub fn overall_stats(&self) -> OverallStats {
        let mut total_input_length = 0;
        let mut total_grammar_symbols = 0;

        for doc_info in &self.doc_infos {
            total_input_length += doc_info.length;
            total_grammar_symbols += self.grammar.pending_symbol_count_for(doc_info.tail);

            let mut cur = self.grammar.nodes[doc_info.head as usize].next;
            while cur != doc_info.tail {
                total_grammar_symbols += 1;
                cur = self.grammar.nodes[cur as usize].next;
            }
        }

        for meta in &self.grammar.rules {
            if !meta.is_active() {
                continue;
            }
            let mut cur = self.grammar.nodes[meta.head as usize].next;
            while cur != meta.tail {
                total_grammar_symbols += 1;
                cur = self.grammar.nodes[cur as usize].next;
            }
        }

        OverallStats {
            total_input_length,
            total_grammar_symbols,
            num_rules: self.grammar.active_rules,
            num_documents: self.doc_infos.len(),
        }
    }

    /// Creates a new empty document and returns its dense index in `doc_infos`.
    fn create_document(&mut self, doc_id: DocId) -> usize {
        let (head, tail) = self.grammar.create_empty_document();
        let idx = self.doc_infos.len();
        self.doc_infos.push(DocumentInfo {
            head,
            tail,
            length: 0,
        });
        self.documents.insert(doc_id, idx);
        idx
    }
}

/// Statistics about a single document's compression.
#[derive(Debug, Clone, Copy)]
pub struct DocumentStats {
    /// Number of input symbols added to this document
    pub input_length: usize,
    /// Number of symbols in this document's sequence (including rule references)
    pub document_symbols: usize,
}

impl DocumentStats {
    /// Returns the document-level compression ratio as a percentage.
    pub fn compression_ratio(&self) -> f64 {
        if self.input_length == 0 {
            0.0
        } else {
            (self.document_symbols as f64 / self.input_length as f64) * 100.0
        }
    }
}

/// Overall statistics across all documents and shared grammar.
#[derive(Debug, Clone, Copy)]
pub struct OverallStats {
    /// Total number of input symbols across all documents
    pub total_input_length: usize,
    /// Total symbols in the grammar (documents + rules)
    pub total_grammar_symbols: usize,
    /// Number of shared rules created
    pub num_rules: usize,
    /// Number of documents
    pub num_documents: usize,
}

impl OverallStats {
    /// Returns the overall compression ratio as a percentage.
    pub fn compression_ratio(&self) -> f64 {
        if self.total_input_length == 0 {
            0.0
        } else {
            (self.total_grammar_symbols as f64 / self.total_input_length as f64) * 100.0
        }
    }
}

impl<T: Hash + Eq + Clone, DocId: Hash + Eq + Clone> From<RepairDocuments<T, DocId>>
    for SequiturDocuments<T, DocId>
{
    fn from(repair_docs: RepairDocuments<T, DocId>) -> Self {
        Self::from_repair_documents(repair_docs)
    }
}

impl<T: Hash + Eq + Clone, DocId: Hash + Eq + Clone> Default for SequiturDocuments<T, DocId> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new() {
        let docs = SequiturDocuments::<char, u32>::new();
        assert_eq!(docs.num_documents(), 0);
        assert_eq!(docs.rules().len(), 0);
    }

    #[test]
    fn test_single_document() {
        let mut docs = SequiturDocuments::new();
        docs.push_to_document("doc1", 'a');
        docs.push_to_document("doc1", 'b');
        docs.push_to_document("doc1", 'c');

        assert_eq!(docs.num_documents(), 1);
        assert_eq!(docs.document_len(&"doc1"), Some(3));
        assert_eq!(docs.document_is_empty(&"doc1"), Some(false));
    }

    #[test]
    fn test_multiple_documents() {
        let mut docs = SequiturDocuments::new();

        docs.push_to_document(1, 'a');
        docs.push_to_document(1, 'b');

        docs.push_to_document(2, 'c');
        docs.push_to_document(2, 'd');

        assert_eq!(docs.num_documents(), 2);
        assert_eq!(docs.document_len(&1), Some(2));
        assert_eq!(docs.document_len(&2), Some(2));
        assert_eq!(docs.document_len(&3), None);
    }

    #[test]
    fn test_document_ids() {
        let mut docs = SequiturDocuments::new();
        docs.push_to_document("a", 'x');
        docs.push_to_document("b", 'y');
        docs.push_to_document("c", 'z');

        let mut ids: Vec<_> = docs.document_ids().cloned().collect();
        ids.sort();

        assert_eq!(ids, vec!["a", "b", "c"]);
    }

    #[test]
    fn test_extend_document() {
        let mut docs = SequiturDocuments::new();
        docs.extend_document(1, vec!['a', 'b', 'c']);

        assert_eq!(docs.document_len(&1), Some(3));
    }
}
