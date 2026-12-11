use crate::grammar::{ChainSymbolsIter, Grammar, RuleKey, RulesView};
use crate::repair::Repair;
use std::hash::Hash;

/// Main Sequitur data structure.
///
/// Maintains a context-free grammar that incrementally compresses input sequences
/// while enforcing two constraints:
/// 1. Digram Uniqueness: No digram appears more than once
/// 2. Rule Utility: Every rule is used at least twice
pub struct Sequitur<T> {
    /// Core grammar storage (shared implementation with `SequiturDocuments`)
    pub(crate) grammar: Grammar<T>,

    /// Node index of the `SYM_RULE_TAIL` sentinel of Rule 0 (main sequence)
    pub(crate) sequence_end: u32,

    /// Number of values added
    length: usize,
}

impl<T: Hash + Eq + Clone> Sequitur<T> {
    /// Creates a new empty Sequitur instance.
    ///
    /// Initializes with Rule 0 (the main sequence).
    pub fn new() -> Self {
        let mut grammar = Grammar::new();
        let (rule_id, _head, tail) = grammar.create_empty_rule();
        debug_assert_eq!(rule_id, 0, "First rule should have ID 0");

        Self {
            grammar,
            sequence_end: tail,
            length: 0,
        }
    }

    /// Builds a live online [`Sequitur`] grammar initialized from an offline
    /// [`Repair`] grammar (compressing `repair` first if not yet compressed).
    ///
    /// Rules with reference count `< 2` are inlined to enforce Sequitur's Rule
    /// Utility invariant, all digrams are indexed to enforce Digram Uniqueness,
    /// and the speculative rule-replay predictors are pre-warmed so subsequent
    /// online `push` / `extend` calls immediately reuse the RePair dictionary.
    pub fn from_repair(mut repair: Repair<T>) -> Self {
        if !repair.is_compressed() {
            repair.compress();
        }
        let length = repair.len();
        let terminals = repair.values_dedup;
        let rules = repair.rules;
        let sequence = repair.sequence;
        let seqs = [sequence.as_slice()];
        let (grammar, endpoints) = Grammar::from_repair_parts(terminals, &rules, &seqs, true);
        let (_head, tail) = endpoints[0];
        Self {
            grammar,
            sequence_end: tail,
            length,
        }
    }

    /// Adds a value to the sequence.
    ///
    /// This triggers the Sequitur algorithm to maintain the grammar constraints.
    /// Repeated rule expansions are matched via speculative rule-replay; call
    /// [`flush`](Self::flush) if you need all in-flight speculative matches committed
    /// into the grammar immediately (`extend` flushes automatically).
    #[inline]
    pub fn push(&mut self, value: T) {
        self.grammar.push_value(self.sequence_end, value);
        self.length += 1;
    }

    /// Extends the sequence with multiple values.
    pub fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        let added = self.grammar.extend_values(self.sequence_end, iter);
        self.length += added;
    }

    /// Extends the sequence from a contiguous slice using vectorized full-rule matching.
    pub fn extend_from_slice(&mut self, slice: &[T]) {
        self.grammar.extend_slice(self.sequence_end, slice);
        self.length += slice.len();
    }

    /// Commits any in-flight speculative rule-replay match into the grammar.
    #[inline]
    pub fn flush(&mut self) {
        self.grammar.flush_replay();
    }
}

impl<T> Sequitur<T> {
    /// Returns the number of values added to the sequence.
    #[inline]
    pub fn len(&self) -> usize {
        self.length
    }

    /// Returns true if no values have been added.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Returns a lightweight view of the active rules in the grammar.
    #[inline]
    pub fn rules(&self) -> RulesView<'_> {
        self.grammar.rules_view()
    }

    /// Iterates the top-level [`SymbolRef`](crate::SymbolRef) sequence of the
    /// root sequence (Rule 0), including any uncommitted speculative replay prefix.
    pub fn root_symbols(&self) -> ChainSymbolsIter<'_> {
        let meta = self.grammar.rules[0];
        self.grammar.chain_symbols(meta.head, meta.tail)
    }

    /// Iterates the [`SymbolRef`](crate::SymbolRef) sequence of a live shared rule
    /// (excludes the mutable root Rule 0).
    pub fn rule_symbols(&self, key: RuleKey) -> Option<ChainSymbolsIter<'_>> {
        if key.id() == 0 {
            return None;
        }
        self.grammar.rule_symbols(key)
    }

    /// Returns the live [`RuleKey`] for a shared `rule_id` (`rule_id != 0`).
    #[inline]
    pub fn rule_key(&self, rule_id: u32) -> Option<RuleKey> {
        if rule_id == 0 {
            return None;
        }
        self.grammar.rule_key(rule_id)
    }

    /// Returns `true` if `key` refers to a currently active shared rule (`id != 0`).
    #[inline]
    pub fn is_rule_live(&self, key: RuleKey) -> bool {
        key.id() != 0 && self.grammar.is_rule_live(key)
    }

    /// Returns the expanded terminal length of a live shared rule (`id != 0`).
    #[inline]
    pub fn rule_term_len(&self, key: RuleKey) -> Option<u32> {
        if key.id() == 0 {
            return None;
        }
        self.grammar.rule_term_len(key)
    }

    /// Returns the current reference count of a live shared rule (`id != 0`).
    #[inline]
    pub fn rule_ref_count(&self, key: RuleKey) -> Option<u32> {
        if key.id() == 0 {
            return None;
        }
        self.grammar.rule_ref_count(key)
    }

    /// Resolves an interned terminal ID back to its terminal value `&T`.
    #[inline]
    pub fn terminal(&self, term_id: u32) -> Option<&T> {
        self.grammar.terminals.get(term_id as usize)
    }

    /// Returns the number of distinct interned terminals in the grammar.
    #[inline]
    pub fn num_terminals(&self) -> usize {
        self.grammar.terminals.len()
    }

    /// Iterates [`RuleKey`]s of all currently active shared rules (excluding Rule 0).
    pub fn active_rule_keys(&self) -> impl Iterator<Item = RuleKey> + '_ {
        self.grammar.active_rule_keys(Some(0))
    }

    /// Returns compression statistics.
    pub fn stats(&self) -> CompressionStats {
        let mut total_symbols = self.grammar.pending_symbol_count_for(self.sequence_end);

        for meta in &self.grammar.rules {
            if !meta.is_active() {
                continue;
            }
            let mut cur = self.grammar.nodes[meta.head as usize].next;
            while cur != meta.tail {
                total_symbols += 1;
                cur = self.grammar.nodes[cur as usize].next;
            }
        }

        CompressionStats {
            input_length: self.length,
            grammar_symbols: total_symbols,
            num_rules: self.grammar.active_rules,
        }
    }
}

/// Statistics about the compression.
#[derive(Debug, Clone, Copy)]
pub struct CompressionStats {
    /// Number of input symbols added
    pub input_length: usize,
    /// Total symbols in the grammar
    pub grammar_symbols: usize,
    /// Number of rules created
    pub num_rules: usize,
}

impl CompressionStats {
    /// Returns the compression ratio as a percentage.
    pub fn compression_ratio(&self) -> f64 {
        if self.input_length == 0 {
            0.0
        } else {
            (self.grammar_symbols as f64 / self.input_length as f64) * 100.0
        }
    }
}

impl<T: Hash + Eq + Clone> From<Repair<T>> for Sequitur<T> {
    fn from(repair: Repair<T>) -> Self {
        Self::from_repair(repair)
    }
}

impl<T: Hash + Eq + Clone> Default for Sequitur<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grammar::{SYM_RULE_HEAD, SYM_RULE_TAIL};

    #[test]
    fn test_new() {
        let seq = Sequitur::<char>::new();
        assert_eq!(seq.len(), 0);
        assert!(seq.is_empty());
        assert_eq!(seq.rules().len(), 1); // Rule 0 exists
    }

    #[test]
    fn test_push_single() {
        let mut seq = Sequitur::new();
        seq.push('a');
        assert_eq!(seq.len(), 1);
        assert!(!seq.is_empty());
    }

    #[test]
    fn test_push_multiple() {
        let mut seq = Sequitur::new();
        seq.push('a');
        seq.push('b');
        seq.push('c');
        assert_eq!(seq.len(), 3);
    }

    #[test]
    fn test_abab_pattern() {
        let mut seq = Sequitur::new();
        seq.extend(vec!['a', 'b', 'a', 'b']);
        let result: Vec<_> = seq.iter().copied().collect();
        assert_eq!(result, vec!['a', 'b', 'a', 'b']);
    }

    #[test]
    fn test_extend() {
        let mut seq = Sequitur::new();
        seq.extend(vec!['a', 'b', 'c']);
        assert_eq!(seq.len(), 3);
    }

    #[test]
    fn test_rule_0_structure() {
        let seq = Sequitur::<u8>::new();
        let meta = seq.grammar.rules[0];
        assert!(meta.is_active());

        // Verify structure: RuleHead -> RuleTail
        let head_node = seq.grammar.nodes[meta.head as usize];
        assert_eq!(head_node.sym, SYM_RULE_HEAD);
        assert_eq!(head_node.prev, 0);

        let tail_idx = head_node.next;
        assert_eq!(seq.grammar.nodes[tail_idx as usize].sym, SYM_RULE_TAIL);
        assert_eq!(tail_idx, seq.sequence_end);
    }
}
