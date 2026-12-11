use crate::documents::SequiturDocuments;
use crate::grammar::{is_rule_ref, is_sentinel, rule_id_of};
use crate::repair::{Repair, RepairDocuments};
use crate::sequitur::Sequitur;
use ahash::{AHashMap as HashMap, AHashSet as HashSet};
use proptest::prelude::*;

/// Checks exact digram uniqueness, rule utility, and refcount accuracy across `Sequitur<T>`.
fn assert_sequitur_invariants<T: Clone + Eq + std::hash::Hash + std::fmt::Debug>(
    seq: &Sequitur<T>,
) {
    let mut seen: HashSet<(u32, u32)> = HashSet::default();
    let mut actual_counts: HashMap<u32, u32> = HashMap::default();

    for (rule_id, meta) in seq.grammar.rules.iter().enumerate() {
        if !meta.is_active() {
            continue;
        }
        let rule_id = rule_id as u32;
        let mut syms = Vec::new();
        let mut cur = seq.grammar.nodes[meta.head as usize].next;
        while cur != meta.tail {
            let sym = seq.grammar.nodes[cur as usize].sym;
            assert!(!is_sentinel(sym), "Unexpected sentinel in rule {rule_id}");
            if is_rule_ref(sym) {
                *actual_counts.entry(rule_id_of(sym)).or_insert(0) += 1;
            }
            syms.push(sym);
            cur = seq.grammar.nodes[cur as usize].next;
        }

        if rule_id != 0 {
            assert!(syms.len() >= 2, "Rule {rule_id} has <2 symbols: {syms:?}");
        }

        for i in 0..syms.len().saturating_sub(1) {
            let pair = (syms[i], syms[i + 1]);
            if !seen.insert(pair) {
                let is_self_overlap = i > 0 && syms[i - 1] == syms[i] && syms[i] == syms[i + 1];
                assert!(
                    is_self_overlap,
                    "Duplicate digram {pair:?} found in rule {rule_id} (body: {syms:?})"
                );
            }
        }
    }

    for (rule_id, meta) in seq.grammar.rules.iter().enumerate() {
        if !meta.is_active() || rule_id == 0 {
            continue;
        }
        let actual = *actual_counts.get(&(rule_id as u32)).unwrap_or(&0);
        assert_eq!(
            meta.count, actual,
            "Rule {rule_id} stored count {} != actual {actual}",
            meta.count
        );
        assert!(
            actual >= 2,
            "Rule {rule_id} has count {actual}, violates rule utility"
        );
    }
}

/// Checks roundtrip, rule utility, refcount accuracy, and digram uniqueness across `SequiturDocuments`.
fn assert_documents_invariants(docs: &SequiturDocuments<u8, u32>, inputs: &[(u32, Vec<u8>)]) {
    let mut expected_by_doc = HashMap::<u32, Vec<u8>>::default();
    for (doc_id, data) in inputs {
        expected_by_doc
            .entry(*doc_id)
            .or_default()
            .extend_from_slice(data);
    }
    for (doc_id, expected) in &expected_by_doc {
        let reconstructed: Vec<u8> = docs
            .iter_document(doc_id)
            .expect("Document should exist")
            .copied()
            .collect();
        assert_eq!(
            &reconstructed, expected,
            "Roundtrip failed for doc {doc_id}"
        );
    }

    let mut actual_counts = HashMap::<u32, u32>::default();
    let mut seen_digrams: HashSet<(u32, u32)> = HashSet::default();

    let mut check_chain = |head: u32, tail: u32, label: &str| {
        let mut syms = Vec::new();
        let mut cur = docs.grammar.nodes[head as usize].next;
        while cur != tail {
            let sym = docs.grammar.nodes[cur as usize].sym;
            assert!(!is_sentinel(sym), "Unexpected sentinel in {label}");
            if is_rule_ref(sym) {
                *actual_counts.entry(rule_id_of(sym)).or_insert(0) += 1;
            }
            syms.push(sym);
            cur = docs.grammar.nodes[cur as usize].next;
        }
        for i in 0..syms.len().saturating_sub(1) {
            let pair = (syms[i], syms[i + 1]);
            if !seen_digrams.insert(pair) {
                let is_self_overlap = i > 0 && syms[i - 1] == syms[i] && syms[i] == syms[i + 1];
                assert!(
                    is_self_overlap,
                    "Duplicate digram {pair:?} in {label} (body: {syms:?})"
                );
            }
        }
    };

    for (doc_id, &idx) in &docs.documents {
        let info = docs.doc_infos[idx];
        check_chain(info.head, info.tail, &format!("doc {doc_id}"));
    }
    for (rule_id, meta) in docs.grammar.rules.iter().enumerate() {
        if meta.is_active() {
            check_chain(meta.head, meta.tail, &format!("rule {rule_id}"));
        }
    }

    for (rule_id, meta) in docs.grammar.rules.iter().enumerate() {
        if !meta.is_active() {
            continue;
        }
        let actual = *actual_counts.get(&(rule_id as u32)).unwrap_or(&0);
        assert_eq!(
            meta.count, actual,
            "Rule {rule_id} stored count {} != actual {actual}",
            meta.count
        );
        assert!(
            actual >= 2,
            "Rule {rule_id} has count {actual}, violates rule utility"
        );
    }
}

proptest! {
    /// Property 1: Roundtrip fidelity
    #[test]
    fn prop_roundtrip(input: Vec<u8>) {
        let mut seq = Sequitur::new();
        seq.extend(input.clone());

        let reconstructed: Vec<u8> = seq.iter().copied().collect();
        prop_assert_eq!(reconstructed, input);
    }

    /// Property 2: Length preservation
    #[test]
    fn prop_length_preserved(input: Vec<u8>) {
        let mut seq = Sequitur::new();
        seq.extend(input.clone());

        let count = seq.iter().count();
        prop_assert_eq!(count, input.len());
        prop_assert_eq!(seq.len(), input.len());
    }

    /// Property 3: Rule utility constraint
    #[test]
    fn prop_rule_utility(input: Vec<u8>) {
        let mut seq = Sequitur::new();
        seq.extend(input);

        for (rule_id, meta) in seq.grammar.rules.iter().enumerate() {
            if rule_id != 0 && meta.is_active() {
                prop_assert!(
                    meta.count >= 2,
                    "Rule {} has count {}, expected >= 2",
                    rule_id,
                    meta.count
                );
            }
        }
    }

    /// Property 4: Non-empty rules
    #[test]
    fn prop_nonempty_rules(input: Vec<u8>) {
        let mut seq = Sequitur::new();
        seq.extend(input);

        for (rule_id, meta) in seq.grammar.rules.iter().enumerate() {
            if rule_id != 0 && meta.is_active() {
                let first = seq.grammar.nodes[meta.head as usize].next;
                prop_assert_ne!(first, meta.tail, "Rule {} is empty", rule_id);
            }
        }
    }

    /// Property 5: Small inputs don't create unnecessary rules
    #[test]
    fn prop_small_input_simple_grammar(input in prop::collection::vec(any::<u8>(), 0..10)) {
        let mut seq = Sequitur::new();
        seq.extend(input.clone());

        let rule_count = seq.rules().len();
        prop_assert!(
            rule_count <= input.len() + 1,
            "Small input created {} rules for {} symbols",
            rule_count,
            input.len()
        );
    }

    /// Property 6: Incremental vs batch equivalence
    #[test]
    fn prop_incremental_equivalence(input: Vec<u8>) {
        let mut seq1 = Sequitur::new();
        seq1.extend(input.clone());
        let result1: Vec<u8> = seq1.iter().copied().collect();

        let mut seq2 = Sequitur::new();
        for &item in &input {
            seq2.push(item);
        }
        let result2: Vec<u8> = seq2.iter().copied().collect();

        prop_assert_eq!(result1, result2);
    }

    /// Property 7: Digram uniqueness + rule utility + exact refcounts on small alphabet
    #[test]
    fn prop_digram_uniqueness(input in prop::collection::vec(0u8..6, 0..300)) {
        let mut seq = Sequitur::new();
        seq.extend(input.clone());

        let reconstructed: Vec<u8> = seq.iter().copied().collect();
        prop_assert_eq!(reconstructed, input);
        assert_sequitur_invariants(&seq);
    }

    /// Property 8: Multi-document SequiturDocuments roundtrip, rule utility, and digram uniqueness
    #[test]
    fn prop_documents_invariants(
        docs_in in prop::collection::vec((0u32..5, prop::collection::vec(0u8..8, 0..80)), 1..12)
    ) {
        let mut docs = SequiturDocuments::new();
        for (doc_id, data) in &docs_in {
            docs.extend_document(*doc_id, data.iter().copied());
        }
        assert_documents_invariants(&docs, &docs_in);
    }

    /// Property 9: `extend_from_slice`, `extend`, and incremental `push` + `flush` produce
    /// identical grammars and lossless mid-replay `iter()` even before `flush()`.
    #[test]
    fn prop_slice_and_push_equivalence(input in prop::collection::vec(0u8..5, 0..400)) {
        let mut seq_iter = Sequitur::new();
        seq_iter.extend(input.iter().copied());

        let mut seq_slice = Sequitur::new();
        seq_slice.extend_from_slice(&input);

        let mut seq_push = Sequitur::new();
        for &b in &input {
            seq_push.push(b);
        }
        // Verify lossless iteration, bulk decode_into, and exact length BEFORE flushing in-flight replay!
        let mid_iter: Vec<u8> = seq_push.iter().copied().collect();
        prop_assert_eq!(&mid_iter, &input);
        let mut mid_decoded = Vec::new();
        seq_push.decode_into(&mut mid_decoded);
        prop_assert_eq!(&mid_decoded, &input);
        prop_assert_eq!(seq_push.iter().len(), input.len());
        let _ = seq_push.stats();

        seq_push.flush();
        let mut flushed_decoded = Vec::new();
        seq_slice.decode_into(&mut flushed_decoded);
        prop_assert_eq!(&flushed_decoded, &input);

        let s_iter = seq_iter.stats();
        let s_slice = seq_slice.stats();
        let s_push = seq_push.stats();
        prop_assert_eq!(s_iter.grammar_symbols, s_slice.grammar_symbols);
        prop_assert_eq!(s_iter.num_rules, s_slice.num_rules);
        prop_assert_eq!(s_iter.grammar_symbols, s_push.grammar_symbols);
        prop_assert_eq!(s_iter.num_rules, s_push.num_rules);

        assert_sequitur_invariants(&seq_slice);
        assert_sequitur_invariants(&seq_push);
    }

    /// Property 10: `SequiturDocuments::extend_document_from_slice` and `push_to_document`
    /// produce identical grammars and lossless mid-replay `iter_document()`.
    #[test]
    fn prop_documents_slice_and_push_equivalence(
        docs_in in prop::collection::vec((0u32..4, prop::collection::vec(0u8..4, 1..150)), 1..10)
    ) {
        let mut d_slice = SequiturDocuments::new();
        let mut d_push = SequiturDocuments::new();
        for (doc_id, data) in &docs_in {
            d_slice.extend_document_from_slice(*doc_id, data);
            for &b in data {
                d_push.push_to_document(*doc_id, b);
            }
        }
        // Check lossless roundtrip (both iter_document and decode_document_into) BEFORE calling flush() on `d_push`!
        for (doc_id, _) in &docs_in {
            let expected: Vec<u8> = d_slice.iter_document(doc_id).unwrap().copied().collect();
            let got: Vec<u8> = d_push.iter_document(doc_id).unwrap().copied().collect();
            prop_assert_eq!(&got, &expected);

            let mut decoded = Vec::new();
            prop_assert!(d_push.decode_document_into(doc_id, &mut decoded));
            prop_assert_eq!(&decoded, &expected);

            let mut decoded_slice = Vec::new();
            prop_assert!(d_slice.decode_document_into(doc_id, &mut decoded_slice));
            prop_assert_eq!(&decoded_slice, &expected);
        }
        d_push.flush();

        let st_slice = d_slice.overall_stats();
        let st_push = d_push.overall_stats();
        prop_assert_eq!(st_slice.total_grammar_symbols, st_push.total_grammar_symbols);
        prop_assert_eq!(st_slice.num_rules, st_push.num_rules);

        assert_documents_invariants(&d_slice, &docs_in);
        assert_documents_invariants(&d_push, &docs_in);
    }

    /// Property 11: `Sequitur::from_repair` satisfies all Sequitur invariants
    /// immediately after conversion and after online continuation.
    #[test]
    fn prop_from_repair_invariants_and_continuation(
        prefix in prop::collection::vec(0u8..6, 0..250),
        suffix in prop::collection::vec(0u8..6, 0..150),
    ) {
        let mut repair = Repair::new();
        repair.extend_from_slice(&prefix);
        repair.compress();

        let mut seq = Sequitur::from_repair(repair);
        let got_prefix: Vec<u8> = seq.iter().copied().collect();
        prop_assert_eq!(&got_prefix, &prefix);
        prop_assert_eq!(seq.len(), prefix.len());
        assert_sequitur_invariants(&seq);

        // Online continuation with slice fast path
        seq.extend_from_slice(&suffix);
        let mut expected = prefix.clone();
        expected.extend_from_slice(&suffix);
        let got_full: Vec<u8> = seq.iter().copied().collect();
        prop_assert_eq!(&got_full, &expected);
        let mut decoded = Vec::new();
        seq.decode_into(&mut decoded);
        prop_assert_eq!(&decoded, &expected);
        assert_sequitur_invariants(&seq);
    }

    /// Property 12: `SequiturDocuments::from_repair_documents` preserves all corpus
    /// documents, satisfies all Sequitur invariants, and supports online fuzzing
    /// continuation (both slice and incremental push) on new and existing documents.
    #[test]
    fn prop_from_repair_documents_invariants_and_continuation(
        corpus in prop::collection::vec((0u32..6, prop::collection::vec(0u8..6, 0..80)), 0..12),
        fuzz in prop::collection::vec((0u32..10, prop::collection::vec(0u8..6, 0..80)), 0..10),
    ) {
        let mut rdocs = RepairDocuments::new();
        for (doc_id, data) in &corpus {
            rdocs.extend_document_from_slice(*doc_id, data);
        }
        rdocs.compress();

        // Also exercise `from_parts` validation roundtrip (simulating disk reload).
        let reloaded = RepairDocuments::from_parts(
            rdocs.terminals().to_vec(),
            rdocs.rules().to_vec(),
            rdocs.documents().to_vec(),
        )
        .expect("from_parts should accept compressed RepairDocuments");

        let mut sdocs_slice = SequiturDocuments::from_repair_documents(rdocs);
        let mut sdocs_push = SequiturDocuments::from_repair_documents(reloaded);
        assert_documents_invariants(&sdocs_slice, &corpus);
        assert_documents_invariants(&sdocs_push, &corpus);

        for (doc_id, data) in &fuzz {
            sdocs_slice.extend_document_from_slice(*doc_id, data);
            if data.is_empty() {
                sdocs_push.extend_document(*doc_id, std::iter::empty());
            } else {
                for &b in data {
                    sdocs_push.push_to_document(*doc_id, b);
                }
            }
        }
        sdocs_push.flush();

        let mut all_inputs = corpus.clone();
        all_inputs.extend(fuzz.iter().cloned());
        assert_documents_invariants(&sdocs_slice, &all_inputs);
        assert_documents_invariants(&sdocs_push, &all_inputs);
    }
}

/// Bolero fuzz test: No panics on arbitrary input
#[cfg(test)]
#[test]
fn fuzz_no_panic() {
    bolero::check!().with_type::<Vec<u8>>().for_each(|input| {
        let mut seq = Sequitur::new();
        seq.extend(input.iter().copied());

        let _ = seq.len();
        let _ = seq.is_empty();
        let _count = seq.iter().count();

        let reconstructed: Vec<u8> = seq.iter().copied().collect();
        assert_eq!(reconstructed.len(), input.len());
        assert_eq!(reconstructed, *input);
    });
}

/// Bolero fuzz test: Rule utility and digram uniqueness are always maintained
#[cfg(test)]
#[test]
fn fuzz_rule_utility() {
    bolero::check!().with_type::<Vec<u8>>().for_each(|input| {
        let mut seq = Sequitur::new();
        seq.extend(input.iter().copied());
        assert_sequitur_invariants(&seq);
    });
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn test_simple_repetition() {
        let mut seq = Sequitur::new();
        seq.extend(vec!['a', 'b', 'a', 'b']);

        assert!(
            seq.rules().len() >= 2,
            "Should have created at least one rule"
        );

        let result: Vec<char> = seq.iter().copied().collect();
        assert_eq!(result, vec!['a', 'b', 'a', 'b']);
        assert_sequitur_invariants(&seq);
    }

    #[test]
    fn test_nested_rules() {
        let mut seq = Sequitur::new();
        seq.extend("abcabcabcabc".chars());

        assert!(seq.rules().len() > 2, "Should have created nested rules");

        let result: String = seq.iter().collect();
        assert_eq!(result, "abcabcabcabc");
        assert_sequitur_invariants(&seq);
    }

    #[test]
    fn test_all_rules_used_twice() {
        let mut seq = Sequitur::new();
        seq.extend("abracadabra".chars());
        assert_sequitur_invariants(&seq);
    }

    #[test]
    fn test_sequitur_types_are_send() {
        fn assert_send<T: Send>() {}
        assert_send::<Sequitur<u32>>();
        assert_send::<SequiturDocuments<u32, u64>>();
    }

    #[test]
    fn test_speculative_replay_candidate_switch_and_mid_replay_iter() {
        let mut docs = SequiturDocuments::<u32, u64>::new();
        // Two long patterns sharing a 20-element prefix and diverging afterward.
        let mut pat_a: Vec<u32> = (0..20).collect();
        pat_a.extend(100..130);
        let mut pat_b: Vec<u32> = (0..20).collect();
        pat_b.extend(200..230);

        for i in 0..6u64 {
            docs.extend_document_from_slice(i * 2, &pat_a);
            docs.extend_document_from_slice(i * 2 + 1, &pat_b);
        }
        // Stream a partial prefix of pat_b incrementally without flushing.
        let doc_id = 100u64;
        for &v in &pat_b[..35] {
            docs.push_to_document(doc_id, v);
        }
        let partial: Vec<u32> = docs.iter_document(&doc_id).unwrap().copied().collect();
        assert_eq!(partial, pat_b[..35]);
        assert_eq!(docs.document_len(&doc_id), Some(35));
        assert!(docs.document_stats(&doc_id).unwrap().document_symbols > 0);

        // Finish streaming the rest and verify exact roundtrip + invariants.
        for &v in &pat_b[35..] {
            docs.push_to_document(doc_id, v);
        }
        docs.flush();
        let full: Vec<u32> = docs.iter_document(&doc_id).unwrap().copied().collect();
        assert_eq!(full, pat_b);
    }

    #[test]
    fn test_repair_documents_no_cross_boundary_rules_and_empty_docs() {
        let mut rdocs = RepairDocuments::<u32, u64>::new();
        rdocs.extend_document_from_slice(0, &[]);
        rdocs.extend_document_from_slice(1, &[10, 20, 30]);
        rdocs.extend_document_from_slice(2, &[40, 50, 30]);
        rdocs.extend_document_from_slice(3, &[40, 50, 10]);
        rdocs.extend_document_from_slice(4, &[]);
        rdocs.compress();

        // `(30, 40)` occurs across doc 1->2 and doc 2->3 boundaries, but must NEVER become a rule!
        // `(40, 50)` occurs inside doc 2 and doc 3, so it MUST become a rule.
        assert_eq!(rdocs.rules().len(), 1);
        assert_eq!(
            rdocs
                .iter_document(&0)
                .unwrap()
                .copied()
                .collect::<Vec<_>>(),
            Vec::<u32>::new()
        );
        assert_eq!(
            rdocs
                .iter_document(&1)
                .unwrap()
                .copied()
                .collect::<Vec<_>>(),
            vec![10, 20, 30]
        );
        assert_eq!(
            rdocs
                .iter_document(&2)
                .unwrap()
                .copied()
                .collect::<Vec<_>>(),
            vec![40, 50, 30]
        );
        assert_eq!(
            rdocs
                .iter_document(&3)
                .unwrap()
                .copied()
                .collect::<Vec<_>>(),
            vec![40, 50, 10]
        );
        assert_eq!(
            rdocs
                .iter_document(&4)
                .unwrap()
                .copied()
                .collect::<Vec<_>>(),
            Vec::<u32>::new()
        );

        let mut sdocs = SequiturDocuments::from_repair_documents(rdocs);
        sdocs.extend_document_from_slice(5, &[40, 50, 30, 40, 50]);
        assert_eq!(
            sdocs
                .iter_document(&5)
                .unwrap()
                .copied()
                .collect::<Vec<_>>(),
            vec![40, 50, 30, 40, 50]
        );
    }

    fn expand_doc_via_dag<T: Copy + Eq + std::hash::Hash>(
        docs: &SequiturDocuments<T, u64>,
        doc_id: u64,
    ) -> Vec<T> {
        let mut out = Vec::new();
        let mut stack: Vec<crate::SymbolRef> = docs.document_symbols(&doc_id).unwrap().collect();
        stack.reverse();
        while let Some(sym) = stack.pop() {
            match sym {
                crate::SymbolRef::Terminal(tid) => out.push(*docs.terminal(tid).unwrap()),
                crate::SymbolRef::Rule(rk) => {
                    assert!(docs.is_rule_live(rk));
                    let body: Vec<_> = docs.rule_symbols(rk).unwrap().collect();
                    for s in body.into_iter().rev() {
                        stack.push(s);
                    }
                }
            }
        }
        out
    }

    fn expand_rule_via_dag<T: Copy + Eq + std::hash::Hash>(
        docs: &SequiturDocuments<T, u64>,
        key: crate::RuleKey,
    ) -> Vec<T> {
        let mut out = Vec::new();
        let mut stack: Vec<crate::SymbolRef> = docs.rule_symbols(key).unwrap().collect();
        stack.reverse();
        while let Some(sym) = stack.pop() {
            match sym {
                crate::SymbolRef::Terminal(tid) => out.push(*docs.terminal(tid).unwrap()),
                crate::SymbolRef::Rule(rk) => {
                    let body: Vec<_> = docs.rule_symbols(rk).unwrap().collect();
                    for s in body.into_iter().rev() {
                        stack.push(s);
                    }
                }
            }
        }
        out
    }

    #[test]
    fn test_rule_key_immutability_and_mid_replay_dag_inspection() {
        let mut docs = SequiturDocuments::<u32, u64>::new();
        let mut snapshots: std::collections::HashMap<crate::RuleKey, Vec<u32>> =
            std::collections::HashMap::new();

        // Insert several overlapping/mutating documents to trigger rule creation,
        // internal rule refactoring, and rule retirement + ID slot reuse.
        let inputs: Vec<Vec<u32>> = vec![
            vec![1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8, 5, 6, 7, 8],
            vec![1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8],
            vec![1, 2, 9, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9],
            vec![5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4],
        ];

        for (id, seq) in inputs.iter().enumerate() {
            // Stream element-by-element WITHOUT flushing midway to verify
            // `document_symbols` handles active speculative replay cursors.
            for (k, &v) in seq.iter().enumerate() {
                docs.push_to_document(id as u64, v);
                if k % 5 == 0 {
                    assert_eq!(expand_doc_via_dag(&docs, id as u64), seq[..=k]);
                }
            }
            docs.flush();
            assert_eq!(expand_doc_via_dag(&docs, id as u64), *seq);

            // Check every previously recorded RuleKey: either still live with the
            // EXACT same terminal expansion, or retired (is_rule_live == false).
            for (&rk, expected) in &snapshots {
                if docs.is_rule_live(rk) {
                    assert_eq!(expand_rule_via_dag(&docs, rk), *expected);
                    assert_eq!(docs.rule_term_len(rk), Some(expected.len() as u32));
                } else {
                    assert!(docs.rule_symbols(rk).is_none());
                    assert!(docs.rule_term_len(rk).is_none());
                }
            }

            // Snapshot any newly created rules.
            for rk in docs.active_rule_keys() {
                snapshots
                    .entry(rk)
                    .or_insert_with(|| expand_rule_via_dag(&docs, rk));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(40))]

        #[test]
        fn prop_rule_key_expansion_invariant_across_documents(
            doc_seqs in prop::collection::vec(
                prop::collection::vec(0u8..6u8, 0..80),
                1..12,
            )
        ) {
            let mut docs = SequiturDocuments::<u8, u64>::new();
            let mut snapshots: std::collections::HashMap<crate::RuleKey, Vec<u8>> =
                std::collections::HashMap::new();

            for (i, seq) in doc_seqs.iter().enumerate() {
                docs.extend_document_from_slice(i as u64, seq);

                // Every document inserted so far reconstructs identically via DAG API.
                for (j, prev) in doc_seqs[..=i].iter().enumerate() {
                    prop_assert_eq!(&expand_doc_via_dag(&docs, j as u64), prev);
                }

                // Every live RuleKey retains its exact terminal expansion.
                for (&rk, expected) in &snapshots {
                    if docs.is_rule_live(rk) {
                        prop_assert_eq!(&expand_rule_via_dag(&docs, rk), expected);
                        prop_assert_eq!(docs.rule_term_len(rk), Some(expected.len() as u32));
                    } else {
                        prop_assert!(docs.rule_symbols(rk).is_none());
                    }
                }

                for rk in docs.active_rule_keys() {
                    snapshots
                        .entry(rk)
                        .or_insert_with(|| expand_rule_via_dag(&docs, rk));
                }
            }
        }
    }
}
