use crate::repair::Repair;
use ahash::AHashMap as HashMap;
use proptest::prelude::*;

/// Counts the maximum number of non-overlapping occurrences of each adjacent pair in `seq`.
fn count_non_overlapping_pairs(seq: &[u32]) -> HashMap<(u32, u32), usize> {
    let mut counts: HashMap<(u32, u32), usize> = HashMap::default();
    let mut last_pos: HashMap<(u32, u32), usize> = HashMap::default();

    for i in 0..seq.len().saturating_sub(1) {
        let pair = (seq[i], seq[i + 1]);
        if let Some(&prev) = last_pos.get(&pair) {
            if prev + 1 == i {
                // Overlaps with the immediately preceding counted occurrence
                continue;
            }
        }
        *counts.entry(pair).or_insert(0) += 1;
        last_pos.insert(pair, i);
    }

    counts
}

/// Verifies all structural and RePair invariants on a compressed `Repair` instance.
fn assert_repair_invariants<T: std::hash::Hash + Eq + Clone + std::fmt::Debug>(
    repair: &Repair<T>,
    original: &[T],
) {
    assert!(repair.is_compressed());
    assert_eq!(repair.len(), original.len());

    // 1. Roundtrip fidelity
    let reconstructed: Vec<T> = repair.iter().cloned().collect();
    assert_eq!(reconstructed, original);

    // 2. Valid acyclic straight-line program (SLP)
    let first_rule = repair.first_rule_symbol();
    let total_symbols = first_rule + repair.rules().len() as u32;

    for (idx, &(left, right)) in repair.rules().iter().enumerate() {
        let rule_sym = first_rule + idx as u32;
        assert!(
            left < rule_sym && right < rule_sym,
            "Rule {} ({}) references invalid or non-earlier symbol ({}, {})",
            idx,
            rule_sym,
            left,
            right
        );
    }

    for &sym in repair.compressed_sequence() {
        assert!(
            sym < total_symbols,
            "Compressed sequence contains out-of-range symbol {} (max {})",
            sym,
            total_symbols
        );
    }

    // 3. No adjacent pair occurs >= 2 non-overlapping times in compressed sequence
    let pair_counts = count_non_overlapping_pairs(repair.compressed_sequence());
    for ((a, b), count) in pair_counts {
        assert!(
            count < 2,
            "Pair ({}, {}) still occurs {} non-overlapping times in compressed sequence {:?}",
            a,
            b,
            count,
            repair.compressed_sequence()
        );
    }

    // 4. Strict grammar size bound: every rule replaces >= 2 occurrences of a 2-symbol pair,
    //    so grammar_symbols <= input_length always holds.
    let stats = repair.stats();
    assert_eq!(stats.input_length, original.len());
    assert_eq!(stats.num_rules, 1 + repair.rules().len());
    assert!(
        stats.grammar_symbols <= stats.input_length,
        "Grammar symbols ({}) exceeded input length ({})",
        stats.grammar_symbols,
        stats.input_length
    );
}

proptest! {
    /// Property 1: Roundtrip fidelity (uncompressed)
    /// The reconstructed sequence must exactly match the input before compression.
    #[test]
    fn prop_roundtrip_uncompressed(input: Vec<u8>) {
        let mut repair = Repair::new();
        repair.extend(input.clone());

        let reconstructed: Vec<u8> = repair.iter().copied().collect();
        prop_assert_eq!(reconstructed, input);
    }

    /// Property 2: Roundtrip fidelity and full RePair invariants (compressed)
    #[test]
    fn prop_roundtrip_compressed(input: Vec<u8>) {
        let mut repair = Repair::new();
        repair.extend(input.clone());
        repair.compress();

        assert_repair_invariants(&repair, &input);
    }

    /// Property 3: Small alphabet stress test (heavily exercises overlapping runs,
    /// top-bucket priority queue bubbling, and deep rule hierarchies).
    #[test]
    fn prop_small_alphabet_invariants(input in prop::collection::vec(0u8..4, 0..400)) {
        let mut repair = Repair::new();
        repair.extend(input.clone());
        repair.compress();

        assert_repair_invariants(&repair, &input);
    }

    /// Property 4: Length preservation (uncompressed and compressed)
    #[test]
    fn prop_length_preserved(input: Vec<u8>) {
        let mut repair = Repair::new();
        repair.extend(input.clone());

        prop_assert_eq!(repair.len(), input.len());
        prop_assert_eq!(repair.iter().len(), input.len());
        prop_assert_eq!(repair.iter().count(), input.len());

        repair.compress();

        prop_assert_eq!(repair.len(), input.len());
        prop_assert_eq!(repair.iter().len(), input.len());
        prop_assert_eq!(repair.iter().count(), input.len());
    }

    /// Property 5: Compression is idempotent
    #[test]
    fn prop_compress_idempotent(input: Vec<u8>) {
        let mut repair1 = Repair::new();
        repair1.extend(input.clone());
        repair1.compress();

        let mut repair2 = Repair::new();
        repair2.extend(input.clone());
        repair2.compress();
        repair2.compress();
        repair2.compress();

        let result1: Vec<u8> = repair1.iter().copied().collect();
        let result2: Vec<u8> = repair2.iter().copied().collect();

        prop_assert_eq!(result1, result2);
        prop_assert_eq!(repair1.rules(), repair2.rules());
        prop_assert_eq!(repair1.compressed_sequence(), repair2.compressed_sequence());
    }

    /// Property 6: Compression is deterministic across independent runs
    #[test]
    fn prop_deterministic(input in prop::collection::vec(0u8..8, 0..200)) {
        let mut r1 = Repair::new();
        r1.extend(input.clone());
        r1.compress();

        let mut r2 = Repair::new();
        r2.extend(input);
        r2.compress();

        prop_assert_eq!(r1.rules(), r2.rules());
        prop_assert_eq!(r1.compressed_sequence(), r2.compressed_sequence());
    }

    /// Property 7: No pair repeats non-overlappingly after compression
    #[test]
    fn prop_no_repeated_pairs(input in prop::collection::vec(0u8..16, 0..300)) {
        let mut repair = Repair::new();
        repair.extend(input);
        repair.compress();

        let pair_counts = count_non_overlapping_pairs(repair.compressed_sequence());
        for ((a, b), count) in pair_counts {
            prop_assert!(
                count < 2,
                "Pair ({}, {}) occurred {} non-overlapping times",
                a,
                b,
                count
            );
        }
    }

    /// Property 8: Strict grammar size bound (`grammar_symbols <= input_length`)
    #[test]
    fn prop_grammar_size_bounded(input: Vec<u8>) {
        let mut repair = Repair::new();
        repair.extend(input.clone());
        repair.compress();

        let stats = repair.stats();
        prop_assert!(
            stats.grammar_symbols <= stats.input_length,
            "Grammar symbols {} exceeded input length {}",
            stats.grammar_symbols,
            stats.input_length
        );
    }

    /// Property 9: Small inputs don't create excessive rules
    #[test]
    fn prop_small_input_reasonable_rules(input in prop::collection::vec(any::<u8>(), 0..10)) {
        let mut repair = Repair::new();
        repair.extend(input.clone());
        repair.compress();

        prop_assert!(
            repair.rules().len() <= input.len() / 2,
            "Small input created {} rules for {} symbols",
            repair.rules().len(),
            input.len()
        );
    }

    /// Property 10: Repeated patterns create rules
    #[test]
    fn prop_repeated_patterns_create_rules(
        pattern in prop::collection::vec(any::<u8>(), 2..5),
        reps in 2..10usize,
    ) {
        let mut repair = Repair::new();
        for _ in 0..reps {
            repair.extend(pattern.clone());
        }
        repair.compress();

        let stats = repair.stats();
        prop_assert!(
            stats.num_rules >= 2,
            "Repeated pattern should create rules: {} reps of {:?} but only {} rules",
            reps,
            pattern,
            stats.num_rules
        );
    }
}

/// Bolero fuzz test: No panics and full invariants on arbitrary input
#[cfg(test)]
#[test]
fn fuzz_repair_no_panic() {
    bolero::check!().with_type::<Vec<u8>>().for_each(|input| {
        let mut repair = Repair::new();
        repair.extend(input.iter().copied());

        // Basic operations shouldn't panic before compression
        let _ = repair.len();
        let _ = repair.is_empty();
        let _ = repair.is_compressed();
        assert_eq!(repair.iter().count(), input.len());

        // Compression shouldn't panic and must uphold all invariants
        repair.compress();
        assert_repair_invariants(&repair, input);
    });
}

/// Bolero fuzz test: Roundtrip correctness
#[cfg(test)]
#[test]
fn fuzz_repair_roundtrip() {
    bolero::check!().with_type::<Vec<u8>>().for_each(|input| {
        let mut repair = Repair::new();
        repair.extend(input.iter().copied());
        repair.compress();

        let reconstructed: Vec<u8> = repair.iter().copied().collect();
        assert_eq!(
            reconstructed,
            *input,
            "Roundtrip failed for input of length {}",
            input.len()
        );
    });
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn check_string(s: &str) -> Repair<char> {
        let chars: Vec<char> = s.chars().collect();
        let mut repair = Repair::new();
        repair.extend(chars.iter().copied());
        repair.compress();
        assert_repair_invariants(&repair, &chars);
        repair
    }

    #[test]
    fn test_simple_repetition() {
        let repair = check_string("abab");
        assert_eq!(repair.rules().len(), 1);
        assert_eq!(repair.compressed_sequence().len(), 2);
    }

    #[test]
    fn test_nested_rules() {
        let repair = check_string("abcabcabcabc");
        assert!(
            repair.rules().len() >= 2,
            "Should have created nested rules"
        );
    }

    #[test]
    fn test_long_repetition() {
        let input = "hello".repeat(100);
        let repair = check_string(&input);
        let stats = repair.stats();
        assert!(
            stats.grammar_symbols < stats.input_length,
            "Should compress: {} symbols vs {} input",
            stats.grammar_symbols,
            stats.input_length
        );
    }

    #[test]
    fn test_no_repetition() {
        let repair = check_string("abcdefgh");
        assert_eq!(repair.rules().len(), 0);
        assert_eq!(repair.stats().num_rules, 1);
    }

    #[test]
    fn test_all_same() {
        let input: Vec<char> = vec!['a'; 100];
        let mut repair = Repair::new();
        repair.extend(input.iter().copied());
        repair.compress();
        assert_repair_invariants(&repair, &input);
        assert!(repair.rules().len() >= 5);
    }

    #[test]
    fn test_empty_input() {
        let mut repair = Repair::<u8>::new();
        repair.compress();

        assert!(repair.is_empty());
        assert!(repair.is_compressed());
        assert_eq!(repair.rules().len(), 0);
        assert_eq!(repair.compressed_sequence().len(), 0);
        assert_eq!(repair.iter().count(), 0);
    }

    #[test]
    fn test_single_element() {
        let mut repair = Repair::new();
        repair.push(42u8);
        repair.compress();
        assert_repair_invariants(&repair, &[42u8]);
    }

    #[test]
    fn test_two_elements_no_repeat() {
        let repair = check_string("ab");
        assert_eq!(repair.rules().len(), 0);
        assert_eq!(repair.stats().num_rules, 1);
    }

    #[test]
    fn test_binary_data() {
        let data: Vec<u8> = (0..=255).cycle().take(1000).collect();
        let mut repair = Repair::new();
        repair.extend(data.iter().copied());
        repair.compress();
        assert_repair_invariants(&repair, &data);
    }

    #[test]
    fn test_compression_ratio() {
        let pattern = vec![1u8, 2, 3, 4, 5];
        let mut data = Vec::with_capacity(500);
        for _ in 0..100 {
            data.extend_from_slice(&pattern);
        }
        let mut repair = Repair::new();
        repair.extend(data.iter().copied());
        repair.compress();
        assert_repair_invariants(&repair, &data);

        let stats = repair.stats();
        assert!(
            stats.compression_ratio() < 20.0,
            "Should compress very well: {:.2}%",
            stats.compression_ratio()
        );
    }

    // Reference test cases ported from CristobalM/RePairCompression
    #[test]
    fn test_reference_edge_cases() {
        let cases = [
            "Hello, this is some string to be compressed",
            "aa",
            "aaa",
            "aaaa",
            "aaaaa",
            "aaaaaa",
            "abbabb",
            "aabbbbaaaa",
            "aaaaaaaaaabbbbbaaaa",
            "AAAAAAAAAAAAEEEEEEEEAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAEEEEEEEEAAAAAAAAAAAAAAA",
            "aaaaaaaaaaaa",
            "10001000001000001000",
            "ZRZZZZZRZZZZZRZZZZZRZZZZZRZZZZZRZZZZZRZZZZZRZZZZZRZZZZZRZZZZZRZZZZZRZZZZ",
        ];

        for case in cases {
            check_string(case);
        }
    }

    #[test]
    fn test_reference_mixed_long_runs_and_patterns() {
        let chunk = "HOlaHolaHolaAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let mut input = String::from("HO");
        for _ in 0..30 {
            input.push_str(chunk);
        }
        let repair = check_string(&input);
        assert!(repair.stats().compression_ratio() < 10.0);
    }

    #[test]
    fn test_reference_large_single_char_run() {
        // Mirrors CanCompressAndDecompressStringSingleCharSeveral (100,000+ 'Z's)
        for len in [100_000usize, 100_001, 100_002] {
            let data = vec![b'Z'; len];
            let mut repair = Repair::new();
            repair.extend(data.iter().copied());
            repair.compress();
            assert_repair_invariants(&repair, &data);
            // O(log n) grammar size for uniform run
            assert!(
                repair.stats().grammar_symbols < 64,
                "Expected O(log n) symbols for run of {}, got {}",
                len,
                repair.stats().grammar_symbols
            );
        }
    }

    #[test]
    fn test_reference_integer_sequences() {
        let cases: &[&[i32]] = &[
            &[1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0],
            &[1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0],
            &[1, 0, 0, 0, 1, 1, 0, 0, 0],
            &[
                3, 4, 5, 9, 8, 7, 5, 3, 2, 123, 321, 91919, 231, 1923, 939393,
            ],
        ];

        for &seq in cases {
            let mut repair = Repair::new();
            repair.extend(seq.iter().copied());
            repair.compress();
            assert_repair_invariants(&repair, seq);
        }
    }

    #[test]
    fn test_reference_varying_zr_lengths() {
        // Mirrors CanCompressAndDecompressStringSingleCharSeveral2
        for len in 1..200 {
            let mut s = String::new();
            for j in 0..len {
                s.push('Z');
                if j % 5 == 0 {
                    s.push('R');
                }
            }
            check_string(&s);
        }
    }
}
