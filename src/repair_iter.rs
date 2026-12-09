//! Iterator for reconstructing sequences from RePair grammars.

use crate::repair::Repair;
use std::iter::FusedIterator;

/// Iterator that reconstructs the original sequence from a [`Repair`] grammar.
///
/// Uses an explicit stack to expand non-terminal rule symbols iteratively
/// (avoiding recursion limits on deeply nested grammars).
pub struct RepairIter<'a, T> {
    sequence: &'a [u32],
    rules: &'a [(u32, u32)],
    values_dedup: &'a [T],
    first_rule_symbol: u32,
    seq_idx: usize,
    stack: Vec<u32>,
    remaining: usize,
}

impl<'a, T> RepairIter<'a, T> {
    pub(crate) fn new(repair: &'a Repair<T>) -> Self {
        Self {
            sequence: &repair.sequence,
            rules: &repair.rules,
            values_dedup: &repair.values_dedup,
            first_rule_symbol: repair.values_dedup.len() as u32,
            seq_idx: 0,
            stack: Vec::new(),
            remaining: repair.len(),
        }
    }
}

impl<'a, T> Iterator for RepairIter<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let mut sym = match self.stack.pop() {
            Some(s) => s,
            None => {
                if self.seq_idx >= self.sequence.len() {
                    return None;
                }
                let s = self.sequence[self.seq_idx];
                self.seq_idx += 1;
                s
            }
        };

        while sym >= self.first_rule_symbol {
            let rule_idx = (sym - self.first_rule_symbol) as usize;
            let (left, right) = self.rules[rule_idx];
            self.stack.push(right);
            sym = left;
        }

        self.remaining -= 1;
        Some(&self.values_dedup[sym as usize])
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<T> ExactSizeIterator for RepairIter<'_, T> {}
impl<T> FusedIterator for RepairIter<'_, T> {}

impl<T> Repair<T> {
    /// Returns an iterator over the reconstructed sequence.
    ///
    /// Works both before and after [`compress`](Self::compress) is called,
    /// lazily expanding all rules to reconstruct the original input.
    pub fn iter(&self) -> RepairIter<'_, T> {
        RepairIter::new(self)
    }
}

impl<'a, T> IntoIterator for &'a Repair<T> {
    type Item = &'a T;
    type IntoIter = RepairIter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_iter_empty() {
        let repair = Repair::<char>::new();
        let collected: Vec<&char> = repair.iter().collect();
        assert_eq!(collected.len(), 0);
    }

    #[test]
    fn test_iter_single() {
        let mut repair = Repair::new();
        repair.push('a');
        let collected: Vec<&char> = repair.iter().collect();
        assert_eq!(collected, vec![&'a']);
    }

    #[test]
    fn test_iter_multiple() {
        let mut repair = Repair::new();
        repair.extend(vec!['a', 'b', 'c']);
        let collected: Vec<&char> = repair.iter().collect();
        assert_eq!(collected, vec![&'a', &'b', &'c']);
    }

    #[test]
    fn test_iter_uncompressed() {
        let mut repair = Repair::new();
        repair.extend(vec!['a', 'b', 'a', 'b']);
        // Without compression, should still iterate correctly
        let collected: Vec<&char> = repair.iter().collect();
        assert_eq!(collected, vec![&'a', &'b', &'a', &'b']);
    }

    #[test]
    fn test_iter_compressed() {
        let mut repair = Repair::new();
        repair.extend(vec!['a', 'b', 'a', 'b']);
        repair.compress();
        // After compression, should still reconstruct correctly
        let collected: Vec<&char> = repair.iter().collect();
        assert_eq!(collected, vec![&'a', &'b', &'a', &'b']);
    }

    #[test]
    fn test_iter_with_nested_rules() {
        let mut repair = Repair::new();
        repair.extend("abcabcabcabc".chars());
        repair.compress();
        let collected: String = repair.iter().collect();
        assert_eq!(collected, "abcabcabcabc");
    }

    #[test]
    fn test_iter_exact_size() {
        let mut repair = Repair::new();
        repair.extend("abcabcabcabc".chars());
        repair.compress();

        let mut iter = repair.iter();
        assert_eq!(iter.len(), 12);
        assert_eq!(iter.next(), Some(&'a'));
        assert_eq!(iter.len(), 11);
        assert_eq!(iter.count(), 11);
    }

    #[test]
    fn test_into_iterator() {
        let mut repair = Repair::new();
        repair.extend(vec![1, 2, 3]);
        let collected: Vec<&i32> = (&repair).into_iter().collect();
        assert_eq!(collected, vec![&1, &2, &3]);
    }
}
