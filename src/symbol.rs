use slotmap::DefaultKey;
use std::hash::{Hash, Hasher};

/// Fast non-cryptographic 64-bit mixer for `SymbolHash`, replacing SipHash (`DefaultHasher`)
/// in `RleGrammar` digram lookups.
struct FastSymbolHasher(u64);

impl Hasher for FastSymbolHasher {
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        let (chunks, remainder) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            let v = u64::from_ne_bytes(chunk);
            h = (h.rotate_left(5) ^ v).wrapping_mul(0x517C_C1B7_2722_0A95);
        }
        for &b in remainder {
            h = (h.rotate_left(5) ^ (b as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
        }
        self.0 = h;
    }

    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
    }

    #[inline(always)]
    fn write_u16(&mut self, i: u16) {
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
    }

    #[inline(always)]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
    }

    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517C_C1B7_2722_0A95);
    }

    #[inline(always)]
    fn write_usize(&mut self, i: usize) {
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
    }

    #[inline(always)]
    fn finish(&self) -> u64 {
        let x = self.0;
        x ^ (x >> 33)
    }
}

/// Symbol types in the Sequitur grammar.
///
/// Replaces the C++ inheritance hierarchy with an enum for zero-cost abstraction.
#[derive(Debug, Clone)]
pub(crate) enum Symbol<T> {
    /// A terminal symbol containing an actual value from the input.
    Value(T),

    /// A reference to a rule (non-terminal).
    RuleRef { rule_id: u32 },

    /// Marks the beginning of a rule definition.
    RuleHead {
        rule_id: u32,
        count: u32,
        tail: DefaultKey,
    },

    /// Marks the end of a rule definition.
    RuleTail,

    /// Marks the beginning of a document sequence.
    DocHead { tail: DefaultKey },

    /// Marks the end of a document sequence.
    DocTail,
}

/// A compact hash representation of a symbol for use in digram index keys.
///
/// Stores a 64-bit hash instead of the full symbol to allow Copy and efficient HashMap usage.
#[derive(Copy, Clone, Hash, Eq, PartialEq, Debug)]
pub(crate) struct SymbolHash(u64);

impl SymbolHash {
    /// Creates a hash from a symbol.
    #[inline]
    pub(crate) fn from_symbol<T: Hash>(symbol: &Symbol<T>) -> Self {
        let mut hasher = FastSymbolHasher(0);
        match symbol {
            Symbol::Value(v) => {
                hasher.write_u8(0);
                v.hash(&mut hasher);
            }
            Symbol::RuleRef { rule_id } => {
                hasher.write_u8(1);
                hasher.write_u32(*rule_id);
            }
            Symbol::RuleHead { rule_id, .. } => {
                hasher.write_u8(2);
                hasher.write_u32(*rule_id);
            }
            Symbol::RuleTail => {
                hasher.write_u8(3);
            }
            Symbol::DocHead { .. } => {
                hasher.write_u8(4);
            }
            Symbol::DocTail => {
                hasher.write_u8(5);
            }
        }
        SymbolHash(hasher.finish())
    }
}

impl<T: Clone> Symbol<T> {
    /// Clones the symbol for use in rule creation.
    ///
    /// Only clones the essential data, not linked list pointers.
    pub(crate) fn clone_symbol(&self) -> Symbol<T> {
        match self {
            Symbol::Value(v) => Symbol::Value(v.clone()),
            Symbol::RuleRef { rule_id } => Symbol::RuleRef { rule_id: *rule_id },
            Symbol::RuleHead {
                rule_id,
                count,
                tail,
            } => Symbol::RuleHead {
                rule_id: *rule_id,
                count: *count,
                tail: *tail,
            },
            Symbol::RuleTail => Symbol::RuleTail,
            Symbol::DocHead { tail } => Symbol::DocHead { tail: *tail },
            Symbol::DocTail => Symbol::DocTail,
        }
    }
}

impl<T: PartialEq> Symbol<T> {
    /// Checks equality with another symbol.
    ///
    /// Used to verify hash matches in digram lookup.
    pub(crate) fn equals(&self, other: &Symbol<T>) -> bool {
        match (self, other) {
            (Symbol::Value(a), Symbol::Value(b)) => a == b,
            (Symbol::RuleRef { rule_id: a }, Symbol::RuleRef { rule_id: b }) => a == b,
            (Symbol::RuleHead { rule_id: a, .. }, Symbol::RuleHead { rule_id: b, .. }) => a == b,
            (Symbol::RuleTail, Symbol::RuleTail) => true,
            (Symbol::DocHead { .. }, Symbol::DocHead { .. }) => true,
            (Symbol::DocTail, Symbol::DocTail) => true,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_symbol_hash_consistency() {
        let sym1 = Symbol::Value('a');
        let sym2 = Symbol::Value('a');
        let sym3 = Symbol::Value('b');

        let hash1 = SymbolHash::from_symbol(&sym1);
        let hash2 = SymbolHash::from_symbol(&sym2);
        let hash3 = SymbolHash::from_symbol(&sym3);

        assert_eq!(hash1, hash2);
        assert_ne!(hash1, hash3);
    }

    #[test]
    fn test_symbol_equality() {
        let sym1 = Symbol::Value(42);
        let sym2 = Symbol::Value(42);
        let sym3 = Symbol::Value(99);

        assert!(sym1.equals(&sym2));
        assert!(!sym1.equals(&sym3));
    }

    #[test]
    fn test_rule_ref_hash() {
        let rule1 = Symbol::<()>::RuleRef { rule_id: 1 };
        let rule2 = Symbol::<()>::RuleRef { rule_id: 1 };
        let rule3 = Symbol::<()>::RuleRef { rule_id: 2 };

        let hash1 = SymbolHash::from_symbol(&rule1);
        let hash2 = SymbolHash::from_symbol(&rule2);
        let hash3 = SymbolHash::from_symbol(&rule3);

        assert_eq!(hash1, hash2);
        assert_ne!(hash1, hash3);
    }
}
