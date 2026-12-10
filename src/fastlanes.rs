//! Portable, auto-vectorizable scalar kernels inspired by FastLanes.
//!
//! Following Afroozeh & Boncz (*The FastLanes Compression Layout*, PVLDB 2023)
//! and SpiralDB's Rust FastLanes port (*Life in the FastLanes*), these kernels
//! eliminate loop-carried control dependencies by operating on fixed-width
//! virtual-register blocks (up to 1024-bit `FLMM1024` lanes) using pure safe
//! scalar Rust and compile-time lane sizing. LLVM automatically lowers these
//! loops to SSE2, AVX2, AVX-512, or ARM NEON instructions (and wide-issue
//! scalar ILP on targets without SIMD) with zero platform-specific intrinsics.

/// Returns the L1-resident vectorized staging chunk size (up to FastLanes'
/// 1024-element vector width, capped to stay within a 16 KiB L1d footprint for
/// wide element types).
#[inline(always)]
pub(crate) const fn vector_chunk_len<T>() -> usize {
    let elem_size = std::mem::size_of::<T>();
    let denom = if elem_size == 0 { 1 } else { elem_size };
    let raw = 16_384 / denom;
    if raw < 64 {
        64
    } else if raw > 1024 {
        1024
    } else {
        raw
    }
}

/// Branchless lane-parallel equality across a fixed `N`-element block.
///
/// With a compile-time trip count `N` and no early exit, LLVM eliminates all
/// bounds checks and auto-vectorizes this loop into SIMD compare + reduce
/// instructions (e.g., `vpcmpeq` + `vpand` + `vpmovmskb` on x86, `cmeq` +
/// `uminv` on ARM NEON).
/// Branchless lane-parallel equality across a fixed `N`-element block.
///
/// Reduces across 4 independent accumulators (`[bool; 4]`) so LLVM's SLP and
/// loop vectorizers emit aligned power-of-2 SIMD comparisons (`pcmpeqd`/`vpcmpeqd`
/// + `pand` + `pmovmskb`) without left-fold skew or bounds checks.
#[inline(always)]
fn block_all_eq<T: Eq, const N: usize>(a: &[T; N], b: &[T; N]) -> bool {
    let (a4, a_rem) = a.as_chunks::<4>();
    let (b4, b_rem) = b.as_chunks::<4>();
    let mut acc = [true; 4];
    let mut i = 0;
    while i < a4.len() {
        acc[0] &= a4[i][0] == b4[i][0];
        acc[1] &= a4[i][1] == b4[i][1];
        acc[2] &= a4[i][2] == b4[i][2];
        acc[3] &= a4[i][3] == b4[i][3];
        i += 1;
    }
    let mut all_eq = (acc[0] & acc[1]) & (acc[2] & acc[3]);
    let mut j = 0;
    while j < a_rem.len() {
        all_eq &= a_rem[j] == b_rem[j];
        j += 1;
    }
    all_eq
}

/// Branchless lane-parallel comparison of a fixed `N`-element block against a
/// broadcast scalar value `val`, reduced across 4 independent lane accumulators
/// for clean power-of-2 SIMD lowering.
#[inline(always)]
fn block_all_eq_val<T: Eq, const N: usize>(a: &[T; N], val: &T) -> bool {
    let (a4, a_rem) = a.as_chunks::<4>();
    let mut acc = [true; 4];
    let mut i = 0;
    while i < a4.len() {
        acc[0] &= a4[i][0] == *val;
        acc[1] &= a4[i][1] == *val;
        acc[2] &= a4[i][2] == *val;
        acc[3] &= a4[i][3] == *val;
        i += 1;
    }
    let mut all_eq = (acc[0] & acc[1]) & (acc[2] & acc[3]);
    let mut j = 0;
    while j < a_rem.len() {
        all_eq &= a_rem[j] == *val;
        j += 1;
    }
    all_eq
}

/// Scans within a block known to contain a mismatch, drilling down through
/// `SMALL`-lane sub-blocks before a final short scalar scan.
#[inline]
fn first_mismatch_within<T: Eq, const SMALL: usize>(a: &[T], b: &[T]) -> usize {
    let len = a.len().min(b.len());
    let (a_chunks, a_rem) = a[..len].as_chunks::<SMALL>();
    let (b_chunks, b_rem) = b[..len].as_chunks::<SMALL>();
    let mut offset = 0usize;
    for (ca, cb) in a_chunks.iter().zip(b_chunks.iter()) {
        if !block_all_eq(ca, cb) {
            for j in 0..SMALL {
                if ca[j] != cb[j] {
                    return offset + j;
                }
            }
        }
        offset += SMALL;
    }
    for j in 0..a_rem.len() {
        if a_rem[j] != b_rem[j] {
            return offset + j;
        }
    }
    len
}

/// Two-tier dependency-free block comparator operating on `BIG`-lane virtual
/// SIMD registers with `SMALL`-lane tail and mismatch refinement.
#[inline]
fn first_mismatch_chunks<T: Eq, const BIG: usize, const SMALL: usize>(a: &[T], b: &[T]) -> usize {
    let len = a.len().min(b.len());
    let (a_big, a_tail) = a[..len].as_chunks::<BIG>();
    let (b_big, b_tail) = b[..len].as_chunks::<BIG>();
    let mut offset = 0usize;
    for (ca, cb) in a_big.iter().zip(b_big.iter()) {
        if !block_all_eq(ca, cb) {
            return offset + first_mismatch_within::<T, SMALL>(ca, cb);
        }
        offset += BIG;
    }
    offset + first_mismatch_within::<T, SMALL>(a_tail, b_tail)
}

/// Finds the first index where `a` and `b` differ (or `a.len().min(b.len())` if
/// all elements match) in a single auto-vectorized pass.
///
/// Uses compile-time virtual-register lane widths sized for FastLanes' 1024-bit
/// `FLMM1024` layout (64x8-bit, 64x16-bit, 32x32-bit, 16x64-bit). For long
/// slices whose start, middle, and end all match, delegates to slice equality
/// (which leverages runtime-dispatched AVX2/AVX-512 `memcmp` on POD types).
#[inline]
pub(crate) fn first_mismatch<T: Eq>(a: &[T], b: &[T]) -> usize {
    let len = a.len().min(b.len());
    if len == 0 {
        return 0;
    }
    let a = &a[..len];
    let b = &b[..len];
    if len >= 128
        && a[0] == b[0]
        && a[len >> 1] == b[len >> 1]
        && a[len - 1] == b[len - 1]
        && a == b
    {
        return len;
    }
    match const { std::mem::size_of::<T>() } {
        1 => first_mismatch_chunks::<T, 64, 16>(a, b),
        2 => first_mismatch_chunks::<T, 64, 8>(a, b),
        4 => first_mismatch_chunks::<T, 32, 8>(a, b),
        8 => first_mismatch_chunks::<T, 16, 8>(a, b),
        _ => first_mismatch_chunks::<T, 8, 4>(a, b),
    }
}

/// Scans within a block known to contain an element != `val`.
#[inline]
fn count_run_within<T: Eq, const SMALL: usize>(slice: &[T], val: &T) -> usize {
    let (chunks, rem) = slice.as_chunks::<SMALL>();
    let mut offset = 0usize;
    for chunk in chunks {
        if !block_all_eq_val(chunk, val) {
            for (j, item) in chunk.iter().enumerate() {
                if item != val {
                    return offset + j;
                }
            }
        }
        offset += SMALL;
    }
    for (j, item) in rem.iter().enumerate() {
        if item != val {
            return offset + j;
        }
    }
    slice.len()
}

#[inline]
fn count_run_chunks<T: Eq, const BIG: usize, const SMALL: usize>(slice: &[T], val: &T) -> usize {
    let (big_chunks, tail) = slice.as_chunks::<BIG>();
    let mut offset = 0usize;
    for chunk in big_chunks {
        if !block_all_eq_val(chunk, val) {
            return offset + count_run_within::<T, SMALL>(chunk, val);
        }
        offset += BIG;
    }
    offset + count_run_within::<T, SMALL>(tail, val)
}

/// Counts the length of the leading contiguous run of elements equal to `val`
/// using dependency-free auto-vectorized virtual-register blocks.
#[inline]
pub(crate) fn count_run_prefix<T: Eq>(slice: &[T], val: &T) -> usize {
    if slice.is_empty() || slice[0] != *val {
        return 0;
    }
    match const { std::mem::size_of::<T>() } {
        1 => count_run_chunks::<T, 64, 16>(slice, val),
        2 => count_run_chunks::<T, 64, 8>(slice, val),
        4 => count_run_chunks::<T, 32, 8>(slice, val),
        8 => count_run_chunks::<T, 16, 8>(slice, val),
        _ => count_run_chunks::<T, 8, 4>(slice, val),
    }
}

/// Computes an 8-bit lane match mask where bit `i` is 1 iff `lanes[i] == target`.
///
/// Branchless fixed-trip-count loop that LLVM auto-vectorizes into a single
/// 256-bit AVX2 (or two 128-bit SSE2/NEON) compare + movemask sequence.
#[inline(always)]
pub(crate) fn match_lanes_8(lanes: &[u32; 8], target: u32) -> u8 {
    let mut mask = 0u8;
    let mut i = 0;
    while i < 8 {
        mask |= ((lanes[i] == target) as u8) << i;
        i += 1;
    }
    mask
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_first_mismatch_u8_all_positions() {
        for len in [0, 1, 7, 8, 15, 16, 17, 63, 64, 65, 127, 128, 129, 300] {
            let a: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let b = a.clone();
            assert_eq!(first_mismatch(&a, &b), len);

            for pos in 0..len {
                let mut m = a.clone();
                m[pos] ^= 1;
                assert_eq!(
                    first_mismatch(&a, &m),
                    pos,
                    "u8 mismatch failed at len={len}, pos={pos}"
                );
            }
        }
    }

    #[test]
    fn test_first_mismatch_u32_all_positions() {
        for len in [0, 1, 8, 31, 32, 33, 128, 200] {
            let a: Vec<u32> = (0..len as u32).map(|i| i * 7 + 3).collect();
            let b = a.clone();
            assert_eq!(first_mismatch(&a, &b), len);

            for pos in 0..len {
                let mut m = a.clone();
                m[pos] ^= 1;
                assert_eq!(
                    first_mismatch(&a, &m),
                    pos,
                    "u32 mismatch failed at len={len}, pos={pos}"
                );
            }
        }
    }

    #[test]
    fn test_first_mismatch_unequal_lengths() {
        let a = [1u32, 2, 3, 4, 5];
        let b = [1u32, 2, 3];
        assert_eq!(first_mismatch(&a, &b), 3);
        assert_eq!(first_mismatch(&b, &a), 3);
    }

    #[test]
    fn test_count_run_prefix_u8_and_u32() {
        for total in [0, 1, 7, 16, 64, 150] {
            for run in 0..=total {
                let mut v = vec![42u8; total];
                if run < total {
                    v[run] = 99;
                }
                assert_eq!(
                    count_run_prefix(&v, &42),
                    run,
                    "u8 run failed for total={total}, run={run}"
                );

                let mut v32 = vec![777u32; total];
                if run < total {
                    v32[run] = 888;
                }
                assert_eq!(
                    count_run_prefix(&v32, &777),
                    run,
                    "u32 run failed for total={total}, run={run}"
                );
            }
        }
    }

    #[test]
    fn test_match_lanes_8() {
        let lanes = [10, 20, 10, 30, 40, 10, 50, 10];
        assert_eq!(match_lanes_8(&lanes, 10), 0b1010_0101);
        assert_eq!(match_lanes_8(&lanes, 20), 0b0000_0010);
        assert_eq!(match_lanes_8(&lanes, 99), 0);
    }
}
