//! Constant-time equality for authentication material (MAC digests,
//! passwords, nonces).
//!
//! Every protocol crate that verifies a shared secret over the wire
//! compares fixed material against a locally computed value. A plain
//! `==` on byte slices short-circuits at the first mismatching octet,
//! so the comparison time leaks how many leading octets matched - a
//! remote observer who can measure response timing can bisect the
//! secret one octet at a time. MAC digests must never leak that
//! (RFC 8967 section 2 spells the requirement out for Babel; the other
//! protocols inherit it as hygiene). Passwords that travel in
//! cleartext (OSPF simple password, BFD Simple Password) gain
//! nothing in secrecy but keep the same hygiene: the local secret is
//! no more public for being sent in clear than a digest is.

/// Compare two byte strings in time independent of where they differ.
///
/// The XOR-accumulate scan touches every octet of both inputs and
/// folds the differences into one accumulator, so the answer is
/// revealed only by the final `== 0` - the number of matching leading
/// octets does not shape the runtime. Inputs of different lengths
/// answer `false` before the scan: the length is public on the wire
/// because it rides the enclosing TLV or auth section, so the early
/// return leaks nothing.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::constant_time_eq;

    #[test]
    fn equal_inputs_match() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
    }

    #[test]
    fn any_differing_octet_fails() {
        // A difference in the first, middle and last octet alike
        // must fail the comparison.
        assert!(!constant_time_eq(b"xbcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdxf", b"abcdef"));
        assert!(!constant_time_eq(b"abcdex", b"abcdef"));
    }

    #[test]
    fn differing_lengths_fail_before_the_scan() {
        assert!(!constant_time_eq(b"abc", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abc"));
        assert!(!constant_time_eq(b"", b"a"));
    }
}
