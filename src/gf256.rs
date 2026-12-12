//! GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1 (0x11B; FIPS 197 section 4.2).
//!
//! Written without lookup tables and without branches or indexing that depend on the operands:
//! every call runs the same fixed sequence of shifts, ANDs with masks and XORs. This is a
//! property of the source; it is checked by review and by the absence of tables, not by a timing
//! measurement.

/// The product of `a` and `b`: eight fixed rounds of shift-and-add, the reduction applied through a mask.
#[inline]
pub fn mul(a: u8, b: u8) -> u8 {
    let mut a = a;
    let mut b = b;
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & (b & 1).wrapping_neg();
        let carry = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (0x1b & carry);
        b >>= 1;
    }
    p
}

/// `a` to the power 254, which is the inverse of a nonzero `a` (the multiplicative group has order 255).
/// A fixed chain of seven squarings and six products. `inv(0)` is 0: callers refuse x = 0 and repeated x
/// before they divide (without that refusal a 0 here would silently give a wrong secret).
pub fn inv(a: u8) -> u8 {
    let mut square = mul(a, a);
    let mut result = square;
    for _ in 0..6 {
        square = mul(square, square);
        result = mul(result, square);
    }
    result
}
