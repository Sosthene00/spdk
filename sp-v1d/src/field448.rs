//! Goldilocks field (p = 2^448 − 2^224 − 1) and edwards448 extended-coordinate
//! arithmetic — a naive, line-by-line port of the vector generator's
//! `decaf448.py` (RFC 9496 §5). Used for the H2C_D06 NUMS map (the
//! `ed448-goldilocks` crate does not expose RFC 9496 §5.3.4 MAP) and for the
//! RFC 9496 B.1–B.3 cross-check unit tests. Correctness over efficiency.
//!
//! Field elements are 7 × u64 little-endian limbs, kept reduced (< p).

pub const LIMBS: usize = 7;
/// A Goldilocks field element, little-endian 64-bit limbs, value < p.
pub type Fp = [u64; LIMBS];
/// Extended homogeneous Edwards coordinates (X, Y, Z, T), a = 1, d = −39081.
pub type Pt = (Fp, Fp, Fp, Fp);

// ---------------------------------------------------------------- constants

/// p = 2^448 − 2^224 − 1 (all 448 bits set except bit 224).
pub const P_LIMBS: Fp = [
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xfffffffeffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
];

/// (p − 3) / 4 = 2^446 − 2^222 − 1 — the sqrt_ratio_m1 exponent.
const EXP_P3_DIV_4: Fp = [
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffbfffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x3fffffffffffffff,
];

/// d = −39081 mod p (edwards448 curve constant, RFC 9496 §5.1).
const D: Fp = [
    0xffffffffffff6756,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xfffffffeffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
];
/// ONE_MINUS_D = 39082 (RFC 9496 §5.1).
const ONE_MINUS_D: Fp = [
    0x00000000000098aa,
    0,
    0,
    0,
    0,
    0,
    0,
];
/// ONE_MINUS_TWO_D = 78163 (RFC 9496 §5.1).
const ONE_MINUS_TWO_D: Fp = [
    0x0000000000013153,
    0,
    0,
    0,
    0,
    0,
    0,
];
/// SQRT_MINUS_D (RFC 9496 §5.1).
const SQRT_MINUS_D: Fp = [
    0x9642ef0f45572736,
    0x60337bf6aa20ce52,
    0x839a66f4fd6eded2,
    0x64a2d780968c14ba,
    0xa1f1a7b8a5b8d54b,
    0x3bf68d722fa26aa0,
    0x22d962fbeb24f768,
];
/// INVSQRT_MINUS_D (RFC 9496 §5.1).
const INVSQRT_MINUS_D: Fp = [
    0x53afbb5eb878682c,
    0xefbb2479f19e94f3,
    0xbe707ee2c21fba15,
    0xd6ba56f128a6521a,
    0x5a90950c3a5b27a7,
    0x902be35a0bcac807,
    0x6ef40652e222c057,
];

/// The identity element (0, 1, 1, 0).
pub const IDENT: Pt = ([0; LIMBS], ONE, ONE, [0; LIMBS]);
const ONE: Fp = [1, 0, 0, 0, 0, 0, 0];

// ---------------------------------------------------------------- comparison

/// Three-way bytewise (limb) comparison of two reduced field elements.
fn cmp_fp(a: &Fp, b: &Fp) -> core::cmp::Ordering {
    for i in (0..LIMBS).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    core::cmp::Ordering::Equal
}

pub fn is_zero(a: &Fp) -> bool {
    a.iter().all(|&l| l == 0)
}

// ---------------------------------------------------------------- add / sub

/// a + b mod p (inputs reduced, so the 449-bit sum needs one fold + fixup).
pub fn add_fp(a: &Fp, b: &Fp) -> Fp {
    let mut v = vec![0u64; LIMBS + 1];
    let mut carry = 0u128;
    for i in 0..LIMBS {
        let s = u128::from(a[i]) + u128::from(b[i]) + carry;
        v[i] = s as u64;
        carry = s >> 64;
    }
    v[LIMBS] = carry as u64;
    fold(&mut v)
}

/// −a mod p (a reduced, so p − a never borrows past the top limb).
pub fn neg_fp(a: &Fp) -> Fp {
    if is_zero(a) {
        return [0; LIMBS];
    }
    let mut out = [0u64; LIMBS];
    let mut borrow = 0i128;
    for i in 0..LIMBS {
        let d = i128::from(P_LIMBS[i]) - i128::from(a[i]) - borrow;
        if d < 0 {
            out[i] = (d + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            out[i] = d as u64;
            borrow = 0;
        }
    }
    debug_assert_eq!(borrow, 0, "neg_fp input not reduced");
    out
}

/// a − b mod p, computed as a + (p − b): after a raw borrow the limb result
/// represents (a − b) + 2^448, and 2^448 ≢ 0 (mod p) — it is 2^224 + 1 — so
/// "add p on final borrow" is off by 2^224 + 1. Adding the negation instead
/// lets `fold` do the exact modular reduction.
pub fn sub_fp(a: &Fp, b: &Fp) -> Fp {
    add_fp(a, &neg_fp(b))
}

// ---------------------------------------------------------------- reduction

/// Carry-propagating addition of `src` into `dst` (little-endian limb vectors).
fn add_in_place(dst: &mut Vec<u64>, src: &[u64]) {
    if dst.len() < src.len() {
        dst.resize(src.len(), 0);
    }
    let mut carry = 0u128;
    for i in 0..dst.len().max(src.len()) {
        let s = u128::from(*dst.get(i).unwrap_or(&0))
            + u128::from(*src.get(i).unwrap_or(&0))
            + carry;
        if i < dst.len() {
            dst[i] = s as u64;
        } else {
            dst.push(s as u64);
        }
        carry = s >> 64;
    }
    let mut i = dst.len();
    while carry != 0 {
        if i < dst.len() {
            let s = u128::from(dst[i]) + carry;
            dst[i] = s as u64;
            carry = s >> 64;
        } else {
            dst.push(carry as u64);
            carry = 0;
        }
        i += 1;
    }
}

/// Add `hi · 2^224` into `dst` (hi: little-endian limbs).
fn add_shift_224(dst: &mut Vec<u64>, hi: &[u64]) {
    // hi · 2^224 = hi shifted left by 3.5 limbs: limb i lands at i+3 (low 32)
    // and i+4 (high 32).
    let mut shifted = vec![0u64; hi.len() + 5];
    for (i, &h) in hi.iter().enumerate() {
        shifted[i + 3] |= h << 32;
        shifted[i + 4] |= h >> 32;
    }
    add_in_place(dst, &shifted);
}

/// Reduce a little-endian limb vector mod p, using 2^448 ≡ 2^224 + 1 (mod p):
/// x = lo + hi·2^448 ≡ lo + hi + hi·2^224. Folds until ≤ 7 limbs, then
/// conditionally subtracts p.
fn fold(v: &mut Vec<u64>) -> Fp {
    while v.last() == Some(&0) {
        v.pop();
    }
    let mut guard = 0usize;
    while v.len() > LIMBS {
        guard += 1;
        assert!(guard < 200, "fold did not converge");
        let hi = v[LIMBS..].to_vec();
        let mut w: Vec<u64> = v[..LIMBS].to_vec(); // lo
        add_in_place(&mut w, &hi);                 // + hi
        add_shift_224(&mut w, &hi);                // + hi·2^224
        while w.last() == Some(&0) {
            w.pop();
        }
        *v = w;
    }
    let mut out = [0u64; LIMBS];
    out[..v.len()].copy_from_slice(v);
    // normalize: subtract p while ≥ p (at most a couple of iterations)
    let mut guard2 = 0;
    while cmp_fp(&out, &P_LIMBS) != core::cmp::Ordering::Less {
        guard2 += 1;
        assert!(guard2 < 10, "normalization did not converge");
        // raw limb subtraction: sub_fp would re-enter fold (2^448 ≢ 0 mod p
        // makes the add-p-on-borrow trick wrong anyway)
        let mut borrow = 0i128;
        for i in 0..LIMBS {
            let d = i128::from(out[i]) - i128::from(P_LIMBS[i]) - borrow;
            if d < 0 {
                out[i] = (d + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = d as u64;
                borrow = 0;
            }
        }
        debug_assert_eq!(borrow, 0, "fold normalization underflow");
    }
    out
}

/// Parse a little-endian byte string, reduced mod p (non-canonical accepted,
/// exactly the generator's `int.from_bytes(b, 'little') % p`).
pub fn fp_from_le(b: &[u8]) -> Fp {
    let mut v = vec![0u64; b.len() / 8 + 1];
    for (i, chunk) in b.chunks(8).enumerate() {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        v[i] = u64::from_le_bytes(buf);
    }
    fold(&mut v)
}

/// Serialize to 56 little-endian bytes.
pub fn fp_to_le(a: &Fp) -> [u8; 56] {
    let mut out = [0u8; 56];
    for (i, l) in a.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&l.to_le_bytes());
    }
    out
}

/// True when the element is "negative" per RFC 9496 §2.1 (odd).
fn is_neg(a: &Fp) -> bool {
    a[0] & 1 == 1
}

/// RFC 9496 `ct_abs`: negate odd representatives (p − r for odd r).
fn ct_abs(r: &Fp) -> Fp {
    if is_neg(r) {
        neg_fp(r)
    } else {
        *r
    }
}

// ---------------------------------------------------------------- mul / pow

/// Schoolbook 7×7 multiply into 14 limbs, then fold-reduce mod p.
pub fn mul_fp(a: &Fp, b: &Fp) -> Fp {
    let mut prod = vec![0u64; 2 * LIMBS];
    for i in 0..LIMBS {
        let mut carry = 0u128;
        for j in 0..LIMBS {
            let s = u128::from(a[i]) * u128::from(b[j])
                + u128::from(prod[i + j])
                + carry;
            prod[i + j] = s as u64;
            carry = s >> 64;
        }
        let mut k = i + LIMBS;
        while carry != 0 {
            let s = u128::from(prod[k]) + carry;
            prod[k] = s as u64;
            carry = s >> 64;
            k += 1;
        }
    }
    fold(&mut prod)
}

pub fn sqr_fp(a: &Fp) -> Fp {
    mul_fp(a, a)
}

/// a^exp mod p with `exp` little-endian limbs (square-and-multiply).
pub fn pow_fp(a: &Fp, exp: &Fp) -> Fp {
    let mut result = ONE;
    let mut base = *a;
    for i in 0..LIMBS * 64 {
        if (exp[i / 64] >> (i % 64)) & 1 == 1 {
            result = mul_fp(&result, &base);
        }
        base = sqr_fp(&base);
    }
    result
}

// ---------------------------------------------------------------- RFC 9496 §5.2

/// RFC 9496 §5.2 sqrt_ratio_m1: (was_square, ct_abs(u·(u·v)^((p−3)/4))).
fn sqrt_ratio_m1(u: &Fp, v: &Fp) -> (bool, Fp) {
    let uv = mul_fp(u, v);
    let r = mul_fp(u, &pow_fp(&uv, &EXP_P3_DIV_4));
    let was_square = mul_fp(v, &sqr_fp(&r)) == *u;
    (was_square, ct_abs(&r))
}

/// RFC 9496 §5.3.3 equality of Edwards points (cross-multiplied).
pub fn eq_pt(p: &Pt, q: &Pt) -> bool {
    let lhs = sub_fp(&mul_fp(&p.0, &q.1), &mul_fp(&p.1, &q.0));
    is_zero(&lhs)
}

pub fn is_identity(p: &Pt) -> bool {
    eq_pt(p, &IDENT)
}

// ---------------------------------------------------------------- RFC 9496 §5.3.3 group ops

/// Extended-coords Edwards addition (add-2008-hwcd-3, a = 1, d = −39081) —
/// the generator's `add` verbatim.
pub fn add_pt(p: &Pt, q: &Pt) -> Pt {
    let (x1, y1, z1, t1) = p;
    let (x2, y2, z2, t2) = q;
    let a = mul_fp(x1, x2);
    let b = mul_fp(y1, y2);
    let c = mul_fp(&mul_fp(&mul_fp(t1, &D), t2), &ONE);
    let dd = mul_fp(z1, z2);
    let e = sub_fp(
        &sub_fp(&mul_fp(&add_fp(x1, y1), &add_fp(x2, y2)), &a),
        &b,
    );
    let f = sub_fp(&dd, &c);
    let g = add_fp(&dd, &c);
    let h = sub_fp(&b, &a);
    (
        mul_fp(&e, &f),
        mul_fp(&g, &h),
        mul_fp(&f, &g),
        mul_fp(&e, &h),
    )
}

pub fn negate_pt(p: &Pt) -> Pt {
    (neg_fp(&p.0), p.1, p.2, neg_fp(&p.3))
}

/// Scalar multiplication, k given as little-endian limbs (any width).
pub fn scalarmult(k: &[u64], p: &Pt) -> Pt {
    let mut r = IDENT;
    let mut q = *p;
    let words = k.len();
    for i in 0..words * 64 {
        if (k[i / 64] >> (i % 64)) & 1 == 1 {
            r = add_pt(&r, &q);
        }
        q = add_pt(&q, &q);
    }
    r
}

/// Scalar multiplication with a reduced field-element-width scalar.
pub fn scalarmult_fp(k: &Fp, p: &Pt) -> Pt {
    scalarmult(k, p)
}

// ---------------------------------------------------------------- RFC 9496 §5.3.2/§5.3.1

/// RFC 9496 §5.3.2 `encode`: 56-byte canonical little-endian serialization.
pub fn encode_pt(p: &Pt) -> [u8; 56] {
    let (x0, _y0, z0, t0) = p;
    let u1 = mul_fp(&add_fp(x0, t0), &sub_fp(x0, t0));
    let denom = mul_fp(&mul_fp(&mul_fp(&u1, &ONE_MINUS_D), x0), x0);
    let (_, invsqrt) = sqrt_ratio_m1(&ONE, &denom);
    let ratio = ct_abs(&mul_fp(&mul_fp(&invsqrt, &u1), &SQRT_MINUS_D));
    let u2 = sub_fp(&mul_fp(&mul_fp(&INVSQRT_MINUS_D, &ratio), z0), t0);
    let s = ct_abs(&mul_fp(&mul_fp(&mul_fp(&ONE_MINUS_D, &invsqrt), x0), &u2));
    fp_to_le(&s)
}

/// RFC 9496 §5.3.1 `decode`: canonical 56-byte decoding. None unless length 56,
/// int < p, even, and the square-ratio check passes.
pub fn decode_pt(b: &[u8]) -> Option<Pt> {
    if b.len() != 56 {
        return None;
    }
    let s = fp_from_le(b);
    // fp_from_le reduced mod p — canonicality must be checked on the raw int
    if int_le_ge_p(b) {
        return None;
    }
    if is_neg(&s) {
        return None;
    }
    let ss = sqr_fp(&s);
    let u1 = add_fp(&ONE, &ss);
    let u2 = sub_fp(&sqr_fp(&u1), &mul_fp(&mul_fp(&[4, 0, 0, 0, 0, 0, 0], &D), &ss));
    let (was_square, invsqrt) = sqrt_ratio_m1(&ONE, &mul_fp(&mul_fp(&u2, &u1), &u1));
    if !was_square {
        return None;
    }
    let u3 = ct_abs(&mul_fp(
        &mul_fp(&mul_fp(&add_fp(&s, &s), &invsqrt), &u1),
        &SQRT_MINUS_D,
    ));
    let x = mul_fp(&mul_fp(&mul_fp(&u3, &invsqrt), &u2), &INVSQRT_MINUS_D);
    let y = mul_fp(&mul_fp(&sub_fp(&ONE, &ss), &invsqrt), &u1);
    Some((x, y, ONE, mul_fp(&x, &y)))
}

/// int_le(b) ≥ p on the raw little-endian bytes (canonicality check).
fn int_le_ge_p(b: &[u8]) -> bool {
    if b.len() != 56 {
        return true;
    }
    let pb = fp_to_le(&P_LIMBS);
    for i in (0..56).rev() {
        match b[i].cmp(&pb[i]) {
            core::cmp::Ordering::Greater => return true,
            core::cmp::Ordering::Less => return false,
            core::cmp::Ordering::Equal => continue,
        }
    }
    true // equal to p itself
}

// ---------------------------------------------------------------- RFC 9496 §5.3.4 MAP

/// RFC 9496 §5.3.4 MAP (elligator): the 56-byte input is reduced mod p
/// (non-canonical accepted).
pub fn map(b56: &[u8]) -> Pt {
    let t = fp_from_le(b56);
    let r = neg_fp(&sqr_fp(&t));
    let u0 = mul_fp(&D, &sub_fp(&r, &ONE));
    let u1 = mul_fp(&add_fp(&u0, &ONE), &sub_fp(&u0, &r));
    let (was_square, v) = sqrt_ratio_m1(&ONE_MINUS_TWO_D, &mul_fp(&add_fp(&r, &ONE), &u1));
    let v_prime = if was_square { v } else { mul_fp(&t, &v) };
    let sgn: Fp = if was_square { ONE } else { neg_fp(&ONE) };
    let s = mul_fp(&v_prime, &add_fp(&r, &ONE));
    let w0 = mul_fp(&[2, 0, 0, 0, 0, 0, 0], &ct_abs(&s));
    let w1 = add_fp(&sqr_fp(&s), &ONE);
    let w2 = sub_fp(&sqr_fp(&s), &ONE);
    let w3 = add_fp(
        &mul_fp(
            &mul_fp(&mul_fp(&mul_fp(&v_prime, &s), &sub_fp(&r, &ONE)), &ONE_MINUS_TWO_D),
            &ONE,
        ),
        &sgn,
    );
    (mul_fp(&w0, &w3), mul_fp(&w2, &w1), mul_fp(&w1, &w3), mul_fp(&w0, &w2))
}

/// RFC 9496 §5.3.4 element derivation: MAP(b[0:56]) + MAP(b[56:112]).
pub fn derive(b112: &[u8]) -> Pt {
    add_pt(&map(&b112[..56]), &map(&b112[56..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hx(s: &str) -> Vec<u8> {
        s.split_whitespace().collect::<Vec<_>>().join("")
            .as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn field_basics() {
        // p − 1 + 1 = 0
        let pm1 = sub_fp(&P_LIMBS, &ONE);
        assert_eq!(add_fp(&pm1, &ONE), [0; LIMBS]);
        // (p−1)^2 = 1
        assert_eq!(mul_fp(&pm1, &pm1), ONE);
        // 2^448 ≡ 2^224 + 1
        let two448 = {
            let mut v = vec![0u64; 15];
            v[7] = 1;
            fold(&mut v)
        };
        let two224 = {
            let mut v = vec![0u64; 8];
            v[3] = 1u64 << 32;
            fold(&mut v)
        };
        assert_eq!(two448, add_fp(&two224, &ONE));
    }

    #[test]
    fn rfc9496_b1_encode_table() {
        // B[1] decodes to G; encode(i·G) must reproduce the table (constants
        // generated from the card-04 reference's self-check data).
        let g = decode_pt(&hx(crate::test_vectors::B1[1])).expect("B[1] decodes");
        for i in 0..16u64 {
            let p = scalarmult(&[i], &g);
            assert_eq!(
                encode_pt(&p).to_vec(),
                hx(crate::test_vectors::B1[i as usize]),
                "RFC B.1 vector {i}"
            );
        }
    }

    #[test]
    fn rfc9496_b2_invalid_encodings_rejected() {
        for v in crate::test_vectors::B2 {
            let b = hx(v);
            if b.len() == 56 {
                assert!(decode_pt(&b).is_none(), "B.2 vector must be rejected");
            }
        }
        // identity encodes to 0x00^56 and decodes back
        assert_eq!(encode_pt(&IDENT), [0u8; 56]);
        let ident = decode_pt(&[0u8; 56]).expect("identity decodes");
        assert!(is_identity(&ident));
    }

    #[test]
    fn rfc9496_b3_element_derivation() {
        for (i, (inp, out)) in crate::test_vectors::B3.iter().enumerate() {
            let ib = hx(inp);
            assert_eq!(ib.len(), 112, "B.3 vector {i} length");
            let p = derive(&ib);
            assert_eq!(encode_pt(&p).to_vec(), hx(out), "RFC B.3 vector {i}");
        }
    }

}
