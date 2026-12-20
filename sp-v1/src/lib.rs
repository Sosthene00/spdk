//! SP v1 — Silent Payments on P-521 P2MR outputs.
//!
//! Reference implementation of `sp-v1/spec/spec.md` (spec 03, sp-v1 board):
//! BIP-352 derivation ported to P-521 (66-byte x-only `ser_P`, even-Y negate
//! rules), SegWit-v2 P2MR outputs with a two-leaf tree (SP leaf + per-payment
//! NUMS sibling from the pinned H2C), exact-shape input eligibility with the
//! depth-1 canonical-sibling amendment, and the forward-construction scan.
//!
//! Deliberately naive and obvious: correctness over efficiency (spec §0).
//! P-521 field/group arithmetic comes from the RustCrypto `p521` crate; all
//! protocol logic (Schnorr widths, H2C, tree hashing, eligibility, scan,
//! labels) is hand-written here per the spec.

use p521::elliptic_curve::group::Group;
use p521::elliptic_curve::ops::Reduce;
use p521::elliptic_curve::point::{AffineCoordinates, DecompressPoint};
use p521::elliptic_curve::subtle::{Choice, ConstantTimeEq};
use p521::elliptic_curve::FieldBytes;
use p521::{AffinePoint, NistP521, ProjectivePoint, Scalar};
use sha2::{Digest, Sha256};

pub mod address;
#[cfg(feature = "python")]
pub mod python;
pub mod scan;
pub mod send;

pub use address::{decode_address, encode_address, labeled_b_m, HRP_MAIN, HRP_TEST};
pub use scan::{scanning, spend_privkey, WalletEntry};
pub use send::{
    create_outputs, even_y_sum_pubkeys, extract_input, input_hash, input_private_key_sum,
    outpoint, receiver_shared_secret, Recipient, Vin,
};

// ---------------------------------------------------------------- constants

/// 66-byte x-only point serialization (spec §1 `ser_P`).
pub const SER_P_LEN: usize = 66;
/// Scalar serialization width (66 bytes, big-endian).
pub const SCALAR_LEN: usize = 66;
/// Schnorr signature width: 66-byte r || 66-byte s (spec §5 / OQ-3).
pub const SIG_LEN: usize = 2 * SER_P_LEN;
/// P2MR scriptPubKey prefix: OP_2 OP_PUSHBYTES_32 (spec §1).
pub const P2MR_SPK_PREFIX: [u8; 2] = [0x52, 0x20];
/// Leaf version 0xc0 (BIP-342 tapscript under Waystone leaf semantics).
pub const LEAF_VERSION: u8 = 0xc0;
/// v1-pinned key-type prefix byte (spec §1, D-06).
pub const LEAF_PREFIX: u8 = 0x02;
/// OP_CHECKSIG tail of the canonical leaf script.
pub const OP_CHECKSIG: u8 = 0xac;
/// Depth-0 control block: leaf version 0xc0 with mandatory parity bit 1.
pub const CONTROL_DEPTH0: u8 = 0xc1;
/// Per-payment NUMS constructor iteration cap (spec §1, card 02 §2.h).
pub const H2C_N: u32 = 100;
/// Scan DoS cap, unchanged from BIP-352 (spec §4 step 3).
pub const K_MAX: u32 = 2323;

/// H2C tag (single-SHA256 tag-prepend shape — NOT the BIP-352 tagged hash).
const H2C_TAG: &[u8] = b"SPv1/PNum";

// ---------------------------------------------------------------- hashing

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// BIP-352 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || msg).
pub fn tagged_hash(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let th = sha256(tag);
    let mut buf = Vec::with_capacity(64 + msg.len());
    buf.extend_from_slice(&th);
    buf.extend_from_slice(&th);
    buf.extend_from_slice(msg);
    sha256(&buf)
}

/// 4-byte big-endian serialization (spec §1 `ser_32`).
pub fn ser32(i: u32) -> [u8; 4] {
    i.to_be_bytes()
}

/// Canonical v1 leaf script: 0x02 || x66 || OP_CHECKSIG (68 bytes, spec §1).
pub fn leaf_script(x66: &X66) -> [u8; 68] {
    let mut s = [0u8; 68];
    s[0] = LEAF_PREFIX;
    s[1..67].copy_from_slice(x66);
    s[67] = OP_CHECKSIG;
    s
}

/// TapLeaf(v, script) = tagged_hash("TapLeaf", v || compact_size(len) || script).
pub fn tapleaf(leaf_version: u8, script: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(2 + script.len());
    buf.push(leaf_version);
    debug_assert!(script.len() < 253);
    buf.push(script.len() as u8);
    buf.extend_from_slice(script);
    tagged_hash(b"TapLeaf", &buf)
}

/// TapBranch(C, D) = tagged_hash("TapBranch", min(C, D) || max(C, D)).
pub fn tapbranch(c: &[u8; 32], d: &[u8; 32]) -> [u8; 32] {
    let (lo, hi) = if c <= d { (c, d) } else { (d, c) };
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(lo);
    buf[32..].copy_from_slice(hi);
    tagged_hash(b"TapBranch", &buf)
}

/// D0: the SP leaf hash for key `x66`.
pub fn d0_hash(x66: &X66) -> [u8; 32] {
    tapleaf(LEAF_VERSION, &leaf_script(x66))
}

/// Canonical v1 output tree (spec §3.2): root = TapBranch(D0, D1) with
/// D1 = TapLeaf(0xc0, 0x02 || x(H2C(x66)) || 0xac). Returns (root, D1) or
/// None on H2C exhaustion (derivation error — senders MUST abort the output).
pub fn two_leaf_root(x66: &X66) -> Option<([u8; 32], [u8; 32])> {
    let (p_num, _) = h2c(x66)?;
    let d1 = tapleaf(LEAF_VERSION, &leaf_script(&p_num));
    let d0 = d0_hash(x66);
    Some((tapbranch(&d0, &d1), d1))
}

// ---------------------------------------------------------------- scalars / points

/// 66-byte x-only serialization of a curve point.
pub type X66 = [u8; SER_P_LEN];

fn field_bytes(b: &X66) -> FieldBytes<NistP521> {
    let mut fb = FieldBytes::<NistP521>::default();
    fb.copy_from_slice(b);
    fb
}

/// Reduce a 66-byte big-endian value modulo the group order.
pub fn scalar_reduce66(b: &X66) -> Scalar {
    Scalar::reduce_bytes(&field_bytes(b))
}

/// Parse a canonical scalar (must be < n). None if out of range.
pub fn scalar_canonical(b: &X66) -> Option<Scalar> {
    Option::from(Scalar::from_bytes(&field_bytes(b)))
}

/// Scalar from a 32-byte hash (left-padded); the reference treats these as
/// integers mod n (2^256 < n, so reduction is the identity) and fails on zero.
pub fn scalar_from_hash32(h: &[u8; 32]) -> Option<Scalar> {
    let mut buf = [0u8; SER_P_LEN];
    buf[SER_P_LEN - 32..].copy_from_slice(h);
    let s = scalar_reduce66(&buf);
    if bool::from(s.is_zero()) {
        None
    } else {
        Some(s)
    }
}

/// ser66: a scalar serialized big-endian to 66 bytes.
pub fn ser66(s: &Scalar) -> X66 {
    let mut out = [0u8; SER_P_LEN];
    out.copy_from_slice(&s.to_bytes());
    out
}

/// True when the point's Y coordinate is even (even-Y convention, spec §1).
pub fn has_even_y(p: &ProjectivePoint) -> bool {
    !bool::from(p.to_affine().y_is_odd())
}

/// The scalar `d` or `n - d` whose multiple has even Y (negate rule, spec §1).
pub fn even_y_scalar(d: Scalar) -> Scalar {
    let p = ProjectivePoint::generator() * d;
    if has_even_y(&p) {
        d
    } else {
        -d
    }
}

/// ser_P: 66-byte big-endian x-coordinate (the only point serialization in v1).
pub fn xonly(p: &ProjectivePoint) -> X66 {
    let mut out = [0u8; SER_P_LEN];
    out.copy_from_slice(&p.to_affine().x());
    out
}

/// Even-Y representative of the point with x-coordinate `x66`, or None.
/// Spec §3.1 step f: require x != 0, x < p, the lift (x^3-3x+b)^((p+1)/4)
/// exists (x on curve). Decompression with y-parity 0 yields the even-Y rep.
pub fn lift_x(x66: &X66) -> Option<AffinePoint> {
    if x66 == &[0u8; SER_P_LEN] {
        return None;
    }
    AffinePoint::decompress(&field_bytes(x66), Choice::from(0u8)).into_option()
}

fn lift_x_proj(x66: &X66) -> Option<ProjectivePoint> {
    lift_x(x66).map(ProjectivePoint::from)
}

/// 66-byte x-only public key of a private scalar (even-Y convention).
/// None on an invalid scalar (zero or >= n) — the reference raises.
pub fn pubkey_from_privkey(priv66: &X66) -> Option<X66> {
    let d = scalar_canonical(priv66)?;
    if bool::from(d.is_zero()) {
        return None;
    }
    let p = ProjectivePoint::generator() * d;
    Some(xonly(&even_y_proj(&p)))
}

fn even_y_proj(p: &ProjectivePoint) -> ProjectivePoint {
    if has_even_y(p) {
        *p
    } else {
        p.neg()
    }
}

// ---------------------------------------------------------------- H2C (spec §1, pinned)

/// Pinned H2C NUMS constructor: for counter = 0..N,
/// `t = SHA256(SHA256("SPv1/PNum") || ser_32(counter) || u)`, x_c = t as
/// 256-bit BE int (skip 0), lift `c^((p+1)/4)` (p ≡ 3 mod 4), even-Y rep.
/// Returns (x66 of P_num, counter used) or None on N = 100 exhaustion.
pub fn h2c(u66: &X66) -> Option<(X66, u32)> {
    let tag = sha256(H2C_TAG);
    for counter in 0..H2C_N {
        let mut buf = Vec::with_capacity(36 + SER_P_LEN);
        buf.extend_from_slice(&tag);
        buf.extend_from_slice(&ser32(counter));
        buf.extend_from_slice(u66);
        let t = sha256(&buf);
        if t == [0u8; 32] {
            continue;
        }
        let mut x66 = [0u8; SER_P_LEN];
        x66[SER_P_LEN - 32..].copy_from_slice(&t);
        // Decompress = exactly the spec's lift + QR check, with even-Y parity.
        if lift_x(&x66).is_some() {
            return Some((x66, counter));
        }
    }
    None
}

// ---------------------------------------------------------------- Schnorr (spec §5 / OQ-3)

/// P-521 Schnorr, BIP-340 message shape with 66-byte widths:
/// sig = ser66(r) || ser66(s) = 132 bytes. None on an invalid scalar or a
/// zero nonce (the reference raises).
pub fn schnorr_sign_p521(msg: &[u8], seckey: &X66, aux: &[u8]) -> Option<[u8; SIG_LEN]> {
    let d0 = scalar_canonical(seckey)?;
    if bool::from(d0.is_zero()) {
        return None;
    }
    let pub_point = ProjectivePoint::generator() * d0;
    let d = if has_even_y(&pub_point) { d0 } else { -d0 };
    // t = ser66(d) XOR tagged_hash("BIP0340/aux", aux) truncated to 32 bytes
    // (the reference zips the 66-byte and 32-byte inputs).
    let aux_h = tagged_hash(b"BIP0340/aux", aux);
    let d_bytes = ser66(&d);
    let mut t = [0u8; 32];
    for (i, b) in t.iter_mut().enumerate() {
        *b = d_bytes[i] ^ aux_h[i];
    }
    let mut nonce_input = Vec::with_capacity(32 + msg.len());
    nonce_input.extend_from_slice(&t);
    nonce_input.extend_from_slice(msg);
    let k0h = tagged_hash(b"BIP0340/nonce", &nonce_input);
    let k0 = scalar_from_hash32(&k0h)?;
    let r_point = ProjectivePoint::generator() * k0;
    let k = if has_even_y(&r_point) { k0 } else { -k0 };
    let r = r_point.to_affine().x();
    let mut chal_input = Vec::with_capacity(SIG_LEN + msg.len());
    chal_input.extend_from_slice(&r);
    chal_input.extend_from_slice(&xonly(&pub_point));
    chal_input.extend_from_slice(msg);
    let e = scalar_from_hash32(&tagged_hash(b"BIP0340/challenge", &chal_input))?;
    let mut ed = e;
    ed *= &d;
    let mut s = k;
    s += &ed;
    let mut sig = [0u8; SIG_LEN];
    sig[..SER_P_LEN].copy_from_slice(&r);
    sig[SIG_LEN - SER_P_LEN..].copy_from_slice(&ser66(&s));
    debug_assert!(schnorr_verify_p521(msg, &xonly(&pub_point), &sig));
    Some(sig)
}

/// Verify a 132-byte P-521 Schnorr signature against a 66-byte x-only key.
pub fn schnorr_verify_p521(msg: &[u8], pubkey66: &X66, sig: &[u8]) -> bool {
    if sig.len() != SIG_LEN {
        return false;
    }
    let pub_point = match lift_x_proj(pubkey66) {
        Some(p) => p,
        None => return false,
    };
    let mut r = [0u8; SER_P_LEN];
    r.copy_from_slice(&sig[..SER_P_LEN]);
    if !r_lt_p(&r) {
        return false;
    }
    let s = match scalar_canonical(&sig[SIG_LEN - SER_P_LEN..].try_into().expect("66 bytes")) {
        Some(s) => s,
        None => return false,
    };
    let mut chal_input = Vec::with_capacity(SIG_LEN + msg.len());
    chal_input.extend_from_slice(&r);
    chal_input.extend_from_slice(pubkey66);
    chal_input.extend_from_slice(msg);
    let e = match scalar_from_hash32(&tagged_hash(b"BIP0340/challenge", &chal_input)) {
        Some(e) => e,
        None => return false,
    };
    // R = s*G - e*P ; must be even-Y with x == r.
    let rp = &(ProjectivePoint::generator() * s).add(&(pub_point * -e));
    if bool::from(rp.is_identity()) {
        return false;
    }
    let ra = rp.to_affine();
    bool::from(!ra.y_is_odd()) && bool::from(ra.x().ct_eq(&field_bytes(&r)))
}

/// r < p where p = 2^521 - 1: byte 0 must be 0x00, or 0x01 with the rest
/// strictly below 64 bytes of 0xff (p's own encoding is excluded).
fn r_lt_p(r: &[u8; SER_P_LEN]) -> bool {
    match r[0] {
        0 => true,
        1 => r[1..].iter().any(|&b| b != 0xff),
        _ => false,
    }
}

// ---------------------------------------------------------------- unit tests

#[cfg(test)]
mod tests {
    use super::*;

    /// sha256(seed) repeated to 66 bytes, reduced mod n — same shape as the
    /// vector generator's scalar_from_seed.
    fn test_scalar(seed: &[u8]) -> X66 {
        let h = sha256(seed);
        let mut buf = [0u8; SER_P_LEN];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = h[i % 32];
        }
        ser66(&scalar_reduce66(&buf))
    }

    #[test]
    fn group_arithmetic_and_even_y() {
        let d = test_scalar(b"t1");
        let pk = pubkey_from_privkey(&d).expect("valid scalar");
        // lift_x of the x-only key gives the even-Y point back
        let p = lift_x(&pk).expect("on curve");
        assert!(!bool::from(p.y_is_odd()));
        assert_eq!(p.x()[..], pk[..]);
        // (-d)*G + d*G = infinity (group inverse)
        let dp = ProjectivePoint::generator() * scalar_reduce66(&d);
        let neg = ProjectivePoint::generator() * -scalar_reduce66(&d);
        assert!(bool::from(dp.add(&neg).is_identity()));
    }

    #[test]
    fn schnorr_roundtrip() {
        let d = test_scalar(b"t2");
        let pk = pubkey_from_privkey(&d).expect("valid");
        let msg = sha256(b"message");
        let mut aux = [0u8; SER_P_LEN];
        aux[SER_P_LEN - 32..].copy_from_slice(&sha256(b"random auxiliary data"));
        let sig = schnorr_sign_p521(&msg, &d, &aux).expect("signs");
        assert_eq!(sig.len(), SIG_LEN);
        assert!(schnorr_verify_p521(&msg, &pk, &sig));
        assert!(!schnorr_verify_p521(&sha256(b"other"), &pk, &sig));
        // tampered s must fail
        let mut bad = sig;
        bad[SIG_LEN - 1] ^= 1;
        assert!(!schnorr_verify_p521(&msg, &pk, &bad));
        // r >= p must be rejected
        let mut bad_r = sig;
        bad_r[0] = 0x02;
        assert!(!schnorr_verify_p521(&msg, &pk, &bad_r));
    }

    #[test]
    fn h2c_is_deterministic_and_valid() {
        let h = sha256(b"h2c selfcheck");
        let mut u = [0u8; SER_P_LEN];
        u[SER_P_LEN - 32..].copy_from_slice(&h);
        let (p1, c1) = h2c(&u).expect("H2C succeeds");
        let (p2, c2) = h2c(&u).expect("H2C succeeds");
        assert_eq!((p1, c1), (p2, c2));
        assert!(c1 < H2C_N);
        assert!(lift_x(&p1).is_some(), "P_num must be on curve");
    }

    #[test]
    fn lift_x_rejects_p_and_zero() {
        // X = p itself: reference lift_x returns None (x >= p).
        let mut xp = [0xffu8; SER_P_LEN];
        xp[0] = 0x01;
        assert!(lift_x(&xp).is_none());
        assert!(lift_x(&[0u8; SER_P_LEN]).is_none());
    }

    #[test]
    fn leaf_and_tree_shapes() {
        let x = test_scalar(b"t3");
        let ls = leaf_script(&x);
        assert_eq!(ls.len(), 68);
        assert_eq!(ls[0], LEAF_PREFIX);
        assert_eq!(ls[67], OP_CHECKSIG);
        let (root, d1) = two_leaf_root(&x).expect("H2C succeeds");
        // depth-0 of the same key is NOT the two-leaf root
        assert_ne!(d0_hash(&x), root);
        // branch is symmetric under min/max ordering
        assert_eq!(tapbranch(&d1, &d0_hash(&x)), root);
    }

    #[test]
    fn outpoint_and_input_hash_shape() {
        let txid = "0e1ac1c0b1c9a2e5d3f4a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7";
        let op = outpoint(txid, 1);
        assert_eq!(op.len(), 36);
        let raw = hex::decode(txid).unwrap();
        let mut rev = [0u8; 32];
        for (i, b) in raw.iter().rev().enumerate() {
            rev[i] = *b;
        }
        assert_eq!(&op[..32], &rev);
        assert_eq!(&op[32..], &ser32(1));
        // input_hash selects the lexicographically smallest outpoint
        let op2 = outpoint(txid, 2);
        let a66 = pubkey_from_privkey(&test_scalar(b"t4")).unwrap();
        assert_eq!(input_hash(&[op, op2], &a66), input_hash(&[op2, op], &a66));
    }

    #[test]
    fn extract_input_rejection_modes() {
        let x = test_scalar(b"t5");
        let ls = leaf_script(&x).to_vec();
        let d0 = d0_hash(&x);
        let spk = [P2MR_SPK_PREFIX.as_slice(), &d0].concat();
        // depth-0 exact shape: eligible
        assert_eq!(
            extract_input(&spk, &[vec![0x11; 132], ls.clone(), vec![0xc1]]),
            Some(x)
        );
        // parity-0 control block
        assert_eq!(extract_input(&spk, &[vec![0x11; 132], ls.clone(), vec![0xc0]]), None);
        // wrong prefix byte
        let mut bad_prefix = ls.clone();
        bad_prefix[0] = 0x03;
        assert_eq!(extract_input(&spk, &[vec![0x11; 132], bad_prefix, vec![0xc1]]), None);
        // short leaf (67 bytes)
        assert_eq!(extract_input(&spk, &[vec![0x11; 132], ls[..67].to_vec(), vec![0xc1]]), None);
        // multi-leaf control (65 bytes -> m = 2)
        assert_eq!(
            extract_input(
                &spk,
                &[vec![0x11; 132], ls.clone(), [[0xc1].as_slice(), &[0x00; 64]].concat()]
            ),
            None
        );
        // empty witness
        assert_eq!(extract_input(&spk, &[]), None);
        // depth-1 with non-canonical sibling
        assert_eq!(
            extract_input(&spk, &[vec![0x11; 132], ls, [[0xc1].as_slice(), &[0x00; 32]].concat()]),
            None
        );
    }
}
