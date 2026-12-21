//! SP v1d — Silent Payments on Decaf448 P2ST outputs.
//!
//! Reference implementation of `sp-v1-decaf/spec/spec.md` (spec 03, sp-v1-decaf
//! board): BIP-352 derivation ported to Decaf448 (RFC 9496 — 56-byte canonical
//! `ser_P`, no parity, no negate rules, no cofactor), Golditree P2ST outputs
//! with a two-leaf tree (SP leaf + per-payment NUMS sibling from the pinned
//! H2C_D06), exact-shape input eligibility with the depth-1 canonical-sibling
//! amendment, and the forward-construction scan.
//!
//! Deliberately naive and obvious: correctness over efficiency (spec §0).
//! Curve arithmetic: `ed448-goldilocks` for the decaf448 group and scalars
//! (the RFC 9496 §5.3.4 MAP it does not expose lives in [`field448`], a naive
//! port of the card-04 generator's RFC 9496 core); all protocol logic
//! (Schnorr448SF widths, H2C_D06, tree hashing, eligibility, scan, labels) is
//! hand-written here per the spec.

use ed448_goldilocks::decaf::{CompressedDecaf, DecafPoint};
use ed448_goldilocks::Scalar;
use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, Update, XofReader};

pub mod address;
pub mod field448;
#[cfg(feature = "python")]
pub mod python;
pub mod scan;
#[cfg(test)]
pub mod test_vectors;
pub mod send;

pub use address::{decode_address, encode_address, labeled_b_m, HRP_MAIN, HRP_TEST};
pub use scan::{scanning, spend_privkey, WalletEntry};
pub use send::{
    create_outputs, extract_input, input_hash, input_private_key_sum, outpoint,
    receiver_shared_secret, sum_pubkeys, Recipient, Vin,
};

// ---------------------------------------------------------------- constants

/// 56-byte canonical decaf element serialization (spec §1 `ser_P`).
pub const SER_P_LEN: usize = 56;
/// Scalar serialization width (56 bytes, little-endian).
pub const SCALAR_LEN: usize = 56;
/// Schnorr signature width: 56-byte r || 56-byte s (spec §5, BIP-Schnorr448SF).
pub const SIG_LEN: usize = 2 * SER_P_LEN;
/// P2ST scriptPubKey prefix: OP_2 OP_PUSHBYTES_32 (spec §1).
pub const P2ST_SPK_PREFIX: [u8; 2] = [0x52, 0x20];
/// OP_PUSHBYTES_56 — direct push of the 56-byte decaf key (spec §1).
pub const LEAF_PUSH: u8 = 0x38;
/// OP_CHECK448SIG (LeafScript's redefinition of OP_SUCCESS232).
pub const OP_CHECK448SIG: u8 = 0xE8;
/// Address version 3 = version char 'r' (spec §2, pinned).
pub const ADDR_VERSION: u8 = 3;
/// Scan DoS cap, unchanged from BIP-352 (spec §4 step 3).
pub const K_MAX: u32 = 2323;

/// H2C tag (spec §1 H2C_D06, pinned D-06).
const H2C_TAG: &[u8] = b"SPv1d/PNum";

// ---------------------------------------------------------------- hashing

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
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

/// SHAKE256(data, n) — used by H2C_D06 (112-byte output).
fn shake256(data: &[u8], n: usize) -> Vec<u8> {
    let mut h = sha3::Shake256::default();
    h.update(data);
    let mut reader = h.finalize_xof();
    let mut out = vec![0u8; n];
    reader.read(&mut out);
    out
}

// ---------------------------------------------------------------- tree hashing (carrier, spec §1)

/// Canonical v1d leaf script: 0x38 || ser_P(K) || 0xE8 (58 bytes, spec §1).
pub fn leaf_script(k56: &[u8; SER_P_LEN]) -> [u8; 58] {
    let mut s = [0u8; 58];
    s[0] = LEAF_PUSH;
    s[1..57].copy_from_slice(k56);
    s[57] = OP_CHECK448SIG;
    s
}

/// ScriptLeaf(S) = hash_tag("ScriptLeaf", compact_size(len(S)) || S) — NO
/// leaf-version byte (bip-p2st.md S4). S < 253 bytes here (58-byte leaves).
pub fn script_leaf(script: &[u8]) -> [u8; 32] {
    debug_assert!(script.len() < 253);
    let mut buf = Vec::with_capacity(1 + script.len());
    buf.push(script.len() as u8);
    buf.extend_from_slice(script);
    tagged_hash(b"ScriptLeaf", &buf)
}

/// ScriptBranch(C, D) = hash_tag("ScriptBranch", lex_order(C, D)) — ascending
/// bytewise concat of the two 32-byte digests (bip-p2st.md S5).
pub fn script_branch(c: &[u8; 32], d: &[u8; 32]) -> [u8; 32] {
    let (lo, hi) = if c <= d { (c, d) } else { (d, c) };
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(lo);
    buf[32..].copy_from_slice(hi);
    tagged_hash(b"ScriptBranch", &buf)
}

/// D0: the SP leaf hash for key `k56`.
pub fn d0_hash(k56: &[u8; SER_P_LEN]) -> [u8; 32] {
    script_leaf(&leaf_script(k56))
}

/// H2C_D06(u) — the NUMS point constructor (spec §1, card 01 D-04 + card 02
/// D-06, copied verbatim): tag_hash = SHA256("SPv1d/PNum"); b = SHAKE256(
/// tag_hash || tag_hash || 0x38 || u, 112); P = MAP(b[0:56]) + MAP(b[56:112])
/// (RFC 9496 §5.3.4 verbatim); identity outcome (≈2^-446) = derivation error,
/// fail-closed. Returns the 56-byte ser_P(P_num).
pub fn h2c_d06(u56: &[u8; SER_P_LEN]) -> Option<[u8; SER_P_LEN]> {
    let tag_hash = sha256(H2C_TAG);
    let mut input = Vec::with_capacity(64 + 1 + SER_P_LEN);
    input.extend_from_slice(&tag_hash);
    input.extend_from_slice(&tag_hash);
    input.push(0x38); // compact_size(56)
    input.extend_from_slice(u56);
    let b = shake256(&input, 112);
    let p = field448::derive(&b);
    if field448::is_identity(&p) {
        return None;
    }
    Some(field448::encode_pt(&p))
}

/// D1: the canonical per-payment NUMS leaf hash for key `u = k56` (the sibling
/// provable from the witness alone, spec §3.1 R1'). Returns (D1, P_num); None
/// on the H2C_D06 identity outcome (derivation error, fail-closed).
pub fn nums_leaf(k56: &[u8; SER_P_LEN]) -> Option<([u8; 32], [u8; SER_P_LEN])> {
    let p_num = h2c_d06(k56)?;
    let d1 = script_leaf(&leaf_script(&p_num));
    Some((d1, p_num))
}

/// Canonical v1d output tree (spec §3.2): root = ScriptBranch(D0, D1) with
/// D1 = the NUMS leaf from H2C_D06(ser_P(T)). Returns (root, D1) or None on
/// the H2C_D06 identity outcome (derivation error — senders MUST abort).
pub fn two_leaf_root(k56: &[u8; SER_P_LEN]) -> Option<([u8; 32], [u8; 32])> {
    let (d1, _) = nums_leaf(k56)?;
    let d0 = d0_hash(k56);
    Some((script_branch(&d0, &d1), d1))
}

// ---------------------------------------------------------------- ser_P / decode

/// ser_P: 56-byte canonical decaf encoding (the only point serialization).
pub fn ser_p(p: &DecafPoint) -> [u8; SER_P_LEN] {
    p.compress().0
}

/// The crate's DecafPoint is neither Copy nor Clone — duplicate via the
/// canonical encoding round-trip (naive and obvious; correctness over speed).
pub fn dup_point(p: &DecafPoint) -> DecafPoint {
    CompressedDecaf(p.compress().0)
        .decompress()
        .expect("canonical encoding round-trips")
}

/// RFC 9496 §5.3.1 canonical decode of a 56-byte element (crate-backed;
/// accepts the identity — callers enforce the K ≠ 0x00^56 / identity rules).
pub fn decode_element(k56: &[u8; SER_P_LEN]) -> Option<DecafPoint> {
    CompressedDecaf(*k56).decompress()
}

// ---------------------------------------------------------------- scalars

/// Canonical scalar parse: 56-byte LE, 0 < d < ℓ (spec §3.2 range checks).
pub fn scalar_canonical_le56(b: &[u8; SCALAR_LEN]) -> Option<Scalar> {
    let mut buf57 = [0u8; 57];
    buf57[..SCALAR_LEN].copy_from_slice(b);
    let s = Scalar::from_canonical_bytes(buf57)?;
    if s == Scalar::zero() {
        None
    } else {
        Some(s)
    }
}

/// Scalar from a little-endian byte string of any width ≤ 114 bytes, reduced
/// mod ℓ (the generator's `int.from_bytes(..., 'little') % ℓ`).
pub fn scalar_reduce_le(b: &[u8]) -> Scalar {
    let mut buf = [0u8; 114];
    let n = b.len().min(114);
    buf[..n].copy_from_slice(&b[..n]);
    Scalar::from_bytes_mod_order_wide(&buf)
}

/// Scalar from a 32-byte hash interpreted BIG-endian (the generator's
/// `int.from_bytes(hash, 'big')`): 0 < v < ℓ (any 256-bit value < ℓ); None on
/// zero (spec: fail if input_hash = 0 or ≥ ℓ — checking against ℓ, not n).
pub fn scalar_from_hash32_be(h: &[u8; 32]) -> Option<Scalar> {
    let mut le = [0u8; 32];
    for (i, b) in h.iter().enumerate() {
        le[31 - i] = *b;
    }
    if le == [0u8; 32] {
        return None;
    }
    Some(scalar_reduce_le(&le))
}

/// ser_448: scalar serialized little-endian to 56 bytes.
pub fn ser_scalar(s: &Scalar) -> [u8; SCALAR_LEN] {
    s.to_bytes()
}

// ---------------------------------------------------------------- keys

/// 56-byte canonical encoding of d·G (BIP-Schnorr448Util Algorithm K).
/// None on an invalid scalar (zero or ≥ ℓ) — the reference asserts.
pub fn pubkey_from_privkey(priv56: &[u8; SCALAR_LEN]) -> Option<[u8; SER_P_LEN]> {
    let d = scalar_canonical_le56(priv56)?;
    Some(ser_p(&(d * DecafPoint::generator())))
}

// ---------------------------------------------------------------- Schnorr448SF (spec §5)

/// BIP-Schnorr448SF expandScalar: 4 counter blocks → 112 B LE → mod ℓ.
fn expand_scalar(tag: &[u8], x: &[u8]) -> Scalar {
    let mut b = Vec::with_capacity(128);
    for i in 0..4u8 {
        let mut msg = Vec::with_capacity(x.len() + 1);
        msg.extend_from_slice(x);
        msg.push(i);
        b.extend_from_slice(&tagged_hash(tag, &msg));
    }
    b.truncate(112);
    scalar_reduce_le(&b)
}

/// BIP-Schnorr448Util expand56: (hash(tag, x||0x00) || hash(tag, x||0x01))[0:56].
fn expand56(tag: &[u8], x: &[u8]) -> [u8; SER_P_LEN] {
    let mut msg = Vec::with_capacity(x.len() + 1);
    msg.extend_from_slice(x);
    msg.push(0x00);
    let h0 = tagged_hash(tag, &msg);
    msg[x.len()] = 0x01;
    let h1 = tagged_hash(tag, &msg);
    let mut out = [0u8; SER_P_LEN];
    out[..32].copy_from_slice(&h0);
    out[32..56].copy_from_slice(&h1[..24]);
    out
}

/// BIP-Schnorr448Util Algorithm S (hedged deterministic): 112-byte
/// r || s signature. None on an invalid scalar or a zero nonce/identity R
/// (the reference asserts; probability ≈ 2^-446).
pub fn schnorr_sign_448(
    msg: &[u8],
    sk56: &[u8; SCALAR_LEN],
    aux32: &[u8; 32],
) -> Option<[u8; SIG_LEN]> {
    let d = scalar_canonical_le56(sk56)?;
    let pk = pubkey_from_privkey(sk56)?;
    // t = sk56 XOR expand56("decaf448/schnorr/aux", aux32)
    let aux_exp = expand56(b"decaf448/schnorr/aux", aux32);
    let mut t = [0u8; SCALAR_LEN];
    for (i, b) in t.iter_mut().enumerate() {
        *b = sk56[i] ^ aux_exp[i];
    }
    // k = expandScalar("decaf448/schnorr/nonce", t || pk || msg)
    let mut nonce_input = Vec::with_capacity(2 * SER_P_LEN + msg.len());
    nonce_input.extend_from_slice(&t);
    nonce_input.extend_from_slice(&pk);
    nonce_input.extend_from_slice(msg);
    let k = expand_scalar(b"decaf448/schnorr/nonce", &nonce_input);
    if k == Scalar::zero() {
        return None;
    }
    let r_point = k * DecafPoint::generator();
    let r = ser_p(&r_point);
    // e = expandScalar("decaf448/schnorr/challenge", r || pk || msg)
    let mut chal_input = Vec::with_capacity(2 * SER_P_LEN + msg.len());
    chal_input.extend_from_slice(&r);
    chal_input.extend_from_slice(&pk);
    chal_input.extend_from_slice(msg);
    let e = expand_scalar(b"decaf448/schnorr/challenge", &chal_input);
    let s = k + e * d;
    let mut sig = [0u8; SIG_LEN];
    sig[..SER_P_LEN].copy_from_slice(&r);
    sig[SIG_LEN - SER_P_LEN..].copy_from_slice(&s.to_bytes());
    debug_assert!(schnorr_verify_448(msg, &pk, &sig));
    Some(sig)
}

/// BIP-Schnorr448SF Algorithm V: verify a 112-byte signature against a
/// 56-byte canonical key.
pub fn schnorr_verify_448(msg: &[u8], pk56: &[u8; SER_P_LEN], sig112: &[u8]) -> bool {
    if pk56.len() != SER_P_LEN || sig112.len() != SIG_LEN {
        return false;
    }
    let pub_point = match decode_element(pk56) {
        Some(p) if !is_identity_point(&p) => p,
        _ => return false,
    };
    let mut r = [0u8; SER_P_LEN];
    r.copy_from_slice(&sig112[..SER_P_LEN]);
    let r_point = match decode_element(&r) {
        Some(p) if !is_identity_point(&p) => p,
        _ => return false,
    };
    let mut s_bytes = [0u8; SCALAR_LEN];
    s_bytes.copy_from_slice(&sig112[SIG_LEN - SER_P_LEN..]);
    let s = match scalar_canonical_le56(&s_bytes) {
        Some(s) => s,
        None => return false,
    };
    let mut chal_input = Vec::with_capacity(2 * SER_P_LEN + msg.len());
    chal_input.extend_from_slice(&r);
    chal_input.extend_from_slice(pk56);
    chal_input.extend_from_slice(msg);
    let e = expand_scalar(b"decaf448/schnorr/challenge", &chal_input);
    // s·G == R + e·P
    let lhs = s * DecafPoint::generator();
    let rhs = r_point + e * pub_point;
    lhs.compress() == rhs.compress()
}

/// Identity test via the canonical encoding (0x00^56).
fn is_identity_point(p: &DecafPoint) -> bool {
    *p.compress().as_bytes() == [0u8; SER_P_LEN]
}

// ---------------------------------------------------------------- test helpers

/// Deterministic canonical scalar from a seed (SHAKE256 → 112 B LE → mod ℓ) —
/// the generator's `scalar_from_seed` shape. Test support only.
#[cfg(test)]
pub(crate) fn test_scalar56(seed: &[u8]) -> [u8; SCALAR_LEN] {
    let mut h = sha3::Shake256::default();
    h.update(seed);
    let mut reader = h.finalize_xof();
    let mut buf = [0u8; 112];
    reader.read(&mut buf);
    ser_scalar(&scalar_reduce_le(&buf))
}

// ---------------------------------------------------------------- unit tests

#[cfg(test)]
mod tests {
    use super::*;

    fn test_scalar(seed: &[u8]) -> [u8; SCALAR_LEN] {
        crate::test_scalar56(seed)
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn crate_group_matches_rfc9496() {
        // the crate's basepoint must be the RFC 9496 decaf basepoint
        let g = ser_p(&DecafPoint::generator());
        assert_eq!(g.to_vec(), hex(crate::test_vectors::GEN56), "generator encoding");
        // i·G matches RFC B.1 (spot checks beyond i=0..1)
        let two = Scalar::from(2u32);
        assert_eq!(
            ser_p(&(two * DecafPoint::generator())).to_vec(),
            hex(crate::test_vectors::B1[2])
        );
        // ℓ·G = identity
        let mut l56 = [0u8; 56];
        l56.copy_from_slice(&hex(crate::test_vectors::L_LE56));
        let l = scalar_reduce_le(&l56);
        assert!(is_identity_point(&(l * DecafPoint::generator())));
        // (ℓ−1) + 1 = 0
        let lm1 = l - Scalar::from(1u32);
        assert_eq!(lm1 + Scalar::from(1u32), Scalar::zero());
    }

    #[test]
    fn my_encode_matches_crate_compress() {
        for seed in ["x1", "x2", "x3", "x4", "x5"] {
            let d = scalar_reduce_le(&test_scalar(seed.as_bytes()));
            let p = d * DecafPoint::generator();
            assert_eq!(field448::encode_pt(&field448_pt(&p)).to_vec(), ser_p(&p).to_vec());
        }
    }

    /// Lift a crate point into field448 coordinates via decode for cross-checks.
    fn field448_pt(p: &DecafPoint) -> field448::Pt {
        field448::decode_pt(&ser_p(p)).expect("crate point decodes in field448")
    }

    #[test]
    fn decode_agreement() {
        for seed in ["d1", "d2", "d3"] {
            let d = scalar_reduce_le(&test_scalar(seed.as_bytes()));
            let p = d * DecafPoint::generator();
            let k56 = ser_p(&p);
            let mine = field448::decode_pt(&k56).expect("field448 decode");
            let theirs = decode_element(&k56).expect("crate decode");
            assert!(field448::eq_pt(&mine, &field448_pt(&theirs)));
        }
    }

    #[test]
    fn h2c_d06_matches_card04_vectors() {
        // The five H2C_D06 vectors from card-04's sp-v1-decaf-test-vectors.json
        // (generated by the self-checking decaf448.py reference).
        for (i, (u, expected)) in crate::test_vectors::H2C_D06.iter().enumerate() {
            let mut u56 = [0u8; 56];
            u56.copy_from_slice(&hex(u));
            let got = h2c_d06(&u56).expect("H2C_D06 must succeed (total map)");
            assert_eq!(got.to_vec(), hex(expected), "H2C_D06 vector {i}");
        }
    }

    #[test]
    fn schnorr448_draft_and_util_vectors() {
        let msg0 = hex(crate::test_vectors::MSG0);
        let mut pk = [0u8; 56];
        pk.copy_from_slice(&hex(crate::test_vectors::PK_G));
        assert!(
            schnorr_verify_448(&msg0, &pk, &hex(crate::test_vectors::SIG1)),
            "SF draft vector 1"
        );
        // BIP-Schnorr448Util boundary vector: d = 1 signs to the exact published sig
        let mut sk1 = [0u8; 56];
        sk1[0] = 1;
        let aux = [0u8; 32];
        let sig = schnorr_sign_448(&msg0, &sk1, &aux).expect("signs");
        assert_eq!(sig.to_vec(), hex(crate::test_vectors::SIG1), "Util boundary vector 1 (d=1)");
        // tamper → fail
        let mut bad = sig;
        bad[111] ^= 1;
        assert!(!schnorr_verify_448(&msg0, &pk, &bad));
        // non-canonical s (≥ ℓ) must fail
        let mut bad_s = sig;
        bad_s[56] = 0xff;
        assert!(!schnorr_verify_448(&msg0, &pk, &bad_s));
    }

    #[test]
    fn schnorr448_boundary_d_l_minus_1() {
        let msg = hex(crate::test_vectors::MSG1);
        let mut pk = [0u8; 56];
        pk.copy_from_slice(&hex(crate::test_vectors::PK_NEG));
        assert!(
            schnorr_verify_448(&msg, &pk, &hex(crate::test_vectors::SIG2)),
            "SF draft vector 2"
        );
        let mut sk = [0u8; 56];
        sk.copy_from_slice(&hex(crate::test_vectors::SK_L_MINUS_1));
        let mut aux = [0u8; 32];
        aux.copy_from_slice(&hex(crate::test_vectors::AUX2));
        let sig = schnorr_sign_448(&msg, &sk, &aux).expect("signs");
        assert_eq!(sig.to_vec(), hex(crate::test_vectors::SIG2), "Util boundary vector 2 (d=ℓ−1)");
    }

    #[test]
    fn tree_shapes() {
        let k = test_scalar(b"t3");
        let ls = leaf_script(&k);
        assert_eq!(ls.len(), 58);
        assert_eq!(ls[0], LEAF_PUSH);
        assert_eq!(ls[57], OP_CHECK448SIG);
        let (root, d1) = two_leaf_root(&k).expect("H2C succeeds");
        // depth-0 of the same key is NOT the two-leaf root
        assert_ne!(d0_hash(&k), root);
        // branch is symmetric under lex ordering
        assert_eq!(script_branch(&d1, &d0_hash(&k)), root);
        // nums_leaf round-trip: D1 = ScriptLeaf(0x38 || ser_P(H2C_D06(k)) || 0xE8)
        let (d1b, p_num) = nums_leaf(&k).unwrap();
        assert_eq!(d1b, d1);
        assert_eq!(p_num, h2c_d06(&k).unwrap());
    }

    #[test]
    fn outpoint_and_input_hash_shape() {
        let txid = "0e1ac1c0b1c9a2e5d3f4a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7";
        let op = outpoint(txid, 1);
        assert_eq!(op.len(), 36);
        let raw = hex(txid);
        let mut rev = [0u8; 32];
        for (i, b) in raw.iter().rev().enumerate() {
            rev[i] = *b;
        }
        assert_eq!(&op[..32], &rev);
        assert_eq!(&op[32..], &ser32(1));
        // input_hash selects the lexicographically smallest outpoint
        let op2 = outpoint(txid, 2);
        let a56 = pubkey_from_privkey(&test_scalar(b"t4")).unwrap();
        assert_eq!(input_hash(&[op, op2], &a56), input_hash(&[op2, op], &a56));
    }

    /// Card-required reverse check: the receiver's scan result re-derived
    /// independently — send roots must be found by scanning, and the spend
    /// scalar must satisfy d·G == T with a verifying 112-byte signature.
    #[test]
    fn send_scan_spend_roundtrip() {
        let b_scan_priv = test_scalar(b"scan");
        let b_spend_priv = test_scalar(b"spend");
        let b_scan56 = pubkey_from_privkey(&b_scan_priv).unwrap();
        let b_spend56 = pubkey_from_privkey(&b_spend_priv).unwrap();
        let addr = encode_address(&b_scan56, &b_spend56, HRP_MAIN).unwrap();

        let a1 = test_scalar(b"in1");
        let a2 = test_scalar(b"in2");
        let mut vins = Vec::new();
        for (i, a) in [&a1, &a2].iter().enumerate() {
            let k56 = pubkey_from_privkey(a).unwrap();
            let d0 = d0_hash(&k56);
            let spk = [P2ST_SPK_PREFIX.as_slice(), &d0].concat();
            let script = leaf_script(&k56).to_vec();
            vins.push(Vin {
                spk,
                witness: vec![vec![0x11; 112], vec![], script],
                txid: format!("{i:064x}"),
                vout: 0,
                priv_key: Some(a.to_vec()),
            });
        }
        let ops = [outpoint(&vins[0].txid, 0), outpoint(&vins[1].txid, 0)];
        let recipients = vec![Recipient { address: addr }];
        // send with the §3.2 step-1 sum of ALL eligible input scalars — the
        // receiver derives A from the same sum, so the ECDH must match
        let a_sum = input_private_key_sum(&vins).expect("non-zero sum");
        let roots = create_outputs(&a_sum, &ops, &recipients);
        assert_eq!(roots.len(), 1);

        // scan finds the output; entry shapes are the §5 witness layout
        let keys = [
            extract_input(&vins[0].spk, &vins[0].witness).unwrap(),
            extract_input(&vins[1].spk, &vins[1].witness).unwrap(),
        ];
        let root32 = hex(&roots[0]);
        let mut root_arr = [0u8; 32];
        root_arr.copy_from_slice(&root32);
        let wallet = scanning(
            &b_scan_priv,
            &b_spend_priv,
            &keys,
            &ops,
            &[root_arr],
            &[],
        );
        assert_eq!(wallet.len(), 1);
        let w = &wallet[0];
        assert_eq!(w.leaf_script.len(), 58);
        assert_eq!(w.pub_key.len(), 56);
        assert_eq!(w.sibling.len(), 32);
        // reverse check: spend scalar reproduces T (no negate rule)
        let d = spend_privkey(&b_spend_priv, &b_scan_priv, &w.priv_key_tweak, w.m);
        assert_eq!(pubkey_from_privkey(&d).unwrap(), w.pub_key);
        // the spend signature verifies against the leaf key
        let msg = sha256(b"message");
        let mut aux = [0u8; 32];
        aux.copy_from_slice(&sha256(b"random auxiliary data"));
        let sig = schnorr_sign_448(&msg, &d, &aux).expect("signs");
        assert!(schnorr_verify_448(&msg, &w.pub_key, &sig));
        // and the scanned root matches the sender's
        assert_eq!(w.root, root_arr);
    }
}
