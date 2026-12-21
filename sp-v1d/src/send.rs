//! Send side (spec §3): input eligibility, input-key sums, derivation, output
//! tree construction. All naive/obvious per spec §0.

use crate::*;

/// One transaction input as the vector runner presents it.
#[derive(Clone, Debug)]
pub struct Vin {
    pub spk: Vec<u8>,
    pub witness: Vec<Vec<u8>>,
    pub txid: String,
    pub vout: u32,
    /// 56-byte little-endian private scalar, if the wallet holds one.
    pub priv_key: Option<Vec<u8>>,
}

/// A payment recipient (address authoritative, spec §3.2).
#[derive(Clone, Debug)]
pub struct Recipient {
    pub address: String,
}

/// Spec §3.1 exact-shape extraction for P2ST inputs (v1d vectors exercise no
/// other spend type). Returns the 56-byte canonical decaf key of an eligible
/// input — depth-0 exact shape (empty path) or depth-1 with the canonical NUMS
/// sibling (card 01 D-03 + card 02 R1') — else None: skip the input, never
/// the tx (D-03). P2ST has NO annex: never strip 0x50 elements.
pub fn extract_input(spk: &[u8], witness_items: &[Vec<u8>]) -> Option<[u8; SER_P_LEN]> {
    // P2TR: BIP-352 rule unchanged, but secp256k1 keys cannot fund v1d outputs
    // (wrong curve) — v1d vectors exercise no P2TR inputs; not eligible here.
    if spk.len() == 34 && spk[0] == 0x51 && spk[1] == 0x20 {
        return None;
    }
    if spk.len() != 34 || spk[..2] != P2ST_SPK_PREFIX {
        return None;
    }
    // a. need at least path + script
    if witness_items.len() < 2 {
        return None;
    }
    // b. P2ST layout: script is the TOP element, path beneath it
    let script = &witness_items[witness_items.len() - 1];
    let path = &witness_items[witness_items.len() - 2];
    // c. path bound / shape (fails P2ST consensus anyway; cheap early-out)
    if path.len() > 2048 || !path.len().is_multiple_of(32) {
        return None;
    }
    // d/e/f. depth from path length: 0 = depth-0 exact shape, 32 = depth-1
    // canonical sibling; every other path length is excluded
    if !path.is_empty() && path.len() != 32 {
        return None;
    }
    // g. shared shape checks
    if script.len() != 58 || script[0] != LEAF_PUSH || script[57] != OP_CHECK448SIG {
        return None;
    }
    let mut k56 = [0u8; SER_P_LEN];
    k56.copy_from_slice(&script[1..57]);
    if k56 == [0u8; SER_P_LEN] {
        return None; // identity key rejected
    }
    decode_element(&k56)?; // canonical RFC 9496 decode (A14: strictness is eligibility-critical)
    if path.len() == 32 {
        // card 02 R1' — canonical NUMS-sibling clause, provable from the
        // witness alone: path == D1'(K) (the sibling itself, per the
        // self-consistent §3.1/§5 reading — DELTA.md §4.1)
        let (d1_canon, _) = nums_leaf(&k56)?;
        if path.as_slice() != d1_canon {
            return None;
        }
    }
    // h. eligible
    Some(k56)
}

/// Spec §3.2 step 1: sum of the eligible inputs' private scalars mod ℓ
/// (56-byte LE); None when there are no eligible scalars or the sum is zero.
/// NO negate rule (decaf).
pub fn input_private_key_sum(vins: &[Vin]) -> Option<[u8; SCALAR_LEN]> {
    let mut acc = Scalar::zero();
    let mut any = false;
    for v in vins {
        if extract_input(&v.spk, &v.witness).is_none() {
            continue;
        }
        let Some(priv_key) = &v.priv_key else {
            continue;
        };
        acc = acc + scalar_reduce_le(priv_key);
        any = true;
    }
    if !any || acc == Scalar::zero() {
        None
    } else {
        Some(ser_scalar(&acc))
    }
}

/// Spec §4 step 1: decaf448 group sum of 56-byte canonical keys; None if the
/// sum is the identity (skip the tx).
pub fn sum_pubkeys(keys56: &[[u8; SER_P_LEN]]) -> Option<[u8; SER_P_LEN]> {
    let mut acc = DecafPoint::identity();
    for k56 in keys56 {
        acc = acc + decode_element(k56)?;
    }
    if is_identity_point(&acc) {
        None
    } else {
        Some(ser_p(&acc))
    }
}

/// 36-byte COutPoint: txid little-endian || ser_32(vout).
pub fn outpoint(txid_hex: &str, vout: u32) -> [u8; 36] {
    let mut txid = [0u8; 32];
    let raw = hex::decode(txid_hex).expect("valid txid hex");
    assert_eq!(raw.len(), 32, "txid must be 32 bytes");
    for (i, b) in raw.iter().rev().enumerate() {
        txid[i] = *b;
    }
    let mut op = [0u8; 36];
    op[..32].copy_from_slice(&txid);
    op[32..].copy_from_slice(&ser32(vout));
    op
}

/// hash_BIP0352/Inputs(min(outpoints) || ser_P(A)) (spec §3.2 step 2, D-T1).
pub fn input_hash(outpoints: &[[u8; 36]], a_sum56: &[u8; SER_P_LEN]) -> [u8; 32] {
    let op_min = outpoints.iter().min().expect("at least one outpoint");
    tagged_hash(
        b"BIP0352/Inputs",
        &[op_min.as_slice(), a_sum56.as_slice()].concat(),
    )
}

/// Receiver-side ECDH: ser_P(ih · b_scan · A) (spec §4 step 1). Identical to
/// the sender's ih · a · B_scan when A = a·G.
pub fn receiver_shared_secret(
    ih: &[u8; 32],
    b_scan_priv56: &[u8; SCALAR_LEN],
    a_sum56: &[u8; SER_P_LEN],
) -> Option<[u8; SER_P_LEN]> {
    let b_scan = scalar_reduce_le(b_scan_priv56);
    let a_pt = decode_element(a_sum56)?;
    let ih_s = scalar_from_hash32_be(ih)?;
    let ecdh = ih_s * (b_scan * a_pt);
    Some(ser_p(&ecdh))
}

/// Spec §3.2 sender derivation. `a_priv56` is the input scalar sum (56-byte
/// LE); recipients are grouped by B_scan (decoded from the authoritative
/// address) with the k-increment per output of the group. Senders ALWAYS
/// build the two-leaf tree. Returns the P2ST root hex per output (empty when
/// a = 0 / no recipients / derivation failure).
pub fn create_outputs(
    a_priv56: &[u8; SCALAR_LEN],
    outpoints: &[[u8; 36]],
    recipients: &[Recipient],
) -> Vec<String> {
    let a = scalar_reduce_le(a_priv56);
    if a == Scalar::zero() {
        return Vec::new();
    }
    let a_pt = a * DecafPoint::generator();
    let a56 = ser_p(&a_pt);
    let ih = input_hash(outpoints, &a56);
    let Some(ih_s) = scalar_from_hash32_be(&ih) else {
        return Vec::new();
    };
    // group by B_scan, preserving recipient order
    let mut groups: Vec<([u8; SER_P_LEN], Vec<[u8; SER_P_LEN]>)> = Vec::new();
    for r in recipients {
        let Some((scan56, bm56)) = decode_address(&r.address, crate::address::HRP_MAIN) else {
            continue;
        };
        match groups.iter_mut().find(|(s, _)| *s == scan56) {
            Some((_, v)) => v.push(bm56),
            None => groups.push((scan56, vec![bm56])),
        }
    }
    let mut roots = Vec::new();
    for (scan56, bms) in &groups {
        let Some(b_scan) = decode_element(scan56) else {
            continue;
        };
        let ecdh = ih_s * (a * b_scan);
        let e56 = ser_p(&ecdh);
        let mut k = 0u32;
        for bm56 in bms {
            if k >= K_MAX {
                break;
            }
            let mut msg = Vec::with_capacity(60);
            msg.extend_from_slice(&e56);
            msg.extend_from_slice(&ser32(k));
            let Some(t_k) = scalar_from_hash32_be(&tagged_hash(b"BIP0352/SharedSecret", &msg))
            else {
                k += 1;
                continue;
            };
            let Some(b_m) = decode_element(bm56) else {
                continue;
            };
            let t = b_m + t_k * DecafPoint::generator();
            if is_identity_point(&t) {
                k += 1; // T = identity: derivation error, abort the output
                continue;
            }
            let k56 = ser_p(&t);
            // H2C_D06 identity outcome = derivation error: the sender MUST
            // abort the output (spec §3.2, fail-closed)
            let Some((root, _)) = two_leaf_root(&k56) else {
                k += 1;
                continue;
            };
            roots.push(hex::encode(root));
            k += 1;
        }
    }
    roots
}
