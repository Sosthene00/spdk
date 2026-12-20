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
    /// 66-byte big-endian private scalar, if the wallet holds one.
    pub priv_key: Option<Vec<u8>>,
}

/// A payment recipient (address authoritative, spec §3.2).
#[derive(Clone, Debug)]
pub struct Recipient {
    pub address: String,
}

/// Spec §3.1 exact-shape extraction for P2MR inputs (v1 vectors exercise no
/// other type; legacy/unknown scriptPubKey types return None). Returns the
/// 66-byte x-only even-Y key of an eligible input, else None — skip the
/// input, never the tx (D-03).
pub fn extract_input(spk: &[u8], witness_items: &[Vec<u8>]) -> Option<X66> {
    if spk.len() != 34 || spk[..2] != P2MR_SPK_PREFIX {
        return None;
    }
    let mut w: Vec<&[u8]> = witness_items.iter().map(Vec::as_slice).collect();
    // a. strip an optional annex
    if w.len() >= 4 && !w[w.len() - 1].is_empty() && w[w.len() - 1][0] == 0x50 {
        w.pop();
    }
    // b. need at least leaf + control
    if w.len() < 2 {
        return None;
    }
    // c.
    let control = w[w.len() - 1];
    let leaf = w[w.len() - 2];
    // d. leaf version 0xc0 with mandatory parity bit 1
    if control.is_empty() || control[0] != CONTROL_DEPTH0 {
        return None;
    }
    // e.
    if leaf.len() != 68 {
        return None;
    }
    // f. v1-pinned prefix, 66-byte x-only key on curve, OP_CHECKSIG tail
    if leaf[0] != LEAF_PREFIX || leaf[67] != OP_CHECKSIG {
        return None;
    }
    let mut x66 = [0u8; SER_P_LEN];
    x66.copy_from_slice(&leaf[1..67]);
    lift_x(&x66)?;
    // g. depth / canonical-NUMS-sibling check (D-01 + R1 merged rule)
    let words = control.len() - 1;
    if !words.is_multiple_of(32) {
        return None;
    }
    match words / 32 {
        0 => Some(x66),
        1 => {
            let (p_num, _) = h2c(&x66)?;
            let d1_canon = tapleaf(LEAF_VERSION, &leaf_script(&p_num));
            if control[1..33] == d1_canon[..] {
                Some(x66)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Spec §3.2 step 1: even-Y-negated sum of the eligible inputs' private
/// scalars; None when there are no eligible scalars or the sum is zero.
pub fn input_private_key_sum(vins: &[Vin]) -> Option<X66> {
    let mut acc = Scalar::ZERO;
    let mut any = false;
    for v in vins {
        if extract_input(&v.spk, &v.witness).is_none() {
            continue;
        }
        let Some(priv_key) = &v.priv_key else {
            continue;
        };
        if priv_key.len() > SER_P_LEN {
            continue;
        }
        let mut pb = [0u8; SER_P_LEN];
        pb[SER_P_LEN - priv_key.len()..].copy_from_slice(priv_key);
        let d = even_y_scalar(scalar_reduce66(&pb));
        acc += &d;
        any = true;
    }
    if !any || bool::from(acc.is_zero()) {
        None
    } else {
        Some(ser66(&acc))
    }
}

/// Spec §4 step 1: even-Y sum of P-521 points from 66-byte x-only keys;
/// None if the sum is the point at infinity (skip the tx).
pub fn even_y_sum_pubkeys(pubs66: &[X66]) -> Option<X66> {
    let mut acc = ProjectivePoint::identity();
    for x66 in pubs66 {
        let p = lift_x_proj(x66)?;
        acc = acc.add(&p);
    }
    if bool::from(acc.is_identity()) {
        None
    } else {
        Some(xonly(&acc))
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

/// hash_BIP0352/Inputs(min(outpoints) || ser_P(A)) (spec §3.2 step 2).
pub fn input_hash(outpoints: &[[u8; 36]], a_sum66: &X66) -> [u8; 32] {
    let op_min = outpoints.iter().min().expect("at least one outpoint");
    tagged_hash(b"BIP0352/Inputs", &[op_min.as_slice(), a_sum66].concat())
}

/// Receiver-side ECDH: ser_P(ih · b_scan · A) (spec §4 step 1). Identical to
/// the sender's ih · a · B_scan when A = a·G.
pub fn receiver_shared_secret(ih: &[u8; 32], b_scan_priv: &X66, a_sum66: &X66) -> Option<X66> {
    let b_scan = even_y_scalar(scalar_reduce66(b_scan_priv));
    let a_pt = lift_x_proj(a_sum66)?;
    let ih_s = scalar_from_hash32(ih)?;
    let ecdh = (a_pt * b_scan) * ih_s;
    Some(xonly(&ecdh))
}

/// Spec §3.2 sender derivation. `a_sum_priv` is the even-Y-negated input
/// scalar sum; recipients are grouped by B_scan with the per-B_m k-increment.
/// Senders ALWAYS build the two-leaf tree. Returns the P2MR root per output
/// (output order follows recipient order within each scan-key group).
pub fn create_outputs(
    a_sum_priv: &X66,
    outpoints: &[[u8; 36]],
    recipients: &[Recipient],
) -> Vec<[u8; 32]> {
    let a = scalar_reduce66(a_sum_priv);
    if bool::from(a.is_zero()) {
        return Vec::new();
    }
    let a_pt = ProjectivePoint::generator() * a;
    let a66 = xonly(&a_pt);
    let ih = input_hash(outpoints, &a66);
    let Some(ih_s) = scalar_from_hash32(&ih) else {
        return Vec::new();
    };
    // group by B_scan, preserving recipient order (k increments per B_m)
    let mut groups: Vec<(X66, Vec<X66>)> = Vec::new();
    for r in recipients {
        let Some((scan66, bm66)) = decode_address(&r.address, crate::address::HRP_MAIN) else {
            continue;
        };
        match groups.iter_mut().find(|(s, _)| *s == scan66) {
            Some((_, v)) => v.push(bm66),
            None => groups.push((scan66, vec![bm66])),
        }
    }
    let mut roots = Vec::new();
    for (scan66, bms) in &groups {
        let Some(b_scan) = lift_x_proj(scan66) else {
            continue;
        };
        let ecdh = (b_scan * a) * ih_s;
        let e66 = xonly(&ecdh);
        let mut k = 0u32;
        for bm66 in bms {
            if k >= K_MAX {
                break;
            }
            let Some(b_m) = lift_x_proj(bm66) else {
                continue;
            };
            let mut msg = Vec::with_capacity(36);
            msg.extend_from_slice(&e66);
            msg.extend_from_slice(&ser32(k));
            let Some(t_k) = scalar_from_hash32(&tagged_hash(b"BIP0352/SharedSecret", &msg)) else {
                k += 1;
                continue;
            };
            let t_point = ProjectivePoint::generator() * t_k;
            let t = b_m.add(&t_point);
            let xt = xonly(&t);
            // H2C failure = derivation error: the sender MUST abort the output
            let Some((root, _)) = two_leaf_root(&xt) else {
                k += 1;
                continue;
            };
            roots.push(root);
            k += 1;
        }
    }
    roots
}
