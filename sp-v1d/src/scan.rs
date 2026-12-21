//! Scan (spec §4) and spend (spec §5). Forward construction over the wallet
//! candidates; receivers ALWAYS test both tree shapes (depth-0, then the
//! canonical two-leaf root).

use crate::*;

/// One found payment (what the vector runner calls a wallet entry).
#[derive(Clone, Debug)]
pub struct WalletEntry {
    /// ser_P(T), 56-byte canonical (revealed in leaf0 at spend, §5).
    pub pub_key: [u8; SER_P_LEN],
    /// t_k (56-byte LE scalar).
    pub priv_key_tweak: [u8; SCALAR_LEN],
    /// Which label candidate matched; None = unlabeled (B_spend).
    pub m: Option<u32>,
    /// The matched root (32-byte P2ST witness program).
    pub root: [u8; 32],
    /// 0x38 || ser_P(T) || 0xE8 (58 bytes).
    pub leaf_script: [u8; 58],
    /// D1, the 32-byte NUMS sibling (the depth-1 merkle path element, §5).
    pub sibling: [u8; 32],
}

/// hash_BIP0352/Label(ser_P(B_scan) || ser_32(m)) as a scalar (spec §5; the
/// label-hash input is the 56-byte ser_P per D-T1).
pub(crate) fn label_scalar(scan56: &[u8; SER_P_LEN], m: u32) -> Scalar {
    let h = tagged_hash(b"BIP0352/Label", &[scan56.as_slice(), &ser32(m)].concat());
    scalar_from_hash32_be(&h).expect("label hash < l and non-zero")
}

/// Spec §4 candidate loop over SegWit-v2 witness programs (32-byte P2ST
/// roots). `labels` are the wallet's registered label values; the unlabeled
/// B_spend candidate is tested first (m = 0/change first per §4).
pub fn scanning(
    b_scan_priv56: &[u8; SCALAR_LEN],
    b_spend_priv56: &[u8; SCALAR_LEN],
    input_keys56: &[[u8; SER_P_LEN]],
    outpoints: &[[u8; 36]],
    outputs_to_check: &[[u8; 32]],
    labels: &[u32],
) -> Vec<WalletEntry> {
    let b_scan = scalar_reduce_le(b_scan_priv56);
    let b_scan_pt = b_scan * DecafPoint::generator();
    let scan56 = ser_p(&b_scan_pt);
    let b_spend = scalar_reduce_le(b_spend_priv56);
    let b_spend_pt = b_spend * DecafPoint::generator();

    // §4 step 1: A = sum of eligible input keys; identity -> skip the tx
    let mut a_pt = DecafPoint::identity();
    for k56 in input_keys56 {
        let Some(p) = decode_element(k56) else {
            return Vec::new();
        };
        a_pt = a_pt + p;
    }
    if is_identity_point(&a_pt) {
        return Vec::new();
    }
    let a56 = ser_p(&a_pt);
    let ih = input_hash(outpoints, &a56);
    let Some(ih_s) = scalar_from_hash32_be(&ih) else {
        return Vec::new();
    };
    let ecdh = ih_s * (b_scan * a_pt);
    let e56 = ser_p(&ecdh);

    // candidates: unlabeled B_spend FIRST, then one hash label per wallet
    // label (§4)
    let mut cands: Vec<(Option<u32>, DecafPoint)> = Vec::new();
    cands.push((None, dup_point(&b_spend_pt)));
    for &m in labels {
        let l_m = label_scalar(&scan56, m);
        cands.push((Some(m), dup_point(&b_spend_pt) + l_m * DecafPoint::generator()));
    }

    let mut outs: Vec<[u8; 32]> = outputs_to_check.to_vec();
    let mut wallet = Vec::new();
    let mut k = 0u32;
    while k < K_MAX {
        let mut msg = Vec::with_capacity(60);
        msg.extend_from_slice(&e56);
        msg.extend_from_slice(&ser32(k));
        let Some(t_k) = scalar_from_hash32_be(&tagged_hash(b"BIP0352/SharedSecret", &msg)) else {
            break;
        };
        let t_g = t_k * DecafPoint::generator(); // one scalar mult per k
        let mut matched = false;
        'outer: for i in 0..outs.len() {
            for (m, b_m) in &cands {
                let t = dup_point(b_m) + dup_point(&t_g);
                let k56 = ser_p(&t);
                let d0 = d0_hash(&k56);
                // depth-0 shape test, then the canonical two-leaf root test
                let (hit, root) = if d0 == outs[i] {
                    (true, d0)
                } else {
                    let Some((d1, _)) = nums_leaf(&k56) else {
                        continue; // H2C identity outcome: derivation error
                    };
                    let root = script_branch(&d0, &d1);
                    (root == outs[i], root)
                };
                if hit {
                    // sibling D1 of this T (the §5 depth-1 merkle path element)
                    let (sibling, _) = nums_leaf(&k56).expect("hit implies H2C succeeded");
                    wallet.push(WalletEntry {
                        pub_key: k56,
                        priv_key_tweak: ser_scalar(&t_k),
                        m: *m,
                        root,
                        leaf_script: leaf_script(&k56),
                        sibling,
                    });
                    outs.remove(i);
                    matched = true;
                    k += 1; // rescan: k++ per cryptographic match (BIP-352 rule)
                    break 'outer;
                }
            }
        }
        if !matched {
            break; // early exit (§4)
        }
    }
    wallet
}

/// Spec §5 spend scalar: d = (b_spend + t_k + label) mod ℓ — NO negate rule
/// (decaf): ser_P(d·G) = ser_P(T) identically. Every matched hash-label
/// candidate contributes its label term — m = 0 (the change hash label) is a
/// genuine hash label (case-8 vectors / DELTA.md) — only None (unlabeled
/// B_spend candidate) contributes nothing.
pub fn spend_privkey(
    b_spend_priv56: &[u8; SCALAR_LEN],
    b_scan_priv56: &[u8; SCALAR_LEN],
    tweak56: &[u8; SCALAR_LEN],
    m: Option<u32>,
) -> [u8; SCALAR_LEN] {
    let mut d = scalar_reduce_le(b_spend_priv56) + scalar_reduce_le(tweak56);
    if let Some(m) = m {
        let b_scan = scalar_reduce_le(b_scan_priv56);
        let scan56 = ser_p(&(b_scan * DecafPoint::generator()));
        d = d + label_scalar(&scan56, m);
    }
    ser_scalar(&d)
}
