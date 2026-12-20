//! Scan (spec §4) and spend (spec §5). Forward construction over the wallet
//! candidates; receivers ALWAYS test both tree shapes (depth-0, then the
//! canonical two-leaf root).

use crate::*;

/// One found payment (what the vector runner calls a wallet entry).
#[derive(Clone, Debug)]
pub struct WalletEntry {
    /// x(T), 66-byte x-only (revealed in leaf0 at spend, §5).
    pub pub_key: X66,
    /// t_k (66-byte scalar).
    pub priv_key_tweak: X66,
    /// Which label candidate matched; None = unlabeled (B_spend).
    pub m: Option<u32>,
    /// The matched root (32-byte P2MR witness program).
    pub root: [u8; 32],
    /// 0x02 || x(T) || 0xac (68 bytes).
    pub leaf_script: [u8; 68],
    /// 0xc1 || D1 (33 bytes, depth-1 canonical spend shape).
    pub control_block: [u8; 33],
}

pub(crate) fn label_scalar(scan66: &X66, m: u32) -> Scalar {
    let h = tagged_hash(b"BIP0352/Label", &[scan66.as_slice(), &ser32(m)].concat());
    let mut buf = [0u8; SER_P_LEN];
    buf[SER_P_LEN - 32..].copy_from_slice(&h);
    scalar_reduce66(&buf)
}

/// Spec §4 candidate loop over SegWit-v2 witness programs. `labels` are the
/// wallet's registered label values (the m = 0 change hash label is a genuine
/// label when registered — DELTA.md 4.1).
pub fn scanning(
    b_scan_priv: &X66,
    b_spend_priv: &X66,
    input_pub_keys: &[X66],
    outpoints: &[[u8; 36]],
    outputs_to_check: &[[u8; 32]],
    labels: &[u32],
) -> Vec<WalletEntry> {
    let b_scan = even_y_scalar(scalar_reduce66(b_scan_priv));
    let b_scan_pt = ProjectivePoint::generator() * b_scan;
    let b_spend = even_y_scalar(scalar_reduce66(b_spend_priv));
    let b_spend_pt = ProjectivePoint::generator() * b_spend;

    // §4 step 1: A = sum of eligible input keys; infinity -> skip the tx
    let mut a_pt = ProjectivePoint::identity();
    for x66 in input_pub_keys {
        let Some(p) = lift_x_proj(x66) else {
            return Vec::new();
        };
        a_pt = a_pt.add(&p);
    }
    if bool::from(a_pt.is_identity()) {
        return Vec::new();
    }
    let a66 = xonly(&a_pt);
    let ih = input_hash(outpoints, &a66);
    let Some(ih_s) = scalar_from_hash32(&ih) else {
        return Vec::new();
    };
    let ecdh = (a_pt * b_scan) * ih_s;
    let e66 = xonly(&ecdh);

    // candidates: unlabeled B_spend FIRST (m = 0/change first per §4), then
    // one hash label per wallet label. Even-Y normalization of the labeled
    // candidate flips its discrete log (DELTA.md 4.2 label-sign erratum).
    let mut cands: Vec<(Option<u32>, ProjectivePoint, Scalar)> = Vec::new();
    cands.push((None, b_spend_pt, b_spend));
    let scan66 = xonly(&b_scan_pt);
    for &m in labels {
        let l_m = label_scalar(&scan66, m);
        let unnorm = b_spend_pt.add(&(ProjectivePoint::generator() * l_m));
        let mut base = b_spend;
        base += &l_m;
        let (b_m, s_m) = if has_even_y(&unnorm) {
            (unnorm, base)
        } else {
            (unnorm.neg(), -base)
        };
        cands.push((Some(m), b_m, s_m));
    }

    let mut outs: Vec<[u8; 32]> = outputs_to_check.to_vec();
    let mut wallet = Vec::new();
    let mut k = 0u32;
    while k < K_MAX {
        let mut msg = Vec::with_capacity(36);
        msg.extend_from_slice(&e66);
        msg.extend_from_slice(&ser32(k));
        let Some(t_k) = scalar_from_hash32(&tagged_hash(b"BIP0352/SharedSecret", &msg)) else {
            break;
        };
        let t_point = ProjectivePoint::generator() * t_k;
        let mut matched = false;
        'outer: for i in 0..outs.len() {
            for (m, b_m, _s_m) in &cands {
                let t = b_m.add(&t_point);
                let xt = xonly(&t);
                let d0 = d0_hash(&xt);
                let two = two_leaf_root(&xt);
                // depth-0 shape test, then the canonical two-leaf root test
                let (hit, root) = if d0 == outs[i] {
                    (true, d0)
                } else {
                    match &two {
                        Some((r, _)) => (*r == outs[i], *r),
                        None => (false, d0),
                    }
                };
                if hit {
                    let mut control_block = [0u8; 33];
                    control_block[0] = CONTROL_DEPTH0;
                    control_block[1..].copy_from_slice(
                        &two.map_or(d0, |(_, d1)| d1),
                    );
                    wallet.push(WalletEntry {
                        pub_key: xt,
                        priv_key_tweak: ser66(&t_k),
                        m: *m,
                        root,
                        leaf_script: leaf_script(&xt),
                        control_block,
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

/// Spec §5 spend scalar: d = s_m + t_k (mod n) with s_m the even-Y scalar of
/// the (labeled) B_m candidate — the label-sign erratum (DELTA.md 4.2) — then
/// even-Y adjusted so x(d·G) = x(T). Label term 0 for the unlabeled (None)
/// candidate.
pub fn spend_privkey(
    b_spend_priv: &X66,
    b_scan_priv: &X66,
    tweak: &X66,
    m: Option<u32>,
) -> X66 {
    let b_spend = even_y_scalar(scalar_reduce66(b_spend_priv));
    let b_spend_pt = ProjectivePoint::generator() * b_spend;
    let s_m = match m {
        None => b_spend,
        Some(m) => {
            let b_scan = even_y_scalar(scalar_reduce66(b_scan_priv));
            let scan66 = xonly(&(ProjectivePoint::generator() * b_scan));
            let l_m = label_scalar(&scan66, m);
            let unnorm = b_spend_pt.add(&(ProjectivePoint::generator() * l_m));
            let mut base = b_spend;
            base += &l_m;
            if has_even_y(&unnorm) {
                base
            } else {
                -base
            }
        }
    };
    let mut d = s_m;
    d += &scalar_reduce66(tweak);
    if !has_even_y(&(ProjectivePoint::generator() * d)) {
        d = -d; // even-Y negate rule at signing (spec §5)
    }
    ser66(&d)
}
