//! Reverse check (impl 05 requirement): the receiver's scan result must be
//! re-derived independently from the sender's construction — sender roots ==
//! roots rebuilt from the scanned wallet entries, and the spend scalar signs
//! for the scanned pub_key. Both unlabeled and labeled (m = 1) flows.

use sp_v1::{
    create_outputs, encode_address, extract_input, input_private_key_sum, labeled_b_m, outpoint,
    pubkey_from_privkey, schnorr_sign_p521, schnorr_verify_p521, scanning, scalar_reduce66,
    ser66, sha256, spend_privkey, two_leaf_root, Recipient, HRP_MAIN, SER_P_LEN, SIG_LEN,
};

type X66 = [u8; SER_P_LEN];

/// sha256(seed) repeated to 66 bytes, reduced mod n — same shape as the
/// vector generator's scalar_from_seed.
fn scalar_from_seed(seed: &[u8]) -> X66 {
    let h = sha256(seed);
    let mut buf = [0u8; SER_P_LEN];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = h[i % 32];
    }
    ser66(&scalar_reduce66(&buf))
}

fn make_vin(txid: &str, vout: u32, priv66: &X66) -> sp_v1::Vin {
    let x66 = pubkey_from_privkey(priv66).expect("valid scalar");
    let d0 = sp_v1::d0_hash(&x66);
    sp_v1::Vin {
        spk: [[0x52, 0x20].as_slice(), &d0].concat(),
        witness: vec![vec![0x11; 132], sp_v1::leaf_script(&x66).to_vec(), vec![0xc1]],
        txid: txid.to_string(),
        vout,
        priv_key: Some(priv66.to_vec()),
    }
}

fn run_reverse(labels: &[u32]) {
    let a1 = scalar_from_seed(b"rev-in-1");
    let a2 = scalar_from_seed(b"rev-in-2");
    let b_scan_priv = scalar_from_seed(b"rev-scan");
    let b_spend_priv = scalar_from_seed(b"rev-spend");

    let b_scan66 = pubkey_from_privkey(&b_scan_priv).unwrap();
    let b_m66 = match labels.first() {
        None => pubkey_from_privkey(&b_spend_priv).unwrap(),
        Some(&m) => labeled_b_m(&b_spend_priv, &b_scan_priv, m).unwrap(),
    };
    let address = encode_address(&b_scan66, &b_m66, HRP_MAIN).expect("encodes");

    // ---- sender (spec §3)
    let vins = vec![
        make_vin(
            "1111111111111111111111111111111111111111111111111111111111111111",
            0,
            &a1,
        ),
        make_vin(
            "2222222222222222222222222222222222222222222222222222222222222222",
            1,
            &a2,
        ),
    ];
    for v in &vins {
        assert!(extract_input(&v.spk, &v.witness).is_some());
    }
    let a_sum = input_private_key_sum(&vins).expect("eligible scalars");
    let ops = vec![
        outpoint(&vins[0].txid, vins[0].vout),
        outpoint(&vins[1].txid, vins[1].vout),
    ];
    let roots = create_outputs(&a_sum, &ops, &[Recipient { address: address.clone() }]);
    assert_eq!(roots.len(), 1, "one output");

    // ---- receiver (spec §4), derived only from the sender's public results
    let pubs: Vec<X66> = vins
        .iter()
        .filter_map(|v| extract_input(&v.spk, &v.witness))
        .collect();
    let wallet = scanning(&b_scan_priv, &b_spend_priv, &pubs, &ops, &roots, labels);
    assert_eq!(wallet.len(), 1, "scan must find the payment");

    let entry = &wallet[0];
    // reverse derivation: the sender's root == two-leaf root of the scanned key
    let (root_from_scan, d1) = two_leaf_root(&entry.pub_key).expect("H2C succeeds");
    assert_eq!(root_from_scan, entry.root);
    assert_eq!(&roots[0], &entry.root);
    // canonical depth-1 spend shape
    assert_eq!(entry.control_block.len(), 33);
    assert_eq!(entry.control_block[0], 0xc1);
    assert_eq!(&entry.control_block[1..], &d1[..]);
    assert_eq!(entry.m, labels.first().copied());

    // ---- spend (spec §5): the scanned entry signs for its own pub_key
    let d = spend_privkey(&b_spend_priv, &b_scan_priv, &entry.priv_key_tweak, entry.m);
    let msg = sha256(b"reverse check message");
    let aux = sha256(b"reverse check aux");
    let sig = schnorr_sign_p521(&msg, &d, &aux).expect("signs");
    assert_eq!(sig.len(), SIG_LEN);
    assert!(
        schnorr_verify_p521(&msg, &entry.pub_key, &sig),
        "spend signature must verify against the scanned pub_key"
    );
}

#[test]
fn reverse_unlabeled() {
    run_reverse(&[]);
}

#[test]
fn reverse_labeled_m1() {
    run_reverse(&[1]);
}

#[test]
fn reverse_labeled_m0_change_label() {
    // the m = 0 change hash label is a genuine label (DELTA.md 4.1)
    run_reverse(&[0]);
}
