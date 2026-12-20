//! Python bindings (`sp_v1` module) — the bridge that makes the card-04
//! vector runner (`~/projects/sp-v1/vectors/run_vectors.py`) import this
//! Rust implementation instead of a Python reference. API parity with the
//! runner's documented contract: raw crypto as bytes, 66-byte x-only keys.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyModule};

use crate::{Recipient, Vin, K_MAX, SER_P_LEN, SIG_LEN};

fn to_x66(v: &[u8]) -> PyResult<[u8; SER_P_LEN]> {
    let mut a = [0u8; SER_P_LEN];
    if v.len() > SER_P_LEN {
        return Err(PyValueError::new_err(format!(
            "expected <= {SER_P_LEN} bytes, got {}",
            v.len()
        )));
    }
    a[SER_P_LEN - v.len()..].copy_from_slice(v);
    Ok(a)
}

fn to_fixed<const N: usize>(v: &[u8]) -> PyResult<[u8; N]> {
    v.try_into()
        .map_err(|_| PyValueError::new_err(format!("expected {N} bytes, got {}", v.len())))
}

fn to_x66_vec(items: &[Vec<u8>]) -> PyResult<Vec<[u8; SER_P_LEN]>> {
    items.iter().map(|p| to_x66(p)).collect()
}

fn to_fixed_vec<const N: usize>(items: &[Vec<u8>]) -> PyResult<Vec<[u8; N]>> {
    items.iter().map(|p| to_fixed(p)).collect()
}

#[pyfunction]
#[pyo3(name = "extract_input")]
fn py_extract_input<'py>(
    py: Python<'py>,
    spk: Vec<u8>,
    witness_items: Vec<Vec<u8>>,
) -> Option<Bound<'py, PyBytes>> {
    crate::extract_input(&spk, &witness_items).map(|x| PyBytes::new(py, &x))
}

fn parse_vin(item: &Bound<'_, PyAny>) -> PyResult<Vin> {
    let dict = item
        .downcast::<PyDict>()
        .map_err(|_| PyValueError::new_err("each vin must be a dict"))?;
    let get = |key: &str| -> PyResult<Bound<'_, PyAny>> {
        dict.get_item(key)?
            .ok_or_else(|| PyValueError::new_err(format!("vin missing key '{key}'")))
    };
    Ok(Vin {
        spk: get("spk")?.extract::<Vec<u8>>()?,
        witness: get("witness")?.extract::<Vec<Vec<u8>>>()?,
        txid: get("txid")?.extract::<String>()?,
        vout: get("vout")?.extract::<u32>()?,
        priv_key: dict
            .get_item("priv")?
            .and_then(|v| v.extract::<Option<Vec<u8>>>().ok())
            .flatten(),
    })
}

#[pyfunction]
#[pyo3(name = "input_private_key_sum")]
fn py_input_private_key_sum<'py>(
    py: Python<'py>,
    vins: &Bound<'_, PyList>,
) -> PyResult<Option<Bound<'py, PyBytes>>> {
    let parsed: Vec<Vin> = vins.iter().map(|item| parse_vin(&item)).collect::<PyResult<_>>()?;
    Ok(crate::input_private_key_sum(&parsed).map(|x| PyBytes::new(py, &x)))
}

#[pyfunction]
#[pyo3(name = "even_y_sum_pubkeys")]
fn py_even_y_sum_pubkeys<'py>(
    py: Python<'py>,
    pubs66: Vec<Vec<u8>>,
) -> PyResult<Option<Bound<'py, PyBytes>>> {
    let keys = to_x66_vec(&pubs66)?;
    Ok(crate::even_y_sum_pubkeys(&keys).map(|x| PyBytes::new(py, &x)))
}

#[pyfunction]
#[pyo3(name = "pubkey_from_privkey")]
fn py_pubkey_from_privkey<'py>(
    py: Python<'py>,
    priv_key: Vec<u8>,
) -> PyResult<Bound<'py, PyBytes>> {
    let pk = crate::pubkey_from_privkey(&to_x66(&priv_key)?)
        .ok_or_else(|| PyValueError::new_err("invalid private scalar"))?;
    Ok(PyBytes::new(py, &pk))
}

#[pyfunction]
#[pyo3(name = "outpoint")]
fn py_outpoint<'py>(py: Python<'py>, txid: &str, vout: u32) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &crate::outpoint(txid, vout))
}

#[pyfunction]
#[pyo3(name = "input_hash")]
fn py_input_hash<'py>(
    py: Python<'py>,
    outpoints: Vec<Vec<u8>>,
    a_sum66: Vec<u8>,
) -> PyResult<Bound<'py, PyBytes>> {
    let ops = to_fixed_vec::<36>(&outpoints)?;
    let ih = crate::input_hash(&ops, &to_x66(&a_sum66)?);
    Ok(PyBytes::new(py, &ih))
}

#[pyfunction]
#[pyo3(name = "receiver_shared_secret")]
fn py_receiver_shared_secret<'py>(
    py: Python<'py>,
    ih: Vec<u8>,
    b_scan_priv: Vec<u8>,
    a_sum66: Vec<u8>,
) -> PyResult<Bound<'py, PyBytes>> {
    let secret = crate::receiver_shared_secret(
        &to_fixed(&ih)?,
        &to_x66(&b_scan_priv)?,
        &to_x66(&a_sum66)?,
    )
    .ok_or_else(|| PyValueError::new_err("shared secret derivation failed"))?;
    Ok(PyBytes::new(py, &secret))
}

fn parse_recipients(items: &Bound<'_, PyList>) -> PyResult<Vec<Recipient>> {
    items
        .iter()
        .map(|item| {
            let dict = item
                .downcast::<PyDict>()
                .map_err(|_| PyValueError::new_err("each recipient must be a dict"))?;
            let address: String = dict
                .get_item("address")?
                .ok_or_else(|| PyValueError::new_err("recipient missing 'address'"))?
                .extract()?;
            Ok(Recipient { address })
        })
        .collect()
}

#[pyfunction]
#[pyo3(name = "create_outputs")]
fn py_create_outputs(
    a_sum_priv: Vec<u8>,
    outpoints: Vec<Vec<u8>>,
    recipients: &Bound<'_, PyList>,
) -> PyResult<Vec<String>> {
    let ops = to_fixed_vec::<36>(&outpoints)?;
    let recips = parse_recipients(recipients)?;
    Ok(crate::create_outputs(&to_x66(&a_sum_priv)?, &ops, &recips)
        .iter()
        .map(hex::encode)
        .collect())
}

#[pyfunction]
#[pyo3(name = "h2c")]
fn py_h2c<'py>(py: Python<'py>, u66: Vec<u8>) -> PyResult<Option<(Bound<'py, PyBytes>, u32)>> {
    Ok(crate::h2c(&to_x66(&u66)?).map(|(p, ctr)| (PyBytes::new(py, &p), ctr)))
}

#[pyfunction]
#[pyo3(name = "labeled_b_m")]
fn py_labeled_b_m<'py>(
    py: Python<'py>,
    b_spend_priv: Vec<u8>,
    b_scan_priv: Vec<u8>,
    m: i64,
) -> PyResult<Bound<'py, PyBytes>> {
    if m < 0 || m > u32::MAX as i64 {
        return Err(PyValueError::new_err("label m out of range"));
    }
    let bm = crate::labeled_b_m(&to_x66(&b_spend_priv)?, &to_x66(&b_scan_priv)?, m as u32)
        .ok_or_else(|| PyValueError::new_err("labeled B_m derivation failed"))?;
    Ok(PyBytes::new(py, &bm))
}

#[pyfunction]
#[pyo3(name = "encode_silent_payment_address", signature = (b_scan, b_m, hrp = "sp"))]
fn py_encode_silent_payment_address(
    b_scan: Vec<u8>,
    b_m: Vec<u8>,
    hrp: &str,
) -> PyResult<String> {
    crate::encode_address(&to_x66(&b_scan)?, &to_x66(&b_m)?, hrp)
        .ok_or_else(|| PyValueError::new_err("address encoding failed"))
}

#[pyfunction]
#[pyo3(name = "decode_silent_payment_address", signature = (address, hrp = "sp"))]
fn py_decode_silent_payment_address<'py>(
    py: Python<'py>,
    address: &str,
    hrp: &str,
) -> Option<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    crate::decode_address(address, hrp)
        .map(|(scan, bm)| (PyBytes::new(py, &scan), PyBytes::new(py, &bm)))
}

#[pyfunction]
#[pyo3(name = "scanning")]
fn py_scanning(
    py: Python<'_>,
    b_scan_priv: Vec<u8>,
    b_spend_priv: Vec<u8>,
    input_pub_keys66: Vec<Vec<u8>>,
    outpoints: Vec<Vec<u8>>,
    outputs_to_check: Vec<Vec<u8>>,
    labels: Vec<i64>,
) -> PyResult<Vec<Bound<'_, PyDict>>> {
    let mut labels_u32 = Vec::with_capacity(labels.len());
    for m in labels {
        if !(0..=u32::MAX as i64).contains(&m) {
            return Err(PyValueError::new_err("label m out of range"));
        }
        labels_u32.push(m as u32);
    }
    let keys = to_x66_vec(&input_pub_keys66)?;
    let ops = to_fixed_vec::<36>(&outpoints)?;
    let outs = to_fixed_vec::<32>(&outputs_to_check)?;
    let wallet = crate::scanning(
        &to_x66(&b_scan_priv)?,
        &to_x66(&b_spend_priv)?,
        &keys,
        &ops,
        &outs,
        &labels_u32,
    );
    wallet
        .iter()
        .map(|w| {
            let d = PyDict::new(py);
            d.set_item("pub_key", PyBytes::new(py, &w.pub_key))?;
            d.set_item("priv_key_tweak", PyBytes::new(py, &w.priv_key_tweak))?;
            d.set_item("m", w.m)?;
            d.set_item("root", PyBytes::new(py, &w.root))?;
            d.set_item("leaf_script", PyBytes::new(py, &w.leaf_script))?;
            d.set_item("control_block", PyBytes::new(py, &w.control_block))?;
            Ok(d)
        })
        .collect()
}

#[pyfunction]
#[pyo3(name = "spend_privkey", signature = (b_spend_priv, b_scan_priv, tweak, m = None))]
fn py_spend_privkey<'py>(
    py: Python<'py>,
    b_spend_priv: Vec<u8>,
    b_scan_priv: Vec<u8>,
    tweak: Vec<u8>,
    m: Option<i64>,
) -> PyResult<Bound<'py, PyBytes>> {
    let m_u32 = match m {
        None => None,
        Some(m) if (0..=u32::MAX as i64).contains(&m) => Some(m as u32),
        Some(_) => return Err(PyValueError::new_err("label m out of range")),
    };
    Ok(PyBytes::new(
        py,
        &crate::spend_privkey(
            &to_x66(&b_spend_priv)?,
            &to_x66(&b_scan_priv)?,
            &to_x66(&tweak)?,
            m_u32,
        ),
    ))
}

#[pyfunction]
#[pyo3(name = "schnorr_sign_p521")]
fn py_schnorr_sign_p521<'py>(
    py: Python<'py>,
    msg: Vec<u8>,
    seckey: Vec<u8>,
    aux: Vec<u8>,
) -> PyResult<Bound<'py, PyBytes>> {
    let sig = crate::schnorr_sign_p521(&msg, &to_x66(&seckey)?, &aux)
        .ok_or_else(|| PyValueError::new_err("signing failed (invalid scalar or zero nonce)"))?;
    assert_eq!(sig.len(), SIG_LEN);
    Ok(PyBytes::new(py, &sig))
}

#[pyfunction]
#[pyo3(name = "schnorr_verify_p521")]
fn py_schnorr_verify_p521(msg: Vec<u8>, pubkey66: Vec<u8>, sig: Vec<u8>) -> bool {
    match to_x66(&pubkey66) {
        Ok(pk) => crate::schnorr_verify_p521(&msg, &pk, &sig),
        Err(_) => false,
    }
}

#[pyfunction]
#[pyo3(name = "lift_x")]
fn py_lift_x<'py>(py: Python<'py>, x66: Vec<u8>) -> Option<Bound<'py, PyBytes>> {
    // even-Y 66-byte x-only serialization of the lifted point = the input
    let key = to_x66(&x66).ok()?;
    crate::lift_x(&key).map(|_| PyBytes::new(py, &key[..]))
}

#[pymodule]
fn sp_v1(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(py_extract_input, module)?)?;
    module.add_function(wrap_pyfunction!(py_input_private_key_sum, module)?)?;
    module.add_function(wrap_pyfunction!(py_even_y_sum_pubkeys, module)?)?;
    module.add_function(wrap_pyfunction!(py_pubkey_from_privkey, module)?)?;
    module.add_function(wrap_pyfunction!(py_outpoint, module)?)?;
    module.add_function(wrap_pyfunction!(py_input_hash, module)?)?;
    module.add_function(wrap_pyfunction!(py_receiver_shared_secret, module)?)?;
    module.add_function(wrap_pyfunction!(py_create_outputs, module)?)?;
    module.add_function(wrap_pyfunction!(py_h2c, module)?)?;
    module.add_function(wrap_pyfunction!(py_labeled_b_m, module)?)?;
    module.add_function(wrap_pyfunction!(py_encode_silent_payment_address, module)?)?;
    module.add_function(wrap_pyfunction!(py_decode_silent_payment_address, module)?)?;
    module.add_function(wrap_pyfunction!(py_scanning, module)?)?;
    module.add_function(wrap_pyfunction!(py_spend_privkey, module)?)?;
    module.add_function(wrap_pyfunction!(py_schnorr_sign_p521, module)?)?;
    module.add_function(wrap_pyfunction!(py_schnorr_verify_p521, module)?)?;
    module.add_function(wrap_pyfunction!(py_lift_x, module)?)?;
    // scan DoS cap, exposed for documentation purposes
    module.add("K_MAX", K_MAX)?;
    Ok(())
}
