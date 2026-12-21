//! Python bindings (`sp_v1d` module) — the bridge that makes the card-04
//! vector runner (`~/projects/sp-v1-decaf/vectors/run_vectors.py`) import this
//! Rust implementation instead of the Python reference. API parity with the
//! runner's documented contract: raw crypto as bytes, 56-byte canonical
//! decaf keys, little-endian 56-byte scalars.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyModule};

use crate::{Recipient, Vin, K_MAX, SCALAR_LEN, SER_P_LEN};

fn to_scalar56(v: &[u8]) -> PyResult<[u8; SCALAR_LEN]> {
    if v.len() > SCALAR_LEN {
        return Err(PyValueError::new_err(format!(
            "expected <= {SCALAR_LEN} bytes, got {}",
            v.len()
        )));
    }
    // little-endian scalar: short values pad on the right (high bytes)
    let mut a = [0u8; SCALAR_LEN];
    a[..v.len()].copy_from_slice(v);
    Ok(a)
}

fn to_fixed<const N: usize>(v: &[u8]) -> PyResult<[u8; N]> {
    v.try_into()
        .map_err(|_| PyValueError::new_err(format!("expected {N} bytes, got {}", v.len())))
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
#[pyo3(name = "sum_pubkeys")]
fn py_sum_pubkeys<'py>(
    py: Python<'py>,
    keys56: Vec<Vec<u8>>,
) -> PyResult<Option<Bound<'py, PyBytes>>> {
    let keys = to_fixed_vec::<SER_P_LEN>(&keys56)?;
    Ok(crate::sum_pubkeys(&keys).map(|x| PyBytes::new(py, &x)))
}

#[pyfunction]
#[pyo3(name = "pubkey_from_privkey")]
fn py_pubkey_from_privkey<'py>(
    py: Python<'py>,
    priv_key: Vec<u8>,
) -> PyResult<Bound<'py, PyBytes>> {
    let pk = crate::pubkey_from_privkey(&to_scalar56(&priv_key)?)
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
    a_sum56: Vec<u8>,
) -> PyResult<Bound<'py, PyBytes>> {
    let ops = to_fixed_vec::<36>(&outpoints)?;
    let ih = crate::input_hash(&ops, &to_fixed::<SER_P_LEN>(&a_sum56)?);
    Ok(PyBytes::new(py, &ih))
}

#[pyfunction]
#[pyo3(name = "receiver_shared_secret")]
fn py_receiver_shared_secret<'py>(
    py: Python<'py>,
    ih: Vec<u8>,
    b_scan_priv56: Vec<u8>,
    a_sum56: Vec<u8>,
) -> PyResult<Bound<'py, PyBytes>> {
    let secret = crate::receiver_shared_secret(
        &to_fixed::<32>(&ih)?,
        &to_scalar56(&b_scan_priv56)?,
        &to_fixed::<SER_P_LEN>(&a_sum56)?,
    )
    .ok_or_else(|| PyValueError::new_err("shared secret derivation failed"))?;
    Ok(PyBytes::new(py, &secret))
}

fn parse_recipient(item: &Bound<'_, PyAny>) -> PyResult<Recipient> {
    let dict = item
        .downcast::<PyDict>()
        .map_err(|_| PyValueError::new_err("each recipient must be a dict"))?;
    let address = dict
        .get_item("address")?
        .ok_or_else(|| PyValueError::new_err("recipient missing key 'address'"))?
        .extract::<String>()?;
    Ok(Recipient { address })
}

#[pyfunction]
#[pyo3(name = "create_outputs")]
fn py_create_outputs(
    a_priv56: Vec<u8>,
    outpoints: Vec<Vec<u8>>,
    recipients: &Bound<'_, PyList>,
) -> PyResult<Vec<String>> {
    let ops = to_fixed_vec::<36>(&outpoints)?;
    let parsed: Vec<Recipient> = recipients
        .iter()
        .map(|item| parse_recipient(&item))
        .collect::<PyResult<_>>()?;
    Ok(crate::create_outputs(&to_scalar56(&a_priv56)?, &ops, &parsed))
}

#[pyfunction]
#[pyo3(name = "h2c_d06")]
fn py_h2c_d06<'py>(py: Python<'py>, u56: Vec<u8>) -> PyResult<Option<Bound<'py, PyBytes>>> {
    let u = to_fixed::<SER_P_LEN>(&u56)?;
    Ok(crate::h2c_d06(&u).map(|x| PyBytes::new(py, &x)))
}

#[pyfunction]
#[pyo3(name = "labeled_b_m")]
fn py_labeled_b_m<'py>(
    py: Python<'py>,
    b_spend_priv56: Vec<u8>,
    b_scan_priv56: Vec<u8>,
    m: u32,
) -> PyResult<Bound<'py, PyBytes>> {
    let b_m = crate::labeled_b_m(
        &to_scalar56(&b_spend_priv56)?,
        &to_scalar56(&b_scan_priv56)?,
        m,
    )
    .ok_or_else(|| PyValueError::new_err("labeled B_m derivation failed"))?;
    Ok(PyBytes::new(py, &b_m))
}

#[pyfunction]
#[pyo3(name = "encode_silent_payment_address")]
#[pyo3(signature = (b_scan56, b_m56, hrp = "sp"))]
fn py_encode_silent_payment_address(
    b_scan56: Vec<u8>,
    b_m56: Vec<u8>,
    hrp: &str,
) -> PyResult<String> {
    crate::encode_address(
        &to_fixed::<SER_P_LEN>(&b_scan56)?,
        &to_fixed::<SER_P_LEN>(&b_m56)?,
        hrp,
    )
    .ok_or_else(|| PyValueError::new_err("address encoding failed"))
}

#[pyfunction]
#[pyo3(name = "decode_silent_payment_address")]
#[pyo3(signature = (address, hrp = "sp"))]
fn py_decode_silent_payment_address(
    address: &str,
    hrp: &str,
) -> Option<(Vec<u8>, Vec<u8>)> {
    crate::decode_address(address, hrp)
        .map(|(s, m)| (s.to_vec(), m.to_vec()))
}

#[pyfunction]
#[pyo3(name = "scanning")]
fn py_scanning<'py>(
    py: Python<'py>,
    b_scan_priv56: Vec<u8>,
    b_spend_priv56: Vec<u8>,
    input_keys56: Vec<Vec<u8>>,
    outpoints: Vec<Vec<u8>>,
    outputs_to_check: Vec<Vec<u8>>,
    labels: Vec<u32>,
) -> PyResult<Vec<Bound<'py, PyDict>>> {
    let keys = to_fixed_vec::<SER_P_LEN>(&input_keys56)?;
    let ops = to_fixed_vec::<36>(&outpoints)?;
    let outs = to_fixed_vec::<32>(&outputs_to_check)?;
    let wallet = crate::scanning(
        &to_scalar56(&b_scan_priv56)?,
        &to_scalar56(&b_spend_priv56)?,
        &keys,
        &ops,
        &outs,
        &labels,
    );
    Ok(wallet
        .iter()
        .map(|w| {
            let d = PyDict::new(py);
            d.set_item("pub_key", PyBytes::new(py, &w.pub_key)).unwrap();
            d.set_item("priv_key_tweak", PyBytes::new(py, &w.priv_key_tweak))
                .unwrap();
            d.set_item("m", w.m).unwrap();
            d.set_item("root", PyBytes::new(py, &w.root)).unwrap();
            d.set_item("leaf_script", PyBytes::new(py, &w.leaf_script))
                .unwrap();
            d.set_item("sibling", PyBytes::new(py, &w.sibling)).unwrap();
            d
        })
        .collect())
}

#[pyfunction]
#[pyo3(name = "spend_privkey")]
#[pyo3(signature = (b_spend_priv56, b_scan_priv56, tweak56, m = None))]
fn py_spend_privkey<'py>(
    py: Python<'py>,
    b_spend_priv56: Vec<u8>,
    b_scan_priv56: Vec<u8>,
    tweak56: Vec<u8>,
    m: Option<u32>,
) -> PyResult<Bound<'py, PyBytes>> {
    let d = crate::spend_privkey(
        &to_scalar56(&b_spend_priv56)?,
        &to_scalar56(&b_scan_priv56)?,
        &to_scalar56(&tweak56)?,
        m,
    );
    Ok(PyBytes::new(py, &d))
}

#[pyfunction]
#[pyo3(name = "schnorr_sign_448")]
fn py_schnorr_sign_448<'py>(
    py: Python<'py>,
    msg: Vec<u8>,
    sk56: Vec<u8>,
    aux32: Vec<u8>,
) -> PyResult<Bound<'py, PyBytes>> {
    let sig = crate::schnorr_sign_448(
        &msg,
        &to_scalar56(&sk56)?,
        &to_fixed::<32>(&aux32)?,
    )
    .ok_or_else(|| PyValueError::new_err("signing failed"))?;
    Ok(PyBytes::new(py, &sig))
}

#[pyfunction]
#[pyo3(name = "schnorr_verify_448")]
fn py_schnorr_verify_448(msg: Vec<u8>, pk56: Vec<u8>, sig112: Vec<u8>) -> PyResult<bool> {
    Ok(crate::schnorr_verify_448(
        &msg,
        &to_fixed::<SER_P_LEN>(&pk56)?,
        &sig112,
    ))
}

#[pymodule]
fn sp_v1d(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    // constants the runner may inspect
    m.setattr("SER_P_LEN", SER_P_LEN)?;
    m.setattr("SCALAR_LEN", SCALAR_LEN)?;
    m.setattr("SIG_LEN", crate::SIG_LEN)?;
    m.setattr("K_MAX", K_MAX)?;
    m.setattr("ADDR_VERSION", crate::ADDR_VERSION)?;
    m.add_function(wrap_pyfunction!(py_extract_input, m)?)?;
    m.add_function(wrap_pyfunction!(py_input_private_key_sum, m)?)?;
    m.add_function(wrap_pyfunction!(py_sum_pubkeys, m)?)?;
    m.add_function(wrap_pyfunction!(py_pubkey_from_privkey, m)?)?;
    m.add_function(wrap_pyfunction!(py_outpoint, m)?)?;
    m.add_function(wrap_pyfunction!(py_input_hash, m)?)?;
    m.add_function(wrap_pyfunction!(py_receiver_shared_secret, m)?)?;
    m.add_function(wrap_pyfunction!(py_create_outputs, m)?)?;
    m.add_function(wrap_pyfunction!(py_h2c_d06, m)?)?;
    m.add_function(wrap_pyfunction!(py_labeled_b_m, m)?)?;
    m.add_function(wrap_pyfunction!(py_encode_silent_payment_address, m)?)?;
    m.add_function(wrap_pyfunction!(py_decode_silent_payment_address, m)?)?;
    m.add_function(wrap_pyfunction!(py_scanning, m)?)?;
    m.add_function(wrap_pyfunction!(py_spend_privkey, m)?)?;
    m.add_function(wrap_pyfunction!(py_schnorr_sign_448, m)?)?;
    m.add_function(wrap_pyfunction!(py_schnorr_verify_448, m)?)?;
    // keep `py` used (module-level constant wiring above is value-only)
    let _ = py;
    Ok(())
}
