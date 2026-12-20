//! Silent payment address version 1 (spec §2): Bech32m, HRP sp/tsp, version
//! char 'p', payload ser_P(B_scan) || ser_P(B_m) (132 bytes, 222 chars).
//! Self-contained bech32m (BIP-350) to keep the module dependency-light.

use crate::*;

pub const HRP_MAIN: &str = "sp";
pub const HRP_TEST: &str = "tsp";
/// Address version 1 = version char 'p' (spec §2, pinned).
pub const ADDR_VERSION: u8 = 1;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ u32::from(*v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    let maxv = (1u32 << to) - 1;
    for value in data {
        let v = u32::from(*value);
        if (v >> from) != 0 {
            return None;
        }
        acc = (acc << from) | v;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return None;
    }
    Some(out)
}

/// Encode a v1 silent payment address (bech32m, version char 'p').
pub fn encode_address(b_scan: &X66, b_m: &X66, hrp: &str) -> Option<String> {
    let mut payload = [0u8; 2 * SER_P_LEN];
    payload[..SER_P_LEN].copy_from_slice(b_scan);
    payload[SER_P_LEN..].copy_from_slice(b_m);
    let mut data = convert_bits(&payload, 8, 5, true)?;
    data.insert(0, ADDR_VERSION);
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0; 6]);
    let polymod_v = polymod(&values);
    let chk = polymod_v ^ BECH32M_CONST;
    let mut addr = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    addr.push_str(hrp);
    addr.push('1');
    for d in &data {
        addr.push(CHARSET[*d as usize] as char);
    }
    for i in 0..6 {
        addr.push(CHARSET[((chk >> (5 * (5 - i))) & 31) as usize] as char);
    }
    Some(addr)
}

/// Decode a v1 address. None on any failure: wrong HRP, version char != 'p',
/// corrupt checksum, truncated payload, wrong length, mixed case.
pub fn decode_address(address: &str, hrp: &str) -> Option<(X66, X66)> {
    if address.chars().any(char::is_uppercase) && address.chars().any(char::is_lowercase) {
        return None;
    }
    let addr = address.to_ascii_lowercase();
    let pos = addr.rfind('1')?;
    if pos < 1 || pos + 7 > addr.len() {
        return None;
    }
    if &addr[..pos] != hrp {
        return None;
    }
    let mut data = Vec::with_capacity(addr.len() - pos - 1);
    for c in addr[pos + 1..].bytes() {
        let v = CHARSET.iter().position(|&x| x == c)? as u8;
        data.push(v);
    }
    let chk_len = data.len() - 6;
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(&data);
    if polymod(&values) != BECH32M_CONST {
        return None;
    }
    if data[0] != ADDR_VERSION {
        return None;
    }
    let payload = convert_bits(&data[1..chk_len], 5, 8, false)?;
    if payload.len() != 2 * SER_P_LEN {
        return None;
    }
    let mut b_scan = [0u8; SER_P_LEN];
    let mut b_m = [0u8; SER_P_LEN];
    b_scan.copy_from_slice(&payload[..SER_P_LEN]);
    b_m.copy_from_slice(&payload[SER_P_LEN..]);
    Some((b_scan, b_m))
}

/// Even-Y 66-byte x-only of B_m = B_spend + hash_BIP0352/Label(ser_P(B_scan)
/// || ser_32(m))·G (m = 0 is the change hash label — DELTA.md 4.1).
pub fn labeled_b_m(b_spend_priv: &X66, b_scan_priv: &X66, m: u32) -> Option<X66> {
    let b_spend = even_y_scalar(scalar_reduce66(b_spend_priv));
    let b_spend_pt = ProjectivePoint::generator() * b_spend;
    let b_scan = even_y_scalar(scalar_reduce66(b_scan_priv));
    let scan66 = xonly(&(ProjectivePoint::generator() * b_scan));
    let l_m = crate::scan::label_scalar(&scan66, m);
    let b_m = b_spend_pt.add(&(ProjectivePoint::generator() * l_m));
    Some(xonly(&even_y_proj(&b_m)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_roundtrip_and_failures() {
        let scan = [7u8; SER_P_LEN];
        let spend = [9u8; SER_P_LEN];
        let addr = encode_address(&scan, &spend, HRP_MAIN).expect("encodes");
        assert!(addr.starts_with("sp1p"));
        assert_eq!(addr.len(), 222, "132-byte payload -> 222 chars");
        let decoded = decode_address(&addr, HRP_MAIN).expect("decodes");
        assert_eq!(decoded.0, scan);
        assert_eq!(decoded.1, spend);
        // wrong HRP
        assert!(decode_address(&addr, HRP_TEST).is_none());
        // testnet HRP encodes one char longer (223)
        let taddr = encode_address(&scan, &spend, HRP_TEST).expect("encodes");
        assert!(taddr.starts_with("tsp1p"));
        assert_eq!(taddr.len(), 223);
        // corrupt checksum
        let mut bad = addr.clone();
        bad.replace_range(addr.len() - 1.., if addr.ends_with('q') { "r" } else { "q" });
        assert!(decode_address(&bad, HRP_MAIN).is_none());
        // truncated
        assert!(decode_address(&addr[..addr.len() - 1], HRP_MAIN).is_none());
        // a v0-style short payload must not decode as v1: build a bech32m
        // address with version 0 and a 66-byte payload
        let short = encode_raw_v0(&scan, HRP_MAIN);
        assert!(decode_address(&short, HRP_MAIN).is_none());
    }

    fn encode_raw_v0(payload66: &[u8], hrp: &str) -> String {
        let mut data = convert_bits(payload66, 8, 5, true).unwrap();
        data.insert(0, 0);
        let mut values = hrp_expand(hrp);
        values.extend_from_slice(&data);
        values.extend_from_slice(&[0; 6]);
        let chk = polymod(&values) ^ BECH32M_CONST;
        let mut addr = format!("{hrp}1");
        for d in &data {
            addr.push(CHARSET[*d as usize] as char);
        }
        for i in 0..6 {
            addr.push(CHARSET[((chk >> (5 * (5 - i))) & 31) as usize] as char);
        }
        addr
    }
}
