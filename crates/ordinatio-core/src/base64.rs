//! Standard padded Base64, and a byte container that travels as Base64 in JSON.

use crate::json::{Json, JsonCodec, JsonError};

const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = c.iter().fold(0u32, |a, &b| a << 8 | u32::from(b)) << (8 * (3 - c.len()));
        for i in 0..4 {
            out.push(if i <= c.len() { A[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    out
}

pub fn decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let body = s.strip_suffix("==").or_else(|| s.strip_suffix('=')).unwrap_or(s);
    const VALUE: [u8; 256] = {
        let mut t = [255; 256];
        let mut i = 0;
        while i < 64 {
            t[A[i] as usize] = i as u8;
            i += 1;
        }
        t
    };
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0);
    for b in body.bytes() {
        let v = u32::from(VALUE[b as usize]);
        if v > 63 {
            return None;
        }
        acc = (acc << 6 | v) & 0xFFFF;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // Leftover bits must be zero, so each byte string has exactly one encoding.
    (acc & ((1 << bits) - 1) == 0).then_some(out)
}

/// The form for tokens and addresses: other characters for `+` and `/`, no padding.
pub fn encode_url(data: &[u8]) -> String {
    encode(data).trim_end_matches('=').replace('+', "-").replace('/', "_")
}

pub fn decode_url(s: &str) -> Option<Vec<u8>> {
    if s.contains(['+', '/', '=']) {
        return None;
    }
    let pad = (4 - s.len() % 4) % 4;
    decode(&(s.replace('-', "+").replace('_', "/") + &"==="[..pad]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

impl JsonCodec for Bytes {
    fn to_json(&self) -> Json {
        Json::Str(encode(&self.0))
    }
    fn from_json(j: &Json) -> Result<Self, JsonError> {
        j.as_str().and_then(decode).map(Bytes).ok_or_else(|| JsonError("expected Base64".into()))
    }
}
