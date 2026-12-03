//! `z0:` payment-request URIs (in the style of Zcash ZIP 321, single recipient).
//!
//! ```text
//! z0:<address>?amount=1.5&label=Coffee%20shop&message=Order%2042
//! ```
//!
//! - `address`: a z0 address (`z0...`, `z0t...` or `z0dev...`). Upper case is accepted, because a
//!   QR code in alphanumeric mode carries it that way; it is lowercased. Whether it is valid for
//!   the wallet's network is checked later, when the recipient is resolved.
//! - `amount`: Z0 with up to 8 decimals, greater than zero. Optional.
//! - `label`, `message`: percent-encoded UTF-8 text for display only. They are not sent on chain
//!   and are never part of the payment.
//! - A parameter may appear only once. Unknown parameters are ignored, except those that start
//!   with `req-`, which the request says must be understood: they are refused.
//!
//! The URI carries nothing secret, and the wallet never pays from a URI without the user
//! confirming the address fingerprint and the amount.

use crate::WalletError;

/// URI scheme, without the colon.
pub const SCHEME: &str = "z0";
/// Longest URI accepted (a z0 address is about 2,900 characters).
pub const MAX_URI_LEN: usize = 8192;
/// Longest decoded label or message, in bytes.
pub const MAX_TEXT_LEN: usize = 512;

/// A parsed payment request.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct PaymentRequest {
    /// The recipient address, lowercased.
    pub address: String,
    /// Amount in atoms, if the request names one.
    pub amount: Option<u64>,
    /// Who is asking (display only).
    pub label: Option<String>,
    /// What the payment is for (display only).
    pub message: Option<String>,
}

fn bad(m: impl Into<String>) -> WalletError {
    WalletError::Format(format!("payment request: {}", m.into()))
}

/// Whether `text` is a `z0:` URI (rather than a bare address or a label).
pub fn is_uri(text: &str) -> bool {
    let t = text.trim_start();
    t.len() > SCHEME.len() && t[..SCHEME.len()].eq_ignore_ascii_case(SCHEME) && t.as_bytes()[SCHEME.len()] == b':'
}

/// Parse a `z0:` URI.
pub fn parse(text: &str) -> Result<PaymentRequest, WalletError> {
    let t = text.trim();
    if t.len() > MAX_URI_LEN {
        return Err(bad(format!("longer than {MAX_URI_LEN} characters")));
    }
    if !is_uri(t) {
        return Err(bad("must start with \"z0:\""));
    }
    let rest = &t[SCHEME.len() + 1..];
    let (addr, query) = rest.split_once('?').unwrap_or((rest, ""));
    if addr.is_empty() {
        return Err(bad("no address"));
    }
    if !addr.bytes().all(|b| b.is_ascii_alphanumeric()) || !z0_address::looks_like_address(addr) {
        return Err(bad("the address part is not a z0 address"));
    }
    let mut req = PaymentRequest { address: addr.to_ascii_lowercase(), ..Default::default() };
    let mut seen_amount = false;
    if !query.is_empty() {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = pair.split_once('=').ok_or_else(|| bad(format!("parameter {pair:?} has no value")))?;
            let key = key.to_ascii_lowercase();
            match key.as_str() {
                "amount" => {
                    if seen_amount {
                        return Err(bad("amount given twice"));
                    }
                    seen_amount = true;
                    let v = decode_text(value)?;
                    let atoms = crate::send::parse_amount(&v).map_err(|_| bad(format!("amount {v:?}: expected Z0 with up to 8 decimals")))?;
                    if atoms == 0 {
                        return Err(bad("amount must be greater than zero"));
                    }
                    req.amount = Some(atoms);
                }
                "label" | "message" => {
                    let slot = if key == "label" { &mut req.label } else { &mut req.message };
                    if slot.is_some() {
                        return Err(bad(format!("{key} given twice")));
                    }
                    let v = decode_text(value)?;
                    if v.len() > MAX_TEXT_LEN {
                        return Err(bad(format!("{key} longer than {MAX_TEXT_LEN} bytes")));
                    }
                    if v.chars().any(|c| c.is_control()) {
                        return Err(bad(format!("{key} contains control characters")));
                    }
                    *slot = Some(v);
                }
                k if k.starts_with("req-") => return Err(bad(format!("required parameter {k:?} is not supported by this wallet"))),
                _ => {}
            }
        }
    }
    Ok(req)
}

/// Format a request as a `z0:` URI (amount with the fewest decimals needed).
pub fn format(req: &PaymentRequest) -> String {
    let mut out = format!("{SCHEME}:{}", req.address.trim().to_ascii_lowercase());
    let mut params = Vec::new();
    if let Some(a) = req.amount {
        params.push(format!("amount={}", amount_text(a)));
    }
    if let Some(l) = &req.label {
        params.push(format!("label={}", encode_text(l)));
    }
    if let Some(m) = &req.message {
        params.push(format!("message={}", encode_text(m)));
    }
    if !params.is_empty() {
        out.push('?');
        out.push_str(&params.join("&"));
    }
    out
}

/// The URI for a QR code: the scheme and address in upper case (QR alphanumeric mode, about
/// 1.4x denser), parameters unchanged. Only used when there are no parameters, because the
/// alphanumeric set has no `?`, `=` or `&`; otherwise the URI is returned as is.
pub fn qr_text(req: &PaymentRequest) -> String {
    let uri = format(req);
    if uri.contains('?') {
        uri
    } else {
        uri.to_ascii_uppercase()
    }
}

fn amount_text(atoms: u64) -> String {
    let whole = atoms / crate::ATOMS_PER_COIN;
    let frac = atoms % crate::ATOMS_PER_COIN;
    if frac == 0 {
        whole.to_string()
    } else {
        format!("{whole}.{}", format!("{frac:08}").trim_end_matches('0'))
    }
}

fn encode_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn decode_text(s: &str) -> Result<String, WalletError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = bytes.get(i + 1..i + 3).ok_or_else(|| bad("truncated percent escape"))?;
                let hex = std::str::from_utf8(hex).map_err(|_| bad("bad percent escape"))?;
                out.push(u8::from_str_radix(hex, 16).map_err(|_| bad("bad percent escape"))?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| bad("text is not valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: &str = "z0dev1qqqsyqcyq5rqwzqfsg";

    #[test]
    fn round_trip_with_all_fields() {
        let req = PaymentRequest {
            address: ADDR.into(),
            amount: Some(150_000_000),
            label: Some("Caf\u{e9} & Co".into()),
            message: Some("Order #42 = paid?".into()),
        };
        let uri = format(&req);
        assert_eq!(uri, format!("z0:{ADDR}?amount=1.5&label=Caf%C3%A9%20%26%20Co&message=Order%20%2342%20%3D%20paid%3F"));
        assert_eq!(parse(&uri).unwrap(), req);
    }

    #[test]
    fn bare_address_and_upper_case_qr() {
        let req = parse(&format!("Z0:{}", ADDR.to_ascii_uppercase())).unwrap();
        assert_eq!(req, PaymentRequest { address: ADDR.into(), ..Default::default() });
        assert_eq!(qr_text(&req), format!("Z0:{}", ADDR.to_ascii_uppercase()));
        assert!(is_uri("  z0:abc") && !is_uri(ADDR) && !is_uri("z0"));
    }

    #[test]
    fn amounts() {
        assert_eq!(parse(&format!("z0:{ADDR}?amount=0.00000001")).unwrap().amount, Some(1));
        assert_eq!(parse(&format!("z0:{ADDR}?amount=12")).unwrap().amount, Some(1_200_000_000));
        assert_eq!(amount_text(1), "0.00000001");
        assert_eq!(amount_text(1_200_000_000), "12");
        for bad in ["0", "0.0", "1.123456789", "-1", "1e3", "", "1,5"] {
            assert!(parse(&format!("z0:{ADDR}?amount={bad}")).is_err(), "{bad}");
        }
        assert!(parse(&format!("z0:{ADDR}?amount=1&amount=1")).is_err());
    }

    #[test]
    fn refusals() {
        for uri in [
            "bitcoin:z0dev1abc".to_string(),
            "z0:".into(),
            "z0:notanaddress".into(),
            format!("z0:{ADDR}/x"),
            format!("z0:{ADDR}?label"),
            format!("z0:{ADDR}?label=a&label=b"),
            format!("z0:{ADDR}?req-memo=x"),
            format!("z0:{ADDR}?message=%E2"),
            format!("z0:{ADDR}?message=%4"),
            format!("z0:{ADDR}?message=line%0Abreak"),
            format!("z0:{ADDR}?label={}", "a".repeat(MAX_TEXT_LEN + 1)),
            format!("z0:{}", "q".repeat(MAX_URI_LEN)),
        ] {
            assert!(parse(&uri).is_err(), "{uri}");
        }
    }

    #[test]
    fn unknown_parameters_are_ignored() {
        let req = parse(&format!("z0:{ADDR}?foo=bar&&message=hi+there")).unwrap();
        assert_eq!(req.message.as_deref(), Some("hi there"));
    }
}
