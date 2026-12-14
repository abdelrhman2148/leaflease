//! AWS Signature Version 4 for S3, header-based.
//!
//! Enough for GET and PUT with If-Match / If-None-Match. Not a general AWS client.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub fn payload_hash(body: &[u8]) -> String {
    hex_encode(&Sha256::digest(body))
}

#[derive(Clone, Debug)]
pub struct SignedHeaders {
    pub authorization: String,
    pub amz_date: String,
    pub content_sha256: String,
}

pub struct SignRequest<'a> {
    pub method: &'a str,
    pub uri: &'a str,
    pub query: &'a str,
    pub host: &'a str,
    pub region: &'a str,
    pub access_key: &'a str,
    pub secret_key: &'a str,
    /// Temporary credential token. Sent and signed as `x-amz-security-token` when set.
    pub session_token: Option<&'a str>,
    /// `YYYYMMDDTHHMMSSZ`.
    pub amz_date: &'a str,
    pub payload: &'a [u8],
    /// Extra signed headers, names already lowercase. `host` and the `x-amz-*`
    /// headers are added by the signer.
    pub extra: &'a [(&'a str, &'a str)],
}

pub fn sign(req: &SignRequest<'_>) -> SignedHeaders {
    let content_sha256 = payload_hash(req.payload);
    let mut headers: Vec<(&str, &str)> = vec![
        ("host", req.host),
        ("x-amz-content-sha256", &content_sha256),
        ("x-amz-date", req.amz_date),
    ];
    if let Some(token) = req.session_token.filter(|token| !token.is_empty()) {
        headers.push(("x-amz-security-token", token));
    }
    headers.extend_from_slice(req.extra);
    headers.sort_by(|a, b| a.0.cmp(b.0));
    headers.dedup_by(|a, b| a.0 == b.0);

    let mut canonical = String::new();
    canonical.push_str(req.method);
    canonical.push('\n');
    canonical.push_str(req.uri);
    canonical.push('\n');
    canonical.push_str(req.query);
    canonical.push('\n');
    for (name, value) in &headers {
        canonical.push_str(name);
        canonical.push(':');
        canonical.push_str(value.trim());
        canonical.push('\n');
    }
    canonical.push('\n');
    let signed_names = headers
        .iter()
        .map(|(n, _)| *n)
        .collect::<Vec<_>>()
        .join(";");
    canonical.push_str(&signed_names);
    canonical.push('\n');
    canonical.push_str(&content_sha256);

    let date = &req.amz_date[..8];
    let scope = format!("{date}/{}/s3/aws4_request", req.region);
    let canonical_hash = hex_encode(&Sha256::digest(canonical.as_bytes()));
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{canonical_hash}",
        req.amz_date
    );

    let k_date = hmac(
        format!("AWS4{}", req.secret_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac(&k_date, req.region.as_bytes());
    let k_service = hmac(&k_region, b"s3");
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex_encode(&hmac(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_names}, Signature={signature}",
        req.access_key
    );
    SignedHeaders {
        authorization,
        amz_date: req.amz_date.to_string(),
        content_sha256,
    }
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

/// Encode one URI path, preserving slashes. AWS wants each segment percent-encoded.
pub fn canonical_uri(path: &str) -> String {
    let mut out = String::new();
    if !path.starts_with('/') {
        out.push('/');
    }
    for (i, segment) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        for b in segment.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else if b != 0 || !segment.is_empty() {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AWS docs: GET Object, examplebucket, 20130524T000000Z, with a Range header.
    /// Signature from the header-based SigV4 example.
    #[test]
    fn matches_published_s3_get_example() {
        let signed = sign(&SignRequest {
            method: "GET",
            uri: "/test.txt",
            query: "",
            host: "examplebucket.s3.amazonaws.com",
            region: "us-east-1",
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: None,
            amz_date: "20130524T000000Z",
            payload: b"",
            extra: &[("range", "bytes=0-9")],
        });
        assert_eq!(
            signed.content_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(
            signed.authorization.ends_with(
                "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
            ),
            "{}",
            signed.authorization
        );
    }

    /// Independent HMAC of the AWS sample key with a session token in the canonical headers.
    #[test]
    fn session_token_is_included_in_the_signature() {
        let signed = sign(&SignRequest {
            method: "GET",
            uri: "/test.txt",
            query: "",
            host: "examplebucket.s3.amazonaws.com",
            region: "us-east-1",
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: Some("session-token-example"),
            amz_date: "20130524T000000Z",
            payload: b"",
            extra: &[],
        });
        assert!(
            signed.authorization.contains(
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
            ),
            "{}",
            signed.authorization
        );
        assert!(signed.authorization.ends_with(
            "Signature=ecff6faa4d424961cd3b115bf16956a952a731c24a6c748356ed36a4015aed98"
        ));
        let without = sign(&SignRequest {
            method: "GET",
            uri: "/test.txt",
            query: "",
            host: "examplebucket.s3.amazonaws.com",
            region: "us-east-1",
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: None,
            amz_date: "20130524T000000Z",
            payload: b"",
            extra: &[],
        });
        assert!(!without.authorization.contains("x-amz-security-token"));
        assert_ne!(signed.authorization, without.authorization);
    }

    #[test]
    fn uri_encodes_spaces_and_keeps_slashes() {
        assert_eq!(canonical_uri("/a/b c"), "/a/b%20c");
    }
}
