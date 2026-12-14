//! S3 conditional writes (If-Match / If-None-Match) via a small SigV4 client.
//!
//! Experimental. Tests use [`Emulator`], an in-process conditional-write server.
//! This client has not been run against real AWS S3. When `AWS_SESSION_TOKEN`
//! is set it is signed and sent as `x-amz-security-token`.

use crate::engine::{Backend, Loaded};
use crate::error::{Result, StoreError};
use crate::sigv4::{self, SignRequest};
use crate::snapshot::{self, Snapshot};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct S3Config {
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub endpoint: Option<String>,
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
}

impl S3Config {
    pub fn from_url(url: &str) -> Result<Self> {
        let rest = url
            .strip_prefix("s3://")
            .ok_or_else(|| StoreError::Invalid(format!("not an s3 url: {url}")))?;
        let (bucket, prefix) = match rest.split_once('/') {
            Some((b, p)) => (b.to_string(), p.trim_matches('/').to_string()),
            None => (rest.to_string(), String::new()),
        };
        if bucket.is_empty() {
            return Err(StoreError::Invalid("s3 url is missing a bucket".into()));
        }
        let region = std::env::var("LEAFLEASE_S3_REGION")
            .or_else(|_| std::env::var("AWS_REGION"))
            .unwrap_or_else(|_| "us-east-1".into());
        let endpoint = std::env::var("LEAFLEASE_S3_ENDPOINT").ok();
        let access_key = std::env::var("AWS_ACCESS_KEY_ID").unwrap_or_default();
        let secret_key = std::env::var("AWS_SECRET_ACCESS_KEY").unwrap_or_default();
        let session_token = std::env::var("AWS_SESSION_TOKEN")
            .ok()
            .filter(|token| !token.is_empty());
        Ok(Self {
            bucket,
            prefix,
            region,
            endpoint,
            access_key,
            secret_key,
            session_token,
        })
    }
}

pub struct S3Backend {
    cfg: S3Config,
}

impl S3Backend {
    pub fn new(cfg: S3Config) -> Result<Self> {
        if cfg.access_key.is_empty() || cfg.secret_key.is_empty() {
            return Err(StoreError::Invalid(
                "set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (or LEAFLEASE_S3_ENDPOINT for a local emulator)"
                    .into(),
            ));
        }
        Ok(Self { cfg })
    }

    fn key(&self, name: &str) -> String {
        if self.cfg.prefix.is_empty() {
            name.to_string()
        } else {
            format!("{}/{name}", self.cfg.prefix)
        }
    }
}

impl Backend for S3Backend {
    fn load(&self) -> Result<Loaded> {
        let snap_key = self.key("snapshot.cbor");
        let secret_key = self.key("ledger-key.secret");
        let object = get_object(&self.cfg, &snap_key)?
            .ok_or_else(|| StoreError::Invalid("s3 ledger snapshot does not exist".into()))?;
        let snapshot = snapshot::decode(&object.body)?;
        let secret_obj = get_object(&self.cfg, &secret_key)?.ok_or_else(|| {
            StoreError::Invalid(
                "s3 ledger signing key is missing. The key lives in the bucket so every writer can append; treat the bucket as sensitive."
                    .into(),
            )
        })?;
        if secret_obj.body.len() != 32 {
            return Err(StoreError::Invalid(
                "ledger signing key object must be 32 bytes".into(),
            ));
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&secret_obj.body);
        Ok(Loaded {
            snapshot,
            token: object.etag,
            secret,
        })
    }

    fn store(&self, expected: Option<&str>, snapshot: &Snapshot) -> Result<String> {
        let bytes = snapshot::encode(snapshot)?;
        let key = self.key("snapshot.cbor");
        match expected {
            None => put_object(&self.cfg, &key, &bytes, PutCond::Create)?,
            Some(token) => put_object(&self.cfg, &key, &bytes, PutCond::Match(token))?,
        }
        .ok_or_else(|| StoreError::Invalid("s3 put returned no etag".into()))
    }

    fn write_secret(&self, secret: &[u8; 32]) -> Result<()> {
        let key = self.key("ledger-key.secret");
        if get_object(&self.cfg, &key)?.is_some() {
            return Err(StoreError::Invalid(
                "refusing to overwrite the ledger signing key in the bucket".into(),
            ));
        }
        put_object(&self.cfg, &key, secret, PutCond::Create)?;
        Ok(())
    }
}

struct Object {
    body: Vec<u8>,
    etag: String,
}

enum PutCond<'a> {
    Create,
    Match(&'a str),
}

fn get_object(cfg: &S3Config, key: &str) -> Result<Option<Object>> {
    match request(cfg, "GET", key, &[], None)? {
        HttpStatus::Ok { etag, body } => Ok(Some(Object { body, etag })),
        HttpStatus::Missing => Ok(None),
        HttpStatus::Precondition => Err(StoreError::Conflict),
        HttpStatus::Other(code, text) => Err(StoreError::Io(format!("s3 GET {code}: {text}"))),
    }
}

fn put_object(cfg: &S3Config, key: &str, body: &[u8], cond: PutCond<'_>) -> Result<Option<String>> {
    let extra: Vec<(&str, &str)> = match cond {
        PutCond::Create => vec![("if-none-match", "*")],
        PutCond::Match(token) => vec![("if-match", token)],
    };
    match request(cfg, "PUT", key, body, Some(&extra))? {
        HttpStatus::Ok { etag, .. } => Ok(Some(etag)),
        // 412 and 409 are a lost race. The ledger retries them the same way
        // the file backend's compare-and-swap conflict is retried.
        HttpStatus::Precondition => Err(StoreError::Conflict),
        HttpStatus::Missing => Err(StoreError::Conflict),
        HttpStatus::Other(code, text) => Err(StoreError::Io(format!("s3 PUT {code}: {text}"))),
    }
}

enum HttpStatus {
    Ok { etag: String, body: Vec<u8> },
    Missing,
    Precondition,
    Other(u16, String),
}

fn request(
    cfg: &S3Config,
    method: &str,
    key: &str,
    body: &[u8],
    extra: Option<&Vec<(&str, &str)>>,
) -> Result<HttpStatus> {
    let (url, host, uri) = location(cfg, key)?;
    let amz_date = amz_now();
    let extra_slice: &[_] = extra.map(|e| e.as_slice()).unwrap_or(&[]);
    let session = cfg
        .session_token
        .as_deref()
        .filter(|token| !token.is_empty());
    let signed = sigv4::sign(&SignRequest {
        method,
        uri: &uri,
        query: "",
        host: &host,
        region: &cfg.region,
        access_key: &cfg.access_key,
        secret_key: &cfg.secret_key,
        session_token: session,
        amz_date: &amz_date,
        payload: body,
        extra: extra_slice,
    });
    let mut headers: Vec<(String, String)> = vec![
        ("Host".into(), host),
        ("x-amz-date".into(), signed.amz_date),
        ("x-amz-content-sha256".into(), signed.content_sha256),
        ("Authorization".into(), signed.authorization),
        ("Content-Length".into(), body.len().to_string()),
    ];
    if let Some(token) = session {
        headers.push(("x-amz-security-token".into(), token.to_string()));
    }
    for (name, value) in extra_slice {
        headers.push((header_title(name), (*value).to_string()));
    }
    let raw = if url.starts_with("https://") {
        https_exchange(&url, method, &headers, body)?
    } else if url.starts_with("http://") {
        http_exchange(&url, method, &headers, body)?
    } else {
        return Err(StoreError::Invalid(format!(
            "unsupported s3 endpoint {url}"
        )));
    };
    parse_response(&raw)
}

fn header_title(name: &str) -> String {
    match name {
        "if-match" => "If-Match".into(),
        "if-none-match" => "If-None-Match".into(),
        other => other.to_string(),
    }
}

fn location(cfg: &S3Config, key: &str) -> Result<(String, String, String)> {
    let key = sigv4::canonical_uri(key);
    let key = key.trim_start_matches('/');
    if let Some(endpoint) = &cfg.endpoint {
        let endpoint = endpoint.trim_end_matches('/');
        let host = endpoint
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(endpoint)
            .to_string();
        let uri = format!("/{}/{}", cfg.bucket, key);
        let url = format!("{endpoint}{uri}");
        Ok((url, host, uri))
    } else {
        let host = format!("{}.s3.{}.amazonaws.com", cfg.bucket, cfg.region);
        let uri = format!("/{key}");
        let url = format!("https://{host}{uri}");
        Ok((url, host, uri))
    }
}

fn amz_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    amz_from_unix(secs)
}

fn amz_from_unix(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    let h = tod / 3600;
    let min = (tod % 3600) / 60;
    let s = tod % 60;
    format!("{y:04}{m:02}{d:02}T{h:02}{min:02}{s:02}Z")
}

fn civil_from_days(days_since_unix: i64) -> (i32, u32, u32) {
    let z = days_since_unix + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

fn http_exchange(
    url: &str,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<Vec<u8>> {
    let rest = url.trim_start_matches("http://");
    let (hostport, path) = rest
        .split_once('/')
        .map(|(h, p)| (h, format!("/{p}")))
        .unwrap_or((rest, "/".into()));
    let mut stream = TcpStream::connect(hostport).map_err(|e| StoreError::Io(e.to_string()))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| StoreError::Io(e.to_string()))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| StoreError::Io(e.to_string()))?;
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    for (k, v) in headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(body))
        .map_err(|e| StoreError::Io(e.to_string()))?;
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .map_err(|e| StoreError::Io(e.to_string()))?;
    Ok(buf)
}

fn https_exchange(
    url: &str,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<Vec<u8>> {
    let mut req = ureq::request(method, url);
    for (k, v) in headers {
        req = req.set(k, v);
    }
    let result = if body.is_empty() && method == "GET" {
        req.call()
    } else {
        req.send_bytes(body)
    };
    let resp = match result {
        Ok(resp) => resp,
        Err(ureq::Error::Status(_, resp)) => resp,
        Err(e) => return Err(StoreError::Io(format!("s3 https: {e}"))),
    };
    let status = resp.status();
    let etag = resp.header("etag").unwrap_or("").to_string();
    let mut body = Vec::new();
    resp.into_reader()
        .take(8 * 1024 * 1024)
        .read_to_end(&mut body)
        .map_err(|e| StoreError::Io(e.to_string()))?;
    let mut bytes = format!(
        "HTTP/1.1 {status} x\r\nETag: {etag}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(&body);
    Ok(bytes)
}

fn parse_response(raw: &[u8]) -> Result<HttpStatus> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| StoreError::Io("s3 response had no header terminator".into()))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let body = raw[split + 4..].to_vec();
    let mut lines = head.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| StoreError::Io("empty s3 response".into()))?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut etag = String::new();
    for line in lines {
        if let Some((n, v)) = line.split_once(':') {
            if n.eq_ignore_ascii_case("etag") {
                etag = v.trim().to_string();
            }
        }
    }
    match code {
        200 | 201 => Ok(HttpStatus::Ok { etag, body }),
        404 => Ok(HttpStatus::Missing),
        409 | 412 => Ok(HttpStatus::Precondition),
        other => Ok(HttpStatus::Other(
            other,
            String::from_utf8_lossy(&body).to_string(),
        )),
    }
}

struct Obj {
    body: Vec<u8>,
    etag: String,
}

/// In-process S3. Speaks If-Match and If-None-Match and checks SigV4.
pub struct Emulator {
    pub origin: String,
    _thread: thread::JoinHandle<()>,
}

impl Emulator {
    pub fn start(region: &str, access_key: &str, secret_key: &str) -> Self {
        Self::start_with_conflict_status(region, access_key, secret_key, 412)
    }

    /// `conflict_status` is what a failed If-Match / If-None-Match returns.
    /// AWS uses both 409 and 412 for a lost conditional write.
    fn start_with_conflict_status(
        region: &str,
        access_key: &str,
        secret_key: &str,
        conflict_status: u16,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind emulator");
        let port = listener.local_addr().expect("addr").port();
        let origin = format!("http://127.0.0.1:{port}");
        let region = region.to_string();
        let access_key = access_key.to_string();
        let secret_key = secret_key.to_string();
        let objects: Arc<Mutex<HashMap<String, Obj>>> = Arc::new(Mutex::new(HashMap::new()));
        let seq = Arc::new(std::sync::atomic::AtomicU64::new(1));
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let objects = Arc::clone(&objects);
                let seq = Arc::clone(&seq);
                let region = region.clone();
                let access_key = access_key.clone();
                let secret_key = secret_key.clone();
                thread::spawn(move || {
                    if let Err(e) = handle_conn(
                        &mut stream,
                        &objects,
                        &seq,
                        &region,
                        &access_key,
                        &secret_key,
                        conflict_status,
                    ) {
                        let _ = write_status(&mut stream, 400, "", e.as_bytes());
                    }
                });
            }
        });
        Self {
            origin,
            _thread: handle,
        }
    }
}

fn handle_conn(
    stream: &mut TcpStream,
    objects: &Mutex<HashMap<String, Obj>>,
    seq: &std::sync::atomic::AtomicU64,
    region: &str,
    access_key: &str,
    secret_key: &str,
    conflict_status: u16,
) -> std::result::Result<(), String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("client closed".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > 1024 * 1024 {
            return Err("headers too large".into());
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let request = lines.next().ok_or("no request line")?.to_string();
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((n, v)) = line.split_once(':') {
            headers.insert(n.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < len {
        let n = stream.read(&mut tmp).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(len);
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let uri = parts.next().unwrap_or("/").to_string();
    let host = headers.get("host").cloned().unwrap_or_default();
    let amz_date = headers.get("x-amz-date").cloned().unwrap_or_default();
    let mut extra = Vec::new();
    if let Some(v) = headers.get("if-match") {
        extra.push(("if-match", v.clone()));
    }
    if let Some(v) = headers.get("if-none-match") {
        extra.push(("if-none-match", v.clone()));
    }
    let session = headers.get("x-amz-security-token").map(String::as_str);
    let extra_ref: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let signed = sigv4::sign(&SignRequest {
        method: &method,
        uri: &uri,
        query: "",
        host: &host,
        region,
        access_key,
        secret_key,
        session_token: session,
        amz_date: &amz_date,
        payload: &body,
        extra: &extra_ref,
    });
    let auth = headers
        .get("authorization")
        .map(String::as_str)
        .unwrap_or("");
    if auth != signed.authorization {
        let _ = write_status(stream, 403, "", b"signature mismatch");
        return Ok(());
    }
    let mut map = objects.lock().map_err(|e| e.to_string())?;
    if method == "GET" {
        match map.get(&uri) {
            Some(obj) => {
                let etag = obj.etag.clone();
                let body = obj.body.clone();
                drop(map);
                write_status(stream, 200, &etag, &body)?;
            }
            None => write_status(stream, 404, "", b"missing")?,
        }
        return Ok(());
    }
    if method != "PUT" {
        write_status(stream, 405, "", b"method")?;
        return Ok(());
    }
    if headers.get("if-none-match").map(String::as_str) == Some("*") && map.contains_key(&uri) {
        write_status(stream, conflict_status, "", b"exists")?;
        return Ok(());
    }
    if let Some(token) = headers.get("if-match") {
        match map.get(&uri) {
            Some(obj) if &obj.etag == token => {}
            _ => {
                write_status(stream, conflict_status, "", b"etag")?;
                return Ok(());
            }
        }
    }
    let n = seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let etag = format!("\"{n}\"");
    map.insert(
        uri,
        Obj {
            body,
            etag: etag.clone(),
        },
    );
    drop(map);
    write_status(stream, 200, &etag, b"")?;
    Ok(())
}

fn write_status(
    stream: &mut TcpStream,
    code: u16,
    etag: &str,
    body: &[u8],
) -> std::result::Result<(), String> {
    let reason = match code {
        200 => "OK",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        412 => "Precondition Failed",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if !etag.is_empty() {
        head.push_str("ETag: ");
        head.push_str(etag);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body))
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn unix_epoch_formats_as_1970() {
        assert_eq!(amz_from_unix(0), "19700101T000000Z");
    }

    #[test]
    fn from_url_reads_aws_session_token() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        std::env::set_var("AWS_ACCESS_KEY_ID", "AKID");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "secret");
        std::env::set_var("AWS_SESSION_TOKEN", "session-token-example");
        let cfg = S3Config::from_url("s3://bucket/prefix").unwrap();
        assert_eq!(cfg.session_token.as_deref(), Some("session-token-example"));
        std::env::set_var("AWS_SESSION_TOKEN", "");
        let empty = S3Config::from_url("s3://bucket/prefix").unwrap();
        assert!(empty.session_token.is_none());
        std::env::remove_var("AWS_SESSION_TOKEN");
        std::env::remove_var("AWS_ACCESS_KEY_ID");
        std::env::remove_var("AWS_SECRET_ACCESS_KEY");
        let unset = S3Config::from_url("s3://bucket/prefix").unwrap();
        assert!(unset.session_token.is_none());
    }

    #[test]
    fn conditional_put_rejects_a_stale_etag() {
        let emu = Emulator::start("us-east-1", "AKID", "secret");
        let cfg = S3Config {
            bucket: "leaflease".into(),
            prefix: "keys/one".into(),
            region: "us-east-1".into(),
            endpoint: Some(emu.origin.clone()),
            access_key: "AKID".into(),
            secret_key: "secret".into(),
            session_token: None,
        };
        let etag = put_object(&cfg, "keys/one/snapshot.cbor", b"v1", PutCond::Create)
            .unwrap()
            .unwrap();
        let again =
            put_object(&cfg, "keys/one/snapshot.cbor", b"v2", PutCond::Match(&etag)).unwrap();
        assert!(again.is_some());
        let err =
            put_object(&cfg, "keys/one/snapshot.cbor", b"v3", PutCond::Match(&etag)).unwrap_err();
        assert!(matches!(err, StoreError::Conflict));
        let got = get_object(&cfg, "keys/one/snapshot.cbor").unwrap().unwrap();
        assert_eq!(got.body, b"v2");
    }

    #[test]
    fn conditional_put_409_is_a_retryable_conflict() {
        let emu = Emulator::start_with_conflict_status("us-east-1", "AKID", "secret", 409);
        let cfg = S3Config {
            bucket: "leaflease".into(),
            prefix: "keys/race".into(),
            region: "us-east-1".into(),
            endpoint: Some(emu.origin.clone()),
            access_key: "AKID".into(),
            secret_key: "secret".into(),
            session_token: None,
        };
        put_object(&cfg, "keys/race/snapshot.cbor", b"v1", PutCond::Create)
            .unwrap()
            .unwrap();
        let lost_create = put_object(&cfg, "keys/race/snapshot.cbor", b"v2", PutCond::Create);
        assert!(
            matches!(lost_create, Err(StoreError::Conflict)),
            "409 If-None-Match must be a conflict, not I/O: {lost_create:?}"
        );
        let lost_match = put_object(
            &cfg,
            "keys/race/snapshot.cbor",
            b"v3",
            PutCond::Match("\"stale\""),
        );
        assert!(
            matches!(lost_match, Err(StoreError::Conflict)),
            "409 If-Match must be a conflict, not I/O: {lost_match:?}"
        );
        let got = get_object(&cfg, "keys/race/snapshot.cbor")
            .unwrap()
            .unwrap();
        assert_eq!(got.body, b"v1");
    }

    #[test]
    fn session_token_is_sent_on_the_request() {
        let emu = Emulator::start("us-east-1", "AKID", "secret");
        let cfg = S3Config {
            bucket: "leaflease".into(),
            prefix: "keys/sts".into(),
            region: "us-east-1".into(),
            endpoint: Some(emu.origin.clone()),
            access_key: "AKID".into(),
            secret_key: "secret".into(),
            session_token: Some("session-token-example".into()),
        };
        let etag = put_object(&cfg, "keys/sts/snapshot.cbor", b"v1", PutCond::Create)
            .expect("signed session token must be accepted")
            .unwrap();
        assert!(!etag.is_empty());
    }

    #[test]
    fn parallel_acquires_do_not_overlap() {
        use crate::engine::Ledger;
        use crate::snapshot::{fresh_snapshot, random_seed};
        use leaflease_core::*;
        use std::sync::Arc;
        use std::thread;

        let emu = Emulator::start("us-east-1", "AKID", "secret");
        let cfg = S3Config {
            bucket: "leaflease".into(),
            prefix: "k".into(),
            region: "us-east-1".into(),
            endpoint: Some(emu.origin.clone()),
            access_key: "AKID".into(),
            secret_key: "secret".into(),
            session_token: None,
        };
        let backend = S3Backend::new(cfg).unwrap();
        let seed = random_seed().unwrap();
        let snap = fresh_snapshot("s3".into(), &seed);
        backend.write_secret(&seed).unwrap();
        backend.store(None, &snap).unwrap();
        let ledger = Arc::new(Ledger::new(Arc::new(backend), Some(snap.ledger_public)));
        let key_id = KeyId::from_hex("cd".repeat(32)).unwrap();
        let created = propose_create_key(
            &ledger.derived().unwrap(),
            CreateKey {
                key_id: key_id.clone(),
                scheme: "test".into(),
                total_leaves: 128,
                sectors: vec![],
                now_ms: 1,
            },
        )
        .unwrap();
        ledger.apply("test", "create", 1, created).unwrap();
        let mut handles = Vec::new();
        for i in 0..32 {
            let ledger = Arc::clone(&ledger);
            let key_id = key_id.clone();
            handles.push(thread::spawn(move || {
                let id = LeaseId::new(format!("L{i}")).unwrap();
                let nonce = [i as u8; 32];
                let holder = format!("h{i}");
                ledger
                    .apply_with("test", &format!("a{i}"), 10, |d| {
                        propose_acquire(
                            d,
                            Acquire {
                                key_id: key_id.clone(),
                                sector: None,
                                count: 1,
                                holder: holder.clone(),
                                lease_id: id.clone(),
                                nonce,
                                now_ms: 10,
                                ttl_ms: 60_000,
                            },
                        )
                    })
                    .unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let d = ledger.derived().unwrap();
        let mut ranges: Vec<_> = d
            .leases
            .values()
            .map(|l| (l.range.start, l.range.end))
            .collect();
        ranges.sort();
        assert_eq!(ranges.len(), 32);
        for w in ranges.windows(2) {
            assert!(w[0].1 <= w[1].0, "overlap {w:?}");
        }
        assert_eq!(ranges[0].0, 0);
        assert_eq!(ranges[31].1, 32);
        d.check_invariants().unwrap();
    }
}
