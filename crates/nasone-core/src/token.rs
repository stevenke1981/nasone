//! Plan tokens (ADR-002 §4.2): stateless HMAC-SHA256 signed strings.
//!
//! Format: `nt1.<payload>.<mac>` where `<payload>` is the unpadded base64url
//! of the canonical JSON (`c1`, see [`crate::canon`]) of a [`TokenPayload`],
//! and `<mac>` is the unpadded base64url of
//! `HMAC-SHA256(key, "nasone/token/v1\0" + <payload>)` computed over the
//! encoded payload segment.
//!
//! Verification is two-phase: [`parse`] only checks the syntax (allowed
//! outside the lock), [`UnverifiedToken::verify`] checks the MAC in constant
//! time over the **raw** payload segment as received and only then decodes
//! the payload. No payload field is read before the signature verifies, and
//! the MAC is never checked against a re-serialized payload (ADR-003 §7.2):
//! a token that omits `summary.facts` (batch 2) verifies exactly as issued.
//!
//! The ordered verdict of ADR-002 §4.4 (policy, key, binding, expiry,
//! replay, fingerprint, approval) is run by the invoker; this module offers
//! the pieces: [`TokenPayload::check_binding`], [`TokenPayload::check_expiry`],
//! [`input_mac`], [`policy_hash`] and [`token_digest`].

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::canon::{self, CanonError, Fact};
use crate::envelope::{DataLoss, ResourceRef};
use crate::error::{ErrorCode, NasError, reason};
use crate::invoke::Via;
use crate::policy::Profile;
use crate::registry::Risk;

/// Token format prefix.
pub const TOKEN_PREFIX: &str = "nt1";
/// MAC domain of the token.
pub const TOKEN_DOMAIN: &[u8] = b"nasone/token/v1\0";
/// MAC domain of the canonical input.
pub const INPUT_DOMAIN: &[u8] = b"nasone/input/v1\0";
/// Key length in bytes.
pub const KEY_LEN: usize = 32;
/// Nonce length in bytes (128 bits).
pub const NONCE_LEN: usize = 16;
/// MAC length in bytes.
pub const MAC_LEN: usize = 32;
/// Longest token accepted by [`parse`].
pub const MAX_TOKEN_LEN: usize = 8192;
/// Default token lifetime in seconds.
pub const DEFAULT_TTL_SECS: u64 = 600;
/// Smallest `token_ttl_secs` a profile may set.
pub const MIN_TTL_SECS: u64 = 5;
/// Largest `token_ttl_secs` a profile may set.
pub const MAX_TTL_SECS: u64 = 3600;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// Key
// ---------------------------------------------------------------------------

/// A profile's token key: generation plus 32 secret bytes.
///
/// `Debug` never shows the secret; the type is neither `Serialize` nor
/// `Deserialize` (the key file format belongs to the backend).
#[derive(Clone, PartialEq, Eq)]
pub struct TokenKey {
    generation: u64,
    secret: [u8; KEY_LEN],
}

impl TokenKey {
    /// Key of `generation` with the given secret bytes.
    pub fn new(generation: u64, secret: [u8; KEY_LEN]) -> Self {
        Self { generation, secret }
    }

    /// A fresh random key of `generation` (OS randomness).
    pub fn generate(generation: u64) -> Result<Self, NasError> {
        let mut secret = [0u8; KEY_LEN];
        getrandom::fill(&mut secret)
            .map_err(|e| NasError::internal(format!("cannot read OS randomness: {e}")))?;
        Ok(Self { generation, secret })
    }

    /// Key generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The secret bytes (for the backend's key file only).
    pub fn secret(&self) -> &[u8; KEY_LEN] {
        &self.secret
    }

    fn mac(&self, domain: &[u8], data: &[u8]) -> Result<[u8; MAC_LEN], NasError> {
        let mut m = <HmacSha256 as KeyInit>::new_from_slice(&self.secret)
            .map_err(|e| NasError::internal(format!("HMAC key rejected: {e}")))?;
        m.update(domain);
        m.update(data);
        let out = m.finalize().into_bytes();
        let mut tag = [0u8; MAC_LEN];
        tag.copy_from_slice(&out);
        Ok(tag)
    }

    fn verify_mac(&self, domain: &[u8], data: &[u8], tag: &[u8]) -> Result<bool, NasError> {
        let mut m = <HmacSha256 as KeyInit>::new_from_slice(&self.secret)
            .map_err(|e| NasError::internal(format!("HMAC key rejected: {e}")))?;
        m.update(domain);
        m.update(data);
        // `verify_slice` compares in constant time.
        Ok(m.verify_slice(tag).is_ok())
    }
}

impl fmt::Debug for TokenKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenKey")
            .field("generation", &self.generation)
            .field("secret", &"[redacted]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Payload
// ---------------------------------------------------------------------------

/// Who asked for the plan: front end and OS user (ADR-002 §4.2). Never the
/// MCP client's self-reported name, never the actor kind.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Caller {
    /// Front end.
    pub via: Via,
    /// OS user name from the process environment.
    pub os_user: String,
}

/// What the plan does, shown when a human approves it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenSummary {
    /// Resources the plan acts on.
    pub affected: Vec<ResourceRef>,
    /// Items removed along with them (permission entries, memberships).
    pub removes: Vec<ResourceRef>,
    /// Data-loss classification.
    pub data_loss: DataLoss,
    /// Ordered facts derived by core from the plan basis
    /// ([`crate::canon::seal_basis`], ADR-003 §7.1). Empty for capabilities
    /// without a basis, and then **not encoded at all**, so their tokens are
    /// byte-identical to batch-2 tokens (c1 drops only null, not an empty
    /// array: compatibility comes from skipping the empty list).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub facts: Vec<Fact>,
}

/// Signed token payload (ADR-002 §4.2 table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenPayload {
    /// Key generation that signed the token.
    pub kg: u64,
    /// 128-bit random nonce, lowercase hex.
    pub nonce: String,
    /// Capability id.
    pub cap: String,
    /// [`input_mac`] of the canonical input.
    pub input_mac: String,
    /// Requesting front end and OS user.
    pub caller: Caller,
    /// Lowercase profile key.
    pub profile: String,
    /// [`policy_hash`] at issue time.
    pub policy: String,
    /// Plan fingerprint ([`crate::canon::fingerprint`]).
    pub fp: String,
    /// Issued at (effective time, Unix seconds).
    pub iat: u64,
    /// Expires at (Unix seconds); valid while `now < exp`.
    pub exp: u64,
    /// Human-readable summary.
    pub summary: TokenSummary,
}

/// The values a token must match when it is redeemed.
#[derive(Debug, Clone, Copy)]
pub struct Binding<'a> {
    /// Capability being executed.
    pub cap: &'a str,
    /// [`input_mac`] of the canonical input being executed.
    pub input_mac: &'a str,
    /// Current caller.
    pub caller: &'a Caller,
    /// Lowercase profile key in use.
    pub profile: &'a str,
    /// [`policy_hash`] of the policy re-read under the lock.
    pub policy: &'a str,
}

fn plan_invalid(why: &str, r: &'static str) -> NasError {
    NasError::new(
        ErrorCode::PlanInvalid,
        format!("plan token rejected: {why}"),
    )
    .with_reason(r)
    .with_hint("run the command with --dry-run again to get a new token")
}

fn plan_stale(why: &str, r: &'static str) -> NasError {
    NasError::new(ErrorCode::PlanStale, format!("plan token is stale: {why}"))
        .with_reason(r)
        .with_hint("run the command with --dry-run again to get a new token")
}

/// Constant-time equality of two byte strings (length is not secret).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl TokenPayload {
    /// ADR-002 §4.4 step 3 (after the MAC): capability, input, caller and
    /// profile → `E_PLAN_INVALID` (`capability`, `input`, `caller`,
    /// `signature`); policy → `E_PLAN_STALE` (`policy_changed`). Checked in
    /// that order.
    pub fn check_binding(&self, b: &Binding<'_>) -> Result<(), NasError> {
        if self.cap != b.cap {
            return Err(plan_invalid(
                "it was issued for another capability",
                reason::CAPABILITY,
            ));
        }
        if !ct_eq(self.input_mac.as_bytes(), b.input_mac.as_bytes()) {
            return Err(plan_invalid(
                "the input differs from the planned input",
                reason::INPUT,
            ));
        }
        if self.caller != *b.caller {
            return Err(plan_invalid(
                "it was issued to another front end or OS user",
                reason::CALLER,
            ));
        }
        if self.profile != b.profile {
            return Err(plan_invalid(
                "it was issued for another profile",
                reason::SIGNATURE,
            ));
        }
        if !ct_eq(self.policy.as_bytes(), b.policy.as_bytes()) {
            return Err(plan_stale("the policy changed", reason::POLICY_CHANGED));
        }
        Ok(())
    }

    /// ADR-002 §4.4 step 4: `now >= exp` → `E_PLAN_STALE` (`expired`).
    /// `now` is the effective time `max(system clock, time_floor)` in Unix
    /// seconds.
    pub fn check_expiry(&self, now: u64) -> Result<(), NasError> {
        if now >= self.exp {
            Err(plan_stale("it expired", reason::EXPIRED).with_detail("exp", self.exp))
        } else {
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn canon_error(what: &str, e: &CanonError) -> NasError {
    NasError::validation(format!("{what} cannot be canonicalized: {e}"))
        .with_detail("reason", e.kind.as_str())
        .with_detail("pointer", e.pointer.as_str())
}

/// `HMAC-SHA256(key, "nasone/input/v1\0" + canonical(input))` as lowercase
/// hex. Secrets take part only in this keyed form.
pub fn input_mac(key: &TokenKey, input: &Value) -> Result<String, NasError> {
    let bytes = canon::to_canonical_bytes(input).map_err(|e| canon_error("input", &e))?;
    Ok(canon::hex(&key.mac(INPUT_DOMAIN, &bytes)?))
}

/// Hash of the effective policy (ADR-002 §4.2 `policy`): profile
/// `max_risk`, `allow`, `deny` (sorted, deduplicated) and the process
/// `--max-risk`, as lowercase hex SHA-256 of their canonical JSON.
pub fn policy_hash(profile: &Profile, process_max_risk: Risk) -> String {
    let sorted = |v: &[String]| {
        let mut v = v.to_vec();
        v.sort();
        v.dedup();
        v
    };
    let doc = json!({
        "c": canon::CANON_VERSION,
        "k": "policy",
        "max_risk": profile.max_risk.as_str(),
        "allow": sorted(&profile.allow),
        "deny": sorted(&profile.deny),
        "process_max_risk": process_max_risk.as_str(),
    });
    // Strings only: canonicalization cannot fail.
    canon::sha256_hex(&canon::to_canonical_bytes(&doc).unwrap_or_default())
}

/// A fresh 128-bit nonce as lowercase hex.
pub fn new_nonce() -> Result<String, NasError> {
    let mut n = [0u8; NONCE_LEN];
    getrandom::fill(&mut n)
        .map_err(|e| NasError::internal(format!("cannot read OS randomness: {e}")))?;
    Ok(canon::hex(&n))
}

/// Ledger key of a token: lowercase hex SHA-256 of the token string.
pub fn token_digest(token: &str) -> String {
    canon::sha256_hex(token.as_bytes())
}

/// Expiry for a token issued at `iat` with `ttl_secs` (clamped to
/// 5–3600 seconds).
pub fn expiry(iat: u64, ttl_secs: u64) -> u64 {
    iat.saturating_add(ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS))
}

// ---------------------------------------------------------------------------
// Issue / parse / verify
// ---------------------------------------------------------------------------

/// Signs `payload` with `key` and returns `nt1.<payload>.<mac>`.
///
/// `payload.kg` must equal the key generation (`E_INTERNAL` otherwise) and
/// the payload must canonicalize (integers ≤ 2^53 − 1, ASCII keys).
pub fn issue(key: &TokenKey, payload: &TokenPayload) -> Result<String, NasError> {
    if payload.kg != key.generation {
        return Err(NasError::internal(format!(
            "token payload generation {} does not match key generation {}",
            payload.kg, key.generation
        )));
    }
    let bytes = canon::canonicalize(payload)
        .map_err(|e| NasError::internal(format!("token payload cannot be canonicalized: {e}")))?;
    let body = b64url_encode(&bytes);
    let tag = key.mac(TOKEN_DOMAIN, body.as_bytes())?;
    let token = format!("{TOKEN_PREFIX}.{body}.{}", b64url_encode(&tag));
    // Never hand out a token that `parse` would refuse as malformed.
    if token.len() > MAX_TOKEN_LEN {
        return Err(NasError::new(
            ErrorCode::Unsupported,
            format!(
                "the plan is too large to confirm: its token would be {} bytes, the limit is {MAX_TOKEN_LEN}",
                token.len()
            ),
        )
        .with_reason(reason::PLAN_TOO_LARGE));
    }
    Ok(token)
}

/// A syntactically valid token whose signature has not been checked yet.
/// Its payload is still encoded and cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedToken<'a> {
    body: &'a str,
    tag: [u8; MAC_LEN],
}

/// Syntax check only (no key, no state): `nt1.<payload>.<mac>`, strict
/// unpadded base64url, a 32-byte MAC, at most [`MAX_TOKEN_LEN`] bytes.
/// Failure → `E_PLAN_INVALID` (`malformed`).
pub fn parse(token: &str) -> Result<UnverifiedToken<'_>, NasError> {
    let malformed = || plan_invalid("it is malformed", reason::MALFORMED);
    if token.len() > MAX_TOKEN_LEN {
        return Err(malformed());
    }
    let mut parts = token.split('.');
    let (Some(prefix), Some(body), Some(tag), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(malformed());
    };
    if prefix != TOKEN_PREFIX || body.is_empty() || b64url_decode(body).is_none() {
        return Err(malformed());
    }
    let tag_bytes = b64url_decode(tag).ok_or_else(malformed)?;
    let tag: [u8; MAC_LEN] = tag_bytes.try_into().map_err(|_| malformed())?;
    Ok(UnverifiedToken { body, tag })
}

impl UnverifiedToken<'_> {
    /// Verifies the MAC with `key` in constant time, then decodes the
    /// payload. Wrong key, other profile or old key generation →
    /// `E_PLAN_INVALID` (`signature`); a verified payload that does not
    /// decode → `malformed`.
    pub fn verify(&self, key: &TokenKey) -> Result<TokenPayload, NasError> {
        if !key.verify_mac(TOKEN_DOMAIN, self.body.as_bytes(), &self.tag)? {
            return Err(plan_invalid(
                "the signature does not verify",
                reason::SIGNATURE,
            ));
        }
        let malformed = || plan_invalid("its payload is malformed", reason::MALFORMED);
        let bytes = b64url_decode(self.body).ok_or_else(malformed)?;
        let payload: TokenPayload = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
        if payload.kg != key.generation {
            return Err(plan_invalid(
                "it was signed by another key generation",
                reason::SIGNATURE,
            ));
        }
        Ok(payload)
    }
}

/// [`parse`] then [`UnverifiedToken::verify`].
pub fn verify(key: &TokenKey, token: &str) -> Result<TokenPayload, NasError> {
    parse(token)?.verify(key)
}

// ---------------------------------------------------------------------------
// base64url (RFC 4648 §5, no padding)
// ---------------------------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Unpadded base64url encoding.
pub fn b64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            let idx = (n >> (18 - 6 * i)) & 0x3f;
            out.push(char::from(B64[idx as usize]));
        }
    }
    out
}

fn b64_value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strict unpadded base64url decoding: rejects padding, other alphabets,
/// a length of 1 mod 4 and non-zero trailing bits, so every byte string has
/// exactly one accepted encoding.
pub fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            n |= b64_value(*c)? << (18 - 6 * i);
        }
        let produced = chunk.len() - 1; // 2 → 1 byte, 3 → 2, 4 → 3
        let all = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        // Bits beyond the produced bytes must be zero (canonical encoding).
        let unused_mask = match produced {
            1 => 0xffff,
            2 => 0xff,
            _ => 0,
        };
        if n & unused_mask != 0 {
            return None;
        }
        out.extend_from_slice(&all[..produced]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Profile;

    fn key(generation: u64, fill: u8) -> TokenKey {
        TokenKey::new(generation, [fill; KEY_LEN])
    }

    fn caller() -> Caller {
        Caller {
            via: Via::Cli,
            os_user: "steven".into(),
        }
    }

    fn payload(k: &TokenKey) -> TokenPayload {
        TokenPayload {
            kg: k.generation(),
            nonce: "00112233445566778899aabbccddeeff".into(),
            cap: "share.delete".into(),
            input_mac: input_mac(k, &json!({"name": "media"})).unwrap_or_default(),
            caller: caller(),
            profile: "default".into(),
            policy: policy_hash(&Profile::builtin_default(), Risk::Destructive),
            fp: "ab".repeat(32),
            iat: 1_796_605_323,
            exp: expiry(1_796_605_323, DEFAULT_TTL_SECS),
            summary: TokenSummary {
                affected: vec![ResourceRef::new("share", "media")],
                removes: vec![ResourceRef::new("permission", "media/users")],
                data_loss: DataLoss::Certain,
                facts: Vec::new(),
            },
        }
    }

    fn binding<'a>(p: &'a TokenPayload) -> Binding<'a> {
        Binding {
            cap: &p.cap,
            input_mac: &p.input_mac,
            caller: &p.caller,
            profile: &p.profile,
            policy: &p.policy,
        }
    }

    fn reason_of(r: Result<impl fmt::Debug, NasError>) -> (ErrorCode, String) {
        match r {
            Ok(v) => panic!("expected an error, got {v:?}"),
            Err(e) => (e.code, e.reason().unwrap_or_default().to_owned()),
        }
    }

    #[test]
    fn issue_refuses_tokens_parse_would_reject() {
        let k = key(1, 7);
        // Grow the summary until the token crosses MAX_TOKEN_LEN; every token
        // `issue` returns on the way must round-trip through parse + verify.
        let mut p = payload(&k);
        let mut crossed = false;
        for i in 0..400 {
            p.summary
                .removes
                .push(ResourceRef::new("permission", format!("media/user-{i:04}")));
            match issue(&k, &p) {
                Ok(t) => {
                    assert!(t.len() <= MAX_TOKEN_LEN);
                    let verified = parse(&t).and_then(|u| u.verify(&k));
                    assert!(
                        verified.is_ok(),
                        "issued token of {} bytes must parse",
                        t.len()
                    );
                }
                Err(e) => {
                    assert_eq!(e.code, ErrorCode::Unsupported);
                    assert_eq!(e.reason(), Some(reason::PLAN_TOO_LARGE));
                    crossed = true;
                    break;
                }
            }
        }
        assert!(crossed, "300+ removes must exceed the token limit");
    }

    #[test]
    fn base64url_vectors() {
        // RFC 4648 §10 vectors, without padding, url alphabet
        for (raw, enc) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64url_encode(raw.as_bytes()), enc);
            assert_eq!(b64url_decode(enc), Some(raw.as_bytes().to_vec()));
        }
        assert_eq!(b64url_encode(&[0xfb, 0xff, 0xbf]), "-_-_");
        assert_eq!(b64url_decode("-_-_"), Some(vec![0xfb, 0xff, 0xbf]));
        // strictness
        for bad in ["Zg==", "Z", "Zm9v+", "Zm/v", "Zh", "Zm 9v"] {
            assert_eq!(b64url_decode(bad), None, "{bad}");
        }
        assert_eq!(b64url_decode("Zm9"), None, "\"fo\" is only Zm8");
        assert_eq!(b64url_decode("Zm-"), None, "non-zero trailing bits");
        // roundtrip of every length up to 70 bytes
        for len in 0..70u8 {
            let data: Vec<u8> = (0..len).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(b64url_decode(&b64url_encode(&data)), Some(data));
        }
    }

    #[test]
    fn hmac_matches_rfc4231_case_2() {
        // RFC 4231 test case 2 with an empty domain: key "Jefe" is not 32
        // bytes, so check through the raw HMAC type.
        let mut m = <HmacSha256 as KeyInit>::new_from_slice(b"Jefe").expect("key");
        m.update(b"what do ya want for nothing?");
        assert_eq!(
            canon::hex(&m.finalize().into_bytes()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn issue_and_verify_roundtrip() {
        let k = key(3, 7);
        let p = payload(&k);
        let t = issue(&k, &p).expect("issue");
        assert!(t.starts_with("nt1.") && t.split('.').count() == 3);
        assert_eq!(verify(&k, &t).as_ref(), Ok(&p));
        // deterministic
        assert_eq!(issue(&k, &p).ok(), Some(t.clone()));
        // the payload segment is the base64url of the canonical payload
        let body = t.split('.').nth(1).unwrap_or_default();
        let decoded = b64url_decode(body).unwrap_or_default();
        assert_eq!(Some(decoded), canon::canonicalize(&p).ok());
        // the mac covers the domain-separated encoded segment
        let mut m = <HmacSha256 as KeyInit>::new_from_slice(k.secret()).expect("key");
        m.update(b"nasone/token/v1\0");
        m.update(body.as_bytes());
        assert_eq!(
            t.split('.').nth(2),
            Some(b64url_encode(&m.finalize().into_bytes()).as_str())
        );
    }

    #[test]
    fn tampering_is_signature_or_malformed() {
        let k = key(1, 9);
        let t = issue(&k, &payload(&k)).expect("issue");
        // flip each character of the payload and mac segments
        let prefix_len = TOKEN_PREFIX.len() + 1;
        for i in prefix_len..t.len() {
            let mut bytes = t.clone().into_bytes();
            if bytes[i] == b'.' {
                continue;
            }
            bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
            let forged = String::from_utf8(bytes).unwrap_or_default();
            let (code, r) = reason_of(verify(&k, &forged));
            assert_eq!(code, ErrorCode::PlanInvalid, "{i}");
            assert!(r == "signature" || r == "malformed", "{i}: {r}");
        }
        // wrong key (other profile), old generation
        assert_eq!(
            reason_of(verify(&key(1, 10), &t)),
            (ErrorCode::PlanInvalid, "signature".into())
        );
        assert_eq!(
            reason_of(verify(&key(2, 9), &t)),
            (ErrorCode::PlanInvalid, "signature".into())
        );
        // truncation and structure
        for bad in [
            "",
            "nt1",
            "nt1..",
            "nt2.AAAA.AAAA",
            &t[..t.len() - 1],
            &t[..t.len() - 5],
            &format!("{t}.x"),
            &format!("{t}="),
            &t.replacen("nt1.", "NT1.", 1),
        ] {
            assert_eq!(
                reason_of(verify(&k, bad)),
                (ErrorCode::PlanInvalid, "malformed".into()),
                "{bad}"
            );
        }
        let huge = format!("nt1.{}.AAAA", "A".repeat(MAX_TOKEN_LEN));
        assert_eq!(reason_of(parse(&huge)).1, "malformed");
    }

    #[test]
    fn payload_is_not_read_before_the_signature() {
        // a correctly signed but non-payload body is malformed only after
        // the mac verified; with the wrong key it is a signature failure
        let k = key(1, 1);
        let body = b64url_encode(br#"{"not":"a payload"}"#);
        let tag = k.mac(TOKEN_DOMAIN, body.as_bytes()).expect("mac");
        let t = format!("nt1.{body}.{}", b64url_encode(&tag));
        assert_eq!(reason_of(verify(&k, &t)).1, "malformed");
        assert_eq!(reason_of(verify(&key(1, 2), &t)).1, "signature");
        // a signed payload claiming another generation is rejected
        let other = key(5, 1);
        let mut p = payload(&other);
        p.kg = 5;
        let t = issue(&other, &p).expect("issue");
        assert_eq!(reason_of(verify(&key(4, 1), &t)).1, "signature");
        // issuing with a mismatched generation is a bug
        let mut p = payload(&k);
        p.kg = 2;
        assert_eq!(reason_of(issue(&k, &p)).0, ErrorCode::Internal);
    }

    #[test]
    fn binding_checks_in_order() {
        let k = key(1, 3);
        let p = payload(&k);
        assert_eq!(p.check_binding(&binding(&p)).ok(), Some(()));

        let other_input = input_mac(&k, &json!({"name": "other"})).unwrap_or_default();
        let other_caller = Caller {
            via: Via::Mcp,
            os_user: "steven".into(),
        };
        let other_user = Caller {
            via: Via::Cli,
            os_user: "eve".into(),
        };
        let cases: [(Binding<'_>, ErrorCode, &str); 6] = [
            (
                Binding {
                    cap: "user.delete",
                    input_mac: &other_input,
                    ..binding(&p)
                },
                ErrorCode::PlanInvalid,
                "capability",
            ),
            (
                Binding {
                    input_mac: &other_input,
                    caller: &other_caller,
                    ..binding(&p)
                },
                ErrorCode::PlanInvalid,
                "input",
            ),
            (
                Binding {
                    caller: &other_caller,
                    profile: "nas2",
                    ..binding(&p)
                },
                ErrorCode::PlanInvalid,
                "caller",
            ),
            (
                Binding {
                    caller: &other_user,
                    ..binding(&p)
                },
                ErrorCode::PlanInvalid,
                "caller",
            ),
            (
                Binding {
                    profile: "nas2",
                    policy: "x",
                    ..binding(&p)
                },
                ErrorCode::PlanInvalid,
                "signature",
            ),
            (
                Binding {
                    policy: "x",
                    ..binding(&p)
                },
                ErrorCode::PlanStale,
                "policy_changed",
            ),
        ];
        for (b, code, r) in cases {
            assert_eq!(reason_of(p.check_binding(&b)), (code, r.to_owned()), "{r}");
        }
    }

    #[test]
    fn expiry_rules() {
        let k = key(1, 3);
        let p = payload(&k);
        assert_eq!(p.exp - p.iat, 600);
        assert!(p.check_expiry(p.iat).is_ok());
        assert!(p.check_expiry(p.exp - 1).is_ok());
        assert_eq!(
            reason_of(p.check_expiry(p.exp)),
            (ErrorCode::PlanStale, "expired".into())
        );
        assert_eq!(expiry(100, 1), 105);
        assert_eq!(expiry(100, 99_999), 3700);
        assert_eq!(expiry(u64::MAX, 600), u64::MAX);
    }

    #[test]
    fn input_mac_uses_canonical_input_and_its_own_domain() {
        let k = key(1, 4);
        let a = input_mac(&k, &json!({"name": "media", "description": null}));
        let b = input_mac(&k, &json!({"name": "media"}));
        assert_eq!(a.ok(), b.clone().ok());
        assert_ne!(
            input_mac(&k, &json!({"name": "Media"})).ok(),
            b.clone().ok()
        );
        assert_ne!(
            input_mac(&key(1, 5), &json!({"name": "media"})).ok(),
            b.ok()
        );
        // domain separation: the input mac differs from a token-domain mac
        let canon_input = canon::to_canonical_bytes(&json!({"name": "media"})).unwrap_or_default();
        let token_domain = canon::hex(&k.mac(TOKEN_DOMAIN, &canon_input).unwrap_or_default());
        assert_ne!(
            input_mac(&k, &json!({"name": "media"})).ok(),
            Some(token_domain)
        );
        let e = input_mac(&k, &json!({"ratio": 0.5})).expect_err("float");
        assert_eq!(e.code, ErrorCode::Validation);
    }

    #[test]
    fn policy_hash_covers_the_four_inputs() {
        let base = Profile::builtin_default();
        let h = policy_hash(&base, Risk::Write);
        assert_eq!(h.len(), 64);
        assert_ne!(policy_hash(&base, Risk::Destructive), h);
        let mut p = base.clone();
        p.max_risk = Risk::Admin;
        assert_ne!(policy_hash(&p, Risk::Write), h);
        let mut p = base.clone();
        p.deny.push("share.delete".into());
        let with_deny = policy_hash(&p, Risk::Write);
        assert_ne!(with_deny, h);
        let mut p = base.clone();
        p.allow.push("share.*".into());
        assert_ne!(policy_hash(&p, Risk::Write), h);
        // the profile name and glob order do not matter
        let mut p = base.clone();
        p.name = "other".into();
        assert_eq!(policy_hash(&p, Risk::Write), h);
        let mut a = base.clone();
        a.deny = vec!["a.*".into(), "b.*".into()];
        let mut b = base;
        b.deny = vec!["b.*".into(), "a.*".into(), "a.*".into()];
        assert_eq!(policy_hash(&a, Risk::Write), policy_hash(&b, Risk::Write));
    }

    #[test]
    fn nonces_digests_and_keys() {
        let a = new_nonce().expect("nonce");
        let b = new_nonce().expect("nonce");
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
        assert_eq!(token_digest("nt1.a.b").len(), 64);
        assert_ne!(token_digest("nt1.a.b"), token_digest("nt1.a.c"));
        let k = TokenKey::generate(2).expect("key");
        assert_eq!(k.generation(), 2);
        assert_ne!(k.secret(), TokenKey::generate(2).expect("key").secret());
        let dbg = format!("{:?}", key(1, 0xab));
        assert!(dbg.contains("redacted") && !dbg.contains("171"), "{dbg}");
    }

    #[test]
    fn payload_rejects_unknown_fields() {
        let k = key(1, 6);
        let mut v = serde_json::to_value(payload(&k)).unwrap_or_default();
        if let Value::Object(o) = &mut v {
            o.insert("extra".into(), json!(1));
        }
        let body = b64url_encode(&canon::to_canonical_bytes(&v).unwrap_or_default());
        let tag = k.mac(TOKEN_DOMAIN, body.as_bytes()).expect("mac");
        let t = format!("nt1.{body}.{}", b64url_encode(&tag));
        assert_eq!(reason_of(verify(&k, &t)).1, "malformed");
    }

    /// A batch-2 token body, frozen: issued by the batch-2 code for
    /// [`payload`] (no `facts` member at all).
    fn batch2_body(k: &TokenKey) -> String {
        let p = payload(k);
        let doc = json!({
            "kg": p.kg, "nonce": p.nonce, "cap": p.cap, "input_mac": p.input_mac,
            "caller": { "via": "cli", "os_user": "steven" },
            "profile": p.profile, "policy": p.policy, "fp": p.fp, "iat": p.iat, "exp": p.exp,
            "summary": {
                "affected": [{ "kind": "share", "id": "media" }],
                "removes": [{ "kind": "permission", "id": "media/users" }],
                "data_loss": "certain"
            }
        });
        b64url_encode(&canon::to_canonical_bytes(&doc).expect("c1"))
    }

    #[test]
    fn batch2_tokens_encode_and_verify_byte_identically() {
        let k = key(1, 7);
        let p = payload(&k);
        assert!(p.summary.facts.is_empty());
        let t = issue(&k, &p).expect("issue");
        // Same bytes as a batch-2 issuer: no `facts` key in the payload.
        let body = t.split('.').nth(1).expect("body");
        assert_eq!(body, batch2_body(&k));
        let raw = b64url_decode(body).expect("b64");
        assert!(!String::from_utf8(raw).expect("utf8").contains("facts"));
        // A batch-2 token (built independently of `TokenSummary`) verifies
        // and decodes with empty facts; re-issuing gives the same string.
        let tag = b64url_encode(
            &k.mac(TOKEN_DOMAIN, batch2_body(&k).as_bytes())
                .expect("mac"),
        );
        let old = format!("{TOKEN_PREFIX}.{}.{tag}", batch2_body(&k));
        assert_eq!(old, t);
        let decoded = verify(&k, &old).expect("verify");
        assert_eq!(decoded, p);
        assert_eq!(issue(&k, &decoded).expect("reissue"), old);
        assert_eq!(token_digest(&old), token_digest(&t));
    }

    #[test]
    fn facts_round_trip_in_order() {
        let k = key(1, 7);
        let mut p = payload(&k);
        p.summary.facts = vec![
            Fact::new("target.name", "pool1"),
            Fact::new("dependents.disks.id", "disk2"),
            Fact::new("dependents.disks.id", "disk1"),
        ];
        let t = issue(&k, &p).expect("issue");
        let back = verify(&k, &t).expect("verify");
        assert_eq!(back.summary.facts, p.summary.facts);
        assert_ne!(t, issue(&k, &payload(&k)).expect("issue"));
        // Unknown members inside a fact are malformed (after the MAC).
        let mut doc = serde_json::to_value(&p).expect("json");
        doc["summary"]["facts"][0]["x"] = json!(1);
        let body = b64url_encode(&canon::to_canonical_bytes(&doc).expect("c1"));
        let tag = b64url_encode(&k.mac(TOKEN_DOMAIN, body.as_bytes()).expect("mac"));
        let forged = format!("{TOKEN_PREFIX}.{body}.{tag}");
        assert_eq!(
            reason_of(verify(&k, &forged)),
            (ErrorCode::PlanInvalid, reason::MALFORMED.to_owned())
        );
    }

    #[test]
    fn mac_is_checked_on_the_raw_body_not_a_reserialization() {
        let k = key(1, 7);
        // A body that is valid JSON for the payload but not canonical (an
        // explicit empty `facts` and other key order). Signed as-is, it
        // verifies; its re-serialization differs, so a verifier that
        // re-serialized before checking the MAC would refuse it.
        let p = payload(&k);
        let mut doc = serde_json::to_value(&p).expect("json");
        doc["summary"]["facts"] = json!([]);
        let text = serde_json::to_string(&doc).expect("text");
        let body = b64url_encode(text.as_bytes());
        let tag = b64url_encode(&k.mac(TOKEN_DOMAIN, body.as_bytes()).expect("mac"));
        let t = format!("{TOKEN_PREFIX}.{body}.{tag}");
        assert_eq!(verify(&k, &t).expect("verify"), p);
        assert_ne!(issue(&k, &p).expect("issue"), t);
        // Removing the explicit `facts` without re-signing breaks the MAC.
        let stripped = b64url_encode(&canon::canonicalize(&p).expect("c1"));
        let t2 = format!("{TOKEN_PREFIX}.{stripped}.{tag}");
        assert_eq!(
            reason_of(verify(&k, &t2)),
            (ErrorCode::PlanInvalid, reason::SIGNATURE.to_owned())
        );
    }
}
