// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{Error, Result};
use Error::{Forbidden, Invalid, Unavailable};
use axum::http::HeaderMap;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use std::{
    env, fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone)]
pub struct Trust {
    configured: Vec<String>,
    file: Option<PathBuf>,
}

pub fn list(key: &str) -> Vec<String> {
    env::var(key)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect()
}
impl Trust {
    pub fn from_env() -> Self {
        Self {
            configured: list("KITSUNEBI_TRUSTED_ISSUERS"),
            file: env::var_os("KITSUNEBI_TRUSTED_ISSUERS_FILE").map(PathBuf::from),
        }
    }
    pub fn issuers(&self) -> Result<Vec<String>> {
        let mut keys = self.configured.clone();
        if let Some(path) = &self.file {
            let text = fs::read_to_string(path).map_err(|_| Unavailable)?;
            keys.extend(text.split_whitespace().map(str::to_owned));
        }
        Ok(keys)
    }
}

pub enum Access {
    Public,
    Download(i64),
    Snapshot(i64, String),
    Probe(i64),
}

fn unpack(s: &str) -> Result<Value> {
    let bytes = B64.decode(s).map_err(|_| Invalid)?;
    serde_json::from_slice(&bytes).map_err(|_| Invalid)
}

fn signed(token: &str, trusted: &[String]) -> Result<Value> {
    let (msg, sig) = token.rsplit_once('.').ok_or(Invalid)?;
    let (head, payload) = msg.split_once('.').ok_or(Invalid)?;
    let h = unpack(head)?;
    if h["alg"] != "EdDSA" || h["typ"] != "JWT" {
        return Err(Invalid);
    }
    let claims = unpack(payload)?;
    let issuer = claims["iss"].as_str().ok_or(Invalid)?;
    if !trusted.iter().any(|key| key == issuer) {
        return Err(Invalid);
    }
    let key = hash(issuer.strip_prefix("kitsulan:").ok_or(Invalid)?).ok_or(Invalid)?;
    let sig = Signature::from_slice(&B64.decode(sig).map_err(|_| Invalid)?).map_err(|_| Invalid)?;
    VerifyingKey::from_bytes(&key)
        .map_err(|_| Invalid)?
        .verify_strict(msg.as_bytes(), &sig)
        .map_err(|_| Invalid)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Unavailable)?
        .as_secs() as i64;
    let issued = claims["iat"].as_i64().ok_or(Invalid)?;
    let expires = claims["exp"].as_i64().ok_or(Invalid)?;
    if issued > now + 30 {
        return Err(Invalid);
    }
    if expires < now - 30 {
        return Err(Error::Expired);
    }
    Ok(claims)
}

pub fn hash(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || s.bytes().any(|c| c.is_ascii_uppercase()) {
        return None;
    }
    let mut raw = [0; 32];
    hex::decode_to_slice(s, &mut raw).ok()?;
    Some(raw)
}

fn valid_branch(s: &str) -> bool {
    s == "*"
        || ((1..=128).contains(&s.len())
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)))
}

pub fn authorize(
    ns: Option<&str>,
    hex: &str,
    head: bool,
    headers: &HeaderMap,
    query: &str,
    trusted: &[String],
) -> Result<(Access, String)> {
    let mut token = None;
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        match name.as_ref() {
            "passport" if ns.is_some() && token.is_none() => token = Some(value.into_owned()),
            "passport" => return Err(Invalid),
            _ => return Err(Unavailable),
        }
    }
    let Some(ns) = ns else {
        return Ok((Access::Public, String::new()));
    };
    if ns.is_empty() || ns.contains(['/', '\\', '\0']) {
        return Err(Invalid);
    }
    let in_url = token.is_some();
    for key in ["authorization", "kitsunebi-passport"] {
        for v in headers.get_all(key) {
            let text = v.to_str().map_err(|_| Invalid)?;
            if token.is_some() {
                return Err(Invalid);
            }
            token = Some(
                if key == "authorization" {
                    text.strip_prefix("Bearer ").ok_or(Invalid)?
                } else {
                    text
                }
                .to_owned(),
            );
        }
    }
    let token = token.ok_or(Invalid)?;
    let claims = signed(&token, trusted)?;
    if claims["namespace"] != ns {
        return Err(Forbidden);
    }
    let issuer = claims["iss"].as_str().ok_or(Invalid)?;
    let digest = blake3::hash(format!("{issuer}\0{ns}").as_bytes());
    let id = i64::from_be_bytes(digest.as_bytes()[..8].try_into().unwrap());
    let res = &claims["resource"];
    let access = match claims["action"].as_str() {
        Some("cas:upload") if head && (res.is_null() || res == "") => Ok(Access::Probe(id)),
        Some("cas:download" | "cas:swarm") if res == "*" || res == &format!("blake3:{hex}") => {
            Ok(Access::Download(id))
        }
        Some("snapshot:read") if !in_url && res.is_null() => {
            let branch = claims["branch"]
                .as_str()
                .filter(|s| valid_branch(s))
                .ok_or(Forbidden)?;
            Ok(Access::Snapshot(id, branch.to_owned()))
        }
        _ => Err(Forbidden),
    }?;
    Ok((access, issuer.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_addresses_and_branches() {
        assert_eq!(hash(&"aa".repeat(32)), Some([170; 32]));
        assert!(hash(&"AA".repeat(32)).is_none());
        assert!(hash(&"ab".repeat(31)).is_none());
        for branch in ["main", "a-b.1_2", "*"] {
            assert!(valid_branch(branch))
        }
        for branch in ["", ".", "../main", "**", "a/b", &"a".repeat(129)] {
            assert!(!valid_branch(branch))
        }
    }

    #[test]
    fn no_fallback_for_ambiguous_or_unsupported_requests() {
        let mut h = HeaderMap::new();
        h.insert("authorization", "Bearer token".parse().unwrap());
        for query in [
            "passport=token",
            "passport=x&passport=y",
            "key=k",
            "still=1",
            "width=2",
        ] {
            assert!(authorize(Some("ns"), "hash", false, &h, query, &[]).is_err());
            assert!(authorize(None, "hash", false, &h, query, &[]).is_err());
        }
    }
}
