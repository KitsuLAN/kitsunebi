// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::Error::{MissingShard, Unavailable};
use anyhow::{Context, ensure};
use curl::easy::Easy;
use std::{env, fs, time::Duration};
use url::Url;

// Only GET with a bounded Range. The writer's credentials are never a fallback.
pub struct Client {
    base: String,
    signature: String,
    id: String,
    secret: String,
}

fn segment(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}

impl Client {
    pub fn from_env(bucket: &str) -> anyhow::Result<Self> {
        let endpoint = env::var("KITSUNEBI_S3_ENDPOINT").context("missing S3 endpoint")?;
        let url = Url::parse(&endpoint).context("invalid S3 endpoint")?;
        let local = matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
            || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
        ensure!(
            url.scheme() == "https" || (local && url.scheme() == "http"),
            "S3 requires HTTPS outside loopback"
        );
        ensure!(
            url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path() == "/",
            "expected S3 origin"
        );
        let region = env::var("KITSUNEBI_S3_REGION").unwrap_or_else(|_| "us-east-1".into());
        let prefix = env::var("KITSUNEBI_S3_PREFIX").unwrap_or_default();
        let prefix = prefix.trim_matches('/');
        ensure!(
            segment(bucket)
                && segment(&region)
                && (prefix.is_empty() || prefix.split('/').all(segment)),
            "unsupported S3 name"
        );
        ensure!(
            env::var("KITSUNEBI_S3_PATH_STYLE").map_or(true, |v| v == "true"),
            "only path-style S3 is supported"
        );
        let id = env::var("KITSUNEBI_READER_S3_ACCESS_KEY_ID").context("missing Reader key ID")?;
        let secret = fs::read_to_string(
            env::var_os("KITSUNEBI_READER_S3_SECRET_FILE").context("missing Reader secret file")?,
        )?;
        let secret = secret.trim_end().to_owned();
        ensure!(
            segment(&id) && !secret.is_empty() && !secret.contains(char::is_control),
            "invalid Reader key"
        );
        let mut base = format!("{url}{bucket}/");
        if !prefix.is_empty() {
            base.push_str(prefix);
            base.push('/');
        }
        Ok(Self {
            base,
            signature: format!("aws:amz:{region}:s3"),
            id,
            secret,
        })
    }

    pub fn get(&self, shard: u64, offset: u64, size: usize) -> crate::Result<Vec<u8>> {
        let mut data = Vec::with_capacity(size);
        let mut request = || -> Result<u32, curl::Error> {
            let mut easy = Easy::new();
            easy.url(&format!("{}shards/{shard:08}", self.base))?;
            easy.proxy("")?;
            easy.follow_location(false)?;
            easy.connect_timeout(Duration::from_secs(2))?;
            easy.timeout(Duration::from_secs(5))?;
            easy.username(&self.id)?;
            easy.password(&self.secret)?;
            easy.aws_sigv4(&self.signature)?;
            easy.range(&format!("{}-{}", offset, offset + size as u64 - 1))?;
            {
                let mut transfer = easy.transfer();
                transfer.write_function(|bytes| {
                    if bytes.len() > size.max(4096) - data.len() {
                        return Ok(0);
                    }
                    data.extend_from_slice(bytes);
                    Ok(bytes.len())
                })?;
                transfer.perform()?;
            }
            easy.response_code()
        };
        match request() {
            Ok(206) if data.len() == size => Ok(data),
            Ok(404) => Err(MissingShard),
            _ => Err(Unavailable),
        }
    }
}
