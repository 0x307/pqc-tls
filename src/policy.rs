//! Deployment profile and the NATS endpoint policy shared by every binary (doc 10 §3.5 C-2,
//! §7.4, §13 "URL policy function").

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::config::TlsClientConfig;
use crate::error::EndpointError;

/// Upper bound for a NATS URL.
pub const MAX_URL_LEN: usize = 2048;
/// DNS limits.
const MAX_HOST_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// Deployment profile (`profile = "dev" | "production"`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// `"dev"` (default): weakening switches are allowed where each binary permits them.
    #[default]
    Dev,
    /// `"production"`: the §7.4 profile lock — every weakening switch is refused.
    Production,
}

impl Profile {
    /// `true` for [`Profile::Production`].
    pub fn is_production(self) -> bool {
        matches!(self, Profile::Production)
    }
}

/// How a NATS link is carried, as decided by [`check_nats_url`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NatsTransport {
    /// `tls://` with the given mTLS configuration.
    Tls(TlsClientConfig),
    /// `nats://` on loopback (dev profile, explicitly allowed).
    PlaintextLoopback,
}

/// A NATS URL that passed [`check_nats_url`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NatsUrlPlan {
    /// `true` for `tls://`, `false` for `nats://`.
    pub scheme_tls: bool,
    /// Host without brackets (DNS name lower-cased as written, IPv4 or IPv6 literal).
    pub host: String,
    /// Explicit port, 1..=65535.
    pub port: u16,
    /// `true` for 127.0.0.0/8, `::1` and the literal `localhost`.
    pub loopback: bool,
}

impl NatsUrlPlan {
    /// `host:port`, with brackets around an IPv6 host.
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// The normalised URL (`tls://host:port` / `nats://host:port`).
    pub fn url(&self) -> String {
        let scheme = if self.scheme_tls { "tls" } else { "nats" };
        format!("{scheme}://{}", self.authority())
    }

    /// The transport for this plan; `tls` must be the same value passed to [`check_nats_url`].
    pub fn transport(&self, tls: Option<&TlsClientConfig>) -> Result<NatsTransport, EndpointError> {
        match (self.scheme_tls, tls) {
            (true, Some(t)) => Ok(NatsTransport::Tls(t.clone())),
            (true, None) => Err(EndpointError::TlsSchemeWithoutTls),
            (false, Some(_)) => Err(EndpointError::PlaintextWithTls),
            (false, None) if self.loopback => Ok(NatsTransport::PlaintextLoopback),
            (false, None) => Err(EndpointError::PlaintextNonLoopback),
        }
    }
}

/// `true` when a TLS `server_name` names the same host as a [`NatsUrlPlan::host`]: IP literals
/// compare by value (`::1` = `0:0:0:0:0:0:0:1`), DNS names ASCII-case-insensitively; an IP never
/// matches a DNS name (not even `localhost` / `127.0.0.1`).
///
/// async-nats verifies the server certificate against the **URL host**, not `server_name`;
/// every client therefore refuses a configuration where the two differ (doc 10 C-2).
pub fn server_name_matches_host(server_name: &str, url_host: &str) -> bool {
    let strip = |s: &str| -> String {
        s.strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(s)
            .to_string()
    };
    let (a, b) = (strip(server_name), strip(url_host));
    match (a.parse::<std::net::IpAddr>(), b.parse::<std::net::IpAddr>()) {
        (Ok(x), Ok(y)) => x == y,
        (Err(_), Err(_)) => !a.is_empty() && a.eq_ignore_ascii_case(&b),
        _ => false,
    }
}

/// `true` for the literal `localhost` (ASCII case-insensitive), an IPv4 address in
/// 127.0.0.0/8, and `::1` (bare or bracketed). Anything else — including IPv4-mapped IPv6 and
/// names that merely resolve to loopback — is not loopback.
pub fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let inner = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(v6) = inner.parse::<Ipv6Addr>() {
        return v6.is_loopback();
    }
    if inner.len() == host.len() {
        if let Ok(v4) = host.parse::<Ipv4Addr>() {
            return v4.is_loopback();
        }
    }
    false
}

/// RFC 1123 host name: labels of 1..=63 `[A-Za-z0-9-]`, no leading/trailing `-`, ≤ 253 bytes,
/// no trailing dot; the last label must not be all-numeric (that would be a malformed IPv4).
fn valid_dns_name(h: &str) -> Result<(), EndpointError> {
    if h.len() > MAX_HOST_LEN {
        return Err(EndpointError::BadHost("longer than 253 bytes"));
    }
    let labels: Vec<&str> = h.split('.').collect();
    for l in &labels {
        if l.is_empty() {
            return Err(EndpointError::BadHost("empty DNS label"));
        }
        if l.len() > MAX_LABEL_LEN {
            return Err(EndpointError::BadHost("DNS label longer than 63 bytes"));
        }
        if !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(EndpointError::BadHost(
                "DNS labels may only contain letters, digits and `-`",
            ));
        }
        if l.starts_with('-') || l.ends_with('-') {
            return Err(EndpointError::BadHost("DNS label starts or ends with `-`"));
        }
    }
    if labels
        .last()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(EndpointError::BadHost("not a valid IPv4 address"));
    }
    Ok(())
}

fn parse_port(s: &str) -> Result<u16, EndpointError> {
    if s.is_empty() {
        return Err(EndpointError::MissingPort);
    }
    // canonical decimal only: no sign, no leading zero, ≤ 5 digits
    if s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(EndpointError::BadPort);
    }
    match s.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(EndpointError::BadPort),
    }
}

/// Splits and checks `host:port`; returns the bracket-less host.
fn parse_authority(a: &str) -> Result<(String, u16), EndpointError> {
    if a.is_empty() {
        return Err(EndpointError::BadHost("empty host"));
    }
    if let Some(rest) = a.strip_prefix('[') {
        let (inner, after) = rest
            .split_once(']')
            .ok_or(EndpointError::BadHost("unbalanced `[` in the host"))?;
        let ip: Ipv6Addr = inner
            .parse()
            .map_err(|_| EndpointError::BadHost("`[…]` must hold an IPv6 address"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => parse_port(p)?,
            None if after.is_empty() => return Err(EndpointError::MissingPort),
            None => return Err(EndpointError::BadHost("unexpected characters after `]`")),
        };
        return Ok((ip.to_string(), port));
    }
    let (host, port) = match a.rsplit_once(':') {
        Some((h, p)) => (h, p),
        None => return Err(EndpointError::MissingPort),
    };
    if host.contains(':') {
        return Err(EndpointError::BadHost(
            "IPv6 addresses must be written in brackets, e.g. tls://[::1]:4222",
        ));
    }
    if host.contains(['[', ']']) {
        return Err(EndpointError::BadHost("unbalanced brackets in the host"));
    }
    if host.is_empty() {
        return Err(EndpointError::BadHost("empty host"));
    }
    let port = parse_port(port)?;
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let ip: Ipv4Addr = host
            .parse()
            .map_err(|_| EndpointError::BadHost("not a valid IPv4 address"))?;
        return Ok((ip.to_string(), port));
    }
    valid_dns_name(host)?;
    Ok((host.to_string(), port))
}

/// The NATS endpoint policy (doc 10 C-2), shared by every binary:
///
/// * only `tls://` and `nats://`; strict host syntax (DNS / IPv4 / bracketed IPv6), mandatory
///   explicit port 1..=65535, no path / query / fragment;
/// * userinfo / embedded credentials are **always** refused;
/// * `tls://` requires `tls = Some(..)`;
/// * `nats://` with `tls = Some(..)` is refused (ambiguous; write `tls://`);
/// * `nats://` to a non-loopback host is **always** refused — there is no override;
/// * `nats://` on loopback additionally requires `allow_plaintext_loopback` **and** a
///   non-production `profile`.
///
/// Errors never contain the URL (it may carry a password).
pub fn check_nats_url(
    url: &str,
    tls: Option<&TlsClientConfig>,
    allow_plaintext_loopback: bool,
    profile: Profile,
) -> Result<NatsUrlPlan, EndpointError> {
    if url.is_empty() {
        return Err(EndpointError::Empty);
    }
    if url.len() > MAX_URL_LEN {
        return Err(EndpointError::TooLong);
    }
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(EndpointError::IllegalCharacters);
    }
    let (scheme, rest) = url.split_once("://").ok_or(EndpointError::BadScheme)?;
    let scheme_tls = match scheme {
        "tls" => true,
        "nats" => false,
        _ => return Err(EndpointError::BadScheme),
    };
    // credentials first, so `user:pw@host/path` reports the credential problem
    if rest.contains('@') {
        return Err(EndpointError::EmbeddedCredentials);
    }
    if rest.contains(['/', '?', '#']) {
        return Err(EndpointError::PathQueryFragment);
    }
    if rest.contains(['\\', '%', ',']) {
        return Err(EndpointError::BadHost(
            "`\\`, `%` and `,` are not allowed (one server per URL, no zone ids)",
        ));
    }
    let (host, port) = parse_authority(rest)?;
    let loopback = is_loopback_host(&host);
    if scheme_tls {
        let tls = tls.ok_or(EndpointError::TlsSchemeWithoutTls)?;
        if profile.is_production()
            && (tls.key_exchange != crate::KeyExchange::PqOnly || !tls.handshake_first)
        {
            return Err(EndpointError::ProductionHandshakePolicy);
        }
    } else {
        if tls.is_some() {
            return Err(EndpointError::PlaintextWithTls);
        }
        if !loopback {
            return Err(EndpointError::PlaintextNonLoopback);
        }
        if profile.is_production() {
            return Err(EndpointError::PlaintextInProduction);
        }
        if !allow_plaintext_loopback {
            return Err(EndpointError::PlaintextLoopbackNotAllowed);
        }
    }
    Ok(NatsUrlPlan {
        scheme_tls,
        host,
        port,
        loopback,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_name_vs_url_host() {
        assert!(server_name_matches_host("nats.example", "NATS.example"));
        assert!(server_name_matches_host("::1", "0:0:0:0:0:0:0:1"));
        assert!(server_name_matches_host("127.0.0.1", "127.0.0.1"));
        assert!(!server_name_matches_host("localhost", "127.0.0.1"));
        assert!(!server_name_matches_host("127.0.0.1", "localhost"));
        assert!(!server_name_matches_host("a.example", "b.example"));
        assert!(!server_name_matches_host("", ""));
    }

    #[test]
    fn loopback_hosts() {
        for h in [
            "localhost",
            "LOCALHOST",
            "127.0.0.1",
            "127.255.0.9",
            "::1",
            "[::1]",
        ] {
            assert!(is_loopback_host(h), "{h}");
        }
        for h in [
            "10.0.0.1",
            "::ffff:127.0.0.1",
            "localhost.example",
            "[127.0.0.1]",
            "0.0.0.0",
            "::",
            "nats",
            "",
        ] {
            assert!(!is_loopback_host(h), "{h}");
        }
    }

    #[test]
    fn plan_authority_and_url() {
        let p = NatsUrlPlan {
            scheme_tls: false,
            host: "::1".into(),
            port: 4222,
            loopback: true,
        };
        assert_eq!(p.authority(), "[::1]:4222");
        assert_eq!(p.url(), "nats://[::1]:4222");
        assert_eq!(p.transport(None), Ok(NatsTransport::PlaintextLoopback));
    }

    #[test]
    fn profile_serde() {
        #[derive(Deserialize)]
        struct W {
            p: Profile,
        }
        let w: W = serde_json::from_str(r#"{"p":"production"}"#).unwrap();
        assert!(w.p.is_production());
        let w: W = serde_json::from_str(r#"{"p":"dev"}"#).unwrap();
        assert!(!w.p.is_production());
        assert!(serde_json::from_str::<W>(r#"{"p":"Production"}"#).is_err());
        assert!(serde_json::from_str::<W>(r#"{"p":"prod"}"#).is_err());
        assert_eq!(Profile::default(), Profile::Dev);
    }
}
