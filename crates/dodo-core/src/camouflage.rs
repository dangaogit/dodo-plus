//! Pluggable QUIC anti-censorship / camouflage hooks.
//!
//! Strategies shape dial hints (SNI / ALPN ordering) and expose a stable
//! fingerprint summary for golden-vector regression (`chrome_quic_v1`).

use std::fmt;

use serde::Serialize;

/// Strategy applied when building client TLS / dial hints.
pub trait CamouflageStrategy: Send + Sync + fmt::Debug {
    fn name(&self) -> &'static str;
    /// Suggested TLS server_name / SNI (None = leave dial default).
    fn sni_hint(&self) -> Option<&str> {
        None
    }
    /// Historical shaping hint; dialing advertises only its selected protocol.
    fn alpn_extra(&self) -> &[&[u8]] {
        &[]
    }
    /// Historical fingerprint preference; does not add unimplemented protocols.
    fn prefer_http_alpn(&self) -> bool {
        false
    }

    /// Whether this profile expects ECH GREASE by default.
    fn prefer_ech_grease(&self) -> bool {
        false
    }

    /// Build the ordered ALPN list for the QUIC client.
    fn alpn_list(&self, primary: &[u8]) -> Vec<Vec<u8>> {
        // Only advertise the protocol actually implemented by this dial attempt.
        vec![primary.to_vec()]
    }

    fn fingerprint_summary(&self, primary: &[u8]) -> FingerprintSummary {
        FingerprintSummary {
            strategy: self.name().to_string(),
            sni: self.sni_hint().map(str::to_string),
            alpn: self
                .alpn_list(primary)
                .into_iter()
                .map(|a| String::from_utf8_lossy(&a).into_owned())
                .collect(),
            prefer_http_alpn: self.prefer_http_alpn(),
            prefer_ech_grease: self.prefer_ech_grease(),
        }
    }
}

/// Stable JSON-serializable ClientHello shaping vector (golden tests).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FingerprintSummary {
    pub strategy: String,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub prefer_http_alpn: bool,
    pub prefer_ech_grease: bool,
}

/// No camouflage — development / current dial path.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoOpCamouflage;

impl CamouflageStrategy for NoOpCamouflage {
    fn name(&self) -> &'static str {
        "noop"
    }
}

/// Advertise an SNI hint (does not change certificates / uTLS).
#[derive(Debug, Clone)]
pub struct SniHintCamouflage {
    pub server_name: String,
}

impl CamouflageStrategy for SniHintCamouflage {
    fn name(&self) -> &'static str {
        "sni_hint"
    }
    fn sni_hint(&self) -> Option<&str> {
        Some(&self.server_name)
    }
}

/// Browser-like SNI hint with the selected real protocol ALPN.
#[derive(Debug, Clone)]
pub struct HttpLookalikeCamouflage {
    pub server_name: String,
}

impl CamouflageStrategy for HttpLookalikeCamouflage {
    fn name(&self) -> &'static str {
        "http_lookalike"
    }
    fn sni_hint(&self) -> Option<&str> {
        Some(&self.server_name)
    }
    fn alpn_extra(&self) -> &[&[u8]] {
        &[b"h3"]
    }
    fn prefer_http_alpn(&self) -> bool {
        true
    }
}

/// Chrome-like QUIC ClientHello shaping (golden vector `chrome_quic_v1`).
///
/// Extends http_lookalike with ECH GREASE preference and a fixed strategy id
/// for regression. Not byte-identical to a live Chrome build.
#[derive(Debug, Clone)]
pub struct ChromeQuicV1Camouflage {
    pub server_name: String,
}

impl CamouflageStrategy for ChromeQuicV1Camouflage {
    fn name(&self) -> &'static str {
        "chrome_quic_v1"
    }
    fn sni_hint(&self) -> Option<&str> {
        Some(&self.server_name)
    }
    fn alpn_extra(&self) -> &[&[u8]] {
        // Chrome-ish QUIC ALPN advertisement order (outer lookalike).
        &[b"h3"]
    }
    fn prefer_http_alpn(&self) -> bool {
        true
    }
    fn prefer_ech_grease(&self) -> bool {
        true
    }
}

/// Parse `noop` | `sni_hint[:name]` | `http_lookalike[:name]` | `chrome_quic_v1[:name]`.
pub fn parse(spec: &str) -> Box<dyn CamouflageStrategy> {
    let spec = spec.trim();
    if spec.is_empty() || spec == "noop" {
        return Box::new(NoOpCamouflage);
    }
    if let Some(rest) = spec.strip_prefix("chrome_quic_v1") {
        let name = rest
            .strip_prefix(':')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("www.cloudflare.com")
            .to_string();
        return Box::new(ChromeQuicV1Camouflage { server_name: name });
    }
    if let Some(rest) = spec.strip_prefix("sni_hint") {
        let name = rest
            .strip_prefix(':')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("www.example.com")
            .to_string();
        return Box::new(SniHintCamouflage { server_name: name });
    }
    if let Some(rest) = spec.strip_prefix("http_lookalike") {
        let name = rest
            .strip_prefix(':')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("www.cloudflare.com")
            .to_string();
        return Box::new(HttpLookalikeCamouflage { server_name: name });
    }
    Box::new(NoOpCamouflage)
}

/// Resolve strategy from env `DODO_CAMOUFLAGE=…`.
pub fn from_env() -> Box<dyn CamouflageStrategy> {
    match std::env::var("DODO_CAMOUFLAGE") {
        Ok(v) => parse(&v),
        Err(_) => Box::new(NoOpCamouflage),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_default() {
        let c = NoOpCamouflage;
        assert_eq!(c.name(), "noop");
        assert!(c.sni_hint().is_none());
        assert_eq!(c.alpn_list(b"dodo/0"), vec![b"dodo/0".to_vec()]);
    }

    #[test]
    fn sni_hint_reports_name() {
        let c = parse("sni_hint:cdn.example");
        assert_eq!(c.name(), "sni_hint");
        assert_eq!(c.sni_hint(), Some("cdn.example"));
    }

    #[test]
    fn http_lookalike_orders_h3_first() {
        let c = parse("http_lookalike:www.cloudflare.com");
        assert_eq!(c.name(), "http_lookalike");
        let list = c.alpn_list(b"h3");
        assert_eq!(list[0], b"h3");
        assert_eq!(list, vec![b"h3".to_vec()]);
        assert_eq!(c.sni_hint(), Some("www.cloudflare.com"));
    }

    #[test]
    fn chrome_quic_v1_golden_shape() {
        let c = parse("chrome_quic_v1:www.example-cdn.com");
        let fp = c.fingerprint_summary(b"h3");
        assert_eq!(fp.strategy, "chrome_quic_v1");
        assert_eq!(fp.sni.as_deref(), Some("www.example-cdn.com"));
        assert_eq!(fp.alpn[0], "h3");
        assert_eq!(fp.alpn, vec!["h3"]);
        assert!(fp.prefer_ech_grease);
        let json = serde_json::to_string(&fp).unwrap();
        assert!(json.contains("chrome_quic_v1"));
    }
}
