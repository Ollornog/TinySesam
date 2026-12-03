//! Tenants (spec §3.5, T-176): a TinySesam with tenants names the tenant of every successful check in the header
//! `Remote-Tenant` and the claim `ts_tenant`. With a [`TenantMap`] (host name → tenant ID) the client checks that it is
//! the tenant of the request's host and reports it as [`Identity::tenant`](crate::Identity::tenant); without a map it
//! never reads either.

use crate::error::ConfigError;
use std::collections::BTreeMap;

/// The name TinySesam sends the tenant under unless `forward_headers` renames the slot `tenant`.
pub const TENANT_HEADER: &str = "Remote-Tenant";

/// A `Host` value the way the tenant map compares it: without a port, in ASCII lower case, without a trailing dot —
/// empty when there is none or it is not printable ASCII.
pub fn request_host(raw: &str) -> String {
    let mut text = raw.trim();
    if text.starts_with('[') {
        match text.find(']') {
            Some(end) => text = &text[..=end],
            None => return String::new(),
        }
    } else if text.matches(':').count() == 1 {
        let (name, port) = text.split_once(':').unwrap_or((text, ""));
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return String::new();
        }
        text = name;
    }
    if text.bytes().any(|b| b <= b' ' || b >= 0x7f) {
        return String::new();
    }
    text.to_ascii_lowercase().trim_end_matches('.').to_owned()
}

fn valid_tenant_id(id: &str) -> bool {
    let b = id.as_bytes();
    let inner = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= 32
        && inner(&b[0])
        && inner(&b[b.len() - 1])
        && b.iter().all(|c| inner(c) || *c == b'-')
}

/// The client's tenant map: host name → tenant ID, from configuration (spec §3.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantMap(BTreeMap<String, String>);

impl TenantMap {
    /// At least one entry, every key a host name, no host twice, every value a tenant ID
    /// (`^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$`).
    pub fn new<I, K, V>(entries: I) -> Result<TenantMap, ConfigError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut out = BTreeMap::new();
        for (host, tenant) in entries {
            let key = request_host(host.as_ref());
            if key.is_empty() {
                return Err(ConfigError::new("tenant map: a key is no host name"));
            }
            if !valid_tenant_id(tenant.as_ref()) {
                return Err(ConfigError::new("tenant map: a value is no tenant ID"));
            }
            if out.insert(key, tenant.as_ref().to_owned()).is_some() {
                return Err(ConfigError::new("tenant map: a host twice"));
            }
        }
        if out.is_empty() {
            return Err(ConfigError::new(
                "the tenant map is empty — leave it out for no tenant mapping",
            ));
        }
        Ok(TenantMap(out))
    }

    /// The last rule of both modes: `value` must be exactly the tenant of the request's host. `None` on a refusal.
    pub(crate) fn check(&self, value: &str, host: Option<&str>) -> Option<String> {
        let want = self.0.get(&request_host(host.unwrap_or_default()))?;
        (value == want).then(|| want.clone())
    }
}

/// Issuer and audience per host (spec §3.5, T-199): one token-mode client for many tenant hosts. The request's host
/// alone selects the entry, before the token is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenHosts(BTreeMap<String, (String, String)>);

impl TokenHosts {
    /// Entries `(host, issuer, audience)`: at least one, every key a host name, no host twice, no empty or
    /// control-laden issuer or audience. The messages name the host, never anything else.
    pub fn new<I, H, S, A>(entries: I) -> Result<TokenHosts, ConfigError>
    where
        I: IntoIterator<Item = (H, S, A)>,
        H: AsRef<str>,
        S: AsRef<str>,
        A: AsRef<str>,
    {
        let mut out = BTreeMap::new();
        for (host, issuer, audience) in entries {
            let key = request_host(host.as_ref());
            if key.is_empty() {
                return Err(ConfigError::new(format!(
                    "token hosts: {:?} is no host name",
                    host.as_ref()
                )));
            }
            let (issuer, audience) = (issuer.as_ref(), audience.as_ref());
            let bad = |s: &str| s.is_empty() || s.chars().any(char::is_control);
            if bad(issuer) || bad(audience) {
                return Err(ConfigError::new(format!(
                    "token hosts: {key:?} needs a non-empty issuer and audience"
                )));
            }
            if out
                .insert(key.clone(), (issuer.to_owned(), audience.to_owned()))
                .is_some()
            {
                return Err(ConfigError::new(format!(
                    "token hosts: the host {key:?} twice"
                )));
            }
        }
        if out.is_empty() {
            return Err(ConfigError::new(
                "the token hosts are empty — use TokenConfig::new with one issuer and audience",
            ));
        }
        Ok(TokenHosts(out))
    }

    /// The same hosts as the tenant map, exactly.
    pub(crate) fn matches(&self, tenants: &TenantMap) -> Result<(), ConfigError> {
        let only_here = self.0.keys().find(|k| !tenants.0.contains_key(*k));
        match only_here.or_else(|| tenants.0.keys().find(|k| !self.0.contains_key(*k))) {
            Some(key) => Err(ConfigError::new(format!(
                "token hosts and tenant map name different hosts: {key:?}"
            ))),
            None => Ok(()),
        }
    }

    /// (issuer, audience) of the request's host — `None` when it is missing or not a key.
    pub(crate) fn select(&self, host: Option<&str>) -> Option<(&str, &str)> {
        self.0
            .get(&request_host(host.unwrap_or_default()))
            .map(|(i, a)| (i.as_str(), a.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_form() {
        assert_eq!(request_host("APP.Example.com.:443"), "app.example.com");
        assert_eq!(request_host("app.example.com:x"), "");
        assert_eq!(request_host("[::1]:8080"), "[::1]");
        assert_eq!(request_host("bäd.example.com"), "");
    }

    #[test]
    fn map_errors() {
        let none: [(&str, &str); 0] = [];
        assert!(TenantMap::new(none).is_err());
        assert!(TenantMap::new([("", "acme")]).is_err());
        assert!(TenantMap::new([("app.example.com", "Acme")]).is_err());
        assert!(TenantMap::new([("app.example.com", "")]).is_err());
        assert!(TenantMap::new([("app.example.com", "acme-")]).is_err());
        assert!(
            TenantMap::new([("app.example.com", "acme"), ("APP.example.com.", "beta")]).is_err()
        );
        assert!(TenantMap::new([("app.example.com", "acme")]).is_ok());
    }
}
