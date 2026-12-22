//! NordVPN REST API client logic (OAuth, Access Token, recommendations, Dedicated IP).

use crate::crypto::{base64_encode, random_uuid_v4, sha256_hex};
use crate::json::{self, Value};

pub const API_HOST: &str = "api.nordvpn.com";

pub trait HttpClient {
    fn request(
        &self,
        method: &str,
        path: &str,
        auth_basic_token: Option<&str>,
        json_body: Option<&str>,
    ) -> Result<(u16, String), String>;
}

#[derive(Debug, Clone)]
pub struct OAuthSession {
    pub verifier: String,
    pub attempt: String,
    pub redirect_uri: String,
}

#[derive(Debug, Clone)]
pub struct ServerInfo {
    pub id: u64,
    pub hostname: String,
    pub station: String,
    pub load: u64,
    pub public_key: String,
}

#[derive(Debug, Clone)]
pub struct DedicatedIpEntry {
    pub server_id: u64,
    pub ip: Option<String>,
    pub service_name: String,
}

pub fn basic_auth_header(token: &str) -> String {
    let raw = format!("token:{token}");
    format!("Basic {}", base64_encode(raw.as_bytes()))
}

pub fn oauth_start(http: &dyn HttpClient) -> Result<OAuthSession, String> {
    let verifier = random_uuid_v4()?;
    let challenge = sha256_hex(verifier.as_bytes());
    let body = format!(r#"{{"preferred_flow":"login","challenge":"{challenge}"}}"#);

    let (status, resp) = http.request("POST", "/v1/users/oauth/login", None, Some(&body))?;
    if !(200..300).contains(&status) {
        return Err(format!("OAuth login init failed (HTTP {status}): {resp}"));
    }

    let v = json::parse(&resp)?;
    let attempt = v
        .get_str("attempt")
        .ok_or("missing 'attempt' in OAuth response")?
        .to_string();
    let redirect_uri = v
        .get_str("redirect_uri")
        .ok_or("missing 'redirect_uri' in OAuth response")?
        .to_string();

    Ok(OAuthSession {
        verifier,
        attempt,
        redirect_uri,
    })
}

/// Accepts either a raw `exchange_token` or a full callback URL containing `exchange_token=...`.
pub fn extract_exchange_token(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("exchange_token cannot be empty".to_string());
    }

    if let Some(pos) = trimmed.find("exchange_token=") {
        let rest = &trimmed[pos + "exchange_token=".len()..];
        let tok = rest.split('&').next().unwrap_or(rest).trim();
        if tok.is_empty() {
            return Err("exchange_token parameter is empty".to_string());
        }
        return Ok(tok.to_string());
    }

    Ok(trimmed.to_string())
}

pub fn oauth_exchange(
    http: &dyn HttpClient,
    session: &OAuthSession,
    raw_input: &str,
) -> Result<String, String> {
    let exchange_token = extract_exchange_token(raw_input)?;
    let path = format!(
        "/v1/users/oauth/token?attempt={}&exchange_token={}&verifier={}",
        session.attempt, exchange_token, session.verifier
    );
    let (status, resp) = http.request("GET", &path, None, None)?;
    if !(200..300).contains(&status) {
        return Err(format!("OAuth token exchange failed (HTTP {status}): {resp}"));
    }

    let v = json::parse(&resp)?;
    v.get_str("token")
        .map(str::to_string)
        .ok_or_else(|| "missing 'token' in OAuth token response".to_string())
}

pub fn fetch_nordlynx_private_key(http: &dyn HttpClient, token: &str) -> Result<String, String> {
    let (status, resp) = http.request("GET", "/v1/users/services/credentials", Some(token), None)?;
    if !(200..300).contains(&status) {
        return Err(format!("Failed to fetch credentials (HTTP {status}): {resp}"));
    }

    let v = json::parse(&resp)?;
    v.get_str("nordlynx_private_key")
        .map(str::to_string)
        .ok_or_else(|| "missing 'nordlynx_private_key' in credentials response".to_string())
}

pub fn resolve_country_id(http: &dyn HttpClient, query: &str) -> Result<u64, String> {
    let (status, resp) = http.request("GET", "/v1/servers/countries", None, None)?;
    if !(200..300).contains(&status) {
        return Err(format!("Failed to fetch countries (HTTP {status})"));
    }

    let q = query.trim().to_ascii_lowercase();
    let v = json::parse(&resp)?;
    let arr = v
        .as_array()
        .ok_or("countries response is not a JSON array")?;

    for item in arr {
        let code = item.get_str("code").unwrap_or("").to_ascii_lowercase();
        let name = item.get_str("name").unwrap_or("").to_ascii_lowercase();
        if code == q || name == q {
            if let Some(id) = item.get_u64("id") {
                return Ok(id);
            }
        }
    }
    Err(format!("Country not found: '{query}'"))
}

pub fn fetch_recommended_server(
    http: &dyn HttpClient,
    country: Option<&str>,
) -> Result<ServerInfo, String> {
    let mut path = String::from(
        "/v1/servers/recommendations?filters[servers_technologies][identifier]=wireguard_udp&limit=1",
    );
    if let Some(c) = country {
        let country_id = resolve_country_id(http, c)?;
        path.push_str(&format!("&filters[country_id]={country_id}"));
    }

    let (status, resp) = http.request("GET", &path, None, None)?;
    if !(200..300).contains(&status) {
        return Err(format!("Failed to fetch recommended server (HTTP {status})"));
    }

    parse_first_server(&resp)
}

pub fn fetch_dedicated_ip_services(
    http: &dyn HttpClient,
    token: &str,
) -> Result<Vec<DedicatedIpEntry>, String> {
    let (status, resp) = http.request("GET", "/v1/users/services", Some(token), None)?;
    if !(200..300).contains(&status) {
        return Err(format!("Failed to fetch user services (HTTP {status}): {resp}"));
    }

    let v = json::parse(&resp)?;
    parse_dedicated_ip_services(&v)
}

pub fn parse_dedicated_ip_services(v: &Value) -> Result<Vec<DedicatedIpEntry>, String> {
    let services = v
        .as_array()
        .ok_or("user services response is not a JSON array")?;

    let mut out = Vec::new();
    for svc in services {
        let svc_name = svc
            .get("service")
            .and_then(|s| s.get_str("name"))
            .unwrap_or("Dedicated IP")
            .to_string();
        let svc_ident = svc
            .get("service")
            .and_then(|s| s.get_str("identifier"))
            .unwrap_or("");

        let is_dip = svc_ident.contains("dedicated")
            || svc_name.to_ascii_lowercase().contains("dedicated");

        let Some(details) = svc.get("details") else {
            continue;
        };
        let Some(servers) = details.get_array("servers") else {
            continue;
        };
        if !is_dip && servers.is_empty() {
            continue;
        }
        for srv in servers {
            if let Some(id) = srv.get_u64("id") {
                let ip = srv
                    .get_str("ip")
                    .or_else(|| details.get_str("ip"))
                    .map(str::to_string);
                out.push(DedicatedIpEntry {
                    server_id: id,
                    ip,
                    service_name: svc_name.clone(),
                });
            }
        }
    }
    Ok(out)
}

pub fn fetch_server_by_id(http: &dyn HttpClient, server_id: u64) -> Result<ServerInfo, String> {
    let path = format!("/v1/servers?filters[servers.id]={server_id}");
    let (status, resp) = http.request("GET", &path, None, None)?;
    if !(200..300).contains(&status) {
        return Err(format!("Failed to fetch server {server_id} (HTTP {status})"));
    }

    parse_first_server(&resp)
}

pub fn parse_first_server(resp: &str) -> Result<ServerInfo, String> {
    let v = json::parse(resp)?;
    let arr = v.as_array().ok_or("servers response is not a JSON array")?;
    let first = arr.first().ok_or("no matching WireGuard server returned")?;

    let id = first.get_u64("id").unwrap_or(0);
    let hostname = first
        .get_str("hostname")
        .ok_or("missing server hostname")?
        .to_string();
    let station = first
        .get_str("station")
        .ok_or("missing server station IP")?
        .to_string();
    let load = first.get_u64("load").unwrap_or(0);

    let public_key = extract_wg_public_key(first)
        .ok_or("missing wireguard_udp public_key in server metadata")?;

    Ok(ServerInfo {
        id,
        hostname,
        station,
        load,
        public_key,
    })
}

fn extract_wg_public_key(server: &Value) -> Option<String> {
    let techs = server.get_array("technologies")?;
    for tech in techs {
        if tech.get_str("identifier") == Some("wireguard_udp") {
            let meta = tech.get_array("metadata")?;
            for m in meta {
                if m.get_str("name") == Some("public_key") {
                    return m.get_str("value").map(str::to_string);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_exchange_token() {
        assert_eq!(
            extract_exchange_token("nordvpn://login?action=login&exchange_token=abc123&status=done")
                .unwrap(),
            "abc123"
        );
        assert_eq!(extract_exchange_token("  xyz789  ").unwrap(), "xyz789");
    }

    #[test]
    fn test_parse_dedicated_ip_services() {
        let raw = r#"[
            {"service": {"name": "NordVPN", "identifier": "vpn"}, "details": {}},
            {"service": {"name": "Dedicated IP", "identifier": "dedicated_ip"},
             "details": {"servers": [{"id": 987654, "ip": "198.51.100.10"}]}}
        ]"#;
        let v = json::parse(raw).unwrap();
        let dips = parse_dedicated_ip_services(&v).unwrap();
        assert_eq!(dips.len(), 1);
        assert_eq!(dips[0].server_id, 987654);
        assert_eq!(dips[0].ip.as_deref(), Some("198.51.100.10"));
    }

    #[test]
    fn test_parse_first_server() {
        let raw = r#"[{
            "id": 987654,
            "hostname": "tw123.nordvpn.com",
            "station": "203.0.113.5",
            "load": 14,
            "technologies": [{
                "identifier": "wireguard_udp",
                "metadata": [{"name": "public_key", "value": "AAAA"}]
            }]
        }]"#;
        let s = parse_first_server(raw).unwrap();
        assert_eq!(s.id, 987654);
        assert_eq!(s.station, "203.0.113.5");
        assert_eq!(s.public_key, "AAAA");
    }
}
