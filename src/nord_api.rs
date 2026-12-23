//! NordVPN REST API client logic (OAuth, Access Token, recommendations, Dedicated IP).

use crate::crypto::{base64_encode, random_uuid_v4, sha256_hex};
use crate::json::{self, Value};

#[cfg(any(windows, test))]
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
    pub hostname: String,
    pub station: String,
    pub load: u64,
    pub public_key: String,
}

#[derive(Debug, Clone)]
pub struct DedicatedIpEntry {
    pub server_id: u64,
}

#[cfg(any(windows, test))]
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
        return Err(format!("OAuth login init failed (HTTP {status})"));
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

fn extract_query_param(input: &str, key: &str) -> Option<Result<String, String>> {
    let needle = format!("{key}=");
    for (pos, _) in input.match_indices(&needle) {
        // Ensure we matched a whole parameter name (start of string or preceded by ? / & / ; / whitespace).
        if pos > 0 {
            let prev = input.as_bytes()[pos - 1];
            if prev != b'?' && prev != b'&' && prev != b';' && !prev.is_ascii_whitespace() {
                continue;
            }
        }
        let rest = &input[pos + needle.len()..];
        let tok = rest
            .split(['&', '#', ' '])
            .next()
            .unwrap_or(rest)
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        return if tok.is_empty() {
            Some(Err(format!("{key} parameter is empty")))
        } else {
            Some(Ok(tok.to_string()))
        };
    }
    None
}

/// Accepts either a raw `exchange_token` or a full `nordvpn://` callback URL containing it.
pub fn extract_exchange_token(input: &str) -> Result<String, String> {
    let trimmed = input.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return Err("exchange_token cannot be empty".to_string());
    }
    if let Some(res) = extract_query_param(trimmed, "exchange_token") {
        return res;
    }
    Ok(trimmed.to_string())
}

/// Accepts either a raw NordVPN Access Token or a URL containing `access_token=` / `token=`.
/// Rejects OAuth `exchange_token=` callback URLs with guidance because they require an active
/// OAuth Login session (PKCE verifier + attempt).
#[cfg(any(windows, test))]
pub fn extract_access_token(input: &str) -> Result<String, String> {
    let trimmed = input.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return Err("Access token cannot be empty".to_string());
    }
    if let Some(res) = extract_query_param(trimmed, "access_token") {
        return res;
    }
    if extract_query_param(trimmed, "exchange_token").is_some() {
        return Err(
            "OAuth callback URL detected — click OAuth Login first, then paste the URL."
                .to_string(),
        );
    }
    if let Some(res) = extract_query_param(trimmed, "token") {
        return res;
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
        return Err(format!("OAuth token exchange failed (HTTP {status})"));
    }

    let v = json::parse(&resp)?;
    v.get_str("token")
        .map(str::to_string)
        .ok_or_else(|| "missing 'token' in OAuth token response".to_string())
}

pub fn fetch_nordlynx_private_key(http: &dyn HttpClient, token: &str) -> Result<String, String> {
    let (status, resp) = http.request("GET", "/v1/users/services/credentials", Some(token), None)?;
    if !(200..300).contains(&status) {
        return Err(format!("Failed to fetch credentials (HTTP {status})"));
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
        return Err(format!("Failed to fetch user services (HTTP {status})"));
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
            .unwrap_or("");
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
                out.push(DedicatedIpEntry { server_id: id });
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

    struct MockHttp;

    impl HttpClient for MockHttp {
        fn request(
            &self,
            method: &str,
            path: &str,
            auth_basic_token: Option<&str>,
            json_body: Option<&str>,
        ) -> Result<(u16, String), String> {
            match (method, path) {
                ("POST", "/v1/users/oauth/login") => {
                    assert!(json_body.unwrap().contains("challenge"));
                    Ok((
                        200,
                        r#"{"attempt":"att-1","redirect_uri":"https://nordaccount.com/login"}"#
                            .to_string(),
                    ))
                }
                ("GET", p) if p.starts_with("/v1/users/oauth/token?") => {
                    assert!(p.contains("attempt=att-1"));
                    assert!(p.contains("exchange_token=tok123"));
                    Ok((200, r#"{"token":"api-tok-xyz"}"#.to_string()))
                }
                ("GET", "/v1/users/services/credentials") => {
                    assert_eq!(auth_basic_token, Some("api-tok-xyz"));
                    Ok((200, r#"{"nordlynx_private_key":"PRIVKEY=="}"#.to_string()))
                }
                ("GET", "/v1/servers/countries") => Ok((
                    200,
                    r#"[{"id":108,"code":"JP","name":"Japan"}]"#.to_string(),
                )),
                ("GET", p)
                    if p == "/v1/servers/recommendations?filters[servers_technologies][identifier]=wireguard_udp&limit=1"
                        || p == "/v1/servers/recommendations?filters[servers_technologies][identifier]=wireguard_udp&limit=1&filters[country_id]=108" =>
                {
                    Ok((
                        200,
                        r#"[{"hostname":"jp728.nordvpn.com","station":"138.199.21.162","load":13,"technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"PUBKEY=="}]}]}]"#
                            .to_string(),
                    ))
                }
                ("GET", "/v1/users/services") => {
                    assert_eq!(auth_basic_token, Some("api-tok-xyz"));
                    Ok((
                        200,
                        r#"[
                            {"service":{"name":"NordVPN","identifier":"vpn"},"details":{}},
                            {"service":{"name":"Dedicated IP","identifier":"dedicated_ip"},"details":{"servers":[{"id":1002499}]}}
                        ]"#
                        .to_string(),
                    ))
                }
                ("GET", "/v1/servers?filters[servers.id]=1002499") => Ok((
                    200,
                    r#"[{"hostname":"jp728.nordvpn.com","station":"138.199.21.162","load":13,"technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"DIPPUB=="}]}]}]"#
                        .to_string(),
                )),
                _ => Err(format!("unexpected mock request: {method} {path}")),
            }
        }
    }

    #[test]
    fn test_full_api_flows_with_mock() {
        assert_eq!(API_HOST, "api.nordvpn.com");
        assert_eq!(basic_auth_header("abc123"), "Basic dG9rZW46YWJjMTIz");

        let http = MockHttp;
        let session = oauth_start(&http).unwrap();
        assert_eq!(session.attempt, "att-1");
        assert_eq!(session.redirect_uri, "https://nordaccount.com/login");

        let tok = oauth_exchange(
            &http,
            &session,
            "nordvpn://login?action=login&exchange_token=tok123&status=done",
        )
        .unwrap();
        assert_eq!(tok, "api-tok-xyz");

        let priv_key = fetch_nordlynx_private_key(&http, &tok).unwrap();
        assert_eq!(priv_key, "PRIVKEY==");

        let auto_srv = fetch_recommended_server(&http, None).unwrap();
        assert_eq!(auto_srv.hostname, "jp728.nordvpn.com");
        assert_eq!(auto_srv.public_key, "PUBKEY==");

        let jp_srv = fetch_recommended_server(&http, Some("jp")).unwrap();
        assert_eq!(jp_srv.station, "138.199.21.162");
        assert_eq!(jp_srv.load, 13);

        let dips = fetch_dedicated_ip_services(&http, &tok).unwrap();
        assert_eq!(dips.len(), 1);
        assert_eq!(dips[0].server_id, 1002499);

        let dip_srv = fetch_server_by_id(&http, dips[0].server_id).unwrap();
        assert_eq!(dip_srv.public_key, "DIPPUB==");
    }

    #[test]
    fn test_extract_exchange_token_variants() {
        assert_eq!(
            extract_exchange_token("nordvpn://login?action=login&exchange_token=abc123&status=done")
                .unwrap(),
            "abc123"
        );
        assert_eq!(
            extract_exchange_token("nordvpn://login?exchange_token=abc456#frag").unwrap(),
            "abc456"
        );
        assert_eq!(extract_exchange_token("  xyz789  ").unwrap(), "xyz789");
        assert!(extract_exchange_token("   ").is_err());
        assert!(extract_exchange_token("nordvpn://login?exchange_token=&status=done").is_err());
    }

    #[test]
    fn test_extract_access_token_variants() {
        assert_eq!(extract_access_token("  deadbeef1234  ").unwrap(), "deadbeef1234");
        assert_eq!(
            extract_access_token("https://example.com/cb?foo=1&access_token=abc999&bar=2").unwrap(),
            "abc999"
        );
        assert_eq!(
            extract_access_token("nordvpn://auth?token=tok_xyz#done").unwrap(),
            "tok_xyz"
        );
        assert!(
            extract_access_token("nordvpn://login?action=login&exchange_token=ex123&status=done")
                .is_err()
        );
        assert!(extract_access_token("https://example.com/?access_token=&x=1").is_err());
        assert!(extract_access_token("   ").is_err());
    }
}
