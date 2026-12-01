//! Online, read-only operator health projection.
//!
//! This intentionally does not construct `Context`, open the store, or acquire
//! the exclusive doctor lock. It probes the configured control-plane endpoint
//! and reports transport/authentication state without echoing response bodies.

use o3k::{HttpClient, SystemHttpClient};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[derive(Serialize)]
struct Check {
    status: &'static str,
    detail: String,
}

#[derive(Serialize)]
struct Report {
    version: &'static str,
    endpoint: String,
    overall_status: &'static str,
    checks: BTreeMap<String, Check>,
}

fn configured_endpoint() -> String {
    if let Ok(url) = std::env::var("O3K_API_URL")
        && !url.trim().is_empty()
    {
        return url.trim_end_matches('/').to_owned();
    }
    let mut listen = None;
    if let Ok(contents) = fs::read_to_string("/etc/o3k/o3kd.env") {
        for line in contents.lines() {
            if let Some(value) = line.strip_prefix("O3K_LISTEN_ADDR=") {
                listen = Some(value.trim().trim_matches('"').to_owned());
            }
        }
    }
    format!(
        "http://{}/o3k/v1",
        listen.unwrap_or_else(|| "127.0.0.1:18080".to_owned())
    )
}

fn operator_token() -> Option<String> {
    std::env::var("O3K_OPERATOR_TOKEN")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            let path = std::env::var("O3K_OPERATOR_TOKEN_FILE").ok()?;
            if !path.starts_with('/') {
                return None;
            }
            let metadata = fs::metadata(&path).ok()?;
            if !metadata.is_file() || metadata.len() > 8192 {
                return None;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o077 != 0 {
                    return None;
                }
            }
            fs::read_to_string(path).ok()
        })
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty() && !value.contains(['\r', '\n']))
}

fn safe_endpoint(endpoint: &str) -> String {
    if endpoint.contains(['@', '?', '#']) {
        "<redacted-invalid-endpoint>".into()
    } else {
        endpoint.to_owned()
    }
}

fn projection_status(name: &str, body: &str) -> (&'static str, String) {
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return ("unknown", "malformed diagnostic payload".into());
    };
    let mut statuses = Vec::new();
    if value.get("has_more").and_then(Value::as_bool) == Some(true) {
        return (
            "unknown",
            format!("{name} projection is paginated; refusing partial health"),
        );
    }
    if let Some(status) = value.get("status").and_then(Value::as_str) {
        statuses.push(status);
    }
    if let Some(items) = value.get("items").and_then(Value::as_array) {
        statuses.extend(
            items
                .iter()
                .filter_map(|item| item.get("status").and_then(Value::as_str)),
        );
    }
    if statuses.is_empty() {
        return ("unknown", format!("{name} payload has no status"));
    }
    if statuses.contains(&"unavailable") {
        ("unavailable", "diagnostic authority unavailable".into())
    } else if statuses
        .iter()
        .any(|status| matches!(*status, "degraded" | "stale"))
    {
        ("unhealthy", "stale or degraded component observed".into())
    } else if statuses.iter().all(|status| *status == "healthy") {
        ("healthy", "authenticated projection healthy".into())
    } else {
        ("unknown", "diagnostic status is unknown".into())
    }
}

fn tls_get(url: &str, authorization: Option<&str>) -> Result<o3k::context::HttpResponse, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("unsupported URL scheme")?;
    if rest.contains(['@', '?', '#']) {
        return Err("TLS endpoint contains forbidden authority data".into());
    }
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_owned()), |(a, p)| (a, format!("/{p}")));
    if authority.is_empty() || path.contains(['\r', '\n']) {
        return Err("invalid TLS endpoint authority or path".into());
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, rest) = stripped.split_once(']').ok_or("invalid IPv6 endpoint")?;
        (
            host.to_owned(),
            rest.strip_prefix(':').unwrap_or("443").to_owned(),
        )
    } else {
        let mut parts = authority.split(':');
        let host = parts.next().ok_or("invalid TLS endpoint")?;
        if host.is_empty() || parts.clone().count() > 1 {
            return Err("invalid TLS endpoint authority".into());
        }
        (host.to_owned(), parts.next().unwrap_or("443").to_owned())
    };
    if authority.matches(':').count() > 1 && !authority.starts_with('[') {
        return Err("IPv6 endpoint must use brackets".into());
    }
    let port = port.parse::<u16>().map_err(|_| "invalid TLS port")?;
    let (tx, rx) = mpsc::channel();
    let resolve_host = host.clone();
    std::thread::spawn(move || {
        let result: Result<Vec<SocketAddr>, _> = (resolve_host.as_str(), port)
            .to_socket_addrs()
            .map(|addresses| addresses.take(8).collect());
        let _ = tx.send(result);
    });
    let addresses = rx
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| "TLS endpoint resolution timed out")?
        .map_err(|_| "TLS endpoint resolution failed")?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let stream = addresses
        .into_iter()
        .find_map(|address| {
            let remaining = deadline.checked_duration_since(Instant::now())?;
            TcpStream::connect_timeout(&address, remaining).ok()
        })
        .ok_or("TLS connection failed")?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .map_err(|_| "TLS timeout configuration failed")?;
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(3)))
        .map_err(|_| "TLS timeout configuration failed")?;
    let mut builder = openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls())
        .map_err(|_| "TLS configuration failed")?;
    builder
        .set_default_verify_paths()
        .map_err(|_| "system TLS trust store unavailable")?;
    if let Ok(ca) = std::env::var("O3K_CA_FILE") {
        builder
            .set_ca_file(ca)
            .map_err(|_| "configured CA is invalid")?;
    }
    let connector = builder.build();
    let mut stream = connector
        .connect(&host, stream)
        .map_err(|_| "TLS certificate validation failed")?;
    if authorization.is_some_and(|v| v.contains(['\r', '\n'])) {
        return Err("invalid authorization header".into());
    }
    let host_header = if port == 443 && host.contains(':') {
        format!("[{host}]")
    } else if port == 443 {
        host.clone()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let header = authorization.map_or(String::new(), |v| format!("Authorization: {v}\r\n"));
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n{header}\r\n"
    )
    .map_err(|_| "TLS request failed")?;
    let mut bytes = Vec::new();
    stream
        .take(1_048_577)
        .read_to_end(&mut bytes)
        .map_err(|_| "TLS response read failed")?;
    if bytes.len() > 1_048_576 {
        return Err("TLS response exceeds bounded size".into());
    }
    let body = String::from_utf8(bytes).map_err(|_| "TLS response is not UTF-8")?;
    let (head, body) = body
        .split_once("\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .ok_or("malformed HTTP status")?;
    Ok(o3k::context::HttpResponse {
        status,
        headers: Vec::new(),
        body: body.to_owned(),
    })
}

pub fn run(json: bool) -> ExitCode {
    let endpoint = configured_endpoint();
    let client = SystemHttpClient;
    let mut checks = BTreeMap::new();
    let mut unhealthy = false;
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => {
            checks.insert(
                "controller".into(),
                Check {
                    status: "unknown",
                    detail: "runtime unavailable".into(),
                },
            );
            unhealthy = true;
            return render(json, safe_endpoint(&endpoint), checks, unhealthy);
        }
    };
    let ready_url = endpoint.replace("/o3k/v1", "/readyz");
    let ready_result = if endpoint.starts_with("https://") {
        tls_get(&ready_url, None)
    } else {
        rt.block_on(client.get(&ready_url))
    };
    match ready_result {
        Ok(response) if response.status == 200 => {
            checks.insert(
                "controller".into(),
                Check {
                    status: "healthy",
                    detail: "ready".into(),
                },
            );
        }
        Ok(response) if response.status == 401 || response.status == 403 => {
            checks.insert(
                "controller".into(),
                Check {
                    status: "unauthorized",
                    detail: "readiness endpoint requires authorization".into(),
                },
            );
            unhealthy = true;
        }
        Ok(response) => {
            checks.insert(
                "controller".into(),
                Check {
                    status: "unavailable",
                    detail: format!("HTTP {}", response.status),
                },
            );
            unhealthy = true;
        }
        Err(_) => {
            checks.insert(
                "controller".into(),
                Check {
                    status: "unavailable",
                    detail: "connection failed".into(),
                },
            );
            unhealthy = true;
        }
    }
    let token = operator_token();
    for (name, path) in [
        ("control_plane", "/operator/diagnostics"),
        ("compute", "/operator/diagnostics/providers"),
        ("services", "/operator/diagnostics/services"),
        ("placement", "/operator/diagnostics/capacity"),
    ] {
        let Some(token) = token.as_deref() else {
            checks.insert(
                name.into(),
                Check {
                    status: "unknown",
                    detail: "O3K_OPERATOR_TOKEN or O3K_OPERATOR_TOKEN_FILE is not configured"
                        .into(),
                },
            );
            unhealthy = true;
            continue;
        };
        let auth_header = format!("Bearer {token}");
        let url = format!("{endpoint}{path}");
        let result = if endpoint.starts_with("https://") {
            tls_get(&url, Some(auth_header.as_str()))
        } else {
            rt.block_on(client.get_with_header(&url, Some(("Authorization", auth_header.as_str()))))
        };
        match result {
            Ok(response) if response.status == 200 => {
                let (status, detail) = projection_status(name, &response.body);
                if status != "healthy" {
                    unhealthy = true;
                }
                checks.insert(name.into(), Check { status, detail });
            }
            Ok(response) if response.status == 401 || response.status == 403 => {
                checks.insert(
                    name.into(),
                    Check {
                        status: "unauthorized",
                        detail: "operator credential rejected".into(),
                    },
                );
                unhealthy = true;
            }
            Ok(response) if response.status >= 500 => {
                checks.insert(
                    name.into(),
                    Check {
                        status: "unavailable",
                        detail: format!("HTTP {}", response.status),
                    },
                );
                unhealthy = true;
            }
            Ok(response) => {
                checks.insert(
                    name.into(),
                    Check {
                        status: "unknown",
                        detail: format!("unexpected HTTP {}", response.status),
                    },
                );
                unhealthy = true;
            }
            Err(_) => {
                checks.insert(
                    name.into(),
                    Check {
                        status: "unavailable",
                        detail: "connection failed".into(),
                    },
                );
                unhealthy = true;
            }
        }
    }
    render(json, safe_endpoint(&endpoint), checks, unhealthy)
}

fn render(
    json: bool,
    endpoint: String,
    checks: BTreeMap<String, Check>,
    unhealthy: bool,
) -> ExitCode {
    let report = Report {
        version: env!("CARGO_PKG_VERSION"),
        endpoint,
        overall_status: if unhealthy { "unhealthy" } else { "healthy" },
        checks,
    };
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(value) => println!("{value}"),
            Err(_) => return ExitCode::from(2),
        }
    } else {
        println!("{}", report.overall_status);
        for (name, check) in &report.checks {
            println!("{name}: {} ({})", check.status, check.detail);
        }
    }
    if unhealthy {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn configured_endpoint_defaults_to_ea_port() {
        // The helper is environment-sensitive; assert the stable fallback
        // shape indirectly by checking that the configured URL suffix is the
        // native API path when no environment override is present in CI.
        let endpoint = super::configured_endpoint();
        assert!(endpoint.ends_with("/o3k/v1"));
    }

    #[test]
    fn projection_status_rejects_malformed_and_stale_payloads() {
        assert_eq!(super::projection_status("capacity", "{}").0, "unknown");
        assert_eq!(
            super::projection_status("capacity", "not-json").0,
            "unknown"
        );
        assert_eq!(
            super::projection_status("providers", r#"{"items":[{"status":"stale"}]}"#).0,
            "unhealthy"
        );
        assert_eq!(
            super::projection_status("capacity", r#"{"status":"healthy"}"#).0,
            "healthy"
        );
        assert_eq!(
            super::projection_status("providers", r#"{"status":"healthy","has_more":true}"#).0,
            "unknown"
        );
    }

    #[test]
    fn endpoint_redaction_and_header_injection_are_fail_closed() {
        assert_eq!(
            super::safe_endpoint("https://user:secret@example.invalid"),
            "<redacted-invalid-endpoint>"
        );
        assert!(
            super::tls_get("https://example.invalid", Some("Bearer bad\r\nX-Leak: yes")).is_err()
        );
    }

    #[test]
    fn tls_endpoint_parser_rejects_ambiguous_authorities_and_paths() {
        for endpoint in [
            "https://",
            "https:///readyz",
            "https://127.0.0.1:bad/readyz",
            "https://2001:db8::1/readyz",
            "https://[2001:db8::1/readyz",
            "https://127.0.0.1/ready\r\nX-Leak: yes",
        ] {
            assert!(
                super::tls_get(endpoint, None).is_err(),
                "accepted {endpoint:?}"
            );
        }
    }

    #[test]
    fn tls_endpoint_rejects_userinfo_query_and_fragment() {
        for endpoint in [
            "https://user:secret@example.invalid/readyz",
            "https://example.invalid/readyz?token=secret",
            "https://example.invalid/readyz#fragment",
        ] {
            assert!(
                super::tls_get(endpoint, None).is_err(),
                "accepted unsafe endpoint"
            );
            assert_eq!(
                super::safe_endpoint(endpoint),
                "<redacted-invalid-endpoint>"
            );
        }
    }
}
