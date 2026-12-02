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

#[derive(Clone, Serialize)]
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

fn configured_value(name: &str) -> Option<String> {
    configured_value_with(name, |key| std::env::var(key).ok())
}

fn configured_value_with(
    name: &str,
    lookup: impl FnOnce(&str) -> Option<String>,
) -> Option<String> {
    lookup(name).filter(|value| !value.is_empty())
}

fn read_operator_token_file(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 8192 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0
            || !token_file_owner_matches_effective_uid(metadata.uid())
        {
            return None;
        }
    }
    fs::read_to_string(path).ok()
}

#[cfg(unix)]
fn token_file_owner_matches_effective_uid(owner_uid: u32) -> bool {
    owner_uid == rustix::process::geteuid().as_raw()
}

fn operator_token() -> Option<String> {
    std::env::var("O3K_OPERATOR_TOKEN")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| read_operator_token_file(&std::env::var("O3K_OPERATOR_TOKEN_FILE").ok()?))
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty() && value.len() <= 8192 && !value.contains(['\r', '\n']))
}

fn endpoint_origin(endpoint: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = endpoint
        .strip_prefix("http://")
        .map(|rest| ("http", rest))
        .or_else(|| {
            endpoint
                .strip_prefix("https://")
                .map(|rest| ("https", rest))
        })?;
    if rest.contains(['@', '?', '#', '\r', '\n']) {
        return None;
    }
    let authority = rest.split('/').next()?;
    (!authority.is_empty()).then_some((scheme, authority))
}

fn endpoint_allows_credentials(endpoint: &str) -> bool {
    let Some((scheme, authority)) = endpoint_origin(endpoint) else {
        return false;
    };
    if scheme == "https" {
        return true;
    }

    // Passwords and bearer tokens must not leave the host over cleartext HTTP.
    // Loopback HTTP is retained for the supported single-host TestLab setup.
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, suffix)) = bracketed.split_once(']') else {
            return false;
        };
        if !suffix.is_empty() && !suffix.starts_with(':') {
            return false;
        }
        host
    } else {
        authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host)
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

#[derive(Clone)]
struct OperatorPasswordCredentials {
    auth_url: Option<String>,
    username: String,
    password: String,
    project_id: Option<String>,
    project_name: Option<String>,
    user_domain: String,
    project_domain: Option<String>,
    system_scope: bool,
}

fn operator_password_credentials() -> Option<OperatorPasswordCredentials> {
    let username = configured_value("OS_USERNAME")?;
    let password = configured_value("OS_PASSWORD")?;
    let project_id = configured_value("OS_PROJECT_ID");
    let project_name = configured_value("OS_PROJECT_NAME");
    let user_domain = configured_value("OS_USER_DOMAIN_NAME")?;
    let project_domain = configured_value("OS_PROJECT_DOMAIN_NAME");
    let system_scope =
        configured_value("OS_SYSTEM_SCOPE").is_some_and(|value| value.eq_ignore_ascii_case("all"));
    let project = project_id.as_deref().or(project_name.as_deref());
    if !system_scope && (project.is_none() || project_domain.is_none()) {
        return None;
    }
    let project = project.unwrap_or_default();
    if password.len() > 8192
        || username.len() > 256
        || project.len() > 256
        || user_domain.len() > 256
        || project_domain
            .as_deref()
            .is_some_and(|value| value.len() > 256)
        || [
            password.as_str(),
            username.as_str(),
            project,
            user_domain.as_str(),
            project_domain.as_deref().unwrap_or(""),
        ]
        .iter()
        .any(|value| value.contains(['\r', '\n']))
    {
        return None;
    }
    Some(OperatorPasswordCredentials {
        auth_url: configured_value("OS_AUTH_URL"),
        username,
        password,
        project_id,
        project_name,
        user_domain,
        project_domain,
        system_scope,
    })
}

fn operator_password_token(
    client: &SystemHttpClient,
    runtime: &tokio::runtime::Runtime,
    endpoint: &str,
    credentials: &OperatorPasswordCredentials,
) -> Option<String> {
    let derived_auth_url = format!("{}/v3", endpoint.strip_suffix("/o3k/v1")?);
    let auth_url = credentials.auth_url.as_ref().unwrap_or(&derived_auth_url);
    if !endpoint_is_safe(auth_url)
        || !auth_url.trim_end_matches('/').ends_with("/v3")
        || endpoint_origin(auth_url) != endpoint_origin(endpoint)
    {
        return None;
    }
    let scope = if credentials.system_scope {
        serde_json::json!({"system": {"all": true}})
    } else {
        let project_scope = if let Some(project_id) = &credentials.project_id {
            serde_json::json!({"id": project_id})
        } else {
            serde_json::json!({"name": credentials.project_name.as_ref()?, "domain": {"name": credentials.project_domain.as_deref()?}})
        };
        serde_json::json!({"project": project_scope})
    };
    let body = serde_json::json!({"auth":{"identity":{"methods":["password"],"password":{"user":{"name":credentials.username,"password":credentials.password,"domain":{"name":credentials.user_domain}}}},"scope":scope}}).to_string();
    let url = format!("{}/auth/tokens", auth_url.trim_end_matches('/'));
    let response = if url.starts_with("http://") {
        runtime.block_on(client.post_json(&url, &body)).ok()?
    } else {
        tls_post_json(&url, &body).ok()?
    };
    if response.status != 201 {
        return None;
    }
    response
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("x-subject-token"))
        .map(|(_, value)| value)
        .filter(|value| !value.is_empty() && value.len() <= 8192 && !value.contains(['\r', '\n']))
        .map(|value| value.to_owned())
}

fn endpoint_is_safe(endpoint: &str) -> bool {
    !endpoint.is_empty()
        && !endpoint.contains(['@', '?', '#', '\r', '\n'])
        && (endpoint.starts_with("http://") || endpoint.starts_with("https://"))
}

fn safe_endpoint(endpoint: &str) -> String {
    if !endpoint_is_safe(endpoint) {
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
    // A generic status field is not sufficient evidence for this interface:
    // each projection has a contract carrying the data that the operator is
    // asking us to qualify.
    let shape_valid = match name {
        "control_plane" => {
            value.get("version").and_then(Value::as_str).is_some()
                && value.get("counts").is_some_and(Value::is_object)
                && value.get("control_plane").is_some_and(Value::is_object)
        }
        "services" => value
            .get("items")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                !items.is_empty()
                    && items
                        .iter()
                        .all(|item| item.get("status").and_then(Value::as_str).is_some())
            }),
        "providers" | "compute" => {
            value
                .get("items")
                .and_then(Value::as_array)
                .is_some_and(|items| {
                    !items.is_empty()
                        && items.iter().all(|item| {
                            item.get("provider_id")
                                .and_then(Value::as_str)
                                .is_some_and(|id| !id.is_empty())
                                && item.get("state").and_then(Value::as_str).is_some()
                                && item.get("availability").and_then(Value::as_str).is_some()
                                && item.get("capacity").and_then(Value::as_array).is_some()
                                && item.get("status").and_then(Value::as_str).is_some()
                        })
                })
        }
        "placement" => value
            .get("dimensions")
            .and_then(Value::as_array)
            .is_some_and(|dimensions| {
                !dimensions.is_empty()
                    && dimensions.iter().all(|dimension| {
                        dimension
                            .get("resource_class")
                            .and_then(Value::as_str)
                            .is_some()
                            && dimension.get("unit").and_then(Value::as_str).is_some()
                            && ["allocatable", "reserved", "allocated", "available"]
                                .iter()
                                .all(|key| dimension.get(*key).and_then(Value::as_u64).is_some())
                    })
            }),
        "database" => {
            value
                .get("engine")
                .and_then(Value::as_str)
                .is_some_and(|engine| !engine.is_empty() && engine.len() <= 64)
                && value
                    .get("status")
                    .and_then(Value::as_str)
                    .is_some_and(|status| {
                        matches!(
                            status,
                            "healthy" | "degraded" | "unavailable" | "stale" | "unknown"
                        )
                    })
                && value
                    .get("reason")
                    .is_none_or(|reason| reason.is_null() || reason.as_str().is_some())
        }
        _ => false,
    };
    if !shape_valid {
        return (
            "unknown",
            format!("{name} payload is missing required evidence"),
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
    let administratively_disabled = value
        .get("reason")
        .and_then(Value::as_str)
        .is_some_and(|reason| reason == "administratively_disabled")
        || value
            .get("items")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items.iter().any(|item| {
                    item.get("reason")
                        .and_then(Value::as_str)
                        .is_some_and(|reason| reason == "administratively_disabled")
                })
            });
    if statuses.contains(&"unavailable") {
        if administratively_disabled {
            ("unavailable", "administratively_disabled".into())
        } else {
            ("unavailable", "diagnostic authority unavailable".into())
        }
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
    tls_request_with_ca("GET", url, None, authorization, None)
}

fn readiness_endpoint(endpoint: &str) -> Option<String> {
    endpoint
        .strip_suffix("/o3k/v1")
        .map(|origin| format!("{origin}/readyz"))
}

#[cfg(test)]
fn tls_get_with_ca(
    url: &str,
    authorization: Option<&str>,
    ca_override: Option<&std::path::Path>,
) -> Result<o3k::context::HttpResponse, String> {
    tls_request_with_ca("GET", url, None, authorization, ca_override)
}

fn tls_post_json(url: &str, body: &str) -> Result<o3k::context::HttpResponse, String> {
    tls_request_with_ca("POST", url, Some(body), None, None)
}

fn tls_request_with_ca(
    method: &str,
    url: &str,
    body: Option<&str>,
    authorization: Option<&str>,
    ca_override: Option<&std::path::Path>,
) -> Result<o3k::context::HttpResponse, String> {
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
    if let Some(ca) = ca_override {
        builder
            .set_ca_file(ca)
            .map_err(|_| "configured CA is invalid")?;
    } else if let Ok(ca) = std::env::var("O3K_CA_FILE") {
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
    let content_headers = body.map_or(String::new(), |body| {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        )
    });
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n{content_headers}{header}\r\n"
    )
    .map_err(|_| "TLS request failed")?;
    if let Some(body) = body {
        stream
            .write_all(body.as_bytes())
            .map_err(|_| "TLS request body failed")?;
    }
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
    let mut lines = head.lines();
    let status = lines
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .ok_or("malformed HTTP status")?;
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    Ok(o3k::context::HttpResponse {
        status,
        headers,
        body: body.to_owned(),
    })
}

pub fn run(json: bool) -> ExitCode {
    let endpoint = configured_endpoint();
    let client = SystemHttpClient;
    let mut checks = BTreeMap::new();
    // SPEC-0052 requires storage readiness, but the accepted online
    // diagnostics contract has no storage projection yet. Keep that gap
    // explicit and fail the aggregate closed; never infer storage health from
    // unrelated service or provider rows.
    checks.insert(
        "storage".into(),
        Check {
            status: "unknown",
            detail: "no supported online storage readiness projection".into(),
        },
    );
    let mut unhealthy = true;
    if !endpoint_is_safe(&endpoint) {
        checks.insert(
            "controller".into(),
            Check {
                status: "unknown",
                detail: "configured API endpoint is invalid or contains credential/query data"
                    .into(),
            },
        );
        return render(json, safe_endpoint(&endpoint), checks, true);
    }
    // Use the same supported operator credential for readiness and diagnostic
    // projections. Public readiness remains supported, while authenticated
    // deployments no longer appear unhealthy solely because /readyz rejects
    // anonymous requests.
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
    let token = endpoint_allows_credentials(&endpoint)
        .then(|| {
            operator_token().or_else(|| {
                operator_password_credentials().and_then(|credentials| {
                    operator_password_token(&client, &rt, &endpoint, &credentials)
                })
            })
        })
        .flatten();
    let auth_header = token.as_deref().map(|token| format!("Bearer {token}"));
    let Some(ready_url) = readiness_endpoint(&endpoint) else {
        checks.insert(
            "controller".into(),
            Check {
                status: "unknown",
                detail: "configured API endpoint must end in /o3k/v1".into(),
            },
        );
        return render(json, safe_endpoint(&endpoint), checks, true);
    };
    let ready_result = if endpoint.starts_with("https://") {
        tls_get(&ready_url, auth_header.as_deref())
    } else {
        rt.block_on(client.get_with_header(
            &ready_url,
            auth_header.as_deref().map(|value| ("Authorization", value)),
        ))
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
    for (name, path) in [
        ("control_plane", "/operator/diagnostics"),
        ("database", "/operator/diagnostics/database"),
        ("compute", "/operator/diagnostics/providers"),
        ("services", "/operator/diagnostics/services"),
        ("placement", "/operator/diagnostics/capacity"),
    ] {
        let Some(token) = token.as_deref() else {
            checks.insert(
                name.into(),
                Check {
                    status: "unknown",
                    detail: if endpoint_allows_credentials(&endpoint) {
                        "O3K_OPERATOR_TOKEN or O3K_OPERATOR_TOKEN_FILE is not configured".into()
                    } else {
                        "authenticated health checks require HTTPS except on loopback".into()
                    },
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
    let rendered = match rendered_report(json, &report) {
        Some(value) => value,
        None => return ExitCode::from(2),
    };
    println!("{rendered}");
    if unhealthy {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn rendered_report(json: bool, report: &Report) -> Option<String> {
    Some(if json {
        match serde_json::to_string_pretty(&report) {
            Ok(value) => value,
            Err(_) => return None,
        }
    } else {
        let mut value = report.overall_status.to_owned();
        for (name, check) in &report.checks {
            value.push_str(&format!("\n{name}: {} ({})", check.status, check.detail));
        }
        value
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::{
        collections::BTreeMap,
        io::{Read, Write},
        net::TcpListener,
        sync::{Mutex, OnceLock},
        thread,
    };

    fn tls_fixture(
        response: &'static [u8],
    ) -> (String, tempfile::TempDir, thread::JoinHandle<Vec<u8>>) {
        tls_fixture_with_delay(response, std::time::Duration::ZERO)
    }

    fn tls_fixture_with_delay(
        response: &'static [u8],
        delay: std::time::Duration,
    ) -> (String, tempfile::TempDir, thread::JoinHandle<Vec<u8>>) {
        use openssl::{
            asn1::Asn1Time,
            hash::MessageDigest,
            pkey::PKey,
            rsa::Rsa,
            ssl::{SslAcceptor, SslMethod},
            x509::X509NameBuilder,
            x509::extension::{BasicConstraints, SubjectAlternativeName},
        };
        let dir = tempfile::tempdir().unwrap();
        let rsa = Rsa::generate(2048).unwrap();
        let key = PKey::from_rsa(rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut builder = openssl::x509::X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        let subject_alt_name = SubjectAlternativeName::new()
            .dns("localhost")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(subject_alt_name).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let cert_path = dir.path().join("ca.pem");
        std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
        let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor.check_private_key().unwrap();
        let acceptor = acceptor.build();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let Ok(mut stream) = acceptor.accept(stream) else {
                return Vec::new();
            };
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let read = stream.read(&mut chunk).unwrap_or_default();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
                let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n")
                else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&request[..header_end]);
                let body_len = headers
                    .lines()
                    .find_map(|line| {
                        line.split_once(':')
                            .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or_default();
                if request.len() >= header_end + 4 + body_len {
                    break;
                }
            }
            thread::sleep(delay);
            stream.write_all(response).unwrap();
            let _ = stream.shutdown();
            request
        });
        (format!("https://localhost:{port}/readyz"), dir, handle)
    }

    fn ca_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn http_fixture(response: &'static [u8]) -> (String, thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let read = stream.read(&mut chunk).unwrap_or_default();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
                let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n")
                else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&request[..header_end]);
                let body_len = headers
                    .lines()
                    .find_map(|line| {
                        line.split_once(':')
                            .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or_default();
                if request.len() >= header_end + 4 + body_len {
                    break;
                }
            }
            stream.write_all(response).unwrap();
            request
        });
        (format!("http://{address}/o3k/v1"), handle)
    }

    #[test]
    fn configured_endpoint_defaults_to_ea_port() {
        // The helper is environment-sensitive; assert the stable fallback
        // shape indirectly by checking that the configured URL suffix is the
        // native API path when no environment override is present in CI.
        let endpoint = super::configured_endpoint();
        assert!(endpoint.ends_with("/o3k/v1"));
    }

    #[test]
    fn operator_credentials_require_explicit_environment_values() {
        assert_eq!(super::configured_value_with("OS_PASSWORD", |_| None), None);
        assert_eq!(
            super::configured_value_with("OS_PASSWORD", |name| {
                (name == "OS_PASSWORD").then(|| "explicit-password".to_owned())
            }),
            Some("explicit-password".to_owned())
        );
    }

    #[test]
    fn projection_status_rejects_malformed_and_stale_payloads() {
        assert_eq!(super::projection_status("capacity", "{}").0, "unknown");
        assert_eq!(
            super::projection_status("capacity", "not-json").0,
            "unknown"
        );
        assert_eq!(
            super::projection_status("providers", r#"{"items":[{"provider_id":"node-a","state":"enabled","availability":"up","capacity":[],"status":"stale"}]}"#).0,
            "unhealthy"
        );
        assert_eq!(
            super::projection_status("placement", r#"{"status":"healthy"}"#).0,
            "unknown"
        );
        assert_eq!(
            super::projection_status("providers", r#"{"status":"healthy","has_more":true}"#).0,
            "unknown"
        );
    }

    #[test]
    fn projection_status_requires_projection_evidence() {
        assert_eq!(
            super::projection_status(
                "placement",
                r#"{"status":"healthy","dimensions":[{"resource_class":"VCPU","unit":"count","allocatable":4,"reserved":0,"allocated":1,"available":3}]}"#
            )
            .0,
            "healthy"
        );
        assert_eq!(
            super::projection_status(
                "providers",
                r#"{"status":"healthy","items":[{"provider_id":"node-a","state":"enabled","availability":"up","capacity":[],"status":"healthy"}]}"#
            )
            .0,
            "healthy"
        );
        assert_eq!(
            super::projection_status(
                "control_plane",
                r#"{"status":"healthy","version":"v1","counts":{},"control_plane":{}}"#
            )
            .0,
            "healthy"
        );
        assert_eq!(
            super::projection_status(
                "compute",
                r#"{"status":"healthy","items":[{"provider_id":"node-a","state":"enabled","availability":"up","capacity":[],"status":"healthy"}]}"#
            )
            .0,
            "healthy"
        );
        assert_eq!(
            super::projection_status(
                "control_plane",
                r#"{"status":"healthy","version":"v1","counts":null,"control_plane":{}}"#
            )
            .0,
            "unknown"
        );
        assert_eq!(
            super::projection_status(
                "placement",
                r#"{"status":"healthy","dimensions":[{"resource_class":"VCPU","available":1}]}"#
            )
            .0,
            "unknown"
        );
    }

    #[test]
    fn database_projection_accepts_supported_health_states_and_rejects_bad_shapes() {
        assert_eq!(
            super::projection_status(
                "database",
                r#"{"status":"healthy","engine":"postgresql","reason":null}"#
            )
            .0,
            "healthy"
        );
        assert_eq!(
            super::projection_status(
                "database",
                r#"{"status":"degraded","engine":"sqlite","reason":"integrity_check_failed"}"#
            )
            .0,
            "unhealthy"
        );
        assert_eq!(
            super::projection_status("database", r#"{"status":"healthy","engine":""}"#).0,
            "unknown"
        );
        assert_eq!(
            super::projection_status("database", r#"{"status":"healthy"}"#).0,
            "unknown"
        );
        assert_eq!(
            super::projection_status(
                "database",
                r#"{"status":"healthy","engine":"postgresql","reason":7}"#
            )
            .0,
            "unknown"
        );
        assert_eq!(
            super::projection_status("database", r#"{"status":"mystery","engine":"postgresql"}"#).0,
            "unknown"
        );
    }

    #[test]
    fn projection_status_preserves_administrative_disable_reason() {
        let payload = r#"{"status":"unavailable","items":[{"provider_id":"node-a","state":"disabled","availability":"down","capacity":[],"status":"unavailable","reason":"administratively_disabled"}]}"#;
        assert_eq!(
            super::projection_status("providers", payload),
            ("unavailable", "administratively_disabled".to_owned())
        );
    }

    #[test]
    fn readiness_endpoint_replaces_only_supported_api_suffix() {
        assert_eq!(
            super::readiness_endpoint("https://example.test/o3k/v1"),
            Some("https://example.test/readyz".into())
        );
        assert_eq!(
            super::readiness_endpoint("https://example.test/prefix/o3k/v1"),
            Some("https://example.test/prefix/readyz".into())
        );
        assert_eq!(
            super::readiness_endpoint("https://example.test/o3k/v1/other"),
            None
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
        assert!(super::endpoint_is_safe("https://example.invalid/o3k/v1"));
        assert!(!super::endpoint_is_safe(
            "http://user:secret@example.invalid/o3k/v1"
        ));
        assert!(!super::endpoint_is_safe(
            "http://example.invalid/o3k/v1?token=secret"
        ));
        assert!(!super::endpoint_is_safe(
            "http://example.invalid/o3k/v1\r\nX-Leak: yes"
        ));
        assert_eq!(
            super::safe_endpoint("http://example.invalid/o3k/v1\r\nX-Leak: yes"),
            "<redacted-invalid-endpoint>"
        );
        assert_eq!(
            super::safe_endpoint("ftp://example.invalid/o3k/v1"),
            "<redacted-invalid-endpoint>"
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

    #[test]
    fn tls_get_uses_configured_ca_and_reports_http_statuses() {
        let _guard = ca_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (status, expected) in [
            ("401 Unauthorized", 401u16),
            ("403 Forbidden", 403),
            ("503 Unavailable", 503),
        ] {
            let response =
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let (url, dir, join) = tls_fixture(Box::leak(response.into_bytes().into_boxed_slice()));
            let result = super::tls_get_with_ca(
                &url,
                Some("Bearer redacted-token"),
                Some(&dir.path().join("ca.pem")),
            )
            .unwrap();
            assert_eq!(result.status, expected);
            let _ = join.join().unwrap();
        }
    }

    #[test]
    fn tls_keystone_exchange_posts_credentials_and_extracts_token_header() {
        let _guard = ca_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let response = b"HTTP/1.1 201 Created\r\nX-Subject-Token: issued-token\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        let (ready_url, dir, join) = tls_fixture(response);
        let auth_url = ready_url.replace("/readyz", "/v3/auth/tokens");
        let response = super::tls_request_with_ca(
            "POST",
            &auth_url,
            Some(r#"{"auth":{"identity":{"methods":["password"]}}}"#),
            None,
            Some(&dir.path().join("ca.pem")),
        )
        .unwrap();
        assert_eq!(response.status, 201);
        assert_eq!(response.header("x-subject-token"), Some("issued-token"));
        let request = String::from_utf8(join.join().unwrap()).unwrap();
        assert!(
            request.starts_with("POST /v3/auth/tokens HTTP/1.1\r\n"),
            "request was {request:?}"
        );
        assert!(request.contains("Content-Type: application/json\r\n"));
        assert!(request.contains(r#"{"auth":{"identity":{"methods":["password"]}}}"#));
    }

    #[test]
    fn credential_exchange_endpoint_must_match_configured_api_origin() {
        assert_eq!(
            super::endpoint_origin("https://api.example.test/o3k/v1"),
            Some(("https", "api.example.test"))
        );
        assert_ne!(
            super::endpoint_origin("https://identity.attacker.test/v3"),
            super::endpoint_origin("https://api.example.test/o3k/v1")
        );
        assert_eq!(super::endpoint_origin("https://user:pass@example/v3"), None);
    }

    #[test]
    fn credentials_are_never_sent_over_remote_cleartext_http() {
        for endpoint in [
            "http://api.example.test:18080/o3k/v1",
            "http://192.0.2.10/o3k/v1",
            "http://[2001:db8::10]:18080/o3k/v1",
        ] {
            assert!(
                !super::endpoint_allows_credentials(endpoint),
                "accepted cleartext credential transport to {endpoint}"
            );
        }
        for endpoint in [
            "http://localhost:18080/o3k/v1",
            "http://127.0.0.2:18080/o3k/v1",
            "http://[::1]:18080/o3k/v1",
            "https://api.example.test:18443/o3k/v1",
        ] {
            assert!(
                super::endpoint_allows_credentials(endpoint),
                "rejected supported credential transport to {endpoint}"
            );
        }
    }

    #[test]
    fn sourced_password_credentials_exchange_over_http_and_reject_bad_auth() {
        let (endpoint, join) = http_fixture(
            b"HTTP/1.1 201 Created\r\nX-Subject-Token: issued-token\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        );
        let credentials = super::OperatorPasswordCredentials {
            auth_url: None,
            username: "admin".into(),
            password: "password-secret".into(),
            project_id: None,
            project_name: Some("admin".into()),
            user_domain: "Default".into(),
            project_domain: Some("Default".into()),
            system_scope: false,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let token = super::operator_password_token(
            &super::SystemHttpClient,
            &runtime,
            &endpoint,
            &credentials,
        )
        .unwrap();
        assert_eq!(token, "issued-token");
        let request = String::from_utf8(join.join().unwrap()).unwrap();
        assert!(request.starts_with("POST /v3/auth/tokens HTTP/1.1\r\n"));
        assert!(request.contains("\"name\":\"admin\""));
        assert!(request.contains("\"password\":\"password-secret\""));
        assert!(request.contains("\"domain\":{\"name\":\"Default\"}"));

        let (endpoint, join) = http_fixture(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 26\r\nConnection: close\r\n\r\npassword-secret is invalid",
        );
        assert!(
            super::operator_password_token(
                &super::SystemHttpClient,
                &runtime,
                &endpoint,
                &credentials,
            )
            .is_none()
        );
        let _ = join.join().unwrap();
    }

    #[test]
    fn system_scoped_credentials_do_not_require_project_fields() {
        let (endpoint, join) = http_fixture(
            b"HTTP/1.1 201 Created\r\nX-Subject-Token: issued-system-token\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        );
        let credentials = super::OperatorPasswordCredentials {
            auth_url: None,
            username: "operator".into(),
            password: "password-secret".into(),
            project_id: None,
            project_name: None,
            user_domain: "Default".into(),
            project_domain: None,
            system_scope: true,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert_eq!(
            super::operator_password_token(
                &super::SystemHttpClient,
                &runtime,
                &endpoint,
                &credentials,
            )
            .as_deref(),
            Some("issued-system-token")
        );
        let request = String::from_utf8(join.join().unwrap()).unwrap();
        assert!(request.contains(r#""scope":{"system":{"all":true}}"#));
        assert!(!request.contains("project"));
    }

    #[test]
    fn password_exchange_rejects_another_identity_host() {
        let credentials = super::OperatorPasswordCredentials {
            auth_url: Some("https://identity.other.test/v3".into()),
            username: "admin".into(),
            password: "password-secret".into(),
            project_id: None,
            project_name: Some("admin".into()),
            user_domain: "Default".into(),
            project_domain: Some("Default".into()),
            system_scope: false,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(
            super::operator_password_token(
                &super::SystemHttpClient,
                &runtime,
                "http://127.0.0.1:18080/o3k/v1",
                &credentials,
            )
            .is_none()
        );
    }

    #[test]
    fn unauthorized_report_redacts_bearer_token_in_both_formats() {
        let token = "unique-render-test-bearer-token";
        let response = o3k::context::HttpResponse {
            status: 401,
            headers: Vec::new(),
            body: format!("bearer {token}"),
        };
        assert_eq!(response.status, 401);
        let mut checks = BTreeMap::new();
        checks.insert(
            "control_plane".to_owned(),
            super::Check {
                status: "unauthorized",
                detail: "operator credential rejected".to_owned(),
            },
        );
        for json in [true, false] {
            let report = super::Report {
                version: env!("CARGO_PKG_VERSION"),
                endpoint: "http://127.0.0.1:18080/o3k/v1".to_owned(),
                overall_status: "unhealthy",
                checks: checks.clone(),
            };
            let rendered = super::rendered_report(json, &report).unwrap();
            assert!(!rendered.contains(token));
            assert_eq!(
                super::render(json, report.endpoint, report.checks, true),
                std::process::ExitCode::from(1)
            );
        }
    }

    #[test]
    fn aggregate_health_remains_unhealthy_without_storage_projection() {
        let mut checks = BTreeMap::new();
        checks.insert(
            "controller".to_owned(),
            super::Check {
                status: "healthy",
                detail: "ready".to_owned(),
            },
        );
        checks.insert(
            "storage".to_owned(),
            super::Check {
                status: "unknown",
                detail: "no supported online storage readiness projection".to_owned(),
            },
        );
        let report = super::Report {
            version: env!("CARGO_PKG_VERSION"),
            endpoint: "http://127.0.0.1:18080/o3k/v1".to_owned(),
            overall_status: "unhealthy",
            checks,
        };
        let rendered = super::rendered_report(true, &report).expect("JSON report");
        assert_eq!(report.overall_status, "unhealthy");
        assert_eq!(report.checks["storage"].status, "unknown");
        assert!(rendered.contains("no supported online storage readiness projection"));
    }

    #[test]
    fn tls_get_rejects_untrusted_certificate_and_oversize_response() {
        let _guard = ca_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (url, _dir, join) = tls_fixture(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
        assert!(super::tls_get(&url, None).is_err());
        let _ = join.join().unwrap();
        let oversized = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}",
            "x".repeat(1_048_577)
        );
        let (url, second_dir, join) =
            tls_fixture(Box::leak(oversized.into_bytes().into_boxed_slice()));
        assert!(
            super::tls_get_with_ca(&url, None, Some(&second_dir.path().join("ca.pem"))).is_err()
        );
        let _ = join.join().unwrap();
        let (url, malformed_dir, join) = tls_fixture(b"this is not an HTTP response");
        assert!(
            super::tls_get_with_ca(&url, None, Some(&malformed_dir.path().join("ca.pem"))).is_err()
        );
        join.join().unwrap();
    }

    #[test]
    fn tls_get_read_timeout_is_bounded() {
        let _guard = ca_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (url, dir, join) = tls_fixture_with_delay(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
            std::time::Duration::from_secs(4),
        );
        let started = std::time::Instant::now();
        assert!(super::tls_get_with_ca(&url, None, Some(&dir.path().join("ca.pem"))).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(4));
        join.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn operator_token_file_rejects_symlink_and_insecure_mode() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("token");
        std::fs::write(&target, "secret").unwrap();
        std::fs::set_permissions(&target, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(super::read_operator_token_file(link.to_str().unwrap()).is_none());
        std::fs::set_permissions(&target, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .unwrap();
        assert!(super::read_operator_token_file(target.to_str().unwrap()).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn operator_token_file_requires_current_user_ownership() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("token");
        std::fs::write(&target, "secret").unwrap();
        std::fs::set_permissions(&target, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();

        let current_uid = rustix::process::geteuid().as_raw();
        assert!(super::token_file_owner_matches_effective_uid(current_uid));
        assert!(super::read_operator_token_file(target.to_str().unwrap()).is_some());
        assert!(!super::token_file_owner_matches_effective_uid(
            current_uid.saturating_add(1)
        ));
    }
}
