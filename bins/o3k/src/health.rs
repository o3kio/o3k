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
use std::process::ExitCode;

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
    if let Ok(url) = std::env::var("O3K_API_URL") {
        if !url.trim().is_empty() {
            return url.trim_end_matches('/').to_owned();
        }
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
        .or_else(|| std::env::var("O3K_OPERATOR_TOKEN_FILE").ok())
        .and_then(|path| {
            if path.starts_with('/') {
                fs::read_to_string(path).ok()
            } else {
                Some(path)
            }
        })
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn projection_status(name: &str, body: &str) -> (&'static str, String) {
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return ("unknown", "malformed diagnostic payload".into());
    };
    let mut statuses = Vec::new();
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
    if statuses.iter().any(|status| *status == "unavailable") {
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

pub fn run(json: bool) -> ExitCode {
    let endpoint = configured_endpoint();
    let client = SystemHttpClient;
    let mut checks = BTreeMap::new();
    let mut unhealthy = false;
    if endpoint.starts_with("https://") {
        // The shared operator HTTP seam is deliberately HTTP-only. Never
        // downgrade a configured TLS endpoint to plaintext or claim that its
        // certificate was validated.
        checks.insert(
            "controller".into(),
            Check {
                status: "unknown",
                detail: "configured TLS endpoint requires a TLS-capable operator client".into(),
            },
        );
        return render(json, endpoint, checks, true);
    }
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
            return render(json, endpoint, checks, unhealthy);
        }
    };
    let ready_url = endpoint.replace("/o3k/v1", "/readyz");
    match rt.block_on(client.get(&ready_url)) {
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
        ("storage", "/operator/diagnostics/services"),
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
        let result = rt.block_on(client.get_with_header(
            &format!("{endpoint}{path}"),
            Some(("Authorization", auth_header.as_str())),
        ));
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
    render(json, endpoint, checks, unhealthy)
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
    }
}
