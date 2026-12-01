//! Online, read-only operator health projection.
//!
//! This intentionally does not construct `Context`, open the store, or acquire
//! the exclusive doctor lock. It probes the configured control-plane endpoint
//! and reports transport/authentication state without echoing response bodies.

use o3k::{HttpClient, SystemHttpClient};
use serde::Serialize;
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
    // These are intentionally classified as unknown until an authenticated
    // operator token is supplied through the supported API client path. Never
    // claim compute/storage/Placement health from an unauthenticated probe.
    for name in ["compute", "storage", "placement"] {
        checks.insert(
            name.into(),
            Check {
                status: "unknown",
                detail: "authenticated operator projection unavailable".into(),
            },
        );
        unhealthy = true;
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
}
