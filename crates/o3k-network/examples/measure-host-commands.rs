//! Local fake-binary measurement harness for bounded host command calls.
//!
//! This example drives the production `HostNetworkManager` against a fake `ip`
//! binary supplied on `PATH`. It measures command spawns and wall-clock time
//! for bridge creation and creating/deleting N TAP ports on one host. It is
//! diagnostic evidence only and is not real-host, datacenter, or
//! product-profile evidence.

use o3k_network::{HostNetworkConfig, HostNetworkError, HostNetworkManager, TapSpec};
use std::{env, error::Error, fs, path::PathBuf, time::Instant};

fn log_lines() -> Result<usize, Box<dyn Error>> {
    let Some(path) = env::var_os("O3K_FAKE_IP_LOG") else {
        return Ok(0);
    };
    match fs::read_to_string(PathBuf::from(path)) {
        Ok(contents) => Ok(contents.lines().count()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}

fn measure<T>(
    operation: &str,
    action: impl FnOnce() -> Result<T, HostNetworkError>,
) -> Result<(), Box<dyn Error>> {
    let before = log_lines()?;
    let started = Instant::now();
    action()?;
    let elapsed = started.elapsed();
    let after = log_lines()?;
    println!(
        "operation={operation}\tspawns={}\tlatency_ns={}",
        after.saturating_sub(before),
        elapsed.as_nanos()
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let root: PathBuf = args
        .next()
        .ok_or("usage: measure-host-commands <disposable-root> <ports>")?
        .into();
    let port_count: usize = args
        .next()
        .ok_or("usage: measure-host-commands <disposable-root> <ports>")?
        .parse()?;
    if port_count == 0 {
        return Err("ports must be positive".into());
    }
    let manager = HostNetworkManager::with_ownership_root(
        HostNetworkConfig {
            bridge_name: "o3k-br0".to_owned(),
            uplink: None,
        },
        &root,
    )?;
    measure("bridge_create", || manager.ensure_bridge())?;
    let mut specs = Vec::with_capacity(port_count);
    for index in 1..=port_count {
        let port_id = format!("measure-port-{index}");
        specs.push(TapSpec {
            instance_id: "measure-instance".to_owned(),
            mac: HostNetworkManager::deterministic_mac(&port_id)?,
            port_id,
        });
    }
    measure("ports_create", || {
        for spec in &specs {
            manager.ensure_tap(spec)?;
        }
        Ok(())
    })?;
    measure("ports_delete", || {
        for spec in &specs {
            manager.delete_tap(spec)?;
        }
        Ok(())
    })?;
    measure("bridge_delete", || manager.cleanup_if_unused())?;
    Ok(())
}
