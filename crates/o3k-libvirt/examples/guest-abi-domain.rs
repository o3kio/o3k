//! Production domain-XML builder entry point for the protected real-libvirt
//! guest ABI gate (issue #1358).
//!
//! The gate must exercise the same `build_domain_xml` implementation used by
//! `o3k-compute`; it must not maintain a second hand-written XML template.

use std::{env, error::Error, fs};

use o3k_libvirt::{
    ConfigDriveImage, DomainMetadata, DomainNetworkInterface, DomainSpec, GuestCpuMode,
    GuestHardware, build_domain_xml, console_log_path, is_versioned_q35_machine_type,
    stable_domain_name,
};

fn required(name: &str) -> Result<String, Box<dyn Error>> {
    env::var(name).map_err(|_| format!("missing required environment variable {name}").into())
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let mode = args
        .next()
        .ok_or("usage: guest-abi-domain <name|xml> [output.xml]")?;
    let server_id = required("O3K_LIBVIRT_ABI_DOMAIN_SERVER_ID")?;
    if mode == "name" {
        if args.next().is_some() {
            return Err("guest-abi-domain name takes no additional arguments".into());
        }
        println!("{}", stable_domain_name(&server_id));
        return Ok(());
    }
    if mode != "xml" {
        return Err(format!("unsupported guest-abi-domain mode: {mode}").into());
    }
    let output = args
        .next()
        .ok_or("guest-abi-domain xml requires an output path")?;
    if args.next().is_some() {
        return Err("guest-abi-domain xml takes exactly one output path".into());
    }
    let cpu_mode = match required("O3K_LIBVIRT_ABI_DOMAIN_CPU_MODE")?.as_str() {
        "host-model" => GuestCpuMode::HostModel,
        "host-passthrough" => GuestCpuMode::HostPassthrough,
        other => return Err(format!("unsupported guest ABI CPU mode: {other}").into()),
    };
    let machine_type = required("O3K_LIBVIRT_ABI_DOMAIN_MACHINE_TYPE")?;
    if !is_versioned_q35_machine_type(&machine_type) {
        return Err(format!("unsupported guest ABI machine type: {machine_type}").into());
    }
    let spec = DomainSpec {
        metadata: DomainMetadata {
            server_id,
            project_id: required("O3K_LIBVIRT_ABI_DOMAIN_PROJECT_ID")?,
            generation: required("O3K_LIBVIRT_ABI_DOMAIN_GENERATION")?.parse()?,
            operation_id: required("O3K_LIBVIRT_ABI_DOMAIN_OPERATION_ID")?,
            managed_by: required("O3K_LIBVIRT_ABI_DOMAIN_MANAGED_BY")?,
        },
        vcpus: required("O3K_LIBVIRT_ABI_DOMAIN_VCPUS")?.parse()?,
        memory_mib: required("O3K_LIBVIRT_ABI_DOMAIN_MEMORY_MIB")?.parse()?,
        image_id: required("O3K_LIBVIRT_ABI_DOMAIN_IMAGE_PATH")?,
        config_drive_image: Some(ConfigDriveImage {
            path: required("O3K_LIBVIRT_ABI_DOMAIN_CONFIG_DRIVE_PATH")?,
            sha256: required("O3K_LIBVIRT_ABI_DOMAIN_CONFIG_DRIVE_SHA256")?,
        }),
        network_interfaces: vec![DomainNetworkInterface {
            tap_name: required("O3K_LIBVIRT_ABI_DOMAIN_TAP_NAME")?,
            mac_address: required("O3K_LIBVIRT_ABI_DOMAIN_MAC_ADDRESS")?,
        }],
        hardware: GuestHardware {
            cpu_mode,
            machine_type,
        },
    };
    let built = build_domain_xml(&spec)?;
    let console_path = console_log_path(&spec.image_id, &built.name)?;
    fs::write(&output, &built.xml)?;
    println!("domain_name={}", built.name);
    println!("console_path={console_path}");
    Ok(())
}
