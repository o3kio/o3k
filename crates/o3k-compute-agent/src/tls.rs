use super::*;

pub(super) fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

pub(super) fn peer_matches_agent(certificate: &[u8], agent_id: &str) -> bool {
    let expected = format!("urn:o3k:compute:agent:{agent_id}");
    certificate_has_uri_san(certificate, expected.as_bytes())
}

/// Validates a self-signed enrollment CSR's exact identity SAN contract.
/// There must be one SAN extension containing exactly the agent and epoch URI
/// names, with no unrelated or duplicate GeneralNames.
pub fn validate_csr_uri_sans(
    csr: &[u8],
    expected_agent_uri: &str,
    expected_epoch_uri: &str,
) -> Result<(), &'static str> {
    let request = openssl::x509::X509Req::from_pem(csr).map_err(|_| "malformed CSR")?;
    let key = request.public_key().map_err(|_| "CSR key unavailable")?;
    if !request.verify(&key).unwrap_or(false) {
        return Err("CSR signature invalid");
    }
    const SAN_OID: &[u8] = &[0x55, 0x1d, 0x11];
    let extensions = request
        .extensions()
        .map_err(|_| "CSR extensions unavailable")?;
    let mut san_count = 0;
    let mut names: Vec<Vec<u8>> = Vec::new();
    for extension in extensions.iter() {
        let encoded = extension.to_der().map_err(|_| "invalid CSR extension")?;
        let Some((0x30, mut body, rest)) = der_tlv(&encoded) else {
            return Err("invalid CSR extension");
        };
        if !rest.is_empty() {
            return Err("invalid CSR extension");
        }
        let Some((0x06, oid, remaining)) = der_tlv(body) else {
            return Err("invalid CSR extension");
        };
        body = remaining;
        if oid != SAN_OID {
            continue;
        }
        san_count += 1;
        if san_count != 1 {
            return Err("duplicate CSR SAN extension");
        }
        if let Some((0x01, _, remaining)) = der_tlv(body) {
            body = remaining;
        }
        let Some((0x04, value, remaining)) = der_tlv(body) else {
            return Err("invalid CSR SAN extension");
        };
        if !remaining.is_empty() {
            return Err("invalid CSR SAN extension");
        }
        let Some((0x30, mut general_names, rest)) = der_tlv(value) else {
            return Err("invalid CSR SAN extension");
        };
        if !rest.is_empty() {
            return Err("invalid CSR SAN extension");
        }
        while !general_names.is_empty() {
            let Some((tag, name, remaining)) = der_tlv(general_names) else {
                return Err("invalid CSR SAN name");
            };
            if tag != 0x86 {
                return Err("CSR SAN contains non-URI name");
            }
            names.push(name.to_vec());
            general_names = remaining;
        }
    }
    if san_count != 1 || names.len() != 2 {
        return Err("CSR SAN identity is not exact");
    }
    let agent = expected_agent_uri.as_bytes();
    let epoch = expected_epoch_uri.as_bytes();
    if names.iter().filter(|name| name.as_slice() == agent).count() != 1
        || names.iter().filter(|name| name.as_slice() == epoch).count() != 1
    {
        return Err("CSR SAN identity does not match");
    }
    Ok(())
}

/// Finds the URI GeneralName in the Subject Alternative Name extension.
/// TLS has already authenticated the chain and validity period; the strict
/// structural parser performs the protocol's additional identity binding
/// without treating arbitrary certificate bytes as an extension.
pub(super) fn certificate_has_uri_san(certificate: &[u8], expected: &[u8]) -> bool {
    const SUBJECT_ALT_NAME_OID: &[u8] = &[0x55, 0x1d, 0x11];
    let Some((0x30, certificate, rest)) = der_tlv(certificate) else {
        return false;
    };
    if !rest.is_empty() {
        return false;
    }
    let Some((0x30, tbs, _)) = der_tlv(certificate) else {
        return false;
    };
    let mut fields = tbs;
    while !fields.is_empty() {
        let Some((tag, field, rest)) = der_tlv(fields) else {
            return false;
        };
        fields = rest;
        if tag != 0xa3 {
            continue;
        }
        let Some((0x30, extensions, rest)) = der_tlv(field) else {
            return false;
        };
        if !rest.is_empty() {
            return false;
        }
        let mut extensions = extensions;
        while !extensions.is_empty() {
            let Some((0x30, extension, rest)) = der_tlv(extensions) else {
                return false;
            };
            extensions = rest;
            let Some((0x06, oid, extension)) = der_tlv(extension) else {
                return false;
            };
            let extension_input = extension;
            let Some((tag, _, rest)) = der_tlv(extension_input) else {
                return false;
            };
            let extension = if tag == 0x01 { rest } else { extension_input };
            if oid != SUBJECT_ALT_NAME_OID {
                continue;
            }
            let Some((0x04, value, rest)) = der_tlv(extension) else {
                return false;
            };
            if !rest.is_empty() {
                return false;
            }
            let Some((0x30, names, rest)) = der_tlv(value) else {
                return false;
            };
            if !rest.is_empty() {
                return false;
            }
            let mut names = names;
            while !names.is_empty() {
                let Some((tag, name, rest)) = der_tlv(names) else {
                    return false;
                };
                if tag == 0x86 && name == expected {
                    return true;
                }
                names = rest;
            }
            return false;
        }
    }
    false
}

fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let length_octet = input[1];
    let (length, header) = if length_octet & 0x80 == 0 {
        (length_octet as usize, 2)
    } else {
        let count = (length_octet & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut length = 0_usize;
        for byte in &input[2..2 + count] {
            length = length.checked_mul(256)?.checked_add(*byte as usize)?;
        }
        (length, 2 + count)
    };
    let end = header.checked_add(length)?;
    (end <= input.len()).then(|| (tag, &input[header..end], &input[end..]))
}

fn pem_blocks(input: &[u8], label: &str) -> Result<Vec<Vec<u8>>, AgentError> {
    let text = std::str::from_utf8(input).map_err(|_| AgentError::TlsMaterial)?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut remaining = text;
    let mut blocks = Vec::new();
    while let Some(start) = remaining.find(&begin) {
        let body = &remaining[start + begin.len()..];
        let finish = body.find(&end).ok_or(AgentError::TlsMaterial)?;
        let encoded: String = body[..finish]
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect();
        blocks.push(
            BASE64
                .decode(encoded)
                .map_err(|_| AgentError::TlsMaterial)?,
        );
        remaining = &body[finish + end.len()..];
    }
    if blocks.is_empty() {
        return Err(AgentError::TlsMaterial);
    }
    Ok(blocks)
}

pub(super) fn pem_certificates(input: &[u8]) -> Result<Vec<CertificateDer<'static>>, AgentError> {
    pem_blocks(input, "CERTIFICATE")
        .map(|blocks| blocks.into_iter().map(CertificateDer::from).collect())
}

/// Decode the single leaf certificate carried by the bootstrap API. The
/// authorized-agent ledger hashes DER bytes (the same representation exposed
/// by the TLS peer), so hashing the PEM envelope would reject valid joins.
pub fn certificate_der(input: &[u8]) -> Result<Vec<u8>, AgentError> {
    let mut certificates = pem_certificates(input)?;
    if certificates.len() != 1 {
        return Err(AgentError::TlsMaterial);
    }
    Ok(certificates.remove(0).to_vec())
}

pub(super) fn pem_private_key(input: &[u8]) -> Result<PrivateKeyDer<'static>, AgentError> {
    for (label, constructor) in [
        ("PRIVATE KEY", 0_u8),
        ("RSA PRIVATE KEY", 1_u8),
        ("EC PRIVATE KEY", 2_u8),
    ] {
        if let Ok(mut blocks) = pem_blocks(input, label) {
            let key = blocks.pop().ok_or(AgentError::TlsMaterial)?;
            return Ok(match constructor {
                0 => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
                1 => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(key)),
                _ => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(key)),
            });
        }
    }
    Err(AgentError::TlsMaterial)
}
