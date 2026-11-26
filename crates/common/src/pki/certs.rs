//! CA generation, CSR signing/verification, leaf certificate issuance, and X.509 metadata extraction.

use chrono::{TimeZone, Utc};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use rand::RngCore;
use rand::rngs::OsRng;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, DnValue,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyUsagePurpose, PublicKeyData, SanType,
    SerialNumber, string::Ia5String,
};
use time::OffsetDateTime;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::{FromDer, parse_x509_certificate};

use crate::ids::{NodeId, WorkspaceId};

use super::{
    CertMetadata, GeneratedCa, P256PublicKey, P256SigningKey, PkiError, VerifiedCsr,
    format_node_spiffe_uri, truncated_sha256_spki,
};

const ECDSA_SHA256_OID: &str = "1.2.840.10045.4.3.2";
const EC_PUBLIC_KEY_OID: &str = "1.2.840.10045.2.1";
const SECP256R1_OID: &str = "1.2.840.10045.3.1.7";

/// Generates a self-signed ECDSA P-256 root CA certificate and PKCS#8 private key.
pub fn generate_ca_cert(common_name: &str, valid_days: u32) -> Result<GeneratedCa, PkiError> {
    if common_name.trim().is_empty() {
        return Err(PkiError::CertError(
            "CA common_name cannot be empty".to_string(),
        ));
    }
    let key = P256SigningKey::generate()?;
    let (not_before, not_after) = validity_window(valid_days)?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = not_before;
    params.not_after = not_after;
    params.serial_number = Some(random_serial());
    params.key_identifier_method = KeyIdMethod::PreSpecified(key.subject_key_id());

    let cert = params
        .self_signed(&key)
        .map_err(|err| PkiError::CertError(format!("CA self-sign failed: {err}")))?;
    Ok(GeneratedCa {
        cert_pem: cert.pem(),
        key_pem: key.to_pkcs8_pem()?,
    })
}

/// Generates a PKCS#10 PEM CSR signed by `signing_key` with the given SPIFFE SAN URI.
pub fn generate_agent_csr(
    signing_key: &P256SigningKey,
    common_name: &str,
    spiffe_uri: &str,
) -> Result<String, PkiError> {
    if common_name.trim().is_empty() {
        return Err(PkiError::CsrError(
            "CSR common_name cannot be empty".to_string(),
        ));
    }
    let uri = Ia5String::try_from(spiffe_uri)
        .map_err(|err| PkiError::InvalidSpiffeUri(format!("invalid IA5 URI: {err}")))?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.subject_alt_names = vec![SanType::URI(uri)];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.key_identifier_method = KeyIdMethod::PreSpecified(signing_key.subject_key_id());

    let csr = params
        .serialize_request(signing_key)
        .map_err(|err| PkiError::CsrError(format!("CSR serialization failed: {err}")))?;
    csr.pem()
        .map_err(|err| PkiError::CsrError(format!("CSR PEM encode failed: {err}")))
}

/// Parses and cryptographically verifies an ECDSA P-256 PEM CSR, extracting SAN SPIFFE URIs.
pub fn verify_agent_csr(csr_pem: &str) -> Result<VerifiedCsr, PkiError> {
    let (rem, pem) = parse_x509_pem(csr_pem.as_bytes())
        .map_err(|err| PkiError::CsrError(format!("invalid CSR PEM: {err}")))?;
    if !rem.trim_ascii().is_empty() {
        return Err(PkiError::CsrError(
            "trailing data after CSR PEM block".to_string(),
        ));
    }
    if pem.label != "CERTIFICATE REQUEST" {
        return Err(PkiError::CsrError(format!(
            "unexpected PEM label `{}`",
            pem.label
        )));
    }
    let (der_rem, csr) = X509CertificationRequest::from_der(&pem.contents)
        .map_err(|err| PkiError::CsrError(format!("invalid CSR DER: {err}")))?;
    if !der_rem.is_empty() {
        return Err(PkiError::CsrError("trailing bytes in CSR DER".to_string()));
    }
    if csr.signature_algorithm.algorithm.to_id_string() != ECDSA_SHA256_OID {
        return Err(PkiError::CsrError(
            "CSR signature algorithm must be ECDSA-P256-SHA256".to_string(),
        ));
    }

    let info = &csr.certification_request_info;
    if info.subject_pki.algorithm.algorithm.to_id_string() != EC_PUBLIC_KEY_OID {
        return Err(PkiError::CsrError(
            "CSR subject public key algorithm must be EC (1.2.840.10045.2.1)".to_string(),
        ));
    }
    let curve_oid = info
        .subject_pki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string());
    if curve_oid.as_deref() != Some(SECP256R1_OID) {
        return Err(PkiError::CsrError(
            "CSR EC curve must be P-256 (1.2.840.10045.3.1.7)".to_string(),
        ));
    }
    let raw_key = info.subject_pki.subject_public_key.data.as_ref();
    let vk = VerifyingKey::from_sec1_bytes(raw_key)
        .map_err(|err| PkiError::CsrError(format!("invalid P-256 public key in CSR: {err}")))?;
    let sig = DerSignature::from_bytes(csr.signature_value.data.as_ref())
        .map_err(|err| PkiError::CsrError(format!("invalid DER signature in CSR: {err}")))?;
    vk.verify(info.raw, &sig)
        .map_err(|err| PkiError::CsrError(format!("CSR signature verification failed: {err}")))?;

    let subject_public_key = P256PublicKey {
        public_sec1: vk.to_encoded_point(false).as_bytes().to_vec(),
    };

    let mut spiffe_uris = Vec::new();
    if let Some(exts) = csr.requested_extensions() {
        for ext in exts {
            if let ParsedExtension::SubjectAlternativeName(san) = ext {
                for name in &san.general_names {
                    match name {
                        GeneralName::URI(uri) => spiffe_uris.push((*uri).to_string()),
                        _ => {
                            return Err(PkiError::CsrError(
                                "CSR SAN extension may only contain SPIFFE URI entries".to_string(),
                            ));
                        }
                    }
                }
            }
        }
    }
    if spiffe_uris.len() != 1 {
        return Err(PkiError::CsrError(format!(
            "CSR must contain exactly 1 SPIFFE SAN URI (found {})",
            spiffe_uris.len()
        )));
    }

    let common_name = info
        .subject
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(ToOwned::to_owned);

    Ok(VerifiedCsr {
        subject_public_key,
        spiffe_uris,
        common_name,
    })
}

/// Signs an agent client leaf certificate from a verified CSR using the cluster CA.
pub fn sign_agent_leaf_cert(
    ca_cert_pem: &str,
    ca_key_pem: &str,
    verified_csr: &VerifiedCsr,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    valid_days: u32,
) -> Result<(String, CertMetadata), PkiError> {
    let ca_key = P256SigningKey::from_pkcs8_pem(ca_key_pem)?;
    let issuer = build_issuer_from_ca_pem(ca_cert_pem, ca_key)?;
    let (not_before, not_after) = validity_window(valid_days)?;

    let spiffe_str = format_node_spiffe_uri(workspace_id, node_id);
    let spiffe_uri = Ia5String::try_from(spiffe_str.as_str())
        .map_err(|err| PkiError::InvalidSpiffeUri(format!("invalid leaf SPIFFE URI: {err}")))?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("node-{node_id}"));
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.subject_alt_names = vec![SanType::URI(spiffe_uri)];
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.use_authority_key_identifier_extension = true;
    params.key_identifier_method = KeyIdMethod::PreSpecified(truncated_sha256_spki(
        &verified_csr.subject_public_key.subject_public_key_info(),
    ));
    params.not_before = not_before;
    params.not_after = not_after;
    params.serial_number = Some(random_serial());

    let cert = params
        .signed_by(&verified_csr.subject_public_key, &issuer)
        .map_err(|err| PkiError::CertError(format!("sign leaf certificate failed: {err}")))?;
    let cert_pem = cert.pem();
    let metadata = extract_cert_metadata(&cert_pem)?;
    Ok((cert_pem, metadata))
}

/// Extracts serial hex, SPIFFE URIs, and validity bounds from a PEM-encoded X.509 certificate.
pub fn extract_cert_metadata(cert_pem: &str) -> Result<CertMetadata, PkiError> {
    let (rem, pem) = parse_x509_pem(cert_pem.as_bytes())
        .map_err(|err| PkiError::CertError(format!("invalid certificate PEM: {err}")))?;
    if !rem.trim_ascii().is_empty() {
        return Err(PkiError::CertError(
            "trailing data or PEM blocks after certificate".to_string(),
        ));
    }
    if pem.label != "CERTIFICATE" {
        return Err(PkiError::CertError(format!(
            "unexpected PEM label `{}`",
            pem.label
        )));
    }
    let (der_rem, x509) = parse_x509_certificate(&pem.contents)
        .map_err(|err| PkiError::CertError(format!("invalid certificate DER: {err}")))?;
    if !der_rem.is_empty() {
        return Err(PkiError::CertError(
            "trailing bytes in certificate DER".to_string(),
        ));
    }

    let serial = hex::encode(x509.serial.to_bytes_be());
    let mut spiffe_ids = Vec::new();
    if let Ok(Some(san_ext)) = x509.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            if let GeneralName::URI(uri) = name {
                spiffe_ids.push((*uri).to_string());
            }
        }
    }

    let nb_ts = x509.validity().not_before.timestamp();
    let na_ts = x509.validity().not_after.timestamp();
    let not_before = Utc
        .timestamp_opt(nb_ts, 0)
        .single()
        .ok_or_else(|| PkiError::CertError(format!("invalid not_before timestamp {nb_ts}")))?;
    let not_after = Utc
        .timestamp_opt(na_ts, 0)
        .single()
        .ok_or_else(|| PkiError::CertError(format!("invalid not_after timestamp {na_ts}")))?;

    Ok(CertMetadata {
        serial,
        spiffe_ids,
        not_before,
        not_after,
    })
}

/// Verifies that the certificate's SubjectPublicKeyInfo (DER) matches `signing_key`.
pub fn verify_cert_matches_key(
    cert_pem: &str,
    signing_key: &P256SigningKey,
) -> Result<(), PkiError> {
    let (rem, pem) = parse_x509_pem(cert_pem.as_bytes())
        .map_err(|err| PkiError::CertError(format!("invalid certificate PEM: {err}")))?;
    if !rem.trim_ascii().is_empty() {
        return Err(PkiError::CertError(
            "trailing data or PEM blocks after certificate".to_string(),
        ));
    }
    if pem.label != "CERTIFICATE" {
        return Err(PkiError::CertError(format!(
            "unexpected PEM label `{}`",
            pem.label
        )));
    }
    let (der_rem, x509) = parse_x509_certificate(&pem.contents)
        .map_err(|err| PkiError::CertError(format!("invalid certificate DER: {err}")))?;
    if !der_rem.is_empty() {
        return Err(PkiError::CertError(
            "trailing bytes in certificate DER".to_string(),
        ));
    }
    if x509.subject_pki.raw != signing_key.subject_public_key_info().as_slice() {
        return Err(PkiError::CertError(
            "certificate public key does not match private key SPKI".to_string(),
        ));
    }
    Ok(())
}

fn build_issuer_from_ca_pem(
    ca_cert_pem: &str,
    ca_key: P256SigningKey,
) -> Result<Issuer<'static, P256SigningKey>, PkiError> {
    let (rem, pem) = parse_x509_pem(ca_cert_pem.as_bytes())
        .map_err(|err| PkiError::CertError(format!("invalid CA PEM: {err}")))?;
    if !rem.trim_ascii().is_empty() {
        return Err(PkiError::CertError(
            "trailing data or PEM blocks after CA certificate".to_string(),
        ));
    }
    if pem.label != "CERTIFICATE" {
        return Err(PkiError::CertError(format!(
            "unexpected CA PEM label `{}`",
            pem.label
        )));
    }
    let (der_rem, x509) = parse_x509_certificate(&pem.contents)
        .map_err(|err| PkiError::CertError(format!("invalid CA DER: {err}")))?;
    if !der_rem.is_empty() {
        return Err(PkiError::CertError("trailing bytes in CA DER".to_string()));
    }
    let is_ca = x509
        .basic_constraints()
        .map_err(|err| PkiError::CertError(format!("invalid CA BasicConstraints: {err}")))?
        .is_some_and(|bc| bc.value.ca);
    if !is_ca {
        return Err(PkiError::CertError(
            "CA certificate must have BasicConstraints ca=true".to_string(),
        ));
    }
    if x509.subject_pki.raw != ca_key.subject_public_key_info().as_slice() {
        return Err(PkiError::CertError(
            "CA private key does not match CA certificate public key".to_string(),
        ));
    }

    let mut dn = DistinguishedName::new();
    for rdn in x509.subject().iter() {
        for attr in rdn.iter() {
            let oid: Vec<u64> = attr
                .attr_type()
                .iter()
                .ok_or_else(|| PkiError::CertError("invalid DN OID in CA certificate".to_string()))?
                .collect();
            let val = attr.as_str().map_err(|_| {
                PkiError::CertError("non-string DN attribute in CA certificate".to_string())
            })?;
            dn.push(DnType::from_oid(&oid), DnValue::Utf8String(val.to_string()));
        }
    }

    let ski = x509
        .iter_extensions()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0.to_vec()),
            _ => None,
        })
        .unwrap_or_else(|| ca_key.subject_key_id());

    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.key_identifier_method = KeyIdMethod::PreSpecified(ski);
    Ok(Issuer::new(params, ca_key))
}

fn random_serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    SerialNumber::from_slice(&bytes)
}

fn validity_window(valid_days: u32) -> Result<(OffsetDateTime, OffsetDateTime), PkiError> {
    if valid_days == 0 {
        return Err(PkiError::CertError(
            "valid_days must be greater than zero".to_string(),
        ));
    }
    let now = Utc::now().timestamp();
    let nb_sec = now.saturating_sub(60);
    let na_sec = now.saturating_add(i64::from(valid_days).saturating_mul(86_400));
    let nb = OffsetDateTime::from_unix_timestamp(nb_sec)
        .map_err(|err| PkiError::CertError(format!("invalid not_before: {err}")))?;
    let na = OffsetDateTime::from_unix_timestamp(na_sec)
        .map_err(|err| PkiError::CertError(format!("invalid not_after: {err}")))?;
    Ok((nb, na))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format_enroll_spiffe_uri;

    #[test]
    fn csr_rejects_zero_or_multiple_spiffe_sans_and_dns_sans() -> Result<(), PkiError> {
        let ws = WorkspaceId::new_v4();
        let key = P256SigningKey::generate()?;

        let mut no_san = CertificateParams::default();
        no_san
            .distinguished_name
            .push(DnType::CommonName, "edge-nosan");
        let csr_none = no_san
            .serialize_request(&key)
            .and_then(|c| c.pem())
            .map_err(|e| PkiError::CsrError(e.to_string()))?;
        assert!(verify_agent_csr(&csr_none).is_err());

        let mut two_san = CertificateParams::default();
        two_san
            .distinguished_name
            .push(DnType::CommonName, "edge-twosan");
        let u1 = Ia5String::try_from(format_enroll_spiffe_uri(ws, "edge-1")?)
            .map_err(|e| PkiError::InvalidSpiffeUri(e.to_string()))?;
        let u2 = Ia5String::try_from(format_enroll_spiffe_uri(ws, "edge-2")?)
            .map_err(|e| PkiError::InvalidSpiffeUri(e.to_string()))?;
        two_san.subject_alt_names = vec![SanType::URI(u1.clone()), SanType::URI(u2)];
        let csr_two = two_san
            .serialize_request(&key)
            .and_then(|c| c.pem())
            .map_err(|e| PkiError::CsrError(e.to_string()))?;
        assert!(verify_agent_csr(&csr_two).is_err());

        let mut dns_san = CertificateParams::default();
        dns_san
            .distinguished_name
            .push(DnType::CommonName, "edge-dns");
        let dns_name = "spoof.internal"
            .try_into()
            .map_err(|e: rcgen::Error| PkiError::CsrError(e.to_string()))?;
        dns_san.subject_alt_names = vec![SanType::URI(u1), SanType::DnsName(dns_name)];
        let csr_dns = dns_san
            .serialize_request(&key)
            .and_then(|c| c.pem())
            .map_err(|e| PkiError::CsrError(e.to_string()))?;
        assert!(verify_agent_csr(&csr_dns).is_err());

        // Mutate P-256 curve OID (`1.2.840.10045.3.1.7` -> `...1.1`) in DER and re-PEM; curve check must reject.
        let valid_pem =
            generate_agent_csr(&key, "edge-oid", &format_enroll_spiffe_uri(ws, "edge-oid")?)?;
        let (_rem, pem_obj) = parse_x509_pem(valid_pem.as_bytes())
            .map_err(|e| PkiError::CsrError(format!("pem: {e}")))?;
        let mut der = pem_obj.contents;
        let p256_oid_der = [0x06u8, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        let pos = der
            .windows(p256_oid_der.len())
            .position(|w| w == p256_oid_der)
            .ok_or_else(|| PkiError::CsrError("P-256 OID bytes missing".to_owned()))?;
        der[pos + p256_oid_der.len() - 1] = 0x01;
        let bad_pem = format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
            b64_encode(&der)
        );
        let Err(err) = verify_agent_csr(&bad_pem) else {
            return Err(PkiError::CsrError("expected curve OID mismatch".to_owned()));
        };
        assert!(err.to_string().contains("P-256"), "unexpected error: {err}");
        Ok(())
    }

    fn b64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as usize;
            let b1 = *chunk.get(1).unwrap_or(&0) as usize;
            let b2 = *chunk.get(2).unwrap_or(&0) as usize;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[(n >> 18) & 63] as char);
            out.push(TABLE[(n >> 12) & 63] as char);
            out.push(if chunk.len() > 1 {
                TABLE[(n >> 6) & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[n & 63] as char
            } else {
                '='
            });
        }
        out
    }
}
