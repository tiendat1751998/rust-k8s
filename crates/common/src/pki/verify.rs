//! X.509 CA bundle validation and ECDSA P-256 leaf certificate signature verification.

use chrono::{TimeZone, Utc};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use rcgen::PublicKeyData;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::parse_x509_certificate;

use crate::ids::{NodeId, WorkspaceId};

use super::{CertMetadata, P256SigningKey, PkiError, parse_node_spiffe_uri};

const ECDSA_SHA256_OID: &str = "1.2.840.10045.4.3.2";
const EC_PUBLIC_KEY_OID: &str = "1.2.840.10045.2.1";
const SECP256R1_OID: &str = "1.2.840.10045.3.1.7";

/// Validates an ECDSA P-256 CA certificate PEM (`ca=true`, active validity, optional matching key).
pub fn validate_ca_bundle(
    ca_cert_pem: &str,
    ca_key_pem: Option<&str>,
) -> Result<CertMetadata, PkiError> {
    let der = parse_single_cert_pem(ca_cert_pem, "CA")?;
    let ca_x509 = parse_single_cert_der(&der, "CA")?;
    let is_ca = ca_x509
        .basic_constraints()
        .map_err(|err| PkiError::CertError(format!("invalid CA BasicConstraints: {err}")))?
        .is_some_and(|bc| bc.value.ca);
    if !is_ca {
        return Err(PkiError::CertError(
            "CA certificate must have BasicConstraints ca=true".to_string(),
        ));
    }
    let vk = extract_p256_verifying_key(&ca_x509, "CA")?;
    verify_ecdsa_p256_sig(&ca_x509, &vk, "CA self-signature")?;
    let meta = cert_metadata_from_x509(&ca_x509)?;
    let now = Utc::now();
    if now < meta.not_before || now > meta.not_after {
        return Err(PkiError::CertError(
            "CA certificate is outside its validity window".to_string(),
        ));
    }
    if let Some(key_pem) = ca_key_pem {
        let ca_key = P256SigningKey::from_pkcs8_pem(key_pem)?;
        if ca_x509.subject_pki.raw != ca_key.subject_public_key_info().as_slice() {
            return Err(PkiError::CertError(
                "CA private key does not match CA certificate public key".to_string(),
            ));
        }
    }
    Ok(meta)
}

/// Verifies a DER-encoded leaf certificate against an ECDSA P-256 CA PEM certificate.
pub fn verify_leaf_cert_der_against_ca(
    leaf_der: &[u8],
    ca_cert_pem: &str,
) -> Result<CertMetadata, PkiError> {
    let ca_der = parse_single_cert_pem(ca_cert_pem, "CA")?;
    let ca_x509 = parse_single_cert_der(&ca_der, "CA")?;
    let is_ca = ca_x509
        .basic_constraints()
        .map_err(|err| PkiError::CertError(format!("invalid CA BasicConstraints: {err}")))?
        .is_some_and(|bc| bc.value.ca);
    if !is_ca {
        return Err(PkiError::CertError(
            "CA certificate must have BasicConstraints ca=true".to_string(),
        ));
    }
    let ca_vk = extract_p256_verifying_key(&ca_x509, "CA")?;
    verify_ecdsa_p256_sig(&ca_x509, &ca_vk, "CA self-signature")?;
    let ca_meta = cert_metadata_from_x509(&ca_x509)?;
    let now = Utc::now();
    if now < ca_meta.not_before || now > ca_meta.not_after {
        return Err(PkiError::CertError(
            "CA certificate is outside its validity window".to_string(),
        ));
    }

    let leaf_x509 = parse_single_cert_der(leaf_der, "leaf")?;
    let leaf_is_ca = leaf_x509
        .basic_constraints()
        .map_err(|err| PkiError::CertError(format!("invalid leaf BasicConstraints: {err}")))?
        .is_some_and(|bc| bc.value.ca);
    if leaf_is_ca {
        return Err(PkiError::CertError(
            "agent client certificate must not have BasicConstraints ca=true".to_string(),
        ));
    }
    if leaf_x509.issuer() != ca_x509.subject() {
        return Err(PkiError::CertError(
            "client certificate issuer does not match configured agent CA".to_string(),
        ));
    }
    verify_ecdsa_p256_sig(&leaf_x509, &ca_vk, "client certificate CA signature")?;

    let eku = leaf_x509
        .extended_key_usage()
        .map_err(|err| PkiError::CertError(format!("invalid client certificate EKU: {err}")))?
        .ok_or_else(|| {
            PkiError::CertError("client certificate missing ExtendedKeyUsage extension".to_string())
        })?;
    if !eku.value.client_auth {
        return Err(PkiError::CertError(
            "client certificate EKU lacks id-kp-clientAuth".to_string(),
        ));
    }

    let meta = cert_metadata_from_x509(&leaf_x509)?;
    if now < meta.not_before || now > meta.not_after {
        return Err(PkiError::CertError(
            "client certificate is outside its validity window".to_string(),
        ));
    }
    Ok(meta)
}

/// Verifies a PEM-encoded leaf certificate against an ECDSA P-256 CA PEM certificate.
pub fn verify_leaf_cert_against_ca(
    leaf_cert_pem: &str,
    ca_cert_pem: &str,
) -> Result<CertMetadata, PkiError> {
    let der = parse_single_cert_pem(leaf_cert_pem, "client")?;
    verify_leaf_cert_der_against_ca(&der, ca_cert_pem)
}

/// Verifies a DER leaf certificate against the CA and parses its single `node` SPIFFE SAN URI.
pub fn verify_agent_node_cert_der_against_ca(
    leaf_der: &[u8],
    ca_cert_pem: &str,
) -> Result<(CertMetadata, WorkspaceId, NodeId), PkiError> {
    let meta = verify_leaf_cert_der_against_ca(leaf_der, ca_cert_pem)?;
    extract_single_node_spiffe(meta)
}

/// Verifies a PEM leaf certificate against the CA and parses its single `node` SPIFFE SAN URI.
pub fn verify_agent_node_cert_against_ca(
    leaf_cert_pem: &str,
    ca_cert_pem: &str,
) -> Result<(CertMetadata, WorkspaceId, NodeId), PkiError> {
    let meta = verify_leaf_cert_against_ca(leaf_cert_pem, ca_cert_pem)?;
    extract_single_node_spiffe(meta)
}

fn extract_single_node_spiffe(
    meta: CertMetadata,
) -> Result<(CertMetadata, WorkspaceId, NodeId), PkiError> {
    if meta.spiffe_ids.len() != 1 {
        return Err(PkiError::CertError(format!(
            "client certificate must carry exactly 1 SPIFFE SAN URI (found {})",
            meta.spiffe_ids.len()
        )));
    }
    let (workspace_id, node_id) = parse_node_spiffe_uri(&meta.spiffe_ids[0])?;
    Ok((meta, workspace_id, node_id))
}

fn parse_single_cert_pem(cert_pem: &str, label_ctx: &str) -> Result<Vec<u8>, PkiError> {
    let (rem, pem) = parse_x509_pem(cert_pem.as_bytes())
        .map_err(|err| PkiError::CertError(format!("invalid {label_ctx} PEM: {err}")))?;
    if !rem.trim_ascii().is_empty() {
        return Err(PkiError::CertError(format!(
            "trailing data or extra PEM blocks after {label_ctx} certificate"
        )));
    }
    if pem.label != "CERTIFICATE" {
        return Err(PkiError::CertError(format!(
            "unexpected {label_ctx} PEM label `{}`",
            pem.label
        )));
    }
    Ok(pem.contents)
}

fn parse_single_cert_der<'a>(
    der: &'a [u8],
    label_ctx: &str,
) -> Result<X509Certificate<'a>, PkiError> {
    let (rem, x509) = parse_x509_certificate(der)
        .map_err(|err| PkiError::CertError(format!("invalid {label_ctx} DER: {err}")))?;
    if !rem.is_empty() {
        return Err(PkiError::CertError(format!(
            "trailing bytes in {label_ctx} DER"
        )));
    }
    Ok(x509)
}

fn extract_p256_verifying_key(
    x509: &X509Certificate<'_>,
    label_ctx: &str,
) -> Result<VerifyingKey, PkiError> {
    let spki = &x509.subject_pki;
    if spki.algorithm.algorithm.to_id_string() != EC_PUBLIC_KEY_OID {
        return Err(PkiError::CertError(format!(
            "{label_ctx} public key algorithm must be EC"
        )));
    }
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string());
    if curve_oid.as_deref() != Some(SECP256R1_OID) {
        return Err(PkiError::CertError(format!(
            "{label_ctx} EC curve must be P-256"
        )));
    }
    VerifyingKey::from_sec1_bytes(spki.subject_public_key.data.as_ref())
        .map_err(|err| PkiError::CertError(format!("invalid P-256 key in {label_ctx}: {err}")))
}

fn verify_ecdsa_p256_sig(
    x509: &X509Certificate<'_>,
    issuer_vk: &VerifyingKey,
    context: &str,
) -> Result<(), PkiError> {
    if x509.signature_algorithm.algorithm.to_id_string() != ECDSA_SHA256_OID {
        return Err(PkiError::CertError(format!(
            "{context} algorithm must be ECDSA-SHA256"
        )));
    }
    let sig = DerSignature::from_bytes(x509.signature_value.data.as_ref())
        .map_err(|err| PkiError::CertError(format!("invalid DER signature ({context}): {err}")))?;
    issuer_vk
        .verify(x509.tbs_certificate.as_ref(), &sig)
        .map_err(|err| PkiError::CertError(format!("{context} verification failed: {err}")))
}

fn cert_metadata_from_x509(x509: &X509Certificate<'_>) -> Result<CertMetadata, PkiError> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        format_enroll_spiffe_uri, generate_agent_csr, generate_ca_cert, sign_agent_leaf_cert,
        verify_agent_csr,
    };

    #[test]
    fn validates_ca_bundle_and_verifies_signed_node_leaf() -> Result<(), PkiError> {
        let ca = generate_ca_cert("k8sagents-test-ca", 30)?;
        let other_ca = generate_ca_cert("rogue-ca", 30)?;
        validate_ca_bundle(&ca.cert_pem, Some(&ca.key_pem))?;
        assert!(validate_ca_bundle(&ca.cert_pem, Some(&other_ca.key_pem)).is_err());

        let ws = WorkspaceId::new_v4();
        let node = NodeId::new_v4();
        let key = P256SigningKey::generate()?;
        let enroll_uri = format_enroll_spiffe_uri(ws, "node-01")?;
        let csr = generate_agent_csr(&key, "node-01", &enroll_uri)?;
        let verified = verify_agent_csr(&csr)?;
        let (leaf_pem, signed_meta) =
            sign_agent_leaf_cert(&ca.cert_pem, &ca.key_pem, &verified, ws, node, 7)?;

        let (meta, got_ws, got_node) = verify_agent_node_cert_against_ca(&leaf_pem, &ca.cert_pem)?;
        assert_eq!(meta.serial, signed_meta.serial);
        assert_eq!(got_ws, ws);
        assert_eq!(got_node, node);

        // Leaf signed by CA must be rejected when validated against a different CA
        assert!(verify_agent_node_cert_against_ca(&leaf_pem, &other_ca.cert_pem).is_err());
        // CA cert itself must not pass as an agent leaf cert
        assert!(verify_leaf_cert_against_ca(&ca.cert_pem, &ca.cert_pem).is_err());

        // Leaf without ExtendedKeyUsage or with ServerAuth-only EKU must be rejected
        use rcgen::{
            CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyUsagePurpose, SanType, SerialNumber, string::Ia5String,
        };
        let ca_sk = P256SigningKey::from_pkcs8_pem(&ca.key_pem)?;
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "k8sagents-test-ca");
        let mut ca_params = CertificateParams::default();
        ca_params.distinguished_name = ca_dn;
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let issuer = Issuer::new(ca_params, ca_sk);
        let spiffe = Ia5String::try_from(crate::format_node_spiffe_uri(ws, node))
            .map_err(|e| PkiError::InvalidSpiffeUri(e.to_string()))?;

        let mut no_eku = CertificateParams::default();
        no_eku.is_ca = IsCa::NoCa;
        no_eku.serial_number = Some(SerialNumber::from(101_u64));
        no_eku.subject_alt_names = vec![SanType::URI(spiffe.clone())];
        let no_eku_cert = no_eku
            .signed_by(&verified.subject_public_key, &issuer)
            .map_err(|e| PkiError::CertError(e.to_string()))?;
        assert!(verify_agent_node_cert_against_ca(&no_eku_cert.pem(), &ca.cert_pem).is_err());

        let mut srv_only = CertificateParams::default();
        srv_only.is_ca = IsCa::NoCa;
        srv_only.serial_number = Some(SerialNumber::from(102_u64));
        srv_only.subject_alt_names = vec![SanType::URI(spiffe)];
        srv_only.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_only
            .signed_by(&verified.subject_public_key, &issuer)
            .map_err(|e| PkiError::CertError(e.to_string()))?;
        assert!(verify_agent_node_cert_against_ca(&srv_cert.pem(), &ca.cert_pem).is_err());
        Ok(())
    }
}
