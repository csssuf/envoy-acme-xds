use std::path::PathBuf;

use instant_acme::AccountCredentials;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::config::KeyType;
use crate::error::{Error, Result};

/// Manages filesystem storage for ACME account and certificates
pub struct CertificateStorage {
    base_dir: PathBuf,
}

/// Stored certificate data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCert {
    pub cert_chain_pem: String,
    pub private_key_pem: String,
    pub domains: Vec<String>,
    pub not_after: Timestamp,
}

impl StoredCert {
    /// Whole days from `now` until the certificate expires, truncated toward zero
    /// (negative if already expired)
    pub fn days_until_expiry(&self, now: Timestamp) -> i64 {
        self.not_after.duration_since(now).as_secs() / 86_400
    }
}

/// Certificate metadata stored alongside the cert
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CertMeta {
    domains: Vec<String>,
    not_after: Timestamp,
}

impl CertificateStorage {
    /// Create a new storage manager for the given directory
    pub fn new(base_dir: PathBuf) -> Self {
        Self { base_dir }
    }

    /// Initialize the storage directory structure
    pub async fn init(&self) -> Result<()> {
        tokio::fs::create_dir_all(&self.base_dir).await?;
        tokio::fs::create_dir_all(self.certs_dir()).await?;
        Ok(())
    }

    fn certs_dir(&self) -> PathBuf {
        self.base_dir.join("certs")
    }

    fn account_path(&self) -> PathBuf {
        self.base_dir.join("account.json")
    }

    fn cert_dir(&self, name: &str) -> PathBuf {
        self.certs_dir().join(name)
    }

    fn cert_path(&self, name: &str) -> PathBuf {
        self.cert_dir(name).join("cert.pem")
    }

    fn key_path(&self, name: &str) -> PathBuf {
        self.cert_dir(name).join("key.pem")
    }

    fn meta_path(&self, name: &str) -> PathBuf {
        self.cert_dir(name).join("meta.json")
    }

    /// Load ACME account credentials from storage
    pub async fn load_account(&self) -> Result<Option<AccountCredentials>> {
        let path = self.account_path();
        if !path.exists() {
            return Ok(None);
        }
        let content = tokio::fs::read_to_string(&path).await?;
        let creds: AccountCredentials = serde_json::from_str(&content)?;
        Ok(Some(creds))
    }

    /// Save ACME account credentials to storage
    pub async fn save_account(&self, creds: &AccountCredentials) -> Result<()> {
        let content = serde_json::to_string_pretty(creds)?;
        tokio::fs::write(self.account_path(), content).await?;
        Ok(())
    }

    /// Load a certificate from storage by name
    pub async fn load_certificate(&self, name: &str) -> Result<Option<StoredCert>> {
        let cert_path = self.cert_path(name);
        let key_path = self.key_path(name);
        let meta_path = self.meta_path(name);

        if !cert_path.exists() || !key_path.exists() || !meta_path.exists() {
            return Ok(None);
        }

        let cert_chain_pem = tokio::fs::read_to_string(&cert_path).await?;
        let private_key_pem = tokio::fs::read_to_string(&key_path).await?;
        let meta_content = tokio::fs::read_to_string(&meta_path).await?;
        let meta: CertMeta = serde_json::from_str(&meta_content)?;

        Ok(Some(StoredCert {
            cert_chain_pem,
            private_key_pem,
            domains: meta.domains,
            not_after: meta.not_after,
        }))
    }

    /// Save a certificate to storage
    pub async fn save_certificate(&self, name: &str, cert: &StoredCert) -> Result<()> {
        let cert_dir = self.cert_dir(name);
        tokio::fs::create_dir_all(&cert_dir).await?;

        // Write certificate chain
        tokio::fs::write(self.cert_path(name), &cert.cert_chain_pem).await?;

        // Write private key with restricted permissions
        let key_path = self.key_path(name);
        tokio::fs::write(&key_path, &cert.private_key_pem).await?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            tokio::fs::set_permissions(&key_path, perms).await?;
        }

        // Write metadata
        let meta = CertMeta {
            domains: cert.domains.clone(),
            not_after: cert.not_after,
        };
        let meta_content = serde_json::to_string_pretty(&meta)?;
        tokio::fs::write(self.meta_path(name), meta_content).await?;

        Ok(())
    }
}

/// Parse expiry date from PEM certificate
pub fn parse_certificate_expiry(pem: &str) -> Result<Timestamp> {
    use x509_parser::error::{PEMError, X509Error};
    use x509_parser::prelude::*;

    let (_, pem_block) = parse_x509_pem(pem.as_bytes()).map_err(|e| {
        let pem_error = match e {
            x509_parser::nom::Err::Error(err) | x509_parser::nom::Err::Failure(err) => err,
            x509_parser::nom::Err::Incomplete(_) => PEMError::IncompletePEM,
        };
        Error::X509Pem { source: pem_error }
    })?;

    let (_, cert) =
        X509Certificate::from_der(&pem_block.contents).map_err(|e| Error::X509Parse {
            source: X509Error::from(e),
        })?;

    let not_after = cert.validity().not_after;
    let timestamp = not_after.timestamp();

    Timestamp::from_second(timestamp).map_err(|_| Error::X509InvalidTimestamp)
}

/// Detect the key algorithm of the leaf certificate in a PEM chain
///
/// Returns `None` if the public key is not one of the supported `KeyType`s.
pub fn parse_certificate_key_type(pem: &str) -> Result<Option<KeyType>> {
    use x509_parser::error::{PEMError, X509Error};
    use x509_parser::oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384};
    use x509_parser::prelude::*;

    let (_, pem_block) = parse_x509_pem(pem.as_bytes()).map_err(|e| {
        let pem_error = match e {
            x509_parser::nom::Err::Error(err) | x509_parser::nom::Err::Failure(err) => err,
            x509_parser::nom::Err::Incomplete(_) => PEMError::IncompletePEM,
        };
        Error::X509Pem { source: pem_error }
    })?;

    let (_, cert) =
        X509Certificate::from_der(&pem_block.contents).map_err(|e| Error::X509Parse {
            source: X509Error::from(e),
        })?;

    let algorithm = &cert.public_key().algorithm;
    if algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY {
        return Ok(None);
    }

    let curve = algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok());
    Ok(match curve {
        Some(oid) if oid == OID_EC_P256 => Some(KeyType::EcdsaP256),
        Some(oid) if oid == OID_NIST_EC_P384 => Some(KeyType::EcdsaP384),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use rcgen::{
        CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
    };

    use super::*;

    fn self_signed_pem(alg: &'static rcgen::SignatureAlgorithm) -> String {
        let key_pair = KeyPair::generate_for(alg).unwrap();
        let params = CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        params.self_signed(&key_pair).unwrap().pem()
    }

    #[test]
    fn test_cert_meta_deserializes_chrono_format() {
        // Metadata written by earlier versions (chrono) must still load
        let json = r#"{"domains":["example.com"],"not_after":"2026-03-01T12:34:56Z"}"#;
        let meta: CertMeta = serde_json::from_str(json).unwrap();
        assert_eq!(
            meta.not_after,
            Timestamp::from_second(1_772_368_496).unwrap()
        );

        let roundtrip = serde_json::to_string(&meta).unwrap();
        assert_eq!(roundtrip, json);
    }

    #[test]
    fn test_days_until_expiry_truncates_toward_zero() {
        let now = Timestamp::from_second(1_000_000_000).unwrap();
        let cert = |offset_secs: i64| StoredCert {
            cert_chain_pem: String::new(),
            private_key_pem: String::new(),
            domains: vec![],
            not_after: Timestamp::from_second(1_000_000_000 + offset_secs).unwrap(),
        };

        assert_eq!(cert(30 * 86_400).days_until_expiry(now), 30);
        assert_eq!(cert(30 * 86_400 - 1).days_until_expiry(now), 29);
        assert_eq!(cert(86_399).days_until_expiry(now), 0);
        assert_eq!(cert(-86_399).days_until_expiry(now), 0);
        assert_eq!(cert(-86_400).days_until_expiry(now), -1);
    }

    #[test]
    fn test_parse_certificate_expiry() {
        let pem = self_signed_pem(&PKCS_ECDSA_P256_SHA256);
        let not_after = parse_certificate_expiry(&pem).unwrap();
        // rcgen's default not_after is 4096-01-01T00:00:00Z
        assert_eq!(not_after.to_string(), "4096-01-01T00:00:00Z");
    }

    #[test]
    fn test_key_type_detects_p256() {
        let pem = self_signed_pem(&PKCS_ECDSA_P256_SHA256);
        assert_eq!(
            parse_certificate_key_type(&pem).unwrap(),
            Some(KeyType::EcdsaP256)
        );
    }

    #[test]
    fn test_key_type_detects_p384() {
        let pem = self_signed_pem(&PKCS_ECDSA_P384_SHA384);
        assert_eq!(
            parse_certificate_key_type(&pem).unwrap(),
            Some(KeyType::EcdsaP384)
        );
    }

    #[test]
    fn test_key_type_unsupported_algorithm() {
        let pem = self_signed_pem(&PKCS_ED25519);
        assert_eq!(parse_certificate_key_type(&pem).unwrap(), None);
    }

    #[test]
    fn test_key_type_invalid_pem() {
        assert!(parse_certificate_key_type("not a certificate").is_err());
    }
}
