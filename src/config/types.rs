use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Root configuration structure
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub meta: MetaConfig,
    pub certificates: Vec<CertificateConfig>,
    #[serde(default)]
    pub envoy: EnvoyWorkloadConfig,
}

/// Metadata configuration
#[derive(Debug, Clone, Deserialize)]
pub struct MetaConfig {
    /// Directory for storing account data, keys, and certificates
    pub storage_dir: PathBuf,

    /// ACME directory URL (defaults to Let's Encrypt production)
    #[serde(default = "default_acme_directory")]
    pub acme_directory_url: String,

    /// Unix socket path for xDS server (optional when using systemd socket activation)
    #[serde(default)]
    pub socket_path: Option<PathBuf>,

    /// Unix socket permissions in octal (e.g., 0o777 for world-writable)
    /// Defaults to 0o777 to allow any process to connect
    #[serde(default = "default_socket_permissions")]
    pub socket_permissions: u32,

    /// Port for HTTP-01 ACME challenge validation (defaults to 80)
    /// Set this to match your HTTP listener port
    #[serde(default = "default_acme_challenge_port")]
    pub acme_challenge_port: u16,
}

fn default_socket_permissions() -> u32 {
    0o777
}

fn default_acme_challenge_port() -> u16 {
    80
}

fn default_acme_directory() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".to_string()
}

/// Certificate configuration - defines a certificate to be issued
#[derive(Debug, Clone, Deserialize)]
pub struct CertificateConfig {
    /// Name used for SDS secret reference and storage directory
    pub name: String,

    /// List of domains to include on the certificate
    pub domains: Vec<String>,

    /// Private key algorithm for the certificate (defaults to ecdsa-p256).
    /// Changing this forces the certificate to be reissued on the next check.
    #[serde(default)]
    pub key_type: KeyType,
}

/// Private key algorithm used for issued certificates
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub enum KeyType {
    /// ECDSA with the NIST P-256 curve
    #[default]
    #[serde(rename = "ecdsa-p256")]
    EcdsaP256,

    /// ECDSA with the NIST P-384 curve
    #[serde(rename = "ecdsa-p384")]
    EcdsaP384,
}

impl std::fmt::Display for KeyType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyType::EcdsaP256 => f.write_str("ecdsa-p256"),
            KeyType::EcdsaP384 => f.write_str("ecdsa-p384"),
        }
    }
}

/// Workload Envoy configuration - mirrors static_resources structure
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct EnvoyWorkloadConfig {
    #[serde(default)]
    pub listeners: Vec<serde_json::Value>,

    #[serde(default)]
    pub clusters: Vec<serde_json::Value>,
}
