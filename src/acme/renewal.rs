use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use instant_acme::Account;
use tokio::sync::RwLock;
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

use crate::config::{CertificateConfig, KeyType};
use crate::error::Result;
use crate::xds::XdsState;

use super::challenge::ChallengeState;
use super::order::CertificateOrder;
use super::retry::RetrySchedule;
use super::storage::{
    CertificateStorage, StoredCert, parse_certificate_expiry, parse_certificate_key_type,
};

/// Manages background certificate renewal
pub struct RenewalManager {
    storage: Arc<CertificateStorage>,
    account: Arc<RwLock<Account>>,
    challenge_state: ChallengeState,
    xds_state: Arc<XdsState>,
    certificates: Vec<CertificateConfig>,
    renewal_threshold_days: i64,
    retries: RetrySchedule,
}

impl RenewalManager {
    pub fn new(
        storage: Arc<CertificateStorage>,
        account: Arc<RwLock<Account>>,
        challenge_state: ChallengeState,
        xds_state: Arc<XdsState>,
        certificates: Vec<CertificateConfig>,
    ) -> Self {
        Self {
            storage,
            account,
            challenge_state,
            xds_state,
            certificates,
            renewal_threshold_days: 30,
            retries: RetrySchedule::default(),
        }
    }

    /// Run the renewal check loop
    pub async fn run(mut self, check_interval: Duration) {
        info!(
            ?check_interval,
            threshold_days = self.renewal_threshold_days,
            "Starting certificate renewal manager"
        );

        loop {
            if let Err(e) = self.check_and_renew().await {
                error!("Renewal check failed: {}", e);
            }

            // Wake early if a failed certificate is due for a retry
            let delay = self.retries.sleep_duration(Instant::now(), check_interval);
            tokio::time::sleep(delay).await;
        }
    }

    /// Check all certificates and renew if needed
    ///
    /// Certificates still backing off after a failed attempt are skipped.
    pub async fn check_and_renew(&mut self) -> Result<()> {
        debug!("Checking certificates for renewal");

        for cert_config in &self.certificates.clone() {
            if self.retries.is_waiting(&cert_config.name, Instant::now()) {
                continue;
            }

            match self.check_certificate(cert_config).await {
                Ok(true) => {
                    info!(name = cert_config.name, "Certificate needs renewal");
                    self.renew_or_schedule_retry(cert_config).await;
                }
                Ok(false) => self.retries.clear(&cert_config.name),
                Err(e) => {
                    warn!(
                        name = cert_config.name,
                        error = %e,
                        "Failed to check certificate"
                    );
                    // If we can't check, try to issue
                    self.renew_or_schedule_retry(cert_config).await;
                }
            }
        }

        Ok(())
    }

    /// Renew a certificate, backing off exponentially if the attempt fails
    async fn renew_or_schedule_retry(&mut self, cert_config: &CertificateConfig) {
        match self.renew_certificate(cert_config).await {
            Ok(()) => self.retries.clear(&cert_config.name),
            Err(e) => {
                let delay = self
                    .retries
                    .record_failure(&cert_config.name, Instant::now());
                error!(
                    name = cert_config.name,
                    error = %e,
                    retry_in_secs = delay.as_secs(),
                    "Failed to issue certificate"
                );
            }
        }
    }

    /// Check if a certificate needs renewal
    async fn check_certificate(&self, cert_config: &CertificateConfig) -> Result<bool> {
        let name = cert_config.name.as_str();
        let cert = match self.storage.load_certificate(name).await? {
            Some(c) => c,
            None => {
                // Certificate doesn't exist, needs to be issued
                return Ok(true);
            }
        };

        if Self::key_type_mismatch(cert_config, &cert) {
            return Ok(true);
        }

        let now = Utc::now();
        let days_until_expiry = (cert.not_after - now).num_days();

        debug!(
            name,
            days_until_expiry,
            threshold = self.renewal_threshold_days,
            "Certificate expiry check"
        );

        Ok(days_until_expiry < self.renewal_threshold_days)
    }

    /// Whether the stored certificate's key algorithm differs from the configured one
    ///
    /// An unparseable or unsupported stored key is treated as a mismatch so the
    /// certificate gets reissued with the configured algorithm.
    fn key_type_mismatch(cert_config: &CertificateConfig, cert: &StoredCert) -> bool {
        let stored: Option<KeyType> = match parse_certificate_key_type(&cert.cert_chain_pem) {
            Ok(key_type) => key_type,
            Err(e) => {
                warn!(
                    name = cert_config.name,
                    error = %e,
                    "Failed to determine stored certificate key type"
                );
                None
            }
        };

        if stored == Some(cert_config.key_type) {
            return false;
        }

        info!(
            name = cert_config.name,
            configured = %cert_config.key_type,
            stored = stored.map(|k| k.to_string()).unwrap_or_else(|| "unknown".to_string()),
            "Stored certificate key type does not match configuration"
        );
        true
    }

    /// Renew a specific certificate
    async fn renew_certificate(&self, cert_config: &CertificateConfig) -> Result<()> {
        let account = self.account.read().await;
        let xds_state = self.xds_state.clone();

        let (cert_chain_pem, private_key_pem, _) = CertificateOrder::order(
            &account,
            &cert_config.name,
            &cert_config.domains,
            cert_config.key_type,
            &self.challenge_state,
            move || {
                // Trigger xDS rebuild when challenges are ready
                xds_state.notify_change();
            },
        )
        .await?;

        // Parse expiry from certificate
        let not_after = parse_certificate_expiry(&cert_chain_pem)?;

        // Store certificate
        let stored_cert = StoredCert {
            cert_chain_pem: cert_chain_pem.clone(),
            private_key_pem: private_key_pem.clone(),
            domains: cert_config.domains.clone(),
            not_after,
        };

        self.storage
            .save_certificate(&cert_config.name, &stored_cert)
            .await?;

        // Update xDS state
        self.xds_state
            .update_secret(&cert_config.name, cert_chain_pem, private_key_pem)
            .await;

        info!(name = cert_config.name, "Certificate renewed successfully");

        Ok(())
    }

    /// Initial certificate issuance for all configured certificates
    pub async fn initial_issuance(&mut self) -> Result<()> {
        info!("Performing initial certificate check/issuance");

        for cert_config in &self.certificates.clone() {
            // Check if certificate exists and is valid
            if let Ok(Some(cert)) = self.storage.load_certificate(&cert_config.name).await {
                let now = Utc::now();
                let days_until_expiry = (cert.not_after - now).num_days();

                if days_until_expiry > 0 {
                    info!(
                        name = cert_config.name,
                        days_until_expiry, "Loading existing certificate"
                    );

                    let mismatch = Self::key_type_mismatch(cert_config, &cert);

                    // Load into xDS state
                    self.xds_state
                        .update_secret(&cert_config.name, cert.cert_chain_pem, cert.private_key_pem)
                        .await;

                    // On a key type change, keep serving the existing
                    // certificate until its replacement has been issued
                    if !mismatch {
                        continue;
                    }
                }
            }

            // Certificate is missing, expired or has the wrong key type, issue new one
            info!(name = cert_config.name, "Issuing new certificate");
            self.renew_or_schedule_retry(cert_config).await;
        }

        Ok(())
    }
}
