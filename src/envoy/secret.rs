use envoy_types::pb::envoy::config::core::v3::DataSource;
use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3::{
    Secret, TlsCertificate, secret::Type as SecretType,
};

/// Build an inline-string data source
fn inline_string(value: &str) -> DataSource {
    let mut source = DataSource::default();
    source.specifier = Some(Specifier::InlineString(value.to_string()));
    source
}

/// Build a TLS secret for SDS
pub fn build_tls_secret(name: &str, cert_chain_pem: &str, private_key_pem: &str) -> Secret {
    let mut certificate = TlsCertificate::default();
    certificate.certificate_chain = Some(inline_string(cert_chain_pem));
    certificate.private_key = Some(inline_string(private_key_pem));

    let mut secret = Secret::default();
    secret.name = name.to_string();
    secret.r#type = Some(SecretType::TlsCertificate(certificate));
    secret
}
