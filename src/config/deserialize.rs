//! Deserialization of Envoy resources from config JSON/YAML.
//!
//! Resources are parsed with `prost-reflect` against the full Envoy descriptor
//! set shipped by `envoy-types`, which follows the canonical protobuf JSON
//! mapping: `Any` fields in expanded form (`@type` plus inline message fields)
//! resolve to any message in the descriptor set, and well-known types such as
//! `Duration` accept their string forms (`"5s"`). The resulting dynamic message
//! is then transcoded into the typed `envoy-types` struct.

use std::sync::LazyLock;

use envoy_types::pb::FILE_DESCRIPTOR_SET;
use envoy_types::pb::envoy::config::cluster::v3::Cluster;
use envoy_types::pb::envoy::config::listener::v3::Listener;
use prost::{Message, Name};
use prost_reflect::{DescriptorPool, DynamicMessage};
use serde_json::Value;

use crate::error::{Error, Result};

/// Descriptor pool for the complete Envoy API, built on first use
static DESCRIPTOR_POOL: LazyLock<DescriptorPool> = LazyLock::new(|| {
    DescriptorPool::decode(FILE_DESCRIPTOR_SET)
        .expect("envoy-types embedded descriptor set is valid")
});

/// Deserialize a protobuf message from its canonical JSON form
fn deserialize_message<T>(value: &Value, item: &'static str) -> Result<T>
where
    T: Message + Name + Default,
{
    let desc = DESCRIPTOR_POOL
        .get_message_by_name(&T::full_name())
        .ok_or_else(|| Error::Config(format!("{item} missing from Envoy descriptor set")))?;

    let message = DynamicMessage::deserialize(desc, value)
        .map_err(|source| Error::ConfigDeserialize { item, source })?;

    message
        .transcode_to()
        .map_err(|source| Error::ConfigTranscode { item, source })
}

/// Deserialize a listener from JSON
pub fn deserialize_listener(value: &Value) -> Result<Listener> {
    deserialize_message(value, "Listener")
}

/// Deserialize clusters from JSON values
pub fn deserialize_clusters(values: &[Value]) -> Result<Vec<Cluster>> {
    values
        .iter()
        .map(|v| deserialize_message(v, "Cluster"))
        .collect()
}

#[cfg(test)]
mod tests {
    use envoy_types::pb::envoy::config::listener::v3::filter;
    use envoy_types::pb::envoy::extensions::filters::http::dynamic_modules::v3::DynamicModuleFilter;
    use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3::{
        HttpConnectionManager, http_filter,
    };
    use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3::DownstreamTlsContext;

    use super::*;

    fn yaml(s: &str) -> Value {
        serde_yaml::from_str(s).unwrap()
    }

    fn listener_hcm(listener: &Listener) -> HttpConnectionManager {
        let Some(filter::ConfigType::TypedConfig(any)) =
            &listener.filter_chains[0].filters[0].config_type
        else {
            panic!("expected typed_config on first filter");
        };
        assert_eq!(any.type_url, HttpConnectionManager::type_url());
        HttpConnectionManager::decode(any.value.as_slice()).unwrap()
    }

    const HTTP_LISTENER: &str = r#"
name: http
address:
  socket_address: { address: 0.0.0.0, port_value: 8080 }
filter_chains:
  - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: ingress
          stream_idle_timeout: 300s
          route_config:
            virtual_hosts:
              - name: default
                domains: ["*"]
                routes:
                  - match: { prefix: / }
                    route: { cluster: backend, timeout: 1.5s }
          http_filters:
            - name: envoy.filters.http.dynamic_modules
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter
                dynamic_module_config:
                  name: my_module
                filter_name: my_filter
            - name: envoy.filters.http.router
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
"#;

    #[test]
    fn listener_with_dynamic_module_filter_parses() {
        let listener = deserialize_listener(&yaml(HTTP_LISTENER)).unwrap();
        let hcm = listener_hcm(&listener);

        assert_eq!(hcm.stat_prefix, "ingress");
        assert_eq!(hcm.http_filters.len(), 2);

        let Some(http_filter::ConfigType::TypedConfig(any)) = &hcm.http_filters[0].config_type
        else {
            panic!("expected typed_config on dynamic module filter");
        };
        assert_eq!(any.type_url, DynamicModuleFilter::type_url());
        let dm = DynamicModuleFilter::decode(any.value.as_slice()).unwrap();
        assert_eq!(dm.filter_name, "my_filter");
        assert_eq!(dm.dynamic_module_config.unwrap().name, "my_module");
    }

    #[test]
    fn duration_strings_parse() {
        let listener = deserialize_listener(&yaml(HTTP_LISTENER)).unwrap();
        let hcm = listener_hcm(&listener);

        let idle = hcm.stream_idle_timeout.unwrap();
        assert_eq!((idle.seconds, idle.nanos), (300, 0));
    }

    #[test]
    fn downstream_tls_context_keeps_all_fields() {
        let listener = deserialize_listener(&yaml(
            r#"
name: https
address:
  socket_address: { address: 0.0.0.0, port_value: 8443 }
filter_chains:
  - transport_socket:
      name: envoy.transport_sockets.tls
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
        require_client_certificate: true
        common_tls_context:
          alpn_protocols: [h2, http/1.1]
          tls_certificate_sds_secret_configs:
            - name: example.com
              sds_config:
                ads: {}
    filters:
      - name: envoy.filters.network.tcp_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
          stat_prefix: tcp
          cluster: backend
          idle_timeout: 60s
"#,
        ))
        .unwrap();

        let any = listener.filter_chains[0]
            .transport_socket
            .as_ref()
            .and_then(|ts| match &ts.config_type {
                Some(
                    envoy_types::pb::envoy::config::core::v3::transport_socket::ConfigType::TypedConfig(
                        any,
                    ),
                ) => Some(any),
                _ => None,
            })
            .expect("transport socket typed_config");
        let tls = DownstreamTlsContext::decode(any.value.as_slice()).unwrap();
        assert!(tls.require_client_certificate.unwrap().value);
        let common = tls.common_tls_context.unwrap();
        assert_eq!(common.alpn_protocols, ["h2", "http/1.1"]);
        assert_eq!(
            common.tls_certificate_sds_secret_configs[0].name,
            "example.com"
        );
    }

    #[test]
    fn unknown_type_url_is_rejected() {
        let err = deserialize_listener(&yaml(
            r#"
name: bad
filter_chains:
  - filters:
      - name: nope
        typed_config:
          "@type": type.googleapis.com/does.not.Exist
"#,
        ))
        .unwrap_err();
        assert!(matches!(err, Error::ConfigDeserialize { .. }), "{err}");
    }

    #[test]
    fn unknown_field_is_rejected() {
        let err = deserialize_listener(&yaml("name: bad\nnot_a_field: 1\n")).unwrap_err();
        assert!(matches!(err, Error::ConfigDeserialize { .. }), "{err}");
    }

    #[test]
    fn shipped_configs_parse() {
        for path in [
            "example-config.yaml",
            "test/xds-config.yaml",
            "test/xds-config-systemd.yaml",
        ] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
            let config = crate::config::load_config(&path).unwrap();
            for listener in &config.envoy.listeners {
                deserialize_listener(listener)
                    .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            }
            deserialize_clusters(&config.envoy.clusters)
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        }
    }

    #[test]
    fn clusters_parse() {
        let clusters = deserialize_clusters(&[yaml(
            r#"
name: backend
connect_timeout: 0.25s
type: STRICT_DNS
load_assignment:
  cluster_name: backend
  endpoints:
    - lb_endpoints:
        - endpoint:
            address:
              socket_address: { address: backend, port_value: 8080 }
"#,
        )])
        .unwrap();
        let timeout = clusters[0].connect_timeout.unwrap();
        assert_eq!((timeout.seconds, timeout.nanos), (0, 250_000_000));
    }
}
