use prost::Message;
use tracing::{debug, warn};
use xds_api::pb::envoy::config::cluster::v3::Cluster;
use xds_api::pb::envoy::config::core::v3::{Address, SocketAddress};
use xds_api::pb::envoy::config::listener::v3::{Filter, FilterChain, Listener, filter::ConfigType};
use xds_api::pb::envoy::config::route::v3::{Route, RouteConfiguration, VirtualHost};
use xds_api::pb::envoy::extensions::filters::http::router::v3::Router;
use xds_api::pb::envoy::extensions::filters::network::http_connection_manager::v3::{
    HttpConnectionManager, HttpFilter, http_connection_manager::RouteSpecifier, http_filter,
};
use xds_api::pb::google::protobuf::Any;

use crate::acme::ChallengeState;
use crate::config::{EnvoyWorkloadConfig, deserialize_clusters, deserialize_listener};
use crate::envoy::{build_acme_challenge_route, listener_port};
use crate::error::Result;

const HTTP_CONNECTION_MANAGER_TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager";
const ROUTER_TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router";

/// An ACME challenge route paired with the domain it validates
struct DomainRoute {
    domain: String,
    route: Route,
}

/// How specifically a virtual host domain pattern matched a host, ordered by
/// Envoy's selection precedence (higher wins)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DomainMatch {
    Any,
    Prefix(usize),
    Suffix(usize),
    Exact,
}

/// Match a host against one Envoy virtual host domain pattern
///
/// Mirrors Envoy's rules: exact match, suffix wildcard (`*.foo.com`,
/// `*-bar.foo.com`), prefix wildcard (`foo.*`), or `*`. Wildcards must match
/// at least one character, and matching is case-insensitive.
fn match_domain(pattern: &str, host: &str) -> Option<DomainMatch> {
    let pattern = pattern.to_ascii_lowercase();
    if pattern == "*" {
        return Some(DomainMatch::Any);
    }
    if pattern == host {
        return Some(DomainMatch::Exact);
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        if host.len() > suffix.len() && host.ends_with(suffix) {
            return Some(DomainMatch::Suffix(suffix.len()));
        }
        return None;
    }
    if let Some(prefix) = pattern.strip_suffix('*')
        && host.len() > prefix.len()
        && host.starts_with(prefix)
    {
        return Some(DomainMatch::Prefix(prefix.len()));
    }
    None
}

/// Return the index of the virtual host Envoy would route `host` to
///
/// Ties at the same precedence go to the first virtual host, as in Envoy.
fn select_virtual_host(virtual_hosts: &[VirtualHost], host: &str) -> Option<usize> {
    let host = host.to_ascii_lowercase();
    let mut best: Option<(DomainMatch, usize)> = None;

    for (idx, vh) in virtual_hosts.iter().enumerate() {
        for pattern in &vh.domains {
            if let Some(m) = match_domain(pattern, &host)
                && best.is_none_or(|(b, _)| m > b)
            {
                best = Some((m, idx));
            }
        }
    }

    best.map(|(_, idx)| idx)
}

/// Handles merging of workload config with ACME challenge routes
pub struct ConfigMerger;

impl ConfigMerger {
    /// Parse workload listeners from JSON values
    pub fn parse_listeners(config: &EnvoyWorkloadConfig) -> Result<Vec<Listener>> {
        config.listeners.iter().map(deserialize_listener).collect()
    }

    /// Parse workload clusters from JSON values
    pub fn parse_clusters(config: &EnvoyWorkloadConfig) -> Result<Vec<Cluster>> {
        deserialize_clusters(&config.clusters)
    }

    /// Merge ACME challenge routes into listeners
    pub async fn merge_listeners(
        workload_listeners: Vec<Listener>,
        challenge_state: &ChallengeState,
        acme_challenge_port: u16,
    ) -> Vec<Listener> {
        let challenges = challenge_state.get_all().await;

        if challenges.is_empty() {
            return workload_listeners;
        }

        // Build ACME challenge routes, keyed by the domain they validate
        let acme_routes: Vec<DomainRoute> = challenges
            .iter()
            .map(|c| DomainRoute {
                domain: c.domain.clone(),
                route: build_acme_challenge_route(&c.token, &c.key_authorization),
            })
            .collect();

        debug!(
            num_challenges = acme_routes.len(),
            "Merging ACME challenge routes"
        );

        // Find HTTP listener on configured ACME challenge port or create one
        let mut listeners = workload_listeners;
        let acme_port_idx = listeners
            .iter()
            .position(|l| listener_port(l) == Some(acme_challenge_port as u32));

        match acme_port_idx {
            Some(idx) => {
                // Prepend ACME routes to existing listener
                listeners[idx] = Self::prepend_routes_to_listener(
                    &listeners[idx],
                    &acme_routes,
                    acme_challenge_port,
                );
            }
            None => {
                // Create new listener on configured port for ACME challenges
                let routes = acme_routes.into_iter().map(|r| r.route).collect();
                let acme_listener = Self::create_acme_listener(routes, acme_challenge_port);
                listeners.push(acme_listener);
            }
        }

        listeners
    }

    /// Prepend routes to an existing listener's HTTP connection manager
    fn prepend_routes_to_listener(
        listener: &Listener,
        routes: &[DomainRoute],
        port: u16,
    ) -> Listener {
        let mut listener = listener.clone();

        for filter_chain in &mut listener.filter_chains {
            for filter in &mut filter_chain.filters {
                if filter.name == "envoy.filters.network.http_connection_manager"
                    && let Some(ConfigType::TypedConfig(ref mut typed_config)) = filter.config_type
                    && typed_config.type_url == HTTP_CONNECTION_MANAGER_TYPE_URL
                {
                    // Decode HCM
                    if let Ok(mut hcm) =
                        HttpConnectionManager::decode(typed_config.value.as_slice())
                    {
                        // Modify route config
                        if let Some(RouteSpecifier::RouteConfig(ref mut route_config)) =
                            hcm.route_specifier
                        {
                            Self::prepend_routes_to_route_config(route_config, routes, port);
                        } else {
                            warn!(
                                listener = %listener.name,
                                "ACME challenge listener has no inline route_config; challenge routes not injected"
                            );
                        }

                        // Re-encode
                        typed_config.value = hcm.encode_to_vec();
                    }
                }
            }
        }

        listener
    }

    /// Prepend each route to the virtual host(s) Envoy would select for its domain
    ///
    /// The validation request's Host header is the bare domain when the CA
    /// connects on port 80 (Let's Encrypt), but `domain:port` on any other port
    /// (e.g. Pebble). Envoy matches the port too unless configured to ignore
    /// it, so the route goes into the virtual host selected for each form; an
    /// exact-token route is harmless in a virtual host that never sees it.
    ///
    /// If either form matches no virtual host, the route also goes into a new
    /// catch-all virtual host (only possible when there is no `*` domain).
    fn prepend_routes_to_route_config(
        route_config: &mut RouteConfiguration,
        routes: &[DomainRoute],
        port: u16,
    ) {
        let mut per_vhost: Vec<Vec<Route>> = vec![Vec::new(); route_config.virtual_hosts.len()];
        let mut unmatched: Vec<Route> = Vec::new();

        for r in routes {
            let hosts = [r.domain.clone(), format!("{}:{}", r.domain, port)];
            let mut targets: Vec<usize> = Vec::new();
            let mut needs_catch_all = false;

            for host in &hosts {
                match select_virtual_host(&route_config.virtual_hosts, host) {
                    Some(idx) if !targets.contains(&idx) => targets.push(idx),
                    Some(_) => {}
                    None => needs_catch_all = true,
                }
            }

            for idx in targets {
                per_vhost[idx].push(r.route.clone());
            }
            if needs_catch_all {
                unmatched.push(r.route.clone());
            }
        }

        for (vh, mut new_routes) in route_config.virtual_hosts.iter_mut().zip(per_vhost) {
            if !new_routes.is_empty() {
                new_routes.append(&mut vh.routes);
                vh.routes = new_routes;
            }
        }

        if !unmatched.is_empty() {
            let vh = VirtualHost {
                name: "acme-challenges".to_string(),
                domains: vec!["*".to_string()],
                routes: unmatched,
                ..Default::default()
            };
            route_config.virtual_hosts.insert(0, vh);
        }
    }

    /// Create a new listener for ACME challenges on the configured port
    fn create_acme_listener(routes: Vec<Route>, port: u16) -> Listener {
        let route_config = RouteConfiguration {
            name: "acme_routes".to_string(),
            virtual_hosts: vec![VirtualHost {
                name: "acme-challenges".to_string(),
                domains: vec!["*".to_string()],
                routes,
                ..Default::default()
            }],
            ..Default::default()
        };

        let hcm = HttpConnectionManager {
            stat_prefix: "acme".to_string(),
            route_specifier: Some(RouteSpecifier::RouteConfig(route_config)),
            http_filters: vec![HttpFilter {
                name: "envoy.filters.http.router".to_string(),
                config_type: Some(http_filter::ConfigType::TypedConfig(Any {
                    type_url: ROUTER_TYPE_URL.to_string(),
                    value: Router::default().encode_to_vec(),
                })),
                ..Default::default()
            }],
            ..Default::default()
        };

        Listener {
            name: "acme-http".to_string(),
            address: Some(Address {
                address: Some(
                    xds_api::pb::envoy::config::core::v3::address::Address::SocketAddress(
                        SocketAddress {
                            address: "0.0.0.0".to_string(),
                            port_specifier: Some(
                                xds_api::pb::envoy::config::core::v3::socket_address::PortSpecifier::PortValue(port as u32),
                            ),
                            ..Default::default()
                        },
                    ),
                ),
            }),
            filter_chains: vec![FilterChain {
                filters: vec![Filter {
                    name: "envoy.filters.network.http_connection_manager".to_string(),
                    config_type: Some(ConfigType::TypedConfig(Any {
                        type_url: HTTP_CONNECTION_MANAGER_TYPE_URL.to_string(),
                        value: hcm.encode_to_vec(),
                    })),
                }],
                ..Default::default()
            }],
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vhost(name: &str, domains: &[&str]) -> VirtualHost {
        VirtualHost {
            name: name.to_string(),
            domains: domains.iter().map(|d| d.to_string()).collect(),
            routes: vec![Route {
                name: format!("{name}-existing"),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn challenge_route(domain: &str, token: &str) -> DomainRoute {
        DomainRoute {
            domain: domain.to_string(),
            route: build_acme_challenge_route(token, "keyauth"),
        }
    }

    fn route_names(vh: &VirtualHost) -> Vec<&str> {
        vh.routes.iter().map(|r| r.name.as_str()).collect()
    }

    #[test]
    fn match_domain_follows_envoy_rules() {
        assert_eq!(match_domain("*", "a.com"), Some(DomainMatch::Any));
        assert_eq!(match_domain("A.com", "a.com"), Some(DomainMatch::Exact));
        assert_eq!(
            match_domain("*.a.com", "x.a.com"),
            Some(DomainMatch::Suffix(6))
        );
        assert_eq!(
            match_domain("*-b.a.com", "x-b.a.com"),
            Some(DomainMatch::Suffix(8))
        );
        assert_eq!(match_domain("a.*", "a.com"), Some(DomainMatch::Prefix(2)));
        // Wildcards must match at least one character
        assert_eq!(match_domain("*.a.com", ".a.com"), None);
        assert_eq!(match_domain("*.a.com", "a.com"), None);
        assert_eq!(match_domain("b.com", "a.com"), None);
    }

    #[test]
    fn select_virtual_host_prefers_most_specific() {
        let vhosts = vec![
            vhost("any", &["*"]),
            vhost("prefix", &["api.*"]),
            vhost("short-suffix", &["*.com"]),
            vhost("long-suffix", &["*.example.com"]),
            vhost("exact", &["api.example.com"]),
        ];
        assert_eq!(select_virtual_host(&vhosts, "api.example.com"), Some(4));
        assert_eq!(select_virtual_host(&vhosts, "www.example.com"), Some(3));
        assert_eq!(select_virtual_host(&vhosts, "other.com"), Some(2));
        assert_eq!(select_virtual_host(&vhosts, "api.internal"), Some(1));
        assert_eq!(select_virtual_host(&vhosts, "localhost"), Some(0));
        assert_eq!(select_virtual_host(&vhosts[1..], "localhost"), None);
    }

    #[test]
    fn routes_go_to_dedicated_vhost_not_wildcard() {
        let mut rc = RouteConfiguration {
            virtual_hosts: vec![
                vhost("remote", &["remote1.example.com", "remote2.example.com"]),
                vhost("own", &["own.example.com"]),
                vhost("default", &["*"]),
            ],
            ..Default::default()
        };

        ConfigMerger::prepend_routes_to_route_config(
            &mut rc,
            &[
                challenge_route("own.example.com", "t-own"),
                challenge_route("other.example.com", "t-other"),
            ],
            80,
        );

        assert_eq!(rc.virtual_hosts.len(), 3);
        assert_eq!(route_names(&rc.virtual_hosts[0]), ["remote-existing"]);
        assert_eq!(
            route_names(&rc.virtual_hosts[1]),
            ["acme-challenge-t-own", "own-existing"]
        );
        // "own.example.com:80" would hit "*", so it carries the own route too
        assert_eq!(
            route_names(&rc.virtual_hosts[2]),
            [
                "acme-challenge-t-own",
                "acme-challenge-t-other",
                "default-existing"
            ]
        );
    }

    #[test]
    fn unmatched_routes_get_new_catch_all_vhost() {
        let mut rc = RouteConfiguration {
            virtual_hosts: vec![vhost("own", &["own.example.com"])],
            ..Default::default()
        };

        ConfigMerger::prepend_routes_to_route_config(
            &mut rc,
            &[
                challenge_route("own.example.com", "t-own"),
                challenge_route("other.example.com", "t-other"),
            ],
            80,
        );

        assert_eq!(rc.virtual_hosts.len(), 2);
        assert_eq!(rc.virtual_hosts[0].name, "acme-challenges");
        assert_eq!(rc.virtual_hosts[0].domains, ["*"]);
        // "own.example.com:80" matches no virtual host without the catch-all
        assert_eq!(
            route_names(&rc.virtual_hosts[0]),
            ["acme-challenge-t-own", "acme-challenge-t-other"]
        );
        assert_eq!(
            route_names(&rc.virtual_hosts[1]),
            ["acme-challenge-t-own", "own-existing"]
        );
    }

    #[test]
    fn routes_follow_host_with_port_to_its_vhost() {
        // Envoy matches "own.example.com:5001" only against the port-qualified
        // domain (or "*"), so both virtual hosts must carry the route
        let mut rc = RouteConfiguration {
            virtual_hosts: vec![
                vhost("own", &["own.example.com"]),
                vhost("own-port", &["own.example.com:5001"]),
                vhost("default", &["*"]),
            ],
            ..Default::default()
        };

        ConfigMerger::prepend_routes_to_route_config(
            &mut rc,
            &[challenge_route("own.example.com", "t-own")],
            5001,
        );

        assert_eq!(
            route_names(&rc.virtual_hosts[0]),
            ["acme-challenge-t-own", "own-existing"]
        );
        assert_eq!(
            route_names(&rc.virtual_hosts[1]),
            ["acme-challenge-t-own", "own-port-existing"]
        );
        assert_eq!(route_names(&rc.virtual_hosts[2]), ["default-existing"]);
    }

    #[test]
    fn host_with_port_falls_back_to_wildcard_vhost() {
        // Without a port-qualified domain, "own.example.com:5001" hits "*"
        let mut rc = RouteConfiguration {
            virtual_hosts: vec![vhost("own", &["own.example.com"]), vhost("default", &["*"])],
            ..Default::default()
        };

        ConfigMerger::prepend_routes_to_route_config(
            &mut rc,
            &[challenge_route("own.example.com", "t-own")],
            5001,
        );

        assert_eq!(rc.virtual_hosts.len(), 2);
        assert_eq!(
            route_names(&rc.virtual_hosts[0]),
            ["acme-challenge-t-own", "own-existing"]
        );
        assert_eq!(
            route_names(&rc.virtual_hosts[1]),
            ["acme-challenge-t-own", "default-existing"]
        );
    }
}
