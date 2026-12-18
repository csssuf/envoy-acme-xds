use envoy_types::pb::envoy::config::listener::v3::Listener;

/// Check if a listener is bound to a specific port
pub fn listener_port(listener: &Listener) -> Option<u32> {
    listener
        .address
        .as_ref()
        .and_then(|a| a.address.as_ref())
        .and_then(|addr| match addr {
            envoy_types::pb::envoy::config::core::v3::address::Address::SocketAddress(sa) => {
                sa.port_specifier.as_ref()
            }
            _ => None,
        })
        .and_then(|ps| match ps {
            envoy_types::pb::envoy::config::core::v3::socket_address::PortSpecifier::PortValue(
                p,
            ) => Some(*p),
            _ => None,
        })
}
