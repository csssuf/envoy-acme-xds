use envoy_types::pb::envoy::config::core::v3::DataSource;
use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
use envoy_types::pb::envoy::config::route::v3::{
    DirectResponseAction, Route, RouteMatch, route::Action, route_match::PathSpecifier,
};

/// Build an ACME challenge route that returns the key authorization
pub fn build_acme_challenge_route(token: &str, key_authorization: &str) -> Route {
    let mut route_match = RouteMatch::default();
    route_match.path_specifier = Some(PathSpecifier::Path(format!(
        "/.well-known/acme-challenge/{}",
        token
    )));

    let mut body = DataSource::default();
    body.specifier = Some(Specifier::InlineString(key_authorization.to_string()));

    let mut direct_response = DirectResponseAction::default();
    direct_response.status = 200;
    direct_response.body = Some(body);

    let mut route = Route::default();
    route.name = format!("acme-challenge-{}", token);
    route.r#match = Some(route_match);
    route.action = Some(Action::DirectResponse(direct_response));
    route
}
