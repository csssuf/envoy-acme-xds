use std::pin::Pin;
use std::sync::Arc;

use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3::Secret;
use envoy_types::pb::envoy::service::discovery::v3::{
    DeltaDiscoveryRequest, DeltaDiscoveryResponse, DiscoveryRequest, DiscoveryResponse,
};
use envoy_types::pb::envoy::service::secret::v3::secret_discovery_service_server::SecretDiscoveryService;
use envoy_types::pb::google::protobuf::Any;
use envoy_types::util::pack_any;
use futures::Stream;
use prost::Name;
use tonic::{Request, Response, Status, Streaming};
use tracing::{debug, info};

use super::state::XdsState;

pub struct SdsService {
    state: Arc<XdsState>,
}

impl SdsService {
    pub fn new(state: Arc<XdsState>) -> Self {
        Self { state }
    }

    async fn build_response(state: &XdsState, resource_names: &[String]) -> DiscoveryResponse {
        let version = state.version_info().await;
        let secrets = state.get_secrets().await;

        // Filter to requested secrets, or return all if no specific request
        let resources: Vec<Any> = if resource_names.is_empty() {
            secrets.into_iter().map(pack_any).collect()
        } else {
            secrets
                .into_iter()
                .filter(|s| resource_names.contains(&s.name))
                .map(pack_any)
                .collect()
        };

        debug!(
            version = %version,
            num_resources = resources.len(),
            requested = ?resource_names,
            "Building SDS response"
        );

        let mut response = DiscoveryResponse::default();
        response.version_info = version;
        response.resources = resources;
        response.type_url = Secret::type_url();
        response
    }
}

type ResponseStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl SecretDiscoveryService for SdsService {
    type DeltaSecretsStream = ResponseStream<DeltaDiscoveryResponse>;
    type StreamSecretsStream = ResponseStream<DiscoveryResponse>;

    async fn stream_secrets(
        &self,
        _request: Request<Streaming<DiscoveryRequest>>,
    ) -> Result<Response<Self::StreamSecretsStream>, Status> {
        info!("New SDS stream connection");

        let state = self.state.clone();
        let mut rx = state.subscribe();

        // We'll track requested resources from the stream
        // For now, return all secrets on each update
        let resource_names: Vec<String> = Vec::new();

        let stream = async_stream::stream! {
            // Send initial response
            let resp = Self::build_response(&state, &resource_names).await;
            yield Ok(resp);

            // Wait for updates
            while rx.recv().await.is_ok() {
                let resp = Self::build_response(&state, &resource_names).await;
                yield Ok(resp);
            }
        };

        Ok(Response::new(Box::pin(stream)))
    }

    async fn delta_secrets(
        &self,
        _request: Request<Streaming<DeltaDiscoveryRequest>>,
    ) -> Result<Response<Self::DeltaSecretsStream>, Status> {
        Err(Status::unimplemented("Delta SDS not supported"))
    }

    async fn fetch_secrets(
        &self,
        request: Request<DiscoveryRequest>,
    ) -> Result<Response<DiscoveryResponse>, Status> {
        let req = request.into_inner();
        let resp = Self::build_response(&self.state, &req.resource_names).await;
        Ok(Response::new(resp))
    }
}
