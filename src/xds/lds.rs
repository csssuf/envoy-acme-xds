use std::pin::Pin;
use std::sync::Arc;

use envoy_types::pb::envoy::config::listener::v3::Listener;
use envoy_types::pb::envoy::service::discovery::v3::{
    DeltaDiscoveryRequest, DeltaDiscoveryResponse, DiscoveryRequest, DiscoveryResponse,
};
use envoy_types::pb::envoy::service::listener::v3::listener_discovery_service_server::ListenerDiscoveryService;
use envoy_types::pb::google::protobuf::Any;
use envoy_types::util::pack_any;
use futures::Stream;
use prost::Name;
use tonic::{Request, Response, Status, Streaming};
use tracing::{debug, info};

use super::state::XdsState;

pub struct LdsService {
    state: Arc<XdsState>,
}

impl LdsService {
    pub fn new(state: Arc<XdsState>) -> Self {
        Self { state }
    }

    async fn build_response(state: &XdsState) -> DiscoveryResponse {
        let version = state.version_info().await;
        let listeners = state.get_listeners().await;

        let resources: Vec<Any> = listeners.into_iter().map(pack_any).collect();

        debug!(
            version = %version,
            num_resources = resources.len(),
            "Building LDS response"
        );

        let mut response = DiscoveryResponse::default();
        response.version_info = version;
        response.resources = resources;
        response.type_url = Listener::type_url();
        response
    }
}

type ResponseStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl ListenerDiscoveryService for LdsService {
    type DeltaListenersStream = ResponseStream<DeltaDiscoveryResponse>;
    type StreamListenersStream = ResponseStream<DiscoveryResponse>;

    async fn stream_listeners(
        &self,
        _request: Request<Streaming<DiscoveryRequest>>,
    ) -> Result<Response<Self::StreamListenersStream>, Status> {
        info!("New LDS stream connection");
        self.state.mark_lds_connected();

        let state = self.state.clone();
        let mut rx = state.subscribe();

        let stream = async_stream::stream! {
            // Send initial response
            let resp = Self::build_response(&state).await;
            yield Ok(resp);

            // Wait for updates
            while rx.recv().await.is_ok() {
                let resp = Self::build_response(&state).await;
                yield Ok(resp);
            }
        };

        Ok(Response::new(Box::pin(stream)))
    }

    async fn delta_listeners(
        &self,
        _request: Request<Streaming<DeltaDiscoveryRequest>>,
    ) -> Result<Response<Self::DeltaListenersStream>, Status> {
        Err(Status::unimplemented("Delta LDS not supported"))
    }

    async fn fetch_listeners(
        &self,
        _request: Request<DiscoveryRequest>,
    ) -> Result<Response<DiscoveryResponse>, Status> {
        Ok(Response::new(Self::build_response(&self.state).await))
    }
}
