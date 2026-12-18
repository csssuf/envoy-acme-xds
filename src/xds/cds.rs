use std::pin::Pin;
use std::sync::Arc;

use envoy_types::pb::envoy::config::cluster::v3::Cluster;
use envoy_types::pb::envoy::service::cluster::v3::cluster_discovery_service_server::ClusterDiscoveryService;
use envoy_types::pb::envoy::service::discovery::v3::{
    DeltaDiscoveryRequest, DeltaDiscoveryResponse, DiscoveryRequest, DiscoveryResponse,
};
use envoy_types::pb::google::protobuf::Any;
use envoy_types::util::pack_any;
use futures::Stream;
use prost::Name;
use tonic::{Request, Response, Status, Streaming};
use tracing::{debug, info};

use super::state::XdsState;

pub struct CdsService {
    state: Arc<XdsState>,
}

impl CdsService {
    pub fn new(state: Arc<XdsState>) -> Self {
        Self { state }
    }

    async fn build_response(state: &XdsState) -> DiscoveryResponse {
        let version = state.version_info().await;
        let clusters = state.get_clusters().await;

        let resources: Vec<Any> = clusters.into_iter().map(pack_any).collect();

        debug!(
            version = %version,
            num_resources = resources.len(),
            "Building CDS response"
        );

        let mut response = DiscoveryResponse::default();
        response.version_info = version;
        response.resources = resources;
        response.type_url = Cluster::type_url();
        response
    }
}

type ResponseStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl ClusterDiscoveryService for CdsService {
    type DeltaClustersStream = ResponseStream<DeltaDiscoveryResponse>;
    type StreamClustersStream = ResponseStream<DiscoveryResponse>;

    async fn stream_clusters(
        &self,
        _request: Request<Streaming<DiscoveryRequest>>,
    ) -> Result<Response<Self::StreamClustersStream>, Status> {
        info!("New CDS stream connection");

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

    async fn delta_clusters(
        &self,
        _request: Request<Streaming<DeltaDiscoveryRequest>>,
    ) -> Result<Response<Self::DeltaClustersStream>, Status> {
        Err(Status::unimplemented("Delta CDS not supported"))
    }

    async fn fetch_clusters(
        &self,
        _request: Request<DiscoveryRequest>,
    ) -> Result<Response<DiscoveryResponse>, Status> {
        Ok(Response::new(Self::build_response(&self.state).await))
    }
}
