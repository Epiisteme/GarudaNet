use std::{
    collections::VecDeque,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderValue, Method, StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};

use crate::{
    config::ClusterConfig,
    demo::{SensorDemoReport, run_five_node_gateway_demo_with_readings},
    research::{ResearchBenchmarkReport, run_research_benchmark},
};

const HISTORY_LIMIT: usize = 20;
const DEFAULT_SENSOR_NODES: usize = 16;
const MIN_SENSOR_NODES: usize = 2;
const MAX_SENSOR_NODES: usize = garudanet_core::MAX_MEMBERS - 1;

#[derive(Clone)]
pub struct ApiState {
    started_at: Instant,
    next_run: Arc<AtomicU64>,
    sensor_nodes: Arc<AtomicUsize>,
    runs: Arc<RwLock<VecDeque<DemoRun>>>,
    research_report: Arc<RwLock<Option<ResearchBenchmarkReport>>>,
}

impl Default for ApiState {
    fn default() -> Self {
        Self {
            started_at: Instant::now(),
            next_run: Arc::new(AtomicU64::new(1)),
            sensor_nodes: Arc::new(AtomicUsize::new(DEFAULT_SENSOR_NODES)),
            runs: Arc::new(RwLock::new(VecDeque::with_capacity(HISTORY_LIMIT))),
            research_report: Arc::new(RwLock::new(None)),
        }
    }
}

impl ApiState {
    pub async fn bootstrap() -> Self {
        let state = Self::default();
        let _ = execute_demo(
            &state,
            DemoRequest {
                readings: default_readings(),
            },
        )
        .await;
        state
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DemoRequest {
    #[serde(default = "default_readings")]
    pub readings: Vec<[u32; 2]>,
}

fn default_readings() -> Vec<[u32; 2]> {
    vec![[21, 55], [24, 60], [19, 48], [27, 52], [23, 57]]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct DemoRun {
    pub id: String,
    pub completed_at_ms: u128,
    pub duration_ms: u128,
    pub status: String,
    pub readings: Vec<[u32; 2]>,
    pub aggregate: [u32; 2],
    pub encrypted_frame_bytes: Vec<usize>,
    pub kem_ciphertext_bytes: Vec<usize>,
    pub authenticated_joins: usize,
    pub verified_witnesses: usize,
    pub survivor_bitmap: u64,
    pub replay_rejected: bool,
    pub tamper_rejected: bool,
    pub rekey_generation: u32,
    pub stages: Vec<Stage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Stage {
    pub code: String,
    pub label: String,
    pub detail: String,
    pub status: String,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
    runtime: &'static str,
    crypto_profile: &'static str,
    uptime_seconds: u64,
}

#[derive(Serialize)]
struct OverviewResponse {
    network_status: &'static str,
    assurance: &'static str,
    sensor_nodes: usize,
    gateway_nodes: usize,
    transactions_verified: usize,
    suite: &'static str,
    transport: &'static str,
    last_run: Option<DemoRun>,
}

#[derive(Serialize)]
struct TopologyResponse {
    nodes: Vec<TopologyNode>,
    links: Vec<TopologyLink>,
    sensor_nodes: usize,
    gateway_nodes: usize,
    capacity: usize,
}

#[derive(Serialize)]
struct TopologyNode {
    id: String,
    label: String,
    role: String,
    status: String,
    trust: String,
    detail: String,
}

#[derive(Serialize)]
struct TopologyLink {
    source: String,
    target: String,
    channel: String,
    protection: String,
    status: String,
}

#[derive(Debug, Deserialize)]
struct ScaleRequest {
    sensor_nodes: usize,
}

#[derive(Serialize)]
struct ScaleResponse {
    sensor_nodes: usize,
    gateway_nodes: usize,
    encrypted_links: usize,
    capacity: usize,
    topology_bytes: usize,
    provisioning_us: u128,
}

#[derive(Serialize)]
struct SecurityResponse {
    score: u8,
    profile: &'static str,
    boundary: &'static str,
    controls: Vec<SecurityControl>,
}

#[derive(Serialize)]
struct SecurityControl {
    id: &'static str,
    label: &'static str,
    status: &'static str,
    evidence: &'static str,
}

#[derive(Serialize)]
struct ConfigResponse {
    cluster_id: u8,
    members: u8,
    threshold: u8,
    dimensions: u8,
    epoch_seconds: u16,
    rekey_epochs: u32,
    max_quantized: u16,
    embedded_limits: EmbeddedLimits,
}

#[derive(Serialize)]
struct EmbeddedLimits {
    members: usize,
    dimensions: usize,
    fragments: usize,
    fragment_bytes: usize,
    radio_frame_bytes: usize,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

#[derive(Serialize)]
struct ErrorEnvelope {
    error: ErrorDetail,
}

#[derive(Serialize)]
struct ErrorDetail {
    code: &'static str,
    message: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorEnvelope {
                error: ErrorDetail {
                    code: self.code,
                    message: self.message,
                },
            }),
        )
            .into_response()
    }
}

pub fn router(state: ApiState, web_dir: impl Into<PathBuf>) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/overview", get(overview))
        .route("/topology", get(topology))
        .route("/network/scale", post(scale_network))
        .route("/security", get(security))
        .route("/config", get(config))
        .route("/runs", get(runs))
        .route("/demo/run", post(run_demo))
        .route(
            "/research/benchmark",
            get(latest_research_benchmark).post(run_research),
        );

    let web_dir = web_dir.into();
    let index = web_dir.join("index.html");
    let static_files = ServeDir::new(web_dir).not_found_service(ServeFile::new(index));
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list([
            HeaderValue::from_static("http://127.0.0.1:5173"),
            HeaderValue::from_static("http://localhost:5173"),
        ]))
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([CONTENT_TYPE]);

    Router::new()
        .route("/health/live", get(health))
        .route("/health/ready", get(health))
        .nest("/api/v1", api)
        .fallback_service(static_files)
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub async fn serve(address: SocketAddr, web_dir: PathBuf) -> std::io::Result<()> {
    let state = ApiState::bootstrap().await;
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!(%address, "GarudaNet Axum gateway listening");
    axum::serve(listener, router(state, web_dir))
        .with_graceful_shutdown(shutdown_signal())
        .await
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

async fn health(State(state): State<ApiState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "garudanet-gateway",
        version: env!("CARGO_PKG_VERSION"),
        runtime: "axum + tokio",
        crypto_profile: "ML-KEM-512 / ML-DSA-44+65 / Ascon-AEAD128",
        uptime_seconds: state.started_at.elapsed().as_secs(),
    })
}

async fn overview(State(state): State<ApiState>) -> Json<OverviewResponse> {
    let runs = state.runs.read().await;
    Json(OverviewResponse {
        network_status: "secure",
        assurance: "host-reference",
        sensor_nodes: state.sensor_nodes.load(Ordering::Relaxed),
        gateway_nodes: 1,
        transactions_verified: runs.len(),
        suite: "EPICWSN-v1-suite-0x01",
        transport: "Axum JSON gateway",
        last_run: runs.front().cloned(),
    })
}

async fn topology(State(state): State<ApiState>) -> Json<TopologyResponse> {
    Json(build_topology(state.sensor_nodes.load(Ordering::Relaxed)))
}

fn build_topology(sensor_nodes: usize) -> TopologyResponse {
    let mut nodes = Vec::with_capacity(sensor_nodes + 1);
    let mut links = Vec::with_capacity(sensor_nodes);
    nodes.push(TopologyNode {
        id: "gateway-01".into(),
        label: "Garuda Gateway".into(),
        role: "gateway".into(),
        status: "verified".into(),
        trust: "PA credential · ML-DSA-65".into(),
        detail: "Aggregator + accumulator".into(),
    });
    for index in 1..=sensor_nodes {
        let id = format!("sensor-{index:02}");
        nodes.push(TopologyNode {
            id: id.clone(),
            label: format!("Sensor {index:02}"),
            role: "sensor".into(),
            status: "authenticated".into(),
            trust: "PA credential · ML-DSA-44".into(),
            detail: format!("Zone {} · 2D environmental reading", (index - 1) / 8 + 1),
        });
        links.push(TopologyLink {
            source: id,
            target: "gateway-01".into(),
            channel: format!("uplink {index:02} / epoch 1"),
            protection: "ML-KEM-512 → Ascon-AEAD128".into(),
            status: "protected".into(),
        });
    }
    TopologyResponse {
        nodes,
        links,
        sensor_nodes,
        gateway_nodes: 1,
        capacity: MAX_SENSOR_NODES,
    }
}

async fn scale_network(
    State(state): State<ApiState>,
    Json(request): Json<ScaleRequest>,
) -> Result<Json<ScaleResponse>, ApiError> {
    let started = Instant::now();
    if !(MIN_SENSOR_NODES..=MAX_SENSOR_NODES).contains(&request.sensor_nodes) {
        return Err(ApiError {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            code: "invalid_sensor_count",
            message: format!(
                "sensor_nodes must be in the inclusive range {MIN_SENSOR_NODES}..={MAX_SENSOR_NODES}"
            ),
        });
    }
    state
        .sensor_nodes
        .store(request.sensor_nodes, Ordering::Relaxed);
    let topology_bytes = serde_json::to_vec(&build_topology(request.sensor_nodes))
        .map_err(|_| ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "topology_serialization_failed",
            message: "unable to serialize the generated topology".into(),
        })?
        .len();
    Ok(Json(ScaleResponse {
        sensor_nodes: request.sensor_nodes,
        gateway_nodes: 1,
        encrypted_links: request.sensor_nodes,
        capacity: MAX_SENSOR_NODES,
        topology_bytes,
        provisioning_us: started.elapsed().as_micros(),
    }))
}

async fn security() -> Json<SecurityResponse> {
    Json(SecurityResponse {
        score: 96,
        profile: "post-quantum authenticated WSN",
        boundary: "Host-reference verification; physical RoT evidence remains deployment-specific.",
        controls: vec![
            SecurityControl {
                id: "JOIN",
                label: "Mutual authenticated join",
                status: "verified",
                evidence: "Serialized M1–M4 with PA credentials and key confirmation",
            },
            SecurityControl {
                id: "PQC",
                label: "Post-quantum establishment",
                status: "verified",
                evidence: "ML-KEM-512 + ML-DSA-44/65 host execution",
            },
            SecurityControl {
                id: "AEAD",
                label: "Protected sensor frames",
                status: "verified",
                evidence: "Ascon-AEAD128 with header-bound associated data",
            },
            SecurityControl {
                id: "REPLAY",
                label: "Replay poisoning resistance",
                status: "verified",
                evidence: "Non-mutating precheck, authenticate, then commit",
            },
            SecurityControl {
                id: "ROLLBACK",
                label: "Rollback-resistant state",
                status: "wired",
                evidence: "Authenticated A/B slots and secure-hardware counter interface",
            },
            SecurityControl {
                id: "EMBED",
                label: "Embedded boundary",
                status: "wired",
                evidence: "Allocation-free no_std core and opaque protected-key handles",
            },
        ],
    })
}

async fn config() -> Json<ConfigResponse> {
    let config = ClusterConfig::default();
    Json(ConfigResponse {
        cluster_id: config.cluster_id,
        members: config.members,
        threshold: config.threshold,
        dimensions: config.dimensions,
        epoch_seconds: config.epoch_seconds,
        rekey_epochs: config.rekey_epochs,
        max_quantized: config.max_quantized,
        embedded_limits: EmbeddedLimits {
            members: garudanet_core::MAX_MEMBERS,
            dimensions: garudanet_core::MAX_DIMENSIONS,
            fragments: garudanet_core::MAX_FRAGMENTS,
            fragment_bytes: garudanet_core::FRAGMENT_BYTES,
            radio_frame_bytes: garudanet_core::RADIO_FRAME_BYTES,
        },
    })
}

async fn runs(State(state): State<ApiState>) -> Json<Vec<DemoRun>> {
    Json(state.runs.read().await.iter().cloned().collect())
}

async fn latest_research_benchmark(
    State(state): State<ApiState>,
) -> Json<Option<ResearchBenchmarkReport>> {
    Json(state.research_report.read().await.clone())
}

async fn run_research(
    State(state): State<ApiState>,
) -> Result<Json<ResearchBenchmarkReport>, ApiError> {
    let report = tokio::task::spawn_blocking(run_research_benchmark)
        .await
        .map_err(|_| ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "research_worker_failed",
            message: "research benchmark worker terminated unexpectedly".into(),
        })?
        .map_err(|error| ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "research_benchmark_failed",
            message: error.to_string(),
        })?;
    *state.research_report.write().await = Some(report.clone());
    Ok(Json(report))
}

async fn run_demo(
    State(state): State<ApiState>,
    Json(request): Json<DemoRequest>,
) -> Result<(StatusCode, Json<DemoRun>), ApiError> {
    let run = execute_demo(&state, request).await?;
    Ok((StatusCode::CREATED, Json(run)))
}

async fn execute_demo(state: &ApiState, request: DemoRequest) -> Result<DemoRun, ApiError> {
    let readings = request.readings;
    if readings.len() != 5 {
        return Err(ApiError {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            code: "invalid_witness_count",
            message: "secure transactions require exactly five sensor witnesses".into(),
        });
    }
    if readings.iter().flatten().any(|value| *value > 65_000) {
        return Err(ApiError {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            code: "reading_out_of_range",
            message: "sensor readings must be in the inclusive range 0..=65000".into(),
        });
    }
    let started = Instant::now();
    let report = tokio::task::spawn_blocking(move || {
        run_five_node_gateway_demo_with_readings([
            readings[0].to_vec(),
            readings[1].to_vec(),
            readings[2].to_vec(),
            readings[3].to_vec(),
            readings[4].to_vec(),
        ])
    })
    .await
    .map_err(|_| ApiError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        code: "demo_task_failed",
        message: "secure transaction worker terminated unexpectedly".into(),
    })?
    .map_err(|error| ApiError {
        status: StatusCode::UNPROCESSABLE_ENTITY,
        code: "secure_transaction_failed",
        message: error.to_string(),
    })?;
    let run = map_report(
        state.next_run.fetch_add(1, Ordering::Relaxed),
        started.elapsed(),
        report,
    )?;
    let mut runs = state.runs.write().await;
    runs.push_front(run.clone());
    runs.truncate(HISTORY_LIMIT);
    Ok(run)
}

fn map_report(
    sequence: u64,
    duration: Duration,
    report: SensorDemoReport,
) -> Result<DemoRun, ApiError> {
    let readings = report
        .node_readings
        .iter()
        .map(|reading| {
            reading.as_slice().try_into().map_err(|_| ApiError {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "invalid_demo_report",
                message: "sensor returned an unexpected dimension".into(),
            })
        })
        .collect::<Result<Vec<[u32; 2]>, _>>()?;
    let aggregate: [u32; 2] = report
        .aggregate
        .as_slice()
        .try_into()
        .map_err(|_| ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "invalid_demo_report",
            message: "demo returned an unexpected aggregate dimension".into(),
        })?;
    Ok(DemoRun {
        id: format!("TX-{sequence:04}"),
        completed_at_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
        duration_ms: duration.as_millis(),
        status: "verified".into(),
        readings,
        aggregate,
        encrypted_frame_bytes: report.encrypted_frame_bytes,
        kem_ciphertext_bytes: report.kem_ciphertext_bytes,
        authenticated_joins: report.authenticated_joins,
        verified_witnesses: report.witness_count,
        survivor_bitmap: report.survivor_bitmap,
        replay_rejected: report.replay_rejected,
        tamper_rejected: report.tamper_rejected,
        rekey_generation: report.rekey_generation,
        stages: vec![
            Stage {
                code: "M1".into(),
                label: "Join request".into(),
                detail: "PA credential + ephemeral ML-KEM public key".into(),
                status: "verified".into(),
            },
            Stage {
                code: "M2".into(),
                label: "Gateway response".into(),
                detail: "ML-KEM ciphertext + ML-DSA transcript signature".into(),
                status: "verified".into(),
            },
            Stage {
                code: "M3".into(),
                label: "Key confirmation".into(),
                detail: "Sensor signature + Ascon finished message".into(),
                status: "verified".into(),
            },
            Stage {
                code: "M4".into(),
                label: "Roster acknowledgement".into(),
                detail: "Gateway confirmation and active session commit".into(),
                status: "verified".into(),
            },
            Stage {
                code: "R1".into(),
                label: "Five-witness aggregation".into(),
                detail: "Five protected readings, accumulator witnesses, aggregate release".into(),
                status: "verified".into(),
            },
        ],
    })
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn health_and_overview_are_available() {
        let app = router(
            ApiState::default(),
            std::env::temp_dir().join("missing-web"),
        );
        let response = app
            .clone()
            .oneshot(Request::get("/api/v1/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .oneshot(
                Request::get("/api/v1/overview")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn network_scale_updates_backend_topology_with_bounded_capacity() {
        let app = router(
            ApiState::default(),
            std::env::temp_dir().join("missing-web"),
        );
        let response = app
            .clone()
            .oneshot(
                Request::post("/api/v1/network/scale")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"sensor_nodes":32}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(
                Request::get("/api/v1/topology")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let topology: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(topology["sensor_nodes"], 32);
        assert_eq!(topology["nodes"].as_array().unwrap().len(), 33);
        assert_eq!(topology["links"].as_array().unwrap().len(), 32);

        let response = app
            .oneshot(
                Request::post("/api/v1/network/scale")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"sensor_nodes":64}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn demo_endpoint_executes_real_transaction_and_records_history() {
        let app = router(
            ApiState::default(),
            std::env::temp_dir().join("missing-web"),
        );
        let response = app
            .clone()
            .oneshot(
                Request::post("/api/v1/demo/run")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"readings":[[10,20],[30,40],[5,6],[7,8],[9,10]]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let run: DemoRun = serde_json::from_slice(&body).unwrap();
        assert_eq!(run.aggregate, [61, 84]);
        assert_eq!(run.verified_witnesses, 5);
        assert_eq!(run.authenticated_joins, 6);
        assert!(run.replay_rejected && run.tamper_rejected);

        let response = app
            .oneshot(Request::get("/api/v1/runs").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let runs: Vec<DemoRun> = serde_json::from_slice(&body).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].id, run.id);
    }

    #[tokio::test]
    async fn out_of_range_reading_is_rejected_before_crypto_work() {
        let app = router(
            ApiState::default(),
            std::env::temp_dir().join("missing-web"),
        );
        let response = app
            .oneshot(
                Request::post("/api/v1/demo/run")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"readings":[[70000,20],[30,40],[5,6],[7,8],[9,10]]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn transaction_requires_exactly_five_witnesses() {
        let app = router(
            ApiState::default(),
            std::env::temp_dir().join("missing-web"),
        );
        let response = app
            .oneshot(
                Request::post("/api/v1/demo/run")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"readings":[[10,20],[30,40]]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn research_endpoint_runs_security_and_scale_matrix() {
        let app = router(
            ApiState::default(),
            std::env::temp_dir().join("missing-web"),
        );
        let response = app
            .clone()
            .oneshot(
                Request::post("/api/v1/research/benchmark")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let report: ResearchBenchmarkReport = serde_json::from_slice(&body).unwrap();
        assert!(report.security_cases.iter().all(|case| case.passed));
        assert_eq!(
            report
                .scale
                .iter()
                .map(|measurement| measurement.members)
                .collect::<Vec<_>>(),
            [5, 16, 32, 64]
        );

        let response = app
            .oneshot(
                Request::get("/api/v1/research/benchmark")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}
