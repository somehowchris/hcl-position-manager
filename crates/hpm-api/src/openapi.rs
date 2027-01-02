//! Complete `OpenAPI` 3.1.0 specification generated via `utoipa 5` (`SPEC-09 §4.3`, `§4.6`).

use utoipa::OpenApi;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, SecurityRequirement, SecurityScheme};
use utoipa::openapi::{ContentBuilder, Ref, RefOr, ResponseBuilder};

use crate::dto::{
    AnalyzeRequest, AnalyzeResponse, AnomalyAlertDto, ApprovalDeltaWire,
    ApprovalVerificationMetadataDto, AsyncBoundaryDto, AtomicBundleDto, BlockRefDto,
    BundleSimulationRefDto, ClaimGraphSummaryDto, CompileRequest, CompileResponse,
    CompiledActionDto, CompiledContractCallDto, CompiledPositionDto, ComponentReadiness,
    DecodedEventWire, DecodedRevertDto, DiagnosticDto, DiagnosticEnvelopeDto, DiagnosticLabelDto,
    DiffRequest, DiffResponse, DualValuationDto, ExecuteRequest, ExecuteUnsignedResponse,
    ExecutionDagDto, FlowEdgeDto, FlowNodeDto, FrictionBreakdownDto, GasBreakdownDto,
    GuardPinReceiptDto, HistoricalAnalyticsExportDto, HistoricalCheckpointRowDto,
    HistoricalPerformanceSummaryDto, LatestReviewResponse, LivenessResponse, ModuleDagEdgeDto,
    NettedFlowRecordDto, ObservedPositionInput, OptimizationSummaryDto, PlanApiResponse,
    PlanRequest, PortfolioSnapshotDto, PositionDiffEntryDto, PositionNodeDto,
    ProtocolCatalogResponse, ProtocolModuleDto, ProtocolModuleKindDto, ReadinessResponse,
    RemediationDto, SagaListResponse, SagaRecordDto, SignedBaseAmountWire, SimulateRequest,
    SimulateResponse, SimulationCertificateDto, SimulationReportDto, SourceSpanDto,
    StateDiffSummaryDto, TaxLotDto, TextEditDto, TokenAmountWire, TokenDeltaWire,
    UnsignedEip1559TxDto, VerifiedContractBindingDto, WorkspaceMetadataDto, YieldBreakdownItemDto,
};
use crate::error::ProblemDetailsDto;
use crate::events::StreamEventEnvelope;
use crate::handlers::{portfolio, strategy, streaming, system};

/// Machine-generated `OpenAPI` 3.1.0 document for `hpm-api`.
#[derive(Debug, OpenApi)]
#[openapi(
    info(
        title = "HCL Position Manager API (hpm-api)",
        version = "1.0.0",
        description = "Zero-custody, strictly RPC-only DeFi position compilation, 5-pass Flow DAG planning, local REVM 43 certification, ADR-025 protocol module catalog, cross-chain saga inspection, and historical wallet analytics API (SPEC-09)."
    ),
    paths(
        system::healthz,
        system::readyz,
        system::metrics,
        system::openapi_json,
        system::openapi_json_v1,
        strategy::post_compile,
        strategy::post_plan,
        strategy::post_simulate,
        strategy::get_latest_review,
        strategy::post_diff,
        strategy::post_execute,
        portfolio::get_positions,
        portfolio::get_protocols,
        portfolio::list_sagas,
        portfolio::get_saga_by_id,
        portfolio::post_analyze,
        streaming::get_events_sse,
        streaming::get_ws
    ),
    components(schemas(
        LivenessResponse,
        ComponentReadiness,
        ReadinessResponse,
        ProblemDetailsDto,
        SourceSpanDto,
        DiagnosticLabelDto,
        TextEditDto,
        RemediationDto,
        DiagnosticDto,
        DiagnosticEnvelopeDto,
        BlockRefDto,
        SignedBaseAmountWire,
        FrictionBreakdownDto,
        DualValuationDto,
        YieldBreakdownItemDto,
        PositionNodeDto,
        ClaimGraphSummaryDto,
        PortfolioSnapshotDto,
        CompileRequest,
        WorkspaceMetadataDto,
        CompiledPositionDto,
        CompiledActionDto,
        CompiledContractCallDto,
        CompileResponse,
        TokenAmountWire,
        FlowNodeDto,
        FlowEdgeDto,
        AsyncBoundaryDto,
        NettedFlowRecordDto,
        OptimizationSummaryDto,
        DecodedRevertDto,
        TokenDeltaWire,
        ApprovalDeltaWire,
        GasBreakdownDto,
        DecodedEventWire,
        StateDiffSummaryDto,
        AnomalyAlertDto,
        SimulationCertificateDto,
        SimulationReportDto,
        BundleSimulationRefDto,
        AtomicBundleDto,
        ExecutionDagDto,
        PlanRequest,
        PlanApiResponse,
        GuardPinReceiptDto,
        SimulateRequest,
        SimulateResponse,
        LatestReviewResponse,
        ObservedPositionInput,
        DiffRequest,
        PositionDiffEntryDto,
        DiffResponse,
        ExecuteRequest,
        UnsignedEip1559TxDto,
        ApprovalVerificationMetadataDto,
        ExecuteUnsignedResponse,
        ProtocolModuleKindDto,
        ProtocolModuleDto,
        ModuleDagEdgeDto,
        VerifiedContractBindingDto,
        ProtocolCatalogResponse,
        SagaRecordDto,
        SagaListResponse,
        AnalyzeRequest,
        HistoricalPerformanceSummaryDto,
        HistoricalCheckpointRowDto,
        HistoricalAnalyticsExportDto,
        TaxLotDto,
        AnalyzeResponse,
        StreamEventEnvelope,
        streaming::WsClientCommand,
        streaming::WsServerMessage
    )),
    tags(
        (name = "system", description = "Kubernetes liveness/readiness probes, Prometheus metrics, and OpenAPI 3.1 document"),
        (name = "strategy", description = "HCL compilation, Flow DAG planning, local REVM 43 certification, diffing, and strictly unsigned EIP-1559 payload assembly (INV-CLI-06)"),
        (name = "portfolio", description = "Live recursive claim-graph nested positions (FC-09)"),
        (name = "protocols", description = "ADR-025 content-addressed SHA-256 .hcl protocol module registry and verified contract bindings"),
        (name = "sagas", description = "Cross-chain durable saga state inspection (CrossChainSagaStore / FC-07)"),
        (name = "analytics", description = "100% general RPC-only historical wallet reconstruction and reconciliation export (ADR-010)"),
        (name = "streaming", description = "SSE telemetry with Last-Event-ID replay and WebSocket live HCL editor check")
    )
)]
pub struct ApiDoc;

/// Builds the complete `utoipa::openapi::OpenApi` 3.1.0 document, including the
/// `X-HPM-Session` `SecurityScheme` (`Major 1`), `/v1/openapi.json`, and shared RFC 9457 `401`,
/// `413`, and `504` responses (`Minor 2`).
#[must_use]
pub fn build_openapi() -> utoipa::openapi::OpenApi {
    let mut spec = ApiDoc::openapi();

    let problem_content = || {
        ContentBuilder::new()
            .schema(Some(RefOr::Ref(Ref::from_schema_name("ProblemDetailsDto"))))
            .build()
    };
    let resp_401 = ResponseBuilder::new()
        .description("Missing or invalid X-HPM-Session authentication header")
        .content("application/problem+json", problem_content())
        .build();
    let resp_413 = ResponseBuilder::new()
        .description("Request body exceeded configured max_body_bytes limit")
        .content("application/problem+json", problem_content())
        .build();
    let resp_504 = ResponseBuilder::new()
        .description("Unary HTTP request exceeded configured request_timeout_secs. A caller that sends `Prefer: wait=N` gets a 503 after N seconds instead, if that is sooner.")
        .content("application/problem+json", problem_content())
        .build();

    if let Some(components) = spec.components.as_mut() {
        components.add_security_scheme(
            "HpmSessionAuth",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                "X-HPM-Session",
                "Cryptographic session token (`HPM_SESSION_TOKEN` or `<session_token>:<caller_sid>` with `[a-fA-F0-9_-]{16,64}` for per-caller isolated buckets) required on all mutating `/v1/*` routes, `GET /v1/review/latest`, `GET /v1/events`, and `GET /v1/ws`.",
            ))),
        );
        let _ = components
            .responses
            .insert(String::from("Unauthorized"), RefOr::T(resp_401));
        let _ = components
            .responses
            .insert(String::from("PayloadTooLarge"), RefOr::T(resp_413));
        let _ = components
            .responses
            .insert(String::from("GatewayTimeout"), RefOr::T(resp_504));
    }

    let protected_paths = [
        "/v1/compile",
        "/v1/plan",
        "/v1/simulate",
        "/v1/review/latest",
        "/v1/diff",
        "/v1/execute",
        "/v1/analyze",
        "/v1/events",
        "/v1/ws",
    ];
    for (path_key, item) in &mut spec.paths.paths {
        let is_protected = protected_paths.contains(&path_key.as_str());
        let is_streaming = matches!(path_key.as_str(), "/v1/events" | "/v1/ws");
        if let Some(op) = item.post.as_mut() {
            if is_protected {
                op.security
                    .get_or_insert_with(Vec::new)
                    .push(SecurityRequirement::new(
                        "HpmSessionAuth",
                        Vec::<String>::new(),
                    ));
                let _ = op
                    .responses
                    .responses
                    .entry(String::from("401"))
                    .or_insert_with(|| RefOr::Ref(Ref::new("#/components/responses/Unauthorized")));
            }
            let _ = op
                .responses
                .responses
                .entry(String::from("413"))
                .or_insert_with(|| RefOr::Ref(Ref::new("#/components/responses/PayloadTooLarge")));
            let _ = op
                .responses
                .responses
                .entry(String::from("504"))
                .or_insert_with(|| RefOr::Ref(Ref::new("#/components/responses/GatewayTimeout")));
        }
        if let Some(op) = item.get.as_mut() {
            if is_protected {
                op.security
                    .get_or_insert_with(Vec::new)
                    .push(SecurityRequirement::new(
                        "HpmSessionAuth",
                        Vec::<String>::new(),
                    ));
                let _ = op
                    .responses
                    .responses
                    .entry(String::from("401"))
                    .or_insert_with(|| RefOr::Ref(Ref::new("#/components/responses/Unauthorized")));
            }
            if !is_streaming {
                let _ = op
                    .responses
                    .responses
                    .entry(String::from("504"))
                    .or_insert_with(|| {
                        RefOr::Ref(Ref::new("#/components/responses/GatewayTimeout"))
                    });
            }
        }
    }

    spec
}

/// Serializes the canonical `OpenAPI` 3.1.0 document to deterministic pretty-printed JSON.
#[must_use]
pub fn build_openapi_json() -> String {
    let spec = build_openapi();
    serde_json::to_string_pretty(&spec).unwrap_or_else(|_| String::from("{}"))
}
