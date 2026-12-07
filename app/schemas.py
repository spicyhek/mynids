from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.validation import MAX_BATCH_SIZE, validate_event_time, validate_features


class FlowRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    flow_id: str = Field(min_length=1, max_length=200, pattern=r"^\S+$")
    event_time: datetime
    features: dict[str, float] = Field(min_length=2, max_length=80)
    # Optional shadow-contract inputs; the operational model never reads them.
    features_v2: dict[str, float] | None = Field(default=None, min_length=2, max_length=80)
    window_warm: bool | None = None
    window_degraded: bool | None = None
    # Sent only for connections whose SSH login Zeek saw succeed (sensor/ssh_auth.py).
    ssh_auth_success: bool | None = None
    # Sent for a failed SSH login, or a successful one after failures: the failed logins from the same source in
    # the sensor's trailing window, the failed one itself included (sensor/ssh_auth.py).
    ssh_failed_logins_from_source: int | None = Field(default=None, ge=1, le=1_000_000)

    _validate_time = field_validator("event_time")(validate_event_time)
    _validate_features = field_validator("features", mode="before")(validate_features)

    @field_validator("features_v2", mode="before")
    @classmethod
    def _validate_features_v2(cls, value):
        return value if value is None else validate_features(value)

    @model_validator(mode="after")
    def _window_flags_accompany_features_v2(self) -> "FlowRecord":
        if (self.features_v2 is None) != (self.window_warm is None) or \
                (self.features_v2 is None) != (self.window_degraded is None):
            raise ValueError("features_v2, window_warm and window_degraded must be sent together.")
        return self


class FlowBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    source: str = Field(min_length=1, max_length=128)
    flows: list[FlowRecord] = Field(min_length=1, max_length=MAX_BATCH_SIZE)
    features_v2_contract: str | None = Field(default=None, min_length=1, max_length=64)

    @model_validator(mode="after")
    def _contract_names_features_v2(self) -> "FlowBatchRequest":
        if any(flow.features_v2 is not None for flow in self.flows) and self.features_v2_contract is None:
            raise ValueError("Batches with features_v2 must name features_v2_contract.")
        return self


class IngestResponse(BaseModel):
    source: str
    accepted: int
    stored: int
    received: int
    inserted: int
    duplicates: int
    flow_ids: list[str]
    labels: dict[str, int]
    generated_at: datetime


class EventResponse(BaseModel):
    id: int
    source: str
    flow_id: str | None
    observed_at: datetime
    created_at: datetime
    predicted_label: str
    confidence: float
    packet_count: int | None
    protocol: int | None
    validation_status: Literal["legacy", "classified", "unvalidated"]
    validation_reason: str | None
    model_id: str | None = None


class WebProbeEvent(BaseModel):
    """One HTTP request for a probe path (sensor/web_probes.py), from a converter reading http.log."""
    model_config = ConfigDict(extra="forbid")
    event_id: str = Field(min_length=1, max_length=200, pattern=r"^\S+$")
    event_time: datetime
    client: str = Field(max_length=64)
    host: str = Field(max_length=255)
    method: str = Field(max_length=16)
    uri: str = Field(min_length=1, max_length=512)
    status_code: int | None = Field(default=None, ge=0, le=999)
    user_agent: str = Field(max_length=256)
    rule: str = Field(min_length=1, max_length=64)

    _validate_time = field_validator("event_time")(validate_event_time)


class WebProbeBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    source: str = Field(min_length=1, max_length=128)
    events: list[WebProbeEvent] = Field(min_length=1, max_length=MAX_BATCH_SIZE)


class WebProbeIngestResponse(BaseModel):
    source: str
    received: int
    inserted: int
    duplicates: int
    event_ids: list[str]


class WebProbeResponse(BaseModel):
    source: str
    event_id: str
    observed_at: datetime
    client: str
    host: str
    method: str
    uri: str
    status_code: int | None
    user_agent: str
    rule: str


class WebProbeBucket(BaseModel):
    bucket_start: datetime
    requests: int
    clients: int
    scans: int = 0  # Web scans that started in this hour.


class PublicWebScan(BaseModel):
    """A web scan (app/web_scans.py) without the client, its user agents or the URIs it asked for."""
    started_at: datetime
    ended_at: datetime
    duration_seconds: float
    requests: int
    distinct_uris: int
    probe_paths: int
    not_found: int
    client_errors: int
    succeeded: int
    connections: int
    hosts: list[str]


class WebScanResponse(PublicWebScan):
    """A web scan with its client: private, behind the ingest token."""
    client: str
    user_agents: list[str]
    sample_uris: list[str]
    succeeded_uris: list[str]


class WebProbeSummary(BaseModel):
    """Counts only: client addresses never appear in the public summary.

    Requests and clients count probe-path requests. Scans group a client's probe-path requests and other 4xx answers
    (app/web_scans.py); `scans` lists the most recent ones in the history window, newest first.
    """
    recent_requests: int
    recent_clients: int
    history_requests: int
    history_clients: int
    hourly: list[WebProbeBucket]
    recent_scans: int = 0
    history_scans: int = 0
    history_scans_succeeded: int = 0
    scans: list[PublicWebScan] = []


class SourceCount(BaseModel):
    source: str
    total: int


class SensorStatus(BaseModel):
    source: str
    last_received_at: datetime
    last_observed_at: datetime
    lag_seconds: int
    stale: bool


class TimeBucket(BaseModel):
    bucket_start: datetime
    counts: dict[str, int]


class SummaryResponse(BaseModel):
    generated_at: datetime
    # The app's semantic version (app/VERSION).
    version: str
    model_name: str
    recent_window_minutes: int
    stale_after_seconds: int
    retention_hours: int
    lifetime_flows: int
    lifetime_packets: int
    total_events: int
    recent_counts: dict[str, int]
    # UNVALIDATED split by validation reason, over the recent window and the requested history window.
    recent_unvalidated_reasons: dict[str, int]
    history_unvalidated_reasons: dict[str, int]
    all_time_counts: dict[str, int]
    retained_counts: dict[str, int]
    retained_packets: int
    packet_counts_complete: bool
    counter_provenance: str
    hourly: list[TimeBucket]
    sources: list[SourceCount]
    last_classified_at: datetime | None
    last_observed_at: datetime | None
    last_processed_at: datetime | None
    sensors: list[SensorStatus]
    ingest_enabled: bool
    warnings: list[str]
    web_probes: WebProbeSummary


class HealthResponse(BaseModel):
    status: str
    version: str
    generated_at: datetime
    model_loaded: bool
    ingest_enabled: bool
    warnings: list[str]
