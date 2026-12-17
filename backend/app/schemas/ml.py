"""Pydantic schemas for ML model registry, evaluation metrics, and validated inference."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class NetworkFlowFeatures(BaseModel):
    """Exact 34 UNSW-NB15 network-flow features required for ML inference."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "proto": "ospf",
                    "service": "none",
                    "state": "INT",
                    "dur": 0.921987,
                    "spkts": 20.0,
                    "dpkts": 0.0,
                    "sbytes": 1280.0,
                    "dbytes": 0.0,
                    "rate": 20.6077,
                    "sload": 10551.125,
                    "dload": 0.0,
                    "sloss": 0.0,
                    "dloss": 0.0,
                    "sinpkt": 48.5256,
                    "dinpkt": 0.0,
                    "sjit": 52.2538,
                    "djit": 0.0,
                    "swin": 0.0,
                    "stcpb": 0.0,
                    "dtcpb": 0.0,
                    "dwin": 0.0,
                    "tcprtt": 0.0,
                    "synack": 0.0,
                    "ackdat": 0.0,
                    "smean": 64.0,
                    "dmean": 0.0,
                    "trans_depth": 0.0,
                    "response_body_len": 0.0,
                    "ct_src_dport_ltm": 1.0,
                    "ct_dst_sport_ltm": 1.0,
                    "is_ftp_login": 0.0,
                    "ct_ftp_cmd": 0.0,
                    "ct_flw_http_mthd": 0.0,
                    "is_sm_ips_ports": 0.0,
                }
            ]
        },
    )

    proto: str = Field(..., min_length=1, max_length=32)
    service: str = Field(..., min_length=1, max_length=64)
    state: str = Field(..., min_length=1, max_length=32)
    dur: float = Field(..., ge=0.0)
    spkts: float = Field(..., ge=0.0)
    dpkts: float = Field(..., ge=0.0)
    sbytes: float = Field(..., ge=0.0)
    dbytes: float = Field(..., ge=0.0)
    rate: float = Field(..., ge=0.0)
    sload: float = Field(..., ge=0.0)
    dload: float = Field(..., ge=0.0)
    sloss: float = Field(..., ge=0.0)
    dloss: float = Field(..., ge=0.0)
    sinpkt: float = Field(..., ge=0.0)
    dinpkt: float = Field(..., ge=0.0)
    sjit: float = Field(..., ge=0.0)
    djit: float = Field(..., ge=0.0)
    swin: float = Field(..., ge=0.0)
    stcpb: float = Field(..., ge=0.0)
    dtcpb: float = Field(..., ge=0.0)
    dwin: float = Field(..., ge=0.0)
    tcprtt: float = Field(..., ge=0.0)
    synack: float = Field(..., ge=0.0)
    ackdat: float = Field(..., ge=0.0)
    smean: float = Field(..., ge=0.0)
    dmean: float = Field(..., ge=0.0)
    trans_depth: float = Field(..., ge=0.0)
    response_body_len: float = Field(..., ge=0.0)
    ct_src_dport_ltm: float = Field(..., ge=0.0)
    ct_dst_sport_ltm: float = Field(..., ge=0.0)
    is_ftp_login: float = Field(..., ge=0.0)
    ct_ftp_cmd: float = Field(..., ge=0.0)
    ct_flw_http_mthd: float = Field(..., ge=0.0)
    is_sm_ips_ports: float = Field(..., ge=0.0)


class MLPredictRequest(BaseModel):
    """Single or batch Random Forest intrusion classification request."""

    model_config = ConfigDict(extra="forbid")

    records: List[NetworkFlowFeatures] = Field(..., min_length=1, max_length=250)
    input_references: List[str] | None = None
    event_id: UUID | None = None


class MLAnomalyRequest(BaseModel):
    """Single or batch Isolation Forest anomaly detection request."""

    model_config = ConfigDict(extra="forbid")

    records: List[NetworkFlowFeatures] = Field(..., min_length=1, max_length=250)
    input_references: List[str] | None = None
    event_id: UUID | None = None


class MLModelInfoOut(BaseModel):
    """Registered ML model metadata and artifact availability."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID | None = None
    name: str
    version: str
    algorithm: str
    model_type: Literal["supervised_classification", "anomaly_detection"]
    dataset_name: str
    artifact_path: str
    artifact_available: bool
    is_active: bool
    trained_at: datetime | None = None
    feature_count: int = 34
    feature_schema: List[Dict[str, Any]] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)


class MLMetricsOut(BaseModel):
    """Genuine held-out evaluation report loaded from ml/evaluation/."""

    artifacts_ready: bool
    dataset: Dict[str, Any] = Field(default_factory=dict)
    models: Dict[str, Any] = Field(default_factory=dict)
    sample_flow_records: Dict[str, Any] = Field(default_factory=dict)
    notice: str | None = None


class MLPredictionOut(BaseModel):
    """Persisted ML inference or Not Evaluated compatibility record."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    organization_id: UUID
    model_id: UUID | None = None
    event_id: UUID | None = None
    model_name: str | None = None
    model_version: str | None = None
    prediction_type: Literal["classification", "anomaly", "unsupported"]
    predicted_label: str | None = None
    attack_probability: float | None = None
    anomaly_score: float
    is_anomaly: bool
    input_reference: str | None = None
    evaluation_status: Literal["evaluated", "not_evaluated"]
    not_evaluated_reason: str | None = None
    rule_based_severity: str | None = None
    feature_contributions: Dict[str, Any] = Field(default_factory=dict)
    predicted_at: datetime


class MLBatchPredictionResponse(BaseModel):
    """Batch prediction result summary."""

    model_name: str
    model_version: str
    prediction_type: Literal["classification", "anomaly"]
    total_records: int
    flagged_count: int
    predictions: List[MLPredictionOut]
    advisory_notice: str = (
        "ML probabilities and anomaly scores are statistical triage aids distinct from "
        "rule-based severity. No autonomous destructive containment actions are permitted."
    )
