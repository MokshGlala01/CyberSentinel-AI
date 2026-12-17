"""Backend ML artifact loading, schema validation, and inference persistence service."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple
from uuid import UUID

import joblib
import numpy as np
import pandas as pd
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.soc import MLModel, MLPrediction, SecurityEvent
from app.schemas.ml import (
    MLBatchPredictionResponse,
    MLMetricsOut,
    MLModelInfoOut,
    MLPredictionOut,
    NetworkFlowFeatures,
)
from app.services.audit_service import record_audit_event

CATEGORICAL_FEATURES = ("proto", "service", "state")
NUMERIC_FEATURES = (
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sload",
    "dload",
    "sloss",
    "dloss",
    "sinpkt",
    "dinpkt",
    "sjit",
    "djit",
    "swin",
    "stcpb",
    "dtcpb",
    "dwin",
    "tcprtt",
    "synack",
    "ackdat",
    "smean",
    "dmean",
    "trans_depth",
    "response_body_len",
    "ct_src_dport_ltm",
    "ct_dst_sport_ltm",
    "is_ftp_login",
    "ct_ftp_cmd",
    "ct_flw_http_mthd",
    "is_sm_ips_ports",
)
ALL_FLOW_FEATURES = (*CATEGORICAL_FEATURES, *NUMERIC_FEATURES)

MODEL_FILENAMES = {
    "random_forest": "random_forest.joblib",
    "isolation_forest": "isolation_forest.joblib",
}
MODEL_FALLBACK_FILENAMES = {
    "random_forest": "random_forest_unsw_nb15_v1.joblib",
    "isolation_forest": "isolation_forest_unsw_nb15_v1.joblib",
}

_BACKEND_ROOT = Path(__file__).resolve().parents[2]
_ARTIFACT_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}


def _resolve_model_file(models_dir: Path, key: str) -> tuple[str, Path]:
    primary_name = MODEL_FILENAMES[key]
    primary_path = models_dir / primary_name
    if primary_path.is_file():
        return primary_name, primary_path
    fallback_name = MODEL_FALLBACK_FILENAMES[key]
    fallback_path = models_dir / fallback_name
    if fallback_path.is_file():
        return fallback_name, fallback_path
    return primary_name, primary_path


def resolve_backend_relative_path(raw_path: str) -> Path:
    """Resolve config paths reliably relative to backend/ root when relative."""
    p = Path(raw_path)
    if p.is_absolute():
        return p
    return (_BACKEND_ROOT / p).resolve()


def _load_joblib_bundle(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                f"Trained ML artifact not found at {path.name}. "
                "Train and serialize the ML pipeline before requesting inference."
            ),
        )
    mtime = path.stat().st_mtime
    cache_key = str(path)
    cached = _ARTIFACT_CACHE.get(cache_key)
    if cached and cached[0] == mtime:
        return cached[1]
    bundle = joblib.load(path)
    _ARTIFACT_CACHE[cache_key] = (mtime, bundle)
    return bundle


def _records_to_validated_df(records: List[NetworkFlowFeatures]) -> pd.DataFrame:
    rows = [rec.model_dump() for rec in records]
    df = pd.DataFrame.from_records(rows)[list(ALL_FLOW_FEATURES)]
    for col in CATEGORICAL_FEATURES:
        df[col] = df[col].astype(str).str.strip()
        if (df[col] == "").any():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Categorical flow feature '{col}' cannot be empty.",
            )
    for col in NUMERIC_FEATURES:
        arr = df[col].to_numpy(dtype=np.float64)
        if not np.isfinite(arr).all():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Numeric flow feature '{col}' must be finite.",
            )
        df[col] = arr
    return df


def _ensure_registered_model(
    db: Session,
    *,
    organization_id: UUID,
    bundle: Dict[str, Any],
    artifact_name: str,
) -> MLModel:
    name = str(bundle["model_name"])
    version = str(bundle["version"])
    existing = db.scalar(
        select(MLModel).where(
            MLModel.organization_id == organization_id,
            MLModel.name == name,
            MLModel.version == version,
        )
    )
    trained_raw = bundle.get("trained_at")
    try:
        trained_dt = (
            datetime.fromisoformat(trained_raw.replace("Z", "+00:00"))
            if isinstance(trained_raw, str)
            else datetime.now(timezone.utc)
        )
    except ValueError:
        trained_dt = datetime.now(timezone.utc)

    limitations_str = "\n".join(bundle.get("limitations") or [])
    if existing is None:
        existing = MLModel(
            organization_id=organization_id,
            name=name,
            version=version,
            algorithm=str(bundle.get("algorithm", "Unknown")),
            model_type=str(bundle.get("model_type", "anomaly_detection")),
            dataset_name=str(bundle.get("dataset_name", "UNSW-NB15")),
            artifact_path=artifact_name,
            metrics=dict(bundle.get("metrics") or {}),
            feature_schema=list(bundle.get("feature_schema") or []),
            limitations=limitations_str,
            is_active=True,
            trained_at=trained_dt,
        )
        db.add(existing)
        db.flush()
    else:
        existing.metrics = dict(bundle.get("metrics") or {})
        existing.artifact_path = artifact_name
        existing.is_active = True
        db.add(existing)
        db.flush()
    return existing


def _extract_top_feature_snapshot(
    bundle: Dict[str, Any], record: NetworkFlowFeatures
) -> Dict[str, Any]:
    raw_dict = record.model_dump()
    top_feats = (bundle.get("metrics") or {}).get("feature_importance") or []
    snapshot: Dict[str, Any] = {}
    for item in top_feats[:6]:
        fname = str(item.get("feature", ""))
        base = fname.split("_")[0] if fname not in raw_dict else fname
        if base in raw_dict:
            snapshot[base] = raw_dict[base]
    if not snapshot:
        snapshot = {
            "proto": raw_dict["proto"],
            "service": raw_dict["service"],
            "sbytes": raw_dict["sbytes"],
            "dbytes": raw_dict["dbytes"],
            "rate": raw_dict["rate"],
            "dur": raw_dict["dur"],
        }
    return snapshot


def parse_compatible_flow_csv(csv_text: str) -> Tuple[List[NetworkFlowFeatures], List[str]]:
    """Parse uploaded CSV strictly against the 34 UNSW-NB15 training features."""
    stripped = csv_text.strip()
    if not stripped:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded CSV file is empty.",
        )

    reader = csv.DictReader(io.StringIO(stripped))
    if not reader.fieldnames:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CSV file must contain a header row matching the 34 UNSW-NB15 features.",
        )

    field_set = {f.strip() for f in reader.fieldnames if f}
    missing = [col for col in ALL_FLOW_FEATURES if col not in field_set]
    if missing:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"CSV schema mismatch: missing {len(missing)} required UNSW-NB15 features "
                f"({', '.join(missing[:8])}). Incompatible logs cannot be fed to the ML model."
            ),
        )

    records: List[NetworkFlowFeatures] = []
    refs: List[str] = []
    for idx, row in enumerate(reader, start=1):
        if idx > 250:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Batch CSV upload is capped at 250 flow records per request.",
            )
        cleaned_payload: Dict[str, Any] = {}
        for col in CATEGORICAL_FEATURES:
            cleaned_payload[col] = (row.get(col) or "").strip()
        for col in NUMERIC_FEATURES:
            raw_val = (row.get(col) or "").strip()
            try:
                cleaned_payload[col] = float(raw_val)
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Row {idx} column '{col}' is not a valid finite number: '{raw_val}'.",
                ) from exc

        records.append(NetworkFlowFeatures(**cleaned_payload))
        refs.append(str(row.get("id") or f"csv-row-{idx}"))

    return records, refs


class MLDetectionService:
    """Service layer managing model registry, genuine metrics, inference, and guards."""

    def list_models(
        self,
        db: Session,
        *,
        organization_id: UUID,
        settings: Settings,
    ) -> List[MLModelInfoOut]:
        models_dir = resolve_backend_relative_path(settings.ML_MODELS_DIR)
        out: List[MLModelInfoOut] = []

        defaults = {
            "random_forest": {
                "name": "unsw_nb15_random_forest",
                "version": "1.0.0",
                "algorithm": "RandomForestClassifier",
                "model_type": "supervised_classification",
                "dataset_name": "UNSW-NB15",
            },
            "isolation_forest": {
                "name": "unsw_nb15_isolation_forest",
                "version": "1.0.0",
                "algorithm": "IsolationForest",
                "model_type": "anomaly_detection",
                "dataset_name": "UNSW-NB15 (Normal Baseline Subset)",
            },
        }

        for key in MODEL_FILENAMES:
            filename, path = _resolve_model_file(models_dir, key)
            if path.is_file():
                bundle = _load_joblib_bundle(path)
                db_row = _ensure_registered_model(
                    db,
                    organization_id=organization_id,
                    bundle=bundle,
                    artifact_name=filename,
                )
                out.append(
                    MLModelInfoOut(
                        id=db_row.id,
                        name=db_row.name,
                        version=db_row.version,
                        algorithm=db_row.algorithm,
                        model_type=db_row.model_type,  # type: ignore[arg-type]
                        dataset_name=db_row.dataset_name,
                        artifact_path=filename,
                        artifact_available=True,
                        is_active=db_row.is_active,
                        trained_at=db_row.trained_at,
                        feature_count=len(bundle.get("feature_schema") or ALL_FLOW_FEATURES),
                        feature_schema=list(bundle.get("feature_schema") or []),
                        limitations=list(bundle.get("limitations") or []),
                    )
                )
            else:
                meta = defaults[key]
                out.append(
                    MLModelInfoOut(
                        id=None,
                        name=meta["name"],
                        version=meta["version"],
                        algorithm=meta["algorithm"],
                        model_type=meta["model_type"],  # type: ignore[arg-type]
                        dataset_name=meta["dataset_name"],
                        artifact_path=filename,
                        artifact_available=False,
                        is_active=False,
                        trained_at=None,
                        feature_count=len(ALL_FLOW_FEATURES),
                        feature_schema=[],
                        limitations=[
                            "Artifact not serialized yet. Run ml/train_random_forest.py "
                            "or ml/train_isolation_forest.py."
                        ],
                    )
                )
        db.commit()
        return out

    def get_evaluation_metrics(self, settings: Settings) -> MLMetricsOut:
        eval_path = resolve_backend_relative_path(settings.ML_EVALUATION_PATH)
        if not eval_path.is_file():
            alt_path = (
                resolve_backend_relative_path(settings.ML_MODELS_DIR)
                / "evaluation_metrics.json"
            )
            if alt_path.is_file():
                eval_path = alt_path
        if not eval_path.is_file():
            return MLMetricsOut(
                artifacts_ready=False,
                notice=(
                    "Evaluation report not found on disk. No synthetic metrics generated; "
                    "run ml/train_random_forest.py, train_isolation_forest.py, and evaluate.py."
                ),
            )
        report = json.loads(eval_path.read_text(encoding="utf-8"))
        return MLMetricsOut(
            artifacts_ready=True,
            dataset=report.get("dataset", {}),
            models=report.get("models", {}),
            sample_flow_records=report.get("sample_flow_records", {}),
            notice=None,
        )

    def predict_supervised(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        settings: Settings,
        records: List[NetworkFlowFeatures],
        input_references: List[str] | None = None,
        event_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> MLBatchPredictionResponse:
        models_dir = resolve_backend_relative_path(settings.ML_MODELS_DIR)
        filename, model_path = _resolve_model_file(models_dir, "random_forest")
        bundle = _load_joblib_bundle(model_path)
        df = _records_to_validated_df(records)

        if event_id is not None:
            ev = db.scalar(
                select(SecurityEvent).where(
                    SecurityEvent.id == event_id,
                    SecurityEvent.organization_id == organization_id,
                )
            )
            if ev is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Linked security event not found in active organization.",
                )

        db_model = _ensure_registered_model(
            db,
            organization_id=organization_id,
            bundle=bundle,
            artifact_name=filename,
        )

        pipeline = bundle["pipeline"]
        preds = pipeline.predict(df)
        probs = pipeline.predict_proba(df)[:, 1]

        stored_items: List[MLPredictionOut] = []
        flagged = 0
        for idx, (rec, pred_cls, prob) in enumerate(zip(records, preds, probs)):
            is_attack = bool(int(pred_cls) == 1)
            if is_attack:
                flagged += 1
            prob_float = round(float(np.clip(prob, 0.0, 1.0)), 6)
            ref = (
                input_references[idx]
                if input_references and idx < len(input_references)
                else f"rf-flow-{idx + 1}"
            )
            row = MLPrediction(
                organization_id=organization_id,
                model_id=db_model.id,
                event_id=event_id,
                model_version=db_model.version,
                prediction_type="classification",
                predicted_label="Attack" if is_attack else "Normal",
                attack_probability=prob_float,
                anomaly_score=prob_float,
                is_anomaly=is_attack,
                input_reference=ref[:255],
                evaluation_status="evaluated",
                feature_contributions=_extract_top_feature_snapshot(bundle, rec),
                created_by=actor_id,
            )
            db.add(row)
            db.flush()
            stored_items.append(
                MLPredictionOut(
                    id=row.id,
                    organization_id=row.organization_id,
                    model_id=row.model_id,
                    event_id=row.event_id,
                    model_name=db_model.name,
                    model_version=row.model_version,
                    prediction_type="classification",
                    predicted_label=row.predicted_label,
                    attack_probability=row.attack_probability,
                    anomaly_score=row.anomaly_score,
                    is_anomaly=row.is_anomaly,
                    input_reference=row.input_reference,
                    evaluation_status="evaluated",
                    not_evaluated_reason=None,
                    feature_contributions=row.feature_contributions,
                    predicted_at=row.predicted_at,
                )
            )

        db.commit()
        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="ML_SUPERVISED_PREDICTION",
            resource_type="ml_model",
            resource_id=db_model.id,
            ip_address=ip_address,
            metadata={"total_records": len(records), "flagged_count": flagged},
        )
        return MLBatchPredictionResponse(
            model_name=db_model.name,
            model_version=db_model.version,
            prediction_type="classification",
            total_records=len(stored_items),
            flagged_count=flagged,
            predictions=stored_items,
        )

    def predict_anomaly(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        settings: Settings,
        records: List[NetworkFlowFeatures],
        input_references: List[str] | None = None,
        event_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> MLBatchPredictionResponse:
        models_dir = resolve_backend_relative_path(settings.ML_MODELS_DIR)
        filename, model_path = _resolve_model_file(models_dir, "isolation_forest")
        bundle = _load_joblib_bundle(model_path)
        df = _records_to_validated_df(records)

        if event_id is not None:
            ev = db.scalar(
                select(SecurityEvent).where(
                    SecurityEvent.id == event_id,
                    SecurityEvent.organization_id == organization_id,
                )
            )
            if ev is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Linked security event not found in active organization.",
                )

        db_model = _ensure_registered_model(
            db,
            organization_id=organization_id,
            bundle=bundle,
            artifact_name=filename,
        )

        pipeline = bundle["pipeline"]
        calib = bundle.get("calibration") or {}
        low_b = float(calib.get("low_bound", -0.2))
        high_b = float(calib.get("high_bound", 0.2))

        raw_preds = pipeline.predict(df)
        raw_decision = pipeline.decision_function(df)
        span = high_b - low_b
        norm_scores = (
            np.clip((high_b - raw_decision) / span, 0.0, 1.0)
            if span > 1e-9
            else np.zeros_like(raw_decision, dtype=np.float64)
        )

        stored_items: List[MLPredictionOut] = []
        flagged = 0
        for idx, (rec, raw_label, score_val) in enumerate(zip(records, raw_preds, norm_scores)):
            is_anom = bool(int(raw_label) == -1)
            if is_anom:
                flagged += 1
            score_float = round(float(score_val), 6)
            ref = (
                input_references[idx]
                if input_references and idx < len(input_references)
                else f"if-flow-{idx + 1}"
            )
            row = MLPrediction(
                organization_id=organization_id,
                model_id=db_model.id,
                event_id=event_id,
                model_version=db_model.version,
                prediction_type="anomaly",
                predicted_label="Anomaly" if is_anom else "Normal",
                attack_probability=None,
                anomaly_score=score_float,
                is_anomaly=is_anom,
                input_reference=ref[:255],
                evaluation_status="evaluated",
                feature_contributions=_extract_top_feature_snapshot(bundle, rec),
                created_by=actor_id,
            )
            db.add(row)
            db.flush()
            stored_items.append(
                MLPredictionOut(
                    id=row.id,
                    organization_id=row.organization_id,
                    model_id=row.model_id,
                    event_id=row.event_id,
                    model_name=db_model.name,
                    model_version=row.model_version,
                    prediction_type="anomaly",
                    predicted_label=row.predicted_label,
                    attack_probability=None,
                    anomaly_score=row.anomaly_score,
                    is_anomaly=row.is_anomaly,
                    input_reference=row.input_reference,
                    evaluation_status="evaluated",
                    not_evaluated_reason=None,
                    feature_contributions=row.feature_contributions,
                    predicted_at=row.predicted_at,
                )
            )

        db.commit()
        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="ML_ANOMALY_SCORING",
            resource_type="ml_model",
            resource_id=db_model.id,
            ip_address=ip_address,
            metadata={"total_records": len(records), "flagged_count": flagged},
        )
        return MLBatchPredictionResponse(
            model_name=db_model.name,
            model_version=db_model.version,
            prediction_type="anomaly",
            total_records=len(stored_items),
            flagged_count=flagged,
            predictions=stored_items,
        )

    def evaluate_siem_event(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        event_id: UUID,
        settings: Settings,
        ip_address: str | None = None,
    ) -> MLPredictionOut:
        """Guard against feeding incompatible Wazuh/Snort events into flow ML models."""
        ev = db.scalar(
            select(SecurityEvent).where(
                SecurityEvent.id == event_id,
                SecurityEvent.organization_id == organization_id,
            )
        )
        if ev is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Security event not found in active organization.",
            )

        raw_payload = ev.raw_payload if isinstance(ev.raw_payload, dict) else {}
        missing = [f for f in ALL_FLOW_FEATURES if f not in raw_payload]
        if missing:
            reason = (
                f"Not evaluated: '{ev.source}' event lacks {len(missing)} required UNSW-NB15 "
                "network-flow telemetry features (host/IDS alert schemas cannot be fed directly "
                "into network-flow models)."
            )
            row = MLPrediction(
                organization_id=organization_id,
                model_id=None,
                event_id=ev.id,
                model_version="n/a",
                prediction_type="unsupported",
                predicted_label="not_evaluated",
                attack_probability=None,
                anomaly_score=0.0,
                is_anomaly=False,
                input_reference=(ev.raw_event_ref or str(ev.id))[:255],
                evaluation_status="not_evaluated",
                not_evaluated_reason=reason,
                feature_contributions={
                    "source": ev.source,
                    "missing_feature_count": len(missing),
                    "sample_missing": missing[:8],
                },
                created_by=actor_id,
            )
            db.add(row)
            db.commit()
            db.refresh(row)

            record_audit_event(
                db,
                organization_id=organization_id,
                actor_id=actor_id,
                action="ML_EVENT_SKIPPED_INCOMPATIBLE",
                resource_type="security_event",
                resource_id=ev.id,
                ip_address=ip_address,
                metadata={"source": ev.source, "missing_features": len(missing)},
            )
            return MLPredictionOut(
                id=row.id,
                organization_id=row.organization_id,
                model_id=None,
                event_id=ev.id,
                model_name=None,
                model_version=row.model_version,
                prediction_type="unsupported",
                predicted_label="not_evaluated",
                attack_probability=None,
                anomaly_score=0.0,
                is_anomaly=False,
                input_reference=row.input_reference,
                evaluation_status="not_evaluated",
                not_evaluated_reason=reason,
                rule_based_severity=ev.severity,
                feature_contributions=row.feature_contributions,
                predicted_at=row.predicted_at,
            )

        # If all 34 features genuinely exist in raw_payload, evaluate cleanly
        flow_record = NetworkFlowFeatures(**{f: raw_payload[f] for f in ALL_FLOW_FEATURES})
        res = self.predict_supervised(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            settings=settings,
            records=[flow_record],
            input_references=[ev.raw_event_ref or str(ev.id)],
            event_id=ev.id,
            ip_address=ip_address,
        )
        pred_out = res.predictions[0]
        pred_out.rule_based_severity = ev.severity
        return pred_out

    def list_predictions(
        self,
        db: Session,
        *,
        organization_id: UUID,
        limit: int = 50,
    ) -> List[MLPredictionOut]:
        rows = db.execute(
            select(MLPrediction, MLModel.name, SecurityEvent.severity)
            .outerjoin(MLModel, MLPrediction.model_id == MLModel.id)
            .outerjoin(SecurityEvent, MLPrediction.event_id == SecurityEvent.id)
            .where(MLPrediction.organization_id == organization_id)
            .order_by(MLPrediction.predicted_at.desc())
            .limit(limit)
        ).all()

        return [
            MLPredictionOut(
                id=pred.id,
                organization_id=pred.organization_id,
                model_id=pred.model_id,
                event_id=pred.event_id,
                model_name=model_name,
                model_version=pred.model_version,
                prediction_type=pred.prediction_type,  # type: ignore[arg-type]
                predicted_label=pred.predicted_label,
                attack_probability=pred.attack_probability,
                anomaly_score=pred.anomaly_score,
                is_anomaly=pred.is_anomaly,
                input_reference=pred.input_reference,
                evaluation_status=pred.evaluation_status,  # type: ignore[arg-type]
                not_evaluated_reason=pred.not_evaluated_reason,
                rule_based_severity=rule_sev,
                feature_contributions=pred.feature_contributions,
                predicted_at=pred.predicted_at,
            )
            for pred, model_name, rule_sev in rows
        ]
