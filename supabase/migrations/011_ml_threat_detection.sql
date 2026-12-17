-- ==============================================================================
-- CyberSentinel AI - 011 Phase 8 ML Threat Detection Extensions
-- Extends ml_models and ml_predictions to track Random Forest classification
-- probabilities, Isolation Forest anomaly scores, model version, input references,
-- and explicit not_evaluated guards for incompatible host/IDS event schemas.
-- ==============================================================================

ALTER TABLE public.ml_models
    ADD COLUMN IF NOT EXISTS model_type TEXT NOT NULL DEFAULT 'anomaly_detection'
        CHECK (model_type IN ('supervised_classification', 'anomaly_detection')),
    ADD COLUMN IF NOT EXISTS dataset_name TEXT NOT NULL DEFAULT 'UNSW-NB15',
    ADD COLUMN IF NOT EXISTS feature_schema JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS limitations TEXT;

ALTER TABLE public.ml_predictions
    ALTER COLUMN model_id DROP NOT NULL;

ALTER TABLE public.ml_predictions
    ADD COLUMN IF NOT EXISTS model_version TEXT,
    ADD COLUMN IF NOT EXISTS prediction_type TEXT NOT NULL DEFAULT 'anomaly'
        CHECK (prediction_type IN ('classification', 'anomaly', 'unsupported')),
    ADD COLUMN IF NOT EXISTS predicted_label TEXT,
    ADD COLUMN IF NOT EXISTS attack_probability DOUBLE PRECISION
        CHECK (attack_probability IS NULL OR (attack_probability >= 0.0 AND attack_probability <= 1.0)),
    ADD COLUMN IF NOT EXISTS input_reference TEXT,
    ADD COLUMN IF NOT EXISTS evaluation_status TEXT NOT NULL DEFAULT 'evaluated'
        CHECK (evaluation_status IN ('evaluated', 'not_evaluated')),
    ADD COLUMN IF NOT EXISTS not_evaluated_reason TEXT,
    ADD COLUMN IF NOT EXISTS created_by UUID REFERENCES public.profiles(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_ml_predictions_org_status
    ON public.ml_predictions(organization_id, evaluation_status, predicted_at DESC);
