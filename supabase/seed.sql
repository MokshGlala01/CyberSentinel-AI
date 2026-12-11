-- ==============================================================================
-- CyberSentinel AI - Phase 3 Seed Data (Idempotent)
-- Seeds two separate organizations to support cross-tenant isolation testing.
-- Note: User profiles & organization_members link to auth.users after signup;
-- see docs/SUPABASE_SETUP.md for assigning initial Administrator memberships.
-- ==============================================================================

INSERT INTO public.organizations (id, name, slug, plan_tier, settings)
VALUES
    (
        '11111111-1111-4111-8111-111111111111',
        'Sentinel Defense Labs',
        'sentinel-defense-labs',
        'enterprise',
        '{"retention_days": 90, "demo_seeded": true}'::jsonb
    ),
    (
        '22222222-2222-4222-8222-222222222222',
        'Aegis Cloud Corp',
        'aegis-cloud-corp',
        'pro',
        '{"retention_days": 60, "demo_seeded": true}'::jsonb
    )
ON CONFLICT (id) DO NOTHING;

-- Assets (Org 1 + Org 2)
INSERT INTO public.assets (id, organization_id, hostname, ip_address, os_family, asset_type, criticality, status, tags)
VALUES
    (
        'aaaaaaaa-0001-4000-8000-000000000001',
        '11111111-1111-4111-8111-111111111111',
        'prod-auth-01',
        '10.10.1.14',
        'Ubuntu 24.04 LTS',
        'server',
        'critical',
        'active',
        ARRAY['auth', 'linux', 'tier-0']
    ),
    (
        'aaaaaaaa-0001-4000-8000-000000000002',
        '11111111-1111-4111-8111-111111111111',
        'fin-ws-019',
        '10.18.3.42',
        'Windows 11 Enterprise',
        'workstation',
        'high',
        'isolated',
        ARRAY['finance', 'windows']
    ),
    (
        'bbbbbbbb-0002-4000-8000-000000000001',
        '22222222-2222-4222-8222-222222222222',
        'aegis-api-gateway',
        '172.16.4.10',
        'Debian 12',
        'server',
        'critical',
        'active',
        ARRAY['gateway', 'tenant-2']
    )
ON CONFLICT (id) DO NOTHING;

-- Agents
INSERT INTO public.agents (id, organization_id, asset_id, agent_name, agent_type, external_agent_id, version, status, last_heartbeat_at)
VALUES
    (
        'cccccccc-0001-4000-8000-000000000001',
        '11111111-1111-4111-8111-111111111111',
        'aaaaaaaa-0001-4000-8000-000000000001',
        'wazuh-prod-auth-01',
        'wazuh',
        'AG-001',
        '4.9.1',
        'warning',
        TIMEZONE('utc', NOW())
    ),
    (
        'cccccccc-0002-4000-8000-000000000002',
        '22222222-2222-4222-8222-222222222222',
        'bbbbbbbb-0002-4000-8000-000000000001',
        'snort-aegis-gw',
        'snort',
        'SN-201',
        '3.2.0',
        'online',
        TIMEZONE('utc', NOW())
    )
ON CONFLICT (id) DO NOTHING;

-- Correlation Rules
INSERT INTO public.correlation_rules (id, organization_id, name, description, rule_type, threshold, time_window_seconds, cooldown_seconds, version, auto_create_incident, incident_severity, playbook_key, severity, mitre_technique, is_enabled)
VALUES
    (
        'dddddddd-0001-4000-8000-000000000001',
        '11111111-1111-4111-8111-111111111111',
        'SSH Brute Force Burst',
        'Triggers when >= 5 failed authentication events occur within 300 seconds.',
        'failed_auth',
        5,
        300,
        300,
        1,
        TRUE,
        'high',
        'suspicious_authentication',
        'critical',
        'T1110.001',
        TRUE
    )
ON CONFLICT (id) DO NOTHING;

-- Security Events & Alerts
INSERT INTO public.security_events (id, organization_id, asset_id, agent_id, source, event_type, severity, source_ip, destination_ip, mitre_tactic, mitre_technique, raw_payload)
VALUES
    (
        'eeeeeeee-0001-4000-8000-000000000001',
        '11111111-1111-4111-8111-111111111111',
        'aaaaaaaa-0001-4000-8000-000000000001',
        'cccccccc-0001-4000-8000-000000000001',
        'wazuh',
        'Multiple SSH PAM authentication failures',
        'critical',
        '185.220.101.44',
        '10.10.1.14',
        'Credential Access',
        'T1110.001',
        '{"rule_id":"5712","attempts":28,"seeded":true}'::jsonb
    ),
    (
        'eeeeeeee-0002-4000-8000-000000000002',
        '22222222-2222-4222-8222-222222222222',
        'bbbbbbbb-0002-4000-8000-000000000001',
        'cccccccc-0002-4000-8000-000000000002',
        'snort',
        'ET SCAN Potential Directory Enumeration',
        'medium',
        '198.51.100.77',
        '172.16.4.10',
        'Discovery',
        'T1083',
        '{"sid":2010112,"seeded":true}'::jsonb
    )
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.alerts (id, organization_id, asset_id, event_id, rule_id, source, title, description, severity, status, ml_anomaly_score)
VALUES
    (
        'ffffffff-0001-4000-8000-000000000001',
        '11111111-1111-4111-8111-111111111111',
        'aaaaaaaa-0001-4000-8000-000000000001',
        'eeeeeeee-0001-4000-8000-000000000001',
        'dddddddd-0001-4000-8000-000000000001',
        'wazuh',
        'SSH Brute Force Targeting prod-auth-01',
        '28 failed authentication attempts from 185.220.101.44.',
        'critical',
        'new',
        0.94
    ),
    (
        'ffffffff-0002-4000-8000-000000000002',
        '22222222-2222-4222-8222-222222222222',
        'bbbbbbbb-0002-4000-8000-000000000001',
        'eeeeeeee-0002-4000-8000-000000000002',
        NULL,
        'snort',
        'Tenant-2 Gateway Path Probing',
        'Automated scanner probing hidden API paths on aegis-api-gateway.',
        'medium',
        'triaged',
        0.61
    )
ON CONFLICT (id) DO NOTHING;

-- Incidents & Incident Links
INSERT INTO public.incidents (id, organization_id, case_number, title, summary, severity, status)
VALUES
    (
        '99999999-0001-4000-8000-000000000001',
        '11111111-1111-4111-8111-111111111111',
        'INC-2026-041',
        'Distributed SSH brute-force campaign on prod-auth-01',
        'Seeded demonstration case for SOC Analyst investigation workflow.',
        'critical',
        'investigating'
    ),
    (
        '99999999-0002-4000-8000-000000000002',
        '22222222-2222-4222-8222-222222222222',
        'INC-2026-102',
        'Aegis API Gateway Reconnaissance Sweep',
        'Seeded Org 2 incident used to verify multi-tenant isolation.',
        'medium',
        'new'
    )
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.incident_alerts (id, organization_id, incident_id, alert_id)
VALUES
    (
        '99999999-0003-4000-8000-000000000003',
        '11111111-1111-4111-8111-111111111111',
        '99999999-0001-4000-8000-000000000001',
        'ffffffff-0001-4000-8000-000000000001'
    )
ON CONFLICT (id) DO NOTHING;

-- Threat Indicators, Vulnerabilities, ML Models, Automation, Integration Settings
INSERT INTO public.threat_indicators (id, organization_id, indicator_value, indicator_type, confidence, threat_actor, source)
VALUES
    (
        '77777777-0001-4000-8000-000000000001',
        '11111111-1111-4111-8111-111111111111',
        '185.220.101.44',
        'ipv4',
        96,
        'SSH-Bruter Botnet',
        'AbuseIPDB + Snort'
    )
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.vulnerability_findings (id, organization_id, asset_id, cve_id, package_name, cvss_score, severity, status, discovered_by)
VALUES
    (
        '66666666-0001-4000-8000-000000000001',
        '11111111-1111-4111-8111-111111111111',
        'aaaaaaaa-0001-4000-8000-000000000001',
        'CVE-2025-19920',
        'openssl 3.0.13',
        7.5,
        'high',
        'patching',
        'wazuh'
    )
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.ml_models (id, organization_id, name, version, algorithm, artifact_path, metrics, is_active)
VALUES
    (
        '55555555-0001-4000-8000-000000000001',
        '11111111-1111-4111-8111-111111111111',
        'BaselineIsolationForest',
        'v0.1.0',
        'IsolationForest',
        'ml/artifacts/baseline_iforest.joblib',
        '{"contamination": 0.05}'::jsonb,
        TRUE
    )
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.automation_workflows (id, organization_id, name, trigger_event, is_enabled)
VALUES
    (
        '44444444-0001-4000-8000-000000000001',
        '11111111-1111-4111-8111-111111111111',
        'Auto-Block SSH Brute Force IP',
        'alert.critical.ssh_brute_force',
        TRUE
    )
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.integration_settings (id, organization_id, provider, endpoint_url, is_enabled, config)
VALUES
    (
        '33333333-0001-4000-8000-000000000001',
        '11111111-1111-4111-8111-111111111111',
        'wazuh',
        'https://localhost:55000',
        FALSE,
        '{"phase": "phase_4_connector"}'::jsonb
    )
ON CONFLICT (id) DO NOTHING;
