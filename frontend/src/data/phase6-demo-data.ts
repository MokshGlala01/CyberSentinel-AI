import type {
  EvidenceDetailRecord,
  EvidenceFileRecord,
  ForensicCaseDetailRecord,
  ForensicCaseRecord,
} from "@/lib/api";

export const ACADEMIC_PROTOTYPE_DISCLAIMER =
  "Academic Prototype Notice: CyberSentinel AI provides tamper-evident SHA-256 verification and append-only chain-of-custody tracking for educational demonstration, and does not guarantee legal admissibility.";

export const PHASE6_DEMO_CASES: ForensicCaseRecord[] = [
  {
    id: "fc-0001-4000-8000-000000000001",
    organization_id: "11111111-1111-4111-8111-111111111111",
    incident_id: "99999999-0001-4000-8000-000000000001",
    incident_case_number: "INC-2026-0041",
    incident_title: "[Synthetic] Correlated SSH Brute-Force Campaign on test-ubuntu",
    case_number: "FOR-2026-0001",
    title: "SSH Bastion Auth Log & Network Capture Forensics",
    summary:
      "Cryptographic preservation and chronological timeline reconstruction of RFC 5737 synthetic SSH probe artifacts.",
    priority: "critical",
    status: "verified",
    lead_examiner_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
    lead_examiner_name: "SOC Examiner (Demo)",
    evidence_count: 2,
    verified_evidence_count: 2,
    mismatch_evidence_count: 0,
    created_at: "2026-12-11T10:15:00Z",
    updated_at: "2026-12-11T10:42:00Z",
  },
  {
    id: "fc-0002-4000-8000-000000000002",
    organization_id: "11111111-1111-4111-8111-111111111111",
    incident_id: "99999999-0001-4000-8000-000000000002",
    incident_case_number: "INC-2026-0042",
    incident_title: "[Synthetic] Unexpected File Integrity Modification on test-ubuntu",
    case_number: "FOR-2026-0002",
    title: "Wazuh Syscheck FIM Snapshot & Config Diff Review",
    summary: "Baseline SHA-256 verification and file modification custody verification.",
    priority: "high",
    status: "in_analysis",
    lead_examiner_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
    lead_examiner_name: "SOC Examiner (Demo)",
    evidence_count: 1,
    verified_evidence_count: 1,
    mismatch_evidence_count: 0,
    created_at: "2026-12-11T10:20:00Z",
    updated_at: "2026-12-11T10:35:00Z",
  },
];

export const PHASE6_DEMO_EVIDENCE: EvidenceFileRecord[] = [
  {
    id: "ev-0001-4000-8000-000000000001",
    organization_id: "11111111-1111-4111-8111-111111111111",
    case_id: "fc-0001-4000-8000-000000000001",
    incident_id: "99999999-0001-4000-8000-000000000001",
    original_filename: "sample_events.json",
    storage_location:
      "evidence/11111111-1111-4111-8111-111111111111/cases/fc-0001/9b8f7a6c5d4e.json",
    artifact_type: "telemetry",
    category: "log_archive",
    mime_type: "application/json",
    file_size_bytes: 1420,
    sha256_hash: "8f4e2a9c1b7d3e6f5a0c8d2b4e6f1a9c3d7b5e2f8a1c4d6e9b0f2a3c5d7e8f1a",
    uploaded_by: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
    uploaded_by_name: "SOC Examiner (Demo)",
    collection_timestamp: "2026-12-11T10:18:00Z",
    integrity_status: "verified",
    last_verified_at: "2026-12-11T10:40:00Z",
  },
  {
    id: "ev-0002-4000-8000-000000000002",
    organization_id: "11111111-1111-4111-8111-111111111111",
    case_id: "fc-0001-4000-8000-000000000001",
    incident_id: "99999999-0001-4000-8000-000000000001",
    original_filename: "bastion_ssh_capture.pcap",
    storage_location:
      "evidence/11111111-1111-4111-8111-111111111111/cases/fc-0001/4c3d2e1f0a9b.pcap",
    artifact_type: "pcap",
    category: "network_capture",
    mime_type: "application/vnd.tcpdump.pcap",
    file_size_bytes: 49280,
    sha256_hash: "2b1c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c",
    uploaded_by: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
    uploaded_by_name: "SOC Examiner (Demo)",
    collection_timestamp: "2026-12-11T10:22:00Z",
    integrity_status: "verified",
    last_verified_at: "2026-12-11T10:40:00Z",
  },
  {
    id: "ev-0003-4000-8000-000000000003",
    organization_id: "11111111-1111-4111-8111-111111111111",
    case_id: "fc-0002-4000-8000-000000000002",
    incident_id: "99999999-0001-4000-8000-000000000002",
    original_filename: "syscheck_sshd_diff.txt",
    storage_location:
      "evidence/11111111-1111-4111-8111-111111111111/cases/fc-0002/7a6b5c4d3e2f.txt",
    artifact_type: "log_bundle",
    category: "host_artifact",
    mime_type: "text/plain",
    file_size_bytes: 860,
    sha256_hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    uploaded_by: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
    uploaded_by_name: "SOC Examiner (Demo)",
    collection_timestamp: "2026-12-11T10:28:00Z",
    integrity_status: "verified",
    last_verified_at: "2026-12-11T10:34:00Z",
  },
];

export function buildDemoForensicCaseDetail(caseId: string): ForensicCaseDetailRecord {
  const base = PHASE6_DEMO_CASES.find((c) => c.id === caseId) ?? PHASE6_DEMO_CASES[0];
  const files = PHASE6_DEMO_EVIDENCE.filter((e) => e.case_id === base.id);
  return {
    ...base,
    findings:
      "Correlated RFC 5737 synthetic SSH authentication failures with Wazuh FIM baseline checks; SHA-256 verification passed across all acquired artifacts.",
    limitations:
      "Academic prototype operating on preserved synthetic artifacts; runtime volatile RAM prior to collection is unavailable and legal admissibility is not guaranteed.",
    recommendations:
      "Enforce SSH key-only authentication, preserve baseline checksums in private Vault storage, and maintain automated correlation thresholds.",
    reconstructed_timeline: [
      {
        timestamp: "2026-12-11T10:00:00+00:00",
        source: "siem:linux_auth",
        event_type: "authentication",
        description: "DEMO-001 Successful test login (test-ubuntu)",
        reference_id: "DEMO-001",
      },
      {
        timestamp: "2026-12-11T10:01:00+00:00",
        source: "siem:linux_auth",
        event_type: "authentication",
        description: "DEMO-002 Failed test login from 192.0.2.10 (test-ubuntu)",
        reference_id: "DEMO-002",
      },
      {
        timestamp: "2026-12-11T10:04:00+00:00",
        source: "alert:linux_auth",
        event_type: "ALERT_CRITICAL",
        description: "[Synthetic] Multiple Failed Authentication Events: 192.0.2.10",
        reference_id: "ffffffff-0001-4000-8000-000000000001",
      },
      {
        timestamp: "2026-12-11T10:18:00+00:00",
        source: "evidence_vault",
        event_type: "EVIDENCE_COLLECTED",
        description: "sample_events.json [verified] SHA-256=8f4e2a9c1b7d3e6f...",
        reference_id: "ev-0001-4000-8000-000000000001",
      },
    ],
    evidence_files: files,
    notes: [
      {
        id: "fn-demo-1",
        incident_id: base.incident_id,
        forensic_case_id: base.id,
        author_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
        author_name: "SOC Examiner (Demo)",
        content:
          "Read-only telemetry acquired cleanly; SHA-256 digest matches initial collection ledger.",
        is_pinned: true,
        created_at: "2026-12-11T10:30:00Z",
      },
    ],
    reports: [
      {
        id: "rep-demo-1",
        organization_id: base.organization_id,
        forensic_case_id: base.id,
        incident_id: base.incident_id,
        title: `Forensic Investigation Report — ${base.case_number}`,
        report_type: "forensic_investigation",
        storage_bucket: "reports",
        storage_path: `${base.organization_id}/forensic-reports/${base.id}/demo-report.pdf`,
        generated_by: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
        generated_by_name: "SOC Examiner (Demo)",
        status: "ready",
        created_at: "2026-12-11T10:42:00Z",
        download_endpoint: "/api/v1/forensics/reports/rep-demo-1/download",
        academic_disclaimer: ACADEMIC_PROTOTYPE_DISCLAIMER,
      },
    ],
  };
}

export function buildDemoEvidenceDetail(evidenceId: string): EvidenceDetailRecord {
  const base =
    PHASE6_DEMO_EVIDENCE.find((e) => e.id === evidenceId) ?? PHASE6_DEMO_EVIDENCE[0];
  const genesis = "0000000000000000000000000000000000000000000000000000000000000000";
  const link1Hash = "7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d";
  const link2Hash = "9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e";
  return {
    ...base,
    metadata: {
      extension: `.${base.original_filename.split(".").pop()}`,
      detected_mime_type: base.mime_type,
      size_bytes: base.file_size_bytes,
      ai_external_transfer: false,
      execution_policy: "never_execute",
      collected_utc: base.collection_timestamp,
    },
    custody_chain_valid: true,
    custody_chain_issues: [],
    chain_of_custody: [
      {
        id: "coc-demo-1",
        evidence_file_id: base.id,
        actor_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
        actor_name: "SOC Examiner (Demo)",
        action: "uploaded",
        notes: `Initial acquisition & SHA-256 verification of ${base.original_filename}.`,
        previous_hash: genesis,
        current_hash: link1Hash,
        recorded_at: base.collection_timestamp,
      },
      {
        id: "coc-demo-2",
        evidence_file_id: base.id,
        actor_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
        actor_name: "SOC Examiner (Demo)",
        action: "verified",
        notes: `Integrity verified cleanly (SHA-256=${base.sha256_hash.slice(0, 16)}...).`,
        previous_hash: link1Hash,
        current_hash: link2Hash,
        recorded_at: base.last_verified_at ?? base.collection_timestamp,
      },
    ],
    access_history: [
      {
        id: "acc-demo-1",
        evidence_file_id: base.id,
        actor_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
        actor_name: "SOC Examiner (Demo)",
        access_type: "uploaded",
        ip_address: "127.0.0.1",
        details: { sha256: base.sha256_hash },
        accessed_at: base.collection_timestamp,
      },
      {
        id: "acc-demo-2",
        evidence_file_id: base.id,
        actor_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
        actor_name: "SOC Examiner (Demo)",
        access_type: "integrity_verified",
        ip_address: "127.0.0.1",
        details: { hash_matched: true, custody_chain_valid: true },
        accessed_at: base.last_verified_at ?? base.collection_timestamp,
      },
    ],
  };
}
