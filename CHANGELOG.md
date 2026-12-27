# Changelog

All notable changes to **GCP Serverless SOAR** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.0.0] - 2026-12-27

Read the [migration guide](https://github.com/thtcsec/GCP-Serverless-SOAR/blob/v3.0.0/MIGRATION_v3.md) before upgrading from v2 or RC1. Provision service-specific KMS keys and an access-log destination before planning. Review permanent retention locks separately. No live deployment was verified.

### Changes since v2

- Require analyst review for critical findings. Scope correlation by entity and time, guard against duplicate delivery and enforce approval deadlines.
- Use internal ingress, dedicated Eventarc and integration identities, and scoped secret access. Support SCC export envelopes.

### Final hardening since RC1

- Reject invalid numeric scoring inputs and ignore padded placeholder identities. Trim protected resource and action names before matching.
- Bundle the reviewed runtime policy and verify its bytes before publishing. The responder and integration Terraform archives now include the same runtime policy as the release ZIP.
- Publish [reproducible component measurements](https://github.com/thtcsec/GCP-Serverless-SOAR/blob/v3.0.0/docs/BENCHMARK.md), including the increase in false positives. Live end-to-end execution and rollback remain unverified.

## [3.0.0-rc.1] - 2026-12-26

**Release candidate for sandbox evaluation.** Read the [v2 to v3 migration guide](https://github.com/thtcsec/GCP-Serverless-SOAR/blob/v3.0.0-rc.1/MIGRATION_v3.md) before changing infrastructure.

### Breaking changes

- Terraform requires a protection object for service-specific Cloud KMS keys and an access log bucket. Dev and prod require explicit acknowledgement of a permanent audit bucket lock.
- Responders use internal ingress and a dedicated Eventarc identity. The three integration runtimes now have separate identities and secret grants.

### Delivery and response

- SCC ingestion accepts wrapped continuous exports and direct findings. Function packages preserve Python imports and propagate the configured region and zone.
- Slack, Jira and SIEM have separate HTTP push targets. Invalid messages are rejected and delivery failures return 503.
- Storage buckets enforce public access prevention. VM defaults include Shielded VM controls and block project-wide SSH keys.

### Shared safeguards

- Weighted correlation and behavioral baselines inform scoring. Critical findings require analyst review. Duplicate delivery and approval deadlines are checked.
- CI scans Git history and dependencies, validates locked Terraform providers and blocks failed Checkov checks.
- Linux Python 3.12 package tests used simulated external services. Terraform previews used stand-in inputs. Live deployment and rollback remain unverified.

## [2.1.4] — 2026-09-28

### Added
- Markdown incident report on `REQUIRE_APPROVAL` and `AUTO_ISOLATE` (`report_id`, `report_path`)
- Slack approval payload includes anomaly score and MITRE TTPs

## [2.1.3] — 2026-09-27

### Added
- Lab Terraform default Firestore database and `roles/datastore.user` for the responder SA
- Responder functions set `APPROVAL_STORE=firestore` and `APPROVAL_FIRESTORE_COLLECTION=soar_pending_approvals`

## [2.1.2] — 2026-09-16

### Added
- Docs: README / ARCHITECTURE note Nickel policy source and corrected 40–69 band wording

## [2.1.1] — 2026-09-16

### Added
- Nickel policy source `config/soar_policy.ncl` (+ exported `soar_policy.json`)
- `ScoringEngine` thresholds loaded from Nickel JSON artifact
- Scripts `export_ncl_config.py` / `check_ncl_export.py`; CI Nickel export sync check
- Pipeline perf smoke test (`tests/test_pipeline_perf.py`)

## [2.1.0] — 2026-09-16

### Added
- PolicyEngine wires `AnomalyDetector` into live scoring (`anomaly_score` + optional +15 boost)
- Pipeline attaches MITRE TTPs via `ThreatClassifier` (`mitre_ttps`, `threat_type` on responses)
- Auto-archive audit trail on finalize when `AUDIT_GCS_BUCKET` / `AUDIT_BUCKET` is set
- Decision metrics: `decision`, `risk_score`, `pending_approval`, `ignored`

### Changed
- `UnifiedIncident` carries `anomaly_score` and `threat_classification`

## [2.0.0] — 2026-09-06

### Added
- Unified `IncidentPipeline` spine shared with AWS contract
- Slack **interactive approval** with pending store (`memory` / `firestore`)
- Resume API envelope: `{"approval_action":"approve|reject","incident_id":"..."}`
- HTTP `slack_interactions` Cloud Function entry for Slack Interactivity
- Optional HTTP `health` probe in `entrypoint.py`
- `trace_id` on `UnifiedIncident` (parity with AWS)
- Master multi-cloud architecture diagram (`images/master_architecture.png`)
- `LAB_MOCK_INTEL` support for deterministic lab scoring

### Changed
- Scoring bands restored to canonical parity with AWS: IGNORE &lt;40, REQUIRE_APPROVAL 40–69, AUTO_ISOLATE ≥70
- IAM base-risk bands aligned with AWS (risky → 6 else 4, +2 external, +2 off-hours)
- SCC severity ordinals include LOW/MEDIUM mapping
- Optional audit-log responders via `enable_audit_log_responders` (off by default)
- Architecture docs: Cloud Workflows marked legacy delegate only

### Removed / Deprecated
- Workflow YAML / `_legacy.py` as business spine (stubs remain for compatibility)
- Unused deprecated diagram variants purged

### Migration
See [MIGRATION_v2.md](./MIGRATION_v2.md).

## [1.0.0] — 2026-03-11

### Added
- Initial public release: SCC/audit responders, Terraform lab, playbooks
