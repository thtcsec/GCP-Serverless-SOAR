<p align="center">
  <img src="docs/soar_logo.png" alt="SOAR Logo" width="640">
</p>

# 🚀 AI-Driven Cloud Incident Response Engine (GCP)

**[v3.0.0](https://github.com/thtcsec/GCP-Serverless-SOAR/releases/tag/v3.0.0)** · [Migration and rollback](MIGRATION_v3.md) · [Reproduce the benchmark](docs/BENCHMARK.md)

Provision service-specific KMS keys and an access-log destination before planning. Review permanent retention locks separately. No live deployment was verified.

On 6,000 synthetic inputs, scorer recall rose from 83.72% to 85.91% and false positives rose from 308 to 325. All 1,000 replay checks passed locally. See the benchmark for assumptions and limits.

![Release](https://img.shields.io/github/v/release/thtcsec/GCP-Serverless-SOAR?display_name=tag)

> **Unified pipeline:** All events flow through `handlers.handle_event()` → `IncidentPipeline`.
> Multi-cloud master diagram: [`images/master_architecture.png`](images/master_architecture.png). Architecture guides: [`ARCHITECTURE.md`](./ARCHITECTURE.md) / [`ARCHITECTURE_vi.md`](./ARCHITECTURE_vi.md).

![GCP](https://img.shields.io/badge/GoogleCloud-%234285F4.svg?style=for-the-badge&logo=google-cloud&logoColor=white) 
![Terraform](https://img.shields.io/badge/terraform-%235835CC.svg?style=for-the-badge&logo=terraform&logoColor=white) 
![Python](https://img.shields.io/badge/python-3670A0?style=for-the-badge&logo=python&logoColor=ffdd54)
![Checkov](https://img.shields.io/badge/Checkov-IaC%20Scan-blueviolet?style=for-the-badge)
![Serverless](https://img.shields.io/badge/serverless-%23FD5750.svg?style=for-the-badge&logo=serverless&logoColor=white)

Automated security incident response platform that detects threats using Security Command Center and automatically isolates compromised resources while preserving forensic evidence.

**[🇬🇧 English Architecture Guide](./ARCHITECTURE.md) | [🇻🇳 Bản giải thích tiếng Việt](./ARCHITECTURE_vi.md) | [Changelog](./CHANGELOG.md) | [Migrate v2 to v3](./MIGRATION_v3.md) | [Migrate v1→v2](./MIGRATION_v2.md)**

## 🏗️ Architecture Overview

### Single Incident Pipeline (Production)

```mermaid
flowchart LR
    A[Event Sources] --> B[entrypoint.py]
    B --> C[handlers.handle_event]
    C --> D[IncidentPipeline]
    D --> E[EventNormalizer]
    E --> F[IncidentCorrelator]
    F --> G[PolicyEngine]
    G --> H{Decision}
    H -->|IGNORE| I[Audit]
    H -->|REQUIRE_APPROVAL| J[Slack + Audit]
    H -->|AUTO_ISOLATE / EVALUATE| K[PlaybookRegistry]
    K --> L[Playbooks]
    L --> I
```

**Entry point:** `src/handlers.py` → `handle_event()`

**Transport adapters:** `src/entrypoint.py` (Pub/Sub, Eventarc, optional HTTP `health` — no business logic)

### Legacy Diagram (Deprecated Paths Removed)

The previous multi-path architecture (direct `main.py` containment, Workflow YAML business logic) has been consolidated. Enterprise Terraform modules may still exist for infra scaffolding; application logic runs only through the pipeline above.

### 🖼️ High-Level Architecture

**Multi-cloud master (UIRP):**

![Master Architecture](images/master_architecture.png)

**GCP detail:**

![Architecture Diagram](images/gcp_soar.png)

Legacy Cloud Workflows–centric diagram: `images/gcp_soar_deprecated_workflows.png`

## 🕵️ Threat Scenario

**Scenario:** An attacker discovers a Remote Code Execution (RCE) vulnerability on your public-facing application and installs a Monero cryptocurrency miner.

**Detection:** The malware begins making outbound DNS requests to known mining pools. GCP Security Command Center analyzes the logs and flags the instance with a *High-Severity* finding.

### ⚙️ Logical Data Flow
```mermaid
sequenceDiagram
    participant Attacker
    participant GCE as Compute Engine
    participant SCC as Security Command Center
    participant PS as Pub/Sub
    participant CF as Cloud Function (handlers)
    participant P as IncidentPipeline
    participant PE as PolicyEngine
    participant PB as GCEContainment
    participant A as AuditLogger
    participant Sec as Security Admin

    Attacker->>GCE: Exploits RCE / installs miner
    GCE->>Internet: Suspicious DNS (mining pool)

    rect rgb(255, 200, 200)
        Note over SCC,PS: Detection
        SCC->>PS: Finding via Eventarc / Pub/Sub
    end

    rect rgb(200, 220, 255)
        Note over CF,P: Unified pipeline
        PS->>CF: soar_responder → handle_event()
        CF->>P: IncidentPipeline.process()
        P->>P: normalize + correlate
        P->>PE: evaluate()
        PE-->>P: AUTO_ISOLATE (score ≥ 70, gates passed)
        P->>PB: PlaybookRegistry.dispatch()
    end

    rect rgb(255, 230, 200)
        Note over PB,GCE: Playbook actions (or dry_run preview)
        PB->>GCE: network tags, SA detach, SSH block, snapshot, stop
    end

    rect rgb(200, 255, 200)
        Note over P,Sec: Audit & notify
        P->>A: lifecycle audit
        P->>Sec: Slack/Jira on REQUIRE_APPROVAL
    end
```

**Response Flow (playbook steps — use `dry_run=True` locally without cloud APIs):**
1. Event reaches `handlers.handle_event()` via `entrypoint.py` transport adapters.
2. `PolicyEngine` scores the incident; high risk → `GCEContainment`.
3. Playbook may: isolate via network tags, detach service account, block SSH keys, snapshot disk, stop VM.
4. `AuditLogger` records all pipeline phases.

### Response phases (logical order — not measured cloud latency)
```mermaid
flowchart LR
    A[SCC finding] --> B[Eventarc / Pub/Sub]
    B --> C[Cloud Function pipeline]
    C --> D[PolicyEngine]
    D --> E[GCEContainment]
    E --> F[AuditLogger]
    D -.->|REQUIRE_APPROVAL| G[Slack/Jira]
```

## 🛡️ Advanced Features

### 🧠 AI/ML Threat Intelligence (Phase 9)
- **Threat Classifier**: ML-driven engine that predicts incident severity, maps to MITRE ATT&CK TTPs, and auto-generates response playbooks based on historical attack patterns.
- **Behavioral Analytics**: Establishes behavioral baselines for Service Accounts to detect anomalies in IP location, temporal patterns (off-hours), and API action frequencies.
- **Attack Forecaster**: Predictive security module that analyzes historical incidents to forecast probable future attack vectors and generates proactive security recommendations.

### Unified Incident Pipeline
- **Single hot path:** `handlers.handle_event()` → `IncidentPipeline.process()`
- **7 playbooks** registered in `handlers.py`
- **Human approval:** `REQUIRE_APPROVAL` (score 40–69 or safety override) → Slack notify (includes anomaly score and MITRE TTPs), no auto-remediation. A Markdown incident report is written for `REQUIRE_APPROVAL` and `AUTO_ISOLATE`. Lab Terraform creates the default Firestore database and sets `APPROVAL_STORE=firestore` (`soar_pending_approvals`) on the responder functions so pending records survive cold starts.
- **Policy bands (Nickel):** `config/soar_policy.ncl` → `config/soar_policy.json` → `ScoringEngine` (`IGNORE` &lt;40 / `REQUIRE_APPROVAL` 40–69 / `AUTO_ISOLATE` ≥70). CI runs `python scripts/check_ncl_export.py`.
- **Legacy:** `src/workflow/_legacy.py` delegates to `handle_event()` for old Terraform entry points

### Message Queue Layer (Pub/Sub)
- **Buffer layer** prevents system overload during attacks
- **Dead Letter Topics** handles failed processing
- **Batch processing** for improved performance
- **Cross-project message routing**

### Container Workers (Cloud Run)
- **Optional Terraform module** for long-running forensic scans (not on the Cloud Function hot path)
- Forensic snapshots and metadata are also created inside playbooks (e.g. `GCEContainment`)

### Multi-Project Security
- **Centralized security project** with cross-project roles
- **SCC organization** configuration
- **Cross-project incident response** capabilities
- **Secure identity federation** with external IDs

### Integrations
- **Slack/Teams** for real-time notifications
- **Jira/ServiceNow** for ticket management
- **SIEM integration** (Chronicle, Splunk, Elastic)
- **Threat intelligence** feeds (VirusTotal, AbuseIPDB)
- **Automated Scoring Engine** for decision-based orchestration

### Multi-Cloud Orchestration
- **Unified Event Normalizer** converts SCC/AuditLog events into a standard `UnifiedIncident` schema
- **Incident Correlator** requires an actor or resource match within five minutes. Shared IP alone cannot connect two incidents. Campaign members must match the seed directly.
- The in-memory index retains at most 10,000 events for one hour per warm instance. For durable queries, set `CORRELATION_COLLECTION` to a dedicated Firestore subcollection name under `soar_entities/{entity}`. Enable timestamp TTL on `expires_at` for that collection group and grant read/write access. Provision separately from the approval store. Active rows include identities and IPs. Restrict access and monitor query volume per entity.

### Security changes before deployment

Review the Terraform plan before upgrading. The following defaults change what the responder can do. Do not reuse existing state for another environment. Protect state, plan files, audit archives and approval records as sensitive data.

- The lab responder can modify the target VM, snapshot its boot disk and disable keys on the target service account. Review project role bindings manually after key containment. SSH defaults to disabled. Set `forensic_jump_host_ip` to a trusted /32 only if private routing exists.
- Set `response_buckets` to the exact GCS buckets eligible for protection. Storage analysis uses event time and requests approval before changing IAM or retention. Cloud Storage Data Access logs must be available to the responder. Alerts go to `soar-responder-alerts`. Subscribe a trusted consumer separately.
- Replace the old Terraform webhook URL input with `slack_webhook_secret_id`, the ID of an existing Secret Manager secret. Review old state versions for previously supplied values. The integration module grants each runtime access only to its channel secrets. The approval role is scoped to the default database and can access other collections there. Use a dedicated project for the lab.
- Cross-project access is off by default. Cloud Run services use their assigned worker identities. Supply `worker_digests` with `message_processor`, `isolation_worker` and `forensics_worker`, each a verified `sha256:` digest. For the standalone `terraform/environments` entry point pass the GCS state bucket via `-backend-config=bucket=...`.
- Process operations need an injected one-shot runner. Patching needs a client implementing `submit_patch`. Without it the helper returns a manual review plan. Neither helper installs a persistent VM startup script. The lab PowerShell preview prints status and latency without saving response bodies.
- Mock intelligence defaults to off. Simulated scores require approval. Internal IP addresses stay local. A misspelled approval backend fails at startup. Configure durable storage explicitly in production.
- CI builds and imports the ZIP outside the checkout, including all seven function targets.
- Functions accept internal ingress only. Use same-project Eventarc or Pub/Sub and verify invoker IAM before rollout. All four buckets enforce public access prevention. Source buckets keep noncurrent versions for 30 days before lifecycle deletion eligibility. The Shielded VM blocks project-wide SSH keys. Provision instance-specific access or OS Login before applying. Private Google Access is enabled on the subnet.
- The CI workflow scans Git history with Gitleaks and audits Python requirements without CVE exclusions. All Checkov Terraform failures block CI. Provider lock files and action commit pins are reviewed inputs. The release build has read access. Only the publish job receives repository write access. Release tags follow `vMAJOR.MINOR.PATCH` with an optional suffix.

### Approval and scoring safeguards

The 40/70 bands are provisional. CRITICAL findings and maximum severity always require analyst approval, even at 30 or 100 points. Configure comma-separated exact matches in `PROTECTED_RESOURCES` and `HIGH_IMPACT_ACTIONS` to require review before dispatch, including storage evaluation. Both lists default to empty. They refer to the normalized resource and incoming action. Review each playbook's downstream operations separately.

Missing intelligence is marked `UNKNOWN` or `PARTIAL` and blocks score-based automatic isolation. Explicit zero reports count as observations. The production score retains its existing weights. `risk_v2_shadow` reports a separate normalized score and observed weight coverage for evaluation. Coverage is not calibrated confidence. Severity, intelligence, asset criticality, anomaly and impact have weights 30/20/20/15/15. The current pipeline omits asset and impact inputs, uses the larger of AbuseIPDB confidence and capped 5 × VT count, and renormalizes observed weights.

Slack buttons require `SLACK_SIGNING_SECRET` and `SLACK_APPROVER_IDS` (comma-separated workspace and member ID pairs such as `T123:U456`). Configure the interaction handler against the same durable approval store as the responder. Requests outside ±300 seconds fail verification. Direct `approval_action` commands including status are disabled by default. Enable `ALLOW_DIRECT_APPROVALS=true` only in an isolated lab where every caller is trusted to approve. The payload's actor field is self-reported. Health checks return only `{"status":"ok"}`.

### Behavioral anomaly detection

Set `ANOMALY_BASELINE_FILE` to a trusted JSON file with `schema` equal to 2 and `entities` mapping `platform:scope:actor:value` (or `platform:scope:resource:value`) to at least 100 reviewed normal vectors each, oldest first. Each vector contains `hour_sin`, `hour_cos` (UTC time of day) and `events_1m`, `events_5m`, `events_60m` including the current event. These count pipeline events for the actor, falling back to resource. Missing or timezone-naive timestamps skip correlation and behavioral inference.

The first 80% fit a detector at initialization. The last 20% calibrate a 5% upper-tail decision. Default deployments use maximum absolute Z-score. Isolation Forest requires separately packaged scikit-learn. With no matching baseline the anomaly boost is zero. Incoming incidents never retrain the detector.

### Process-Level Containment (Compute Engine)
- **Process containment** via an explicitly configured one-shot runner
- **Quarantine suspicious files** to `/var/quarantine`
- **Suspicious process detection** (xmrig, cryptominer, kinsing, etc.)
- **Containment hierarchy**: Function > Process > Permissions > Network

### Audit Trail & Compliance
- **Application audit logging** for all SOAR actions (containment, scoring, approvals)
- **Cloud Logging** integration for real-time audit streaming
- **GCS archival** for long-term audit retention and compliance
- **Filterable audit queries** by resource, action type, or time range

### Monitoring & Observability (Terraform)
- **Cloud Monitoring Dashboard** with function execution volume, error rate, MTTR
- **Alerting Policies** for Cloud Function errors and Pub/Sub backlogs
- **Pipeline audit** via `AuditLogger` → Cloud Logging
- **Cloud Run forensic worker metrics** (if module deployed)

### Secret Rotation
- **Automated key age detection** for all SOAR API keys
- **Secret Manager version rotation** with audit trail
- **90-day rotation policy** with configurable thresholds
- **Rotation report** for compliance dashboards

### GenAI Incident Summarization (Vertex AI)
- **AI-powered alert summaries** via Gemini (gemini-3-flash-preview) injected into Slack notifications
- **Automatic fallback** to rule-based templates when Vertex AI is unavailable
- **Actionable context**: what happened, affected resource, severity, recommended next step

## 🗂️ Project Structure
- `config/`: Nickel policy source (`soar_policy.ncl`) + exported JSON consumed by Python
- `src/`: Python code for Cloud Functions and optional Cloud Run workers.
  - `handlers.py`: **Single entry** — `handle_event()`
  - `entrypoint.py`: Transport adapters (`soar_responder`, `health`, …)
  - `core/pipeline.py`: `IncidentPipeline`
  - `core/policy_config.py`: loads Nickel-exported decision bands
  - `playbooks/`: **Only** containment execution
  - `main.py`, `sa_compromise_response.py`, `storage_exfil_response.py`, `queue_processor.py`: **deprecated** delegates
  - `workflow/_legacy.py`: **deprecated** — Terraform compatibility only
- `scripts/export_ncl_config.py`, `scripts/check_ncl_export.py`: regenerate / verify policy JSON
- `terraform/`: Infrastructure as Code (IaC) definitions to deploy all GCP resources.
  - `modules/monitoring/`: Cloud Monitoring Dashboard and Alert Policies
- `attack_simulation/`: Interactive Attack Simulator Container (Docker wrapper for scripts targeting GCE, Storage, and SA).

## 🥊 Attack Simulator

To test the SOAR capabilities, a powerful built-in Red Team Docker container is provided.
You do not need to export credentials manually; the container maps your local gcloud credentials automatically.

```bash
# From the root of this project:
docker compose run --rm attacker
```

This will launch an interactive menu allowing you to:
1. Trigger the GCE Crypto Miner / Ransomware
2. Trigger Cloud Storage Data Exfiltration
3. Trigger Service Account Compromise

## 🚀 Deployment

### Plan before deployment

The legacy deploy scripts can create infrastructure and apply changes immediately. For a review, use the Terraform root directly. Confirm the account, region, backend and workspace first. An empty state can produce a create-only plan even when resources already exist. Reconcile ownership before deploying. Keep local variable files outside version control.

1. Confirm the active project, Application Default Credentials and IAM access to look up the intended function. Check Compute Engine, Cloud KMS, Cloud Resource Manager, Firestore, Pub/Sub, Eventarc, Cloud Run, Cloud Functions, Cloud Build and Artifact Registry APIs. Secret Manager is needed for configured integrations.
2. Supply `project_id`, `region`, `zone` and the `protection` object described below. Confirm service-agent permissions on the real keys and log destination. Root uses local state. The environment roots use separate GCS backends. Check existing default Firestore databases before creating one.
3. For enterprise environments, verify that the three worker digests already exist. Bootstrap and reconcile the registry before deploying workers. Review the irreversible audit retention lock separately.

```bash
terraform -chdir=terraform init -input=false -lockfile=readonly
terraform -chdir=terraform plan -input=false -var-file=/absolute/path/lab.tfvars -detailed-exitcode
```

The SCC adapter accepts continuous export messages containing `finding` and direct findings. Eventarc uses a dedicated trigger identity with invocation rights scoped to responder services. Optional audit responders filter IAM key creation and Storage object reads. Verify Data Access audit logging before testing object reads.

Exit code 2 means Terraform proposes changes. It does not establish deployability. Check signed artifacts or container digests, runtime permissions, quotas and event delivery separately. Prerelease tags such as `v3.0.0-rc.1` are published as prereleases without changing Latest.

## 📊 Security Coverage

| Threat Type | Detection | Playbook | Notes |
|-------------|-----------|----------|-------|
| GCE Ransomware/Compromise | SCC | GCEContainment | Scoring + optional approval |
| Storage Exfiltration | Audit Logs | StorageExfiltration | Read-only evaluation followed by approval for containment |
| SA Compromise | Audit Logs | SACompromise | Key deactivation and manual IAM review |
| GKE Pod Compromise | SCC | GKEPodIsolationPlaybook | Pod eviction |
| Cloud SQL Abuse | Audit Logs | CloudSQLCompromisePlaybook | Forensic backup |
| API abuse | API Gateway / logs | APIGatewayAbusePlaybook | Abuse patterns |

## 🔧 Configuration

### Local Development Environment
A `.env.example` file is provided in the repository root documenting all OS environment variables used by the playbooks.
- For local testing, copy this file to `.env` and adjust the values.
- In production, these parameters are securely injected into the Cloud Functions runtime by Terraform.
- On Windows, run `.\scripts\doctor.ps1` for a quick readiness check of `.venv`, gcloud auth, Terraform, Docker, and next-step commands.

### Dry-Run Preview
Use the playbook preview mode when you want to inspect the remediation plan without changing cloud resources.

```python
from src.handlers import handle_event

event["dry_run"] = True
preview = handle_event(event)
```

The response body includes the selected playbook, target resource, and ordered `planned_actions`.

### Variables
- `worker_desired_count`: Container worker instances (prod: 3, dev: 1)
- `approval_wait_time`: Human approval timeout (prod: 3600s, dev: 300s)
- `enable_multi_project`: Cross-project security (default: true)
- `enable_integrations`: Slack/Jira/SIEM (default: true)

### Integration Setup
```bash
# Slack integration
gcloud secrets create slack-webhook-url --replication-policy automatic
echo "WEBHOOK_URL" | gcloud secrets versions add slack-webhook-url --data-file=-

# Jira integration
gcloud secrets create jira-url --replication-policy automatic
echo "https://your-domain.atlassian.net" | gcloud secrets versions add jira-url --data-file=-

gcloud secrets create jira-username --replication-policy automatic
echo "email@example.com" | gcloud secrets versions add jira-username --data-file=-

gcloud secrets create jira-api-token --replication-policy automatic
echo "API_TOKEN" | gcloud secrets versions add jira-api-token --data-file=-

gcloud secrets create jira-project-key --replication-policy automatic
echo "SEC" | gcloud secrets versions add jira-project-key --data-file=-

# SIEM integration
gcloud secrets create siem-api-key --replication-policy automatic
echo "API_KEY" | gcloud secrets versions add siem-api-key --data-file=-
```

## 💰 Cost Estimation

Since this platform is built entirely on native Serverless architecture, the cost is heavily optimized and strictly **pay-as-you-go**. There is virtually zero idle cost.

### Estimated Monthly Cost (Low/Moderate Traffic): `~$5 - $15 / month`
- **GCP Security Command Center:** Premium tier is usually billed as a % of your total GCP spend. However, Standard tier is free and detects basic misconfigurations. Threat Detection relies on SCC Premium or Audit Logs.
- **Cloud Functions:** 2 Million free invocations/month. Hot path is one invocation per incident (**$0** at lab scale).
- **Cloud Workflows:** Only if legacy Terraform modules are enabled — **not** the application spine (**$0** when unused).
- **Pub/Sub / Eventarc:** 10 GB free messaging per month. Event volume is minimal (**$0**).
- **Cloud Run (Forensics Workers):** Billed per 100 milliseconds of compute. Since forensic containers only spin up during an incident and run for ~5-15 mins, cost is extremely low (**< $2/month**).
- **Threat Intel (VirusTotal/AbuseIPDB):** Free Community API keys limit queries to ~500-1000/day. More than enough for SOAR alerts (**$0**).

*Note: Enabling Organization-level audit logs or operating in a high-attack-volume environment will scale logging and storage costs up proportionally.*

## 📄 License

This project is licensed under the **Apache License 2.0**. See the [LICENSE](LICENSE) file for details.

## Local Validation and Approval Recovery

See [event deduplication and approval lifecycle](docs/INCIDENT_LIFECYCLE.md) for
retry behavior, approval deadlines, stalled execution status, and operational recovery.

Run all Python CI checks with the root virtualenv:

```powershell
.\scripts\check.ps1
# If Nickel is unavailable locally (CI still validates the policy):
.\scripts\check.ps1 --skip-nickel
```

Install developer tools with `python -m pip install -r requirements.txt ruff pip-audit`.
The checker uses the same interpreter for every gate and stops on the first failure.
It runs Ruff lint and format, Bandit, mypy, pytest with coverage, policy export validation,
and dependency audit. Bash users can run `bash scripts/check.sh` with the same flags.

Approval state changes are atomic. Only a pending approval can be claimed for execution;
concurrent or repeated approval requests return HTTP 409. A playbook failure is recorded
as `failed`, not `executed`. Inspect the audit trail and resource state before creating
a new approval after failure; failed or interrupted executions are never replayed automatically.

Transport adapters propagate pipeline errors to their queue triggers. Enable retries and
dead-letter handling in the deployed trigger. AWS SQS mappings use `ReportBatchItemFailures`
to retry only failed records. Apply the Terraform mapping update when deploying this version.


### Internal HTTP integrations and deployment prerequisites

Publish a JSON incident such as `{"incident_id":"case-42","severity_classification":{"severity_level":"HIGH"}}` to the environment's integration events topic. Pub/Sub wraps the base64 data in `message.data`. Each enabled subscription uses OIDC and its own internal HTTP function. Restrict topic publishing to trusted incident producers. Verify the Pub/Sub service agent can mint OIDC tokens for the push identity.

| Target | Fixed operation | Secret Manager IDs, prefixed with the environment and a hyphen |
|---|---|---|
| `slack_notify` | Send incident alert | `slack-webhook-url` |
| `jira_handler` | Create ticket | `jira-url`, `jira-username`, `jira-api-token` |
| `siem_forward` | Forward incident to Splunk | `siem-endpoint`, `siem-api-key` |

Create secrets such as `dev-slack-webhook-url` before enabling each channel. Use HTTPS destinations. Each runtime reads its own secrets at startup. The push identity only needs invocation rights. POST bodies are limited to 512 KiB. Success returns 204. Invalid requests return 4xx and delivery errors return 503. Pub/Sub retries non-acknowledged messages. Duplicate notifications and tickets are possible. Test with a sandbox topic and sandbox destinations before enabling production publishing.

Supply the required `protection` object with full Cloud KMS key names in `compute_key`, `pubsub_key` and `registry_key` plus a separate `access_log_bucket` name. Grant the corresponding service agents encrypt/decrypt on their respective keys. Match key locations to each service and grant the Cloud Storage analytics writer object creation on the log destination. Review VM disk and registry replacement plans before migration.

**Irreversible change** — dev and prod require explicit `confirm_permanent_audit_lock` acknowledgement before applying the 365-day audit bucket lock. A locked retention period cannot be shortened or removed. Terraform also prevents destruction of the audit bucket. Review existing data, retention requirements and cost before approving.
