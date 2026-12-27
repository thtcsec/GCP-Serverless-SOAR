# GCP Serverless SOAR migration from v2 to v3.0.0

This release changes infrastructure inputs, permissions and event delivery. Use an isolated sandbox first. Keep the v2 deployment available while testing.

### Upgrading from RC1

Provision service-specific KMS keys and an access-log destination before planning. Review permanent retention locks separately. No live deployment was verified. Verify the new checksum and inspect `config/soar_policy.json` inside the archive. The responder and integration Terraform archives now include the same runtime policy as the release ZIP. Replay representative events with your protected resource names and inspect approval decisions. Keep the previous artifact and policy together for rollback.

## 1. Preserve the current deployment

Record the active revision, resource IDs, backend, workspace and region. Back up state securely. Keep pending approvals and event records intact. Reconcile any existing infrastructure missing from state before planning. Do not run the legacy deployment scripts for a preview. They can apply changes.

Download `soar-function-v3.0.0.zip` and `SHA256SUMS` from the same release. In the download directory run `sha256sum -c SHA256SUMS` before extracting the archive.

## 2. Prepare the project and artifacts

Use the intended project and Application Default Credentials. Check access to Cloud Resource Manager, IAM, Compute Engine, Cloud KMS, Firestore, Pub/Sub, Eventarc, Cloud Functions, Cloud Run, Cloud Build, Artifact Registry and Logging. Enable Secret Manager for configured integrations. Verify the location and ownership of the default Firestore database.

Set `project_id`, `region`, `zone` and `protection` in private inputs. Supply full CryptoKey resource names in `compute_key`, `pubsub_key` and `registry_key`. Grant the corresponding service agents encrypt/decrypt rights on their own keys. Use a separate `access_log_bucket` with log delivery permissions. Check for disk and repository replacements. Provision VM access through OS Login or instance keys before project SSH keys are blocked.

Dev and prod need existing worker images and `worker_digests` for message processing, isolation and forensics. Reconcile any pre-existing registry with Terraform state.

**Irreversible retention change.** Dev and prod require `confirm_permanent_audit_lock`. A locked 365-day audit retention period cannot be shortened or removed. Stop until cost, retention and data ownership are approved. Terraform prevents destruction of this bucket.

## 3. Migrate event delivery

The ZIP contains top-level `main.py`, `requirements.txt` and the `src/` package. Preserve that layout. Verify the Cloud Run invoker grants for the dedicated Eventarc identity. The SCC target is `soar_responder`. Optional IAM and Storage audit triggers filter key creation and object reads. Verify Data Access logging for reads.

Replace the old integration secret allowlist with channel-specific Secret Manager IDs. Prefix each ID with the environment and a hyphen, for example `dev-slack-webhook-url`. The primary responder uses the separate `slack_webhook_secret_id` input.

| HTTP target | Secret ID suffixes |
|---|---|
| `slack_notify` | `slack-webhook-url` |
| `jira_handler` | `jira-url`, `jira-username`, `jira-api-token` |
| `siem_forward` | `siem-endpoint`, `siem-api-key` |

Use trusted publishers, internal ingress and authenticated Pub/Sub push. Verify the Pub/Sub service agent can mint OIDC tokens. The integrations accept a base64 JSON incident in `message.data` with a non-empty string `incident_id`. A failed acknowledgement can result in duplicate external deliveries.

## 4. Preview, verify and roll back

The root uses local state. Environment stacks use separate GCS backends. From the repository root:

```bash
terraform -chdir=terraform init -input=false -lockfile=readonly
terraform -chdir=terraform plan -input=false -detailed-exitcode -var-file=/absolute/path/lab.tfvars
```

Review replacements and IAM changes before any deployment. In a separately approved sandbox, replay a wrapped critical SCC finding twice. Verify one pending approval and no containment. Test each enabled integration with sandbox endpoints and check the HTTP acknowledgement.

For rollback, pause delivery, retain subscriptions and reconcile pending records before restoring the previous function package and compatible trigger identities. Keep the original keys and required secret versions. A code rollback cannot reverse Bucket Lock.
