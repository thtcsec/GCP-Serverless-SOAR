# Enterprise SOAR GCP Security Module
# Cross-project security architecture with SA impersonation

terraform {
  required_version = ">= 1.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

# ==========================================
# Central SOAR Service Account
# ==========================================
resource "google_service_account" "soar_central_sa" {
  account_id   = "${var.environment}-soar-central-sa"
  display_name = "SOAR Central Execution Service Account"
  description  = "Central SOAR service account with cross-project incident response capabilities"
}

# ==========================================
# Central SOAR SA — Project-Level Permissions
# ==========================================

# Logging — write structured logs
resource "google_project_iam_member" "soar_log_writer" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${google_service_account.soar_central_sa.email}"
}

# ==========================================
# Cross-Project Responder Service Account
# ==========================================
resource "google_service_account" "soar_cross_project_sa" {
  count        = var.enable_cross_project_access ? 1 : 0
  account_id   = "${var.environment}-soar-cross-project"
  display_name = "SOAR Cross-Project Responder"
  description  = "Service account for cross-project incident response via SA impersonation"
}

# Allow central SA to impersonate the cross-project SA
resource "google_service_account_iam_member" "cross_project_impersonation" {
  count              = var.enable_cross_project_access ? 1 : 0
  service_account_id = google_service_account.soar_cross_project_sa[0].name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:${google_service_account.soar_central_sa.email}"
}

# ==========================================
# Cross-Project IAM Bindings
# Grant the cross-project SA permissions on target projects
# ==========================================
resource "google_project_iam_custom_role" "target_response" {
  for_each = var.enable_cross_project_access ? toset(var.target_project_ids) : toset([])
  project  = each.value
  role_id  = "soarTarget_${var.environment}"
  title    = "SOAR cross-project response"
  permissions = [
    "compute.instances.get", "compute.instances.setTags", "compute.instances.stop",
    "compute.disks.createSnapshot", "compute.snapshots.create", "compute.zoneOperations.get",
    "iam.serviceAccountKeys.list", "iam.serviceAccountKeys.disable"
  ]
}

resource "google_project_iam_member" "target_response" {
  for_each = google_project_iam_custom_role.target_response
  project  = each.key
  role     = each.value.name
  member   = "serviceAccount:${google_service_account.soar_cross_project_sa[0].email}"
}

# ==========================================
# Centralized Logging Bucket
# ==========================================
resource "google_storage_bucket" "central_logs" {
  retention_policy {
    retention_period = 31536000
    is_locked        = true
  }
  lifecycle {
    prevent_destroy = true
    precondition {
      condition     = var.confirm_permanent_audit_lock
      error_message = "Review the irreversible 365-day audit bucket lock before opting in."
    }
  }
  logging {
    log_bucket        = var.protection.access_log_bucket
    log_object_prefix = "${var.project_id}/central_logs"
  }
  name          = "${var.project_id}-soar-central-logs-${var.environment}"
  location      = var.region
  storage_class = "STANDARD"

  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"


  versioning {
    enabled = true
  }

  lifecycle_rule {
    condition {
      age = 365
    }
    action {
      type = "Delete"
    }
  }

  labels = merge(
    var.labels,
    {
      environment = var.environment
      purpose     = "centralized-logging"
    }
  )
}

# ==========================================
# Log Sink — route SOAR-related audit logs to bucket
# ==========================================
resource "google_logging_project_sink" "soar_audit_sink" {
  name        = "${var.environment}-soar-audit-log-sink"
  destination = "storage.googleapis.com/${google_storage_bucket.central_logs.name}"

  filter = <<-EOT
    resource.type="cloud_function" OR
    resource.type="cloud_run_revision" OR
    resource.type="workflows.googleapis.com/Workflow" OR
    protoPayload.serviceName="compute.googleapis.com" OR
    protoPayload.serviceName="iam.googleapis.com"
  EOT

  unique_writer_identity = true
}

# Grant the log sink writer access to the bucket
resource "google_storage_bucket_iam_member" "sink_writer" {
  bucket = google_storage_bucket.central_logs.name
  role   = "roles/storage.objectCreator"
  member = google_logging_project_sink.soar_audit_sink.writer_identity
}

# ==========================================
# Event Threat Detection (ETD) via SCC
# ETD is part of SCC Premium. We enable the required API
# and create a notification config to route ETD findings to Pub/Sub.
# ==========================================

# Enable Security Command Center API
resource "google_project_service" "securitycenter_api" {
  project = var.project_id
  service = "securitycenter.googleapis.com"

  disable_dependent_services = false
  disable_on_destroy         = false
}

# Enable Event Threat Detection API
resource "google_project_service" "etd_api" {
  project = var.project_id
  service = "eventarc.googleapis.com"

  disable_dependent_services = false
  disable_on_destroy         = false
}

# Pub/Sub topic for ETD findings
resource "google_pubsub_topic" "etd_findings" {
  kms_key_name = var.protection.pubsub_key
  name         = "${var.environment}-soar-etd-findings"
  project      = var.project_id

  labels = merge(
    var.labels,
    {
      environment = var.environment
      purpose     = "etd-findings"
    }
  )
}

# SCC Notification Config — routes ETD findings to Pub/Sub
# NOTE: Requires Organization-level SCC or project-level SCC Premium
resource "google_scc_project_notification_config" "etd_notifications" {
  config_id    = "${var.environment}-etd-findings"
  project      = var.project_id
  description  = "Route Event Threat Detection findings to Pub/Sub"
  pubsub_topic = google_pubsub_topic.etd_findings.id

  streaming_config {
    filter = "category=\"MALWARE\" OR category=\"CRYPTO_MINING\" OR category=\"BRUTE_FORCE\" OR category=\"PERSISTENCE\" OR category=\"INITIAL_ACCESS\" OR category=\"DEFENSE_EVASION\""
  }

  depends_on = [google_project_service.securitycenter_api]
}

# Grant Cloud Monitoring metrics writer role to SOAR SA
resource "google_project_iam_member" "soar_monitoring_writer" {
  project = var.project_id
  role    = "roles/monitoring.metricWriter"
  member  = "serviceAccount:${google_service_account.soar_central_sa.email}"
}

# Grant Cloud Trace agent role to SOAR SA
resource "google_project_iam_member" "soar_trace_agent" {
  project = var.project_id
  role    = "roles/cloudtrace.agent"
  member  = "serviceAccount:${google_service_account.soar_central_sa.email}"
}
