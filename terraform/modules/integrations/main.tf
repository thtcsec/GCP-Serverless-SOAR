# Enterprise SOAR GCP Integrations Module
# Slack, Jira, and SIEM integrations via Cloud Functions + Secret Manager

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
# Integration Service Account
# ==========================================
resource "google_service_account" "integration_sa" {
  account_id   = "${var.environment}-soar-integrations"
  display_name = "SOAR Pub/Sub push identity"
}

locals {
  integration_secrets = {
    slack = ["SLACK_WEBHOOK_URL"]
    jira  = ["JIRA_URL", "JIRA_USERNAME", "JIRA_API_TOKEN"]
    siem  = ["SIEM_ENDPOINT", "SIEM_API_KEY"]
  }
  enabled = toset(compact([
    var.enable_slack_integration ? "slack" : "",
    var.enable_jira_integration ? "jira" : "",
    var.enable_siem_integration ? "siem" : ""
  ]))
  secret_owners = merge([for channel in local.enabled : {
    for key in local.integration_secrets[channel] : key => channel
  }]...)
}

resource "google_service_account" "runtime" {
  for_each   = local.enabled
  account_id = "${var.environment}-soar-${each.key}"
}

resource "google_secret_manager_secret_iam_member" "integration_secret_accessor" {
  for_each  = local.secret_owners
  project   = var.project_id
  secret_id = "${var.environment}-${lower(replace(each.key, "_", "-"))}"
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.runtime[each.value].email}"
}

# ==========================================
# Source Code Archive
# ==========================================
data "archive_file" "integrations_zip" {
  type        = "zip"
  output_path = "${path.module}/integrations_source.zip"
  # Package only runtime code and dependencies, excluding local credentials and state.
  dynamic "source" {
    for_each = fileset("${path.module}/../../../src", "**/*.py")
    content {
      filename = "src/${source.value}"
      content  = file("${path.module}/../../../src/${source.value}")
    }
  }
  source {
    filename = "config/soar_policy.json"
    content  = file("${path.module}/../../../config/soar_policy.json")
  }
  source {
    filename = "requirements.txt"
    content  = file("${path.module}/../../../src/requirements.txt")
  }
  source {
    filename = "main.py"
    content  = file("${path.module}/../../../src/main.py")
  }
}

resource "google_storage_bucket" "integrations_source" {
  logging {
    log_bucket        = var.protection.access_log_bucket
    log_object_prefix = "${var.project_id}/integrations_source"
  }
  name                        = "${var.project_id}-soar-integrations-src-${var.environment}"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  lifecycle_rule {
    condition {
      days_since_noncurrent_time = 30
    }
    action {
      type = "Delete"
    }
  }

  labels = merge(var.labels, { purpose = "integrations-source" })
}

resource "google_storage_bucket_object" "integrations_archive" {
  name   = "integrations-${data.archive_file.integrations_zip.output_sha256}.zip"
  bucket = google_storage_bucket.integrations_source.name
  source = data.archive_file.integrations_zip.output_path
}

# ==========================================
# Slack Notifier Cloud Function
# ==========================================
resource "google_cloudfunctions2_function" "slack_notifier" {
  depends_on = [google_secret_manager_secret_iam_member.integration_secret_accessor]
  count      = var.enable_slack_integration ? 1 : 0
  name       = "${var.environment}-soar-slack-notifier"
  location   = var.region

  build_config {
    runtime     = "python312"
    entry_point = "slack_notify"
    source {
      storage_source {
        bucket = google_storage_bucket.integrations_source.name
        object = google_storage_bucket_object.integrations_archive.name
      }
    }
  }

  service_config {
    ingress_settings      = "ALLOW_INTERNAL_ONLY"
    max_instance_count    = 5
    min_instance_count    = 0
    available_memory      = "256M"
    timeout_seconds       = 60
    service_account_email = google_service_account.runtime["slack"].email
    dynamic "secret_environment_variables" {
      for_each = toset(local.integration_secrets["slack"])
      content {
        key        = secret_environment_variables.value
        project_id = var.project_id
        secret     = google_secret_manager_secret_iam_member.integration_secret_accessor[secret_environment_variables.value].secret_id
        version    = "latest"
      }
    }

    environment_variables = {
      PROJECT_ID  = var.project_id
      ENVIRONMENT = var.environment
      LOG_LEVEL   = "INFO"
    }
  }

  labels = merge(var.labels, { purpose = "slack-notifications" })
}

# ==========================================
# Jira Manager Cloud Function
# ==========================================
resource "google_cloudfunctions2_function" "jira_manager" {
  depends_on = [google_secret_manager_secret_iam_member.integration_secret_accessor]
  count      = var.enable_jira_integration ? 1 : 0
  name       = "${var.environment}-soar-jira-manager"
  location   = var.region

  build_config {
    runtime     = "python312"
    entry_point = "jira_handler"
    source {
      storage_source {
        bucket = google_storage_bucket.integrations_source.name
        object = google_storage_bucket_object.integrations_archive.name
      }
    }
  }

  service_config {
    ingress_settings      = "ALLOW_INTERNAL_ONLY"
    max_instance_count    = 5
    min_instance_count    = 0
    available_memory      = "256M"
    timeout_seconds       = 120
    service_account_email = google_service_account.runtime["jira"].email
    dynamic "secret_environment_variables" {
      for_each = toset(local.integration_secrets["jira"])
      content {
        key        = secret_environment_variables.value
        project_id = var.project_id
        secret     = google_secret_manager_secret_iam_member.integration_secret_accessor[secret_environment_variables.value].secret_id
        version    = "latest"
      }
    }

    environment_variables = {
      PROJECT_ID  = var.project_id
      ENVIRONMENT = var.environment
      LOG_LEVEL   = "INFO"
    }
  }

  labels = merge(var.labels, { purpose = "jira-ticket-management" })
}

# ==========================================
# SIEM Forwarder Cloud Function
# ==========================================
resource "google_cloudfunctions2_function" "siem_forwarder" {
  depends_on = [google_secret_manager_secret_iam_member.integration_secret_accessor]
  count      = var.enable_siem_integration ? 1 : 0
  name       = "${var.environment}-soar-siem-forwarder"
  location   = var.region

  build_config {
    runtime     = "python312"
    entry_point = "siem_forward"
    source {
      storage_source {
        bucket = google_storage_bucket.integrations_source.name
        object = google_storage_bucket_object.integrations_archive.name
      }
    }
  }

  service_config {
    ingress_settings      = "ALLOW_INTERNAL_ONLY"
    max_instance_count    = 10
    min_instance_count    = 0
    available_memory      = "256M"
    timeout_seconds       = 120
    service_account_email = google_service_account.runtime["siem"].email
    dynamic "secret_environment_variables" {
      for_each = toset(local.integration_secrets["siem"])
      content {
        key        = secret_environment_variables.value
        project_id = var.project_id
        secret     = google_secret_manager_secret_iam_member.integration_secret_accessor[secret_environment_variables.value].secret_id
        version    = "latest"
      }
    }

    environment_variables = {
      PROJECT_ID  = var.project_id
      ENVIRONMENT = var.environment
      LOG_LEVEL   = "INFO"
    }
  }

  labels = merge(var.labels, { purpose = "siem-data-forwarding" })
}

# ==========================================
# Eventarc Triggers — fire on SOAR workflow events
# ==========================================
resource "google_pubsub_topic" "integration_events" {
  kms_key_name = var.protection.pubsub_key
  name         = "${var.environment}-soar-integration-events"

  labels = merge(var.labels, { purpose = "integration-events" })
}

# Push to Slack on all SOAR events
resource "google_pubsub_subscription" "slack_push" {
  depends_on = [google_cloud_run_service_iam_member.slack_push]
  count      = var.enable_slack_integration ? 1 : 0
  name       = "${var.environment}-soar-slack-push"
  topic      = google_pubsub_topic.integration_events.name

  push_config {
    push_endpoint = google_cloudfunctions2_function.slack_notifier[0].service_config[0].uri
    oidc_token {
      service_account_email = google_service_account.integration_sa.email
    }
  }

  ack_deadline_seconds = 60

  labels = merge(var.labels, { purpose = "slack-push" })
}

# Push to Jira on incident events
resource "google_pubsub_subscription" "jira_push" {
  depends_on = [google_cloud_run_service_iam_member.jira_push]
  count      = var.enable_jira_integration ? 1 : 0
  name       = "${var.environment}-soar-jira-push"
  topic      = google_pubsub_topic.integration_events.name

  push_config {
    push_endpoint = google_cloudfunctions2_function.jira_manager[0].service_config[0].uri
    oidc_token {
      service_account_email = google_service_account.integration_sa.email
    }
  }

  ack_deadline_seconds = 120

  labels = merge(var.labels, { purpose = "jira-push" })
}

# Push all events to SIEM
resource "google_pubsub_subscription" "siem_push" {
  depends_on = [google_cloud_run_service_iam_member.siem_push]
  count      = var.enable_siem_integration ? 1 : 0
  name       = "${var.environment}-soar-siem-push"
  topic      = google_pubsub_topic.integration_events.name

  push_config {
    push_endpoint = google_cloudfunctions2_function.siem_forwarder[0].service_config[0].uri
    oidc_token {
      service_account_email = google_service_account.integration_sa.email
    }
  }

  ack_deadline_seconds = 120

  labels = merge(var.labels, { purpose = "siem-push" })
}

resource "google_cloud_run_service_iam_member" "slack_push" {
  count    = var.enable_slack_integration ? 1 : 0
  project  = var.project_id
  location = var.region
  service  = google_cloudfunctions2_function.slack_notifier[0].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.integration_sa.email}"
}

resource "google_cloud_run_service_iam_member" "jira_push" {
  count    = var.enable_jira_integration ? 1 : 0
  project  = var.project_id
  location = var.region
  service  = google_cloudfunctions2_function.jira_manager[0].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.integration_sa.email}"
}

resource "google_cloud_run_service_iam_member" "siem_push" {
  count    = var.enable_siem_integration ? 1 : 0
  project  = var.project_id
  location = var.region
  service  = google_cloudfunctions2_function.siem_forwarder[0].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.integration_sa.email}"
}
