# Archive the function source code
data "archive_file" "function_zip" {
  type        = "zip"
  output_path = "${path.module}/soar_function.zip"
  # Package only runtime code and dependencies, excluding local credentials and state.
  dynamic "source" {
    for_each = fileset("${path.module}/../src", "**/*.py")
    content {
      filename = "src/${source.value}"
      content  = file("${path.module}/../src/${source.value}")
    }
  }
  source {
    filename = "config/soar_policy.json"
    content  = file("${path.module}/../config/soar_policy.json")
  }
  source {
    filename = "requirements.txt"
    content  = file("${path.module}/../src/requirements.txt")
  }
  source {
    filename = "main.py"
    content  = file("${path.module}/../src/main.py")
  }
}

# Create a Cloud Storage bucket for the function source code
resource "google_storage_bucket" "function_bucket" {
  logging {
    log_bucket        = var.protection.access_log_bucket
    log_object_prefix = "${var.project_id}/function_bucket"
  }
  name     = "${var.project_id}-soar-functions-src"
  location = var.region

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
}

# Upload the ZIP to the bucket
resource "google_storage_bucket_object" "function_archive" {
  name   = "soar-source-${data.archive_file.function_zip.output_sha256}.zip"
  bucket = google_storage_bucket.function_bucket.name
  source = data.archive_file.function_zip.output_path
}

# Deploy the Cloud Function (2nd Gen) — primary Pub/Sub entry → handle_event()
resource "google_cloudfunctions2_function" "soar_responder_function" {
  name        = "soar-incident-responder"
  location    = var.region
  description = "Unified SOAR incident handler — delegates to handlers.handle_event pipeline"

  depends_on = [
    google_secret_manager_secret_iam_member.slack_webhook,
    google_project_iam_member.trigger_receiver,
    google_project_iam_member.soar_firestore_user
  ]

  build_config {
    runtime     = "python312"
    entry_point = "soar_responder"
    source {
      storage_source {
        bucket = google_storage_bucket.function_bucket.name
        object = google_storage_bucket_object.function_archive.name
      }
    }
  }

  service_config {
    ingress_settings      = "ALLOW_INTERNAL_ONLY"
    max_instance_count    = var.function_max_instances
    min_instance_count    = var.function_min_instances
    available_memory      = var.function_memory
    timeout_seconds       = var.function_timeout_seconds
    service_account_email = google_service_account.soar_function_sa.email

    dynamic "secret_environment_variables" {
      for_each = var.slack_webhook_secret_id == null ? [] : [var.slack_webhook_secret_id]
      content {
        key        = "SLACK_WEBHOOK_URL"
        project_id = var.project_id
        secret     = secret_environment_variables.value
        version    = "latest"
      }
    }

    environment_variables = merge(local.approval_env, {
      GCP_ZONE       = var.zone
      GCP_REGION     = var.region
      LAB_MOCK_INTEL = var.lab_mock_intel ? "true" : "false"
      PROJECT_ID     = var.project_id
    })
  }

  event_trigger {
    service_account_email = google_service_account.event_trigger.email
    trigger_region        = var.region
    event_type            = "google.cloud.pubsub.topic.v1.messagePublished"
    pubsub_topic          = google_pubsub_topic.scc_findings_topic.id
    retry_policy          = "RETRY_POLICY_DO_NOT_RETRY"
  }
}

# Optional audit-log responders (same pipeline; off by default for lab cost)
resource "google_cloudfunctions2_function" "sa_soar_responder_function" {
  count       = var.enable_audit_log_responders ? 1 : 0
  name        = "sa-soar-incident-responder"
  location    = var.region
  description = "SOAR adapter for IAM audit logs → handle_event()"

  depends_on = [
    google_secret_manager_secret_iam_member.slack_webhook,
    google_project_iam_member.trigger_receiver,
    google_project_iam_member.soar_firestore_user
  ]

  build_config {
    runtime     = "python312"
    entry_point = "sa_compromise_responder"
    source {
      storage_source {
        bucket = google_storage_bucket.function_bucket.name
        object = google_storage_bucket_object.function_archive.name
      }
    }
  }

  service_config {
    ingress_settings      = "ALLOW_INTERNAL_ONLY"
    max_instance_count    = var.function_max_instances
    min_instance_count    = var.function_min_instances
    available_memory      = var.function_memory
    timeout_seconds       = var.function_timeout_seconds
    service_account_email = google_service_account.soar_function_sa.email

    dynamic "secret_environment_variables" {
      for_each = var.slack_webhook_secret_id == null ? [] : [var.slack_webhook_secret_id]
      content {
        key        = "SLACK_WEBHOOK_URL"
        project_id = var.project_id
        secret     = secret_environment_variables.value
        version    = "latest"
      }
    }

    environment_variables = merge(local.approval_env, {
      GCP_ZONE       = var.zone
      GCP_REGION     = var.region
      PROJECT_ID     = var.project_id
      ALERT_TOPIC    = google_pubsub_topic.responder_alerts.name
      LAB_MOCK_INTEL = var.lab_mock_intel ? "true" : "false"
    })
  }

  event_trigger {
    service_account_email = google_service_account.event_trigger.email
    trigger_region        = var.region
    event_type            = "google.cloud.audit.log.v1.written"
    retry_policy          = "RETRY_POLICY_DO_NOT_RETRY"
    event_filters {
      attribute = "serviceName"
      value     = "iam.googleapis.com"
    }
    event_filters {
      attribute = "methodName"
      value     = "google.iam.admin.v1.CreateServiceAccountKey"
    }
  }
}

resource "google_cloudfunctions2_function" "storage_soar_responder_function" {
  count       = var.enable_audit_log_responders ? 1 : 0
  name        = "storage-soar-incident-responder"
  location    = var.region
  description = "SOAR adapter for Storage audit logs → handle_event()"

  depends_on = [
    google_secret_manager_secret_iam_member.slack_webhook,
    google_project_iam_member.trigger_receiver,
    google_project_iam_member.soar_firestore_user
  ]

  build_config {
    runtime     = "python312"
    entry_point = "storage_exfil_responder"
    source {
      storage_source {
        bucket = google_storage_bucket.function_bucket.name
        object = google_storage_bucket_object.function_archive.name
      }
    }
  }

  service_config {
    ingress_settings      = "ALLOW_INTERNAL_ONLY"
    max_instance_count    = var.function_max_instances
    min_instance_count    = var.function_min_instances
    available_memory      = var.function_memory
    timeout_seconds       = var.function_timeout_seconds
    service_account_email = google_service_account.soar_function_sa.email

    dynamic "secret_environment_variables" {
      for_each = var.slack_webhook_secret_id == null ? [] : [var.slack_webhook_secret_id]
      content {
        key        = "SLACK_WEBHOOK_URL"
        project_id = var.project_id
        secret     = secret_environment_variables.value
        version    = "latest"
      }
    }

    environment_variables = merge(local.approval_env, {
      GCP_ZONE               = var.zone
      GCP_REGION             = var.region
      PROJECT_ID             = var.project_id
      ALERT_TOPIC            = google_pubsub_topic.responder_alerts.name
      EXFILTRATION_THRESHOLD = "10737418240"
      LAB_MOCK_INTEL         = var.lab_mock_intel ? "true" : "false"
    })
  }

  event_trigger {
    service_account_email = google_service_account.event_trigger.email
    trigger_region        = var.region
    event_type            = "google.cloud.audit.log.v1.written"
    retry_policy          = "RETRY_POLICY_DO_NOT_RETRY"
    event_filters {
      attribute = "serviceName"
      value     = "storage.googleapis.com"
    }
    event_filters {
      attribute = "methodName"
      value     = "storage.objects.get"
    }
  }
}

resource "google_secret_manager_secret_iam_member" "slack_webhook" {
  count     = var.slack_webhook_secret_id == null ? 0 : 1
  project   = var.project_id
  secret_id = var.slack_webhook_secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.soar_function_sa.email}"
}

# The delivery identity can invoke only these services. It has no response credentials.
resource "google_service_account" "event_trigger" {
  account_id   = "soar-eventarc"
  display_name = "SOAR Eventarc delivery"
}

resource "google_project_iam_member" "trigger_receiver" {
  project = var.project_id
  role    = "roles/eventarc.eventReceiver"
  member  = "serviceAccount:${google_service_account.event_trigger.email}"
}

resource "google_cloud_run_service_iam_member" "trigger_invoker" {
  for_each = merge(
    { findings = google_cloudfunctions2_function.soar_responder_function.name },
    var.enable_audit_log_responders ? {
      iam     = google_cloudfunctions2_function.sa_soar_responder_function[0].name
      storage = google_cloudfunctions2_function.storage_soar_responder_function[0].name
    } : {}
  )
  project  = var.project_id
  location = var.region
  service  = each.value
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.event_trigger.email}"
}
