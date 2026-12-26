# Pub/Sub Topic to receive Security Command Center findings
resource "google_pubsub_topic" "scc_findings_topic" {
  kms_key_name = var.protection.pubsub_key
  name         = "scc-high-severity-findings"
}

# Note: Security Command Center requires Organization-level access to configure Continuous Exports via Terraform
# For this lab, we assume the user has configured SCC to export to this topic manually or via org-level TF.
# We will create the topic here for the function to listen to.

# Service Account for the SOAR Cloud Function
resource "google_service_account" "soar_function_sa" {
  account_id   = "soar-responder-sa"
  display_name = "SOAR Responder Service Account"
}

# The responder can disable keys but cannot grant roles or mint credentials.
resource "google_project_iam_custom_role" "responder" {
  project = var.project_id
  role_id = "soarIncidentResponder"
  title   = "SOAR incident responder"
  permissions = [
    "compute.zoneOperations.get",
    "compute.snapshots.create", "compute.snapshots.get",
    "compute.globalOperations.get",
    "logging.logEntries.list"
  ]
}

resource "google_project_iam_member" "responder" {
  project = var.project_id
  role    = google_project_iam_custom_role.responder.name
  member  = "serviceAccount:${google_service_account.soar_function_sa.email}"
}

# Do not send alerts back into the finding trigger.
resource "google_pubsub_topic" "responder_alerts" {
  kms_key_name = var.protection.pubsub_key
  name         = "soar-responder-alerts"
}

resource "google_pubsub_topic_iam_member" "publish_alerts" {
  topic  = google_pubsub_topic.responder_alerts.name
  role   = "roles/pubsub.publisher"
  member = "serviceAccount:${google_service_account.soar_function_sa.email}"
}

variable "response_buckets" {
  type        = set(string)
  default     = []
  description = "Explicit GCS buckets eligible for storage containment"
}

resource "google_project_iam_custom_role" "storage_response" {
  project     = var.project_id
  role_id     = "soarStorageResponse"
  title       = "SOAR bucket protection"
  permissions = ["storage.buckets.get", "storage.buckets.update", "storage.buckets.getIamPolicy", "storage.buckets.setIamPolicy"]
}

resource "google_storage_bucket_iam_member" "storage_response" {
  for_each = var.response_buckets
  bucket   = each.value
  role     = google_project_iam_custom_role.storage_response.name
  member   = "serviceAccount:${google_service_account.soar_function_sa.email}"
}

# Instance changes and disk reads are limited to the lab VM and its boot disk.
resource "google_project_iam_custom_role" "lab_compute" {
  project     = var.project_id
  role_id     = "soarLabCompute"
  title       = "SOAR lab compute containment"
  permissions = ["compute.instances.get", "compute.instances.setTags", "compute.instances.setServiceAccount", "compute.instances.setMetadata", "compute.instances.stop", "compute.disks.createSnapshot"]
}

resource "google_project_iam_member" "lab_compute" {
  project = var.project_id
  role    = google_project_iam_custom_role.lab_compute.name
  member  = "serviceAccount:${google_service_account.soar_function_sa.email}"
  condition {
    title      = "LabResourcesOnly"
    expression = "resource.name in ['projects/${var.project_id}/zones/${var.zone}/instances/${google_compute_instance.target_vm.name}', 'projects/${var.project_id}/zones/${var.zone}/disks/${basename(google_compute_instance.target_vm.boot_disk[0].source)}']"
  }
}

resource "google_project_iam_custom_role" "disable_keys" {
  project     = var.project_id
  role_id     = "soarDisableKeys"
  title       = "SOAR managed account key containment"
  permissions = ["iam.serviceAccountKeys.list", "iam.serviceAccountKeys.disable"]
}

resource "google_service_account_iam_member" "disable_keys" {
  service_account_id = google_service_account.vm_sa.name
  role               = google_project_iam_custom_role.disable_keys.name
  member             = "serviceAccount:${google_service_account.soar_function_sa.email}"
}
