# Production Environment Configuration
terraform {
  required_version = ">= 1.0"

  backend "gcs" {
    bucket = "soar-tf-state-prod"
    prefix = "terraform/state"
  }

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

# ==========================================
# Root infra (network, security, compute, function - single module)
# ==========================================
module "infra" {
  protection              = var.protection
  slack_webhook_secret_id = var.slack_webhook_secret_id
  response_buckets        = var.response_buckets
  source                  = "../../"

  project_id = var.project_id
  region     = var.region
  zone       = var.zone
}

# ==========================================
# Security Enterprise (from modules/)
# ==========================================
module "security_enterprise" {
  confirm_permanent_audit_lock = var.confirm_permanent_audit_lock
  protection                   = var.protection
  source                       = "../../modules/security"

  environment = var.environment
  project_id  = var.project_id
  region      = var.region

  enable_cross_project_access = var.enable_cross_project_access
  target_project_ids          = var.target_project_ids
  org_id                      = var.org_id

  labels = var.labels
}

# ==========================================
# Enterprise Modules
# ==========================================
module "workflows" {
  source = "../../modules/workflows"

  environment             = var.environment
  project_id              = var.project_id
  region                  = var.region
  approval_wait_time      = var.approval_wait_time
  isolation_firewall_name = module.infra.isolation_firewall_name
  labels                  = var.labels
}

module "queues" {
  protection = var.protection
  source     = "../../modules/queues"

  environment             = var.environment
  project_id              = var.project_id
  region                  = var.region
  message_processor_image = "${var.region}-docker.pkg.dev/${var.project_id}/soar-containers/message-processor@${var.worker_digests.message_processor}"
  labels                  = var.labels
}

module "containers" {
  protection = var.protection
  source     = "../../modules/containers"

  environment             = var.environment
  project_id              = var.project_id
  region                  = var.region
  isolation_worker_image  = "${var.region}-docker.pkg.dev/${var.project_id}/soar-containers/isolation-worker@${var.worker_digests.isolation_worker}"
  forensics_worker_image  = "${var.region}-docker.pkg.dev/${var.project_id}/soar-containers/forensics-worker@${var.worker_digests.forensics_worker}"
  isolation_firewall_name = module.infra.isolation_firewall_name
  labels                  = var.labels
}

module "integrations" {
  protection = var.protection
  source     = "../../modules/integrations"

  environment              = var.environment
  project_id               = var.project_id
  region                   = var.region
  enable_slack_integration = var.enable_slack_integration
  enable_jira_integration  = var.enable_jira_integration
  enable_siem_integration  = var.enable_siem_integration
  labels                   = var.labels
}

variable "worker_digests" {
  description = "Approved sha256 digests for each Artifact Registry image"
  type = object({
    message_processor = string
    isolation_worker  = string
    forensics_worker  = string
  })
  validation {
    condition     = alltrue([for digest in values(var.worker_digests) : can(regex("^sha256:[0-9a-f]{64}$", digest))])
    error_message = "Supply an immutable sha256 digest for each worker."
  }
}

variable "slack_webhook_secret_id" {
  type    = string
  default = null
}

variable "response_buckets" {
  type    = set(string)
  default = []
}
