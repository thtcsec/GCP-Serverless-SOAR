variable "project_id" {
  description = "The GCP Project ID where resources will be deployed"
  type        = string
}

variable "region" {
  description = "The GCP region to deploy resources in"
  type        = string
  default     = "us-central1"
}

variable "zone" {
  description = "The GCP zone for the Compute Engine instance"
  type        = string
  default     = "us-central1-a"
}

variable "slack_webhook_secret_id" {
  description = "Existing Secret Manager secret ID for the Slack webhook. Never supply a webhook URL."
  type        = string
  default     = null
  validation {
    condition     = var.slack_webhook_secret_id == null ? true : can(regex("^[a-zA-Z0-9_-]+$", var.slack_webhook_secret_id))
    error_message = "Expected a Secret Manager secret ID."
  }
}

variable "forensic_jump_host_ip" {
  description = "The IP address (CIDR) of the SOC team's jump shell. Used to SSH into isolated VMs."
  type        = string
  default     = null
  validation {
    condition     = var.forensic_jump_host_ip == null ? true : can(cidrnetmask(var.forensic_jump_host_ip)) && endswith(var.forensic_jump_host_ip, "/32")
    error_message = "Specify a single trusted IPv4 jump host (/32), or null to disable SSH."
  }
}

variable "function_max_instances" {
  description = "Max instances per Cloud Function for scaling"
  type        = number
  default     = 1
}

variable "function_min_instances" {
  description = "Min instances kept warm for Cloud Functions"
  type        = number
  default     = 0
}

variable "function_memory" {
  description = "Memory for Cloud Functions"
  type        = string
  default     = "512M"
}

variable "function_timeout_seconds" {
  description = "Timeout in seconds for Cloud Functions"
  type        = number
  default     = 60
}

variable "notification_channels" {
  description = "List of Cloud Monitoring notification channel IDs for alert policies"
  type        = list(string)
  default     = []
}

variable "enable_audit_log_responders" {
  description = "Deploy optional IAM/Storage audit-log Cloud Functions (same handle_event spine). Off by default for lab cost."
  type        = bool
  default     = false
}

variable "lab_mock_intel" {
  description = "When true, ThreatIntelService returns deterministic mock scores (lab/demo only)."
  type        = bool
  default     = false
}

variable "enable_custom_metric_alerts" {
  description = "Enable alerts on custom soar/* metrics (requires metric descriptors to exist)."
  type        = bool
  default     = false
}
