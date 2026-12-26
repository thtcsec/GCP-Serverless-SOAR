variable "protection" {
  description = "Pre-provisioned service-specific Cloud KMS key IDs and separate GCS usage log destination"
  type = object({
    compute_key       = string
    pubsub_key        = string
    registry_key      = string
    access_log_bucket = string
  })
  nullable = false
  validation {
    condition     = alltrue([for key in [var.protection.compute_key, var.protection.pubsub_key, var.protection.registry_key] : can(regex("^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+$", key))]) && length(trimspace(var.protection.access_log_bucket)) > 2
    error_message = "Supply full KMS resource names and a dedicated usage log bucket."
  }
}

variable "confirm_permanent_audit_lock" {
  type        = bool
  description = "Explicitly acknowledge irreversible 365-day GCS Bucket Lock"
  nullable    = false
}
