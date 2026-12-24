variable "environment" {
  description = "Environment name (dev, staging, prod)"
  type        = string
}

variable "project_id" {
  description = "GCP project ID"
  type        = string
}

variable "region" {
  description = "GCP region"
  type        = string
  default     = "us-central1"
}

variable "message_processor_image" {
  description = "Container image for message processor"
  type        = string
  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.message_processor_image))
    error_message = "Use an immutable image reference."
  }
}

variable "labels" {
  description = "Common labels to apply to all resources"
  type        = map(string)
  default = {
    project     = "soar"
    managed-by  = "terraform"
    environment = "production"
  }
}
