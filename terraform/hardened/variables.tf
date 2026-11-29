variable "region" {
  description = "AWS region for the lab"
  type        = string
  default     = "us-east-1"
}

variable "admin_cidr" {
  description = "Trusted CIDR allowed to SSH, e.g. your home IP as x.x.x.x/32"
  type        = string
  default     = "192.0.2.10/32" # RFC 5737 placeholder - replace with your IP

  validation {
    condition     = var.admin_cidr != "0.0.0.0/0"
    error_message = "admin_cidr must not be 0.0.0.0/0 - that is the misconfiguration this lab fixes."
  }
}

variable "alert_email" {
  description = "Email for security alerts (confirm the SNS subscription email). Leave empty to skip."
  type        = string
  default     = ""
}

variable "log_retention_days" {
  description = "Days to keep CloudTrail and S3 access logs in the lab"
  type        = number
  default     = 30
}
