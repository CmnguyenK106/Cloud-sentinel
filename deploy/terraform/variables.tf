variable "aws_region" {
  description = "AWS region for the deployment."
  type        = string
  default     = "ap-southeast-1"
}

variable "project_name" {
  description = "Short project name used in resource names."
  type        = string
  default     = "cloud-sentinel"

  validation {
    condition     = can(regex("^[a-z0-9-]+$", var.project_name))
    error_message = "project_name must use lower-case letters, numbers, and hyphens."
  }
}

variable "environment" {
  description = "Deployment environment name."
  type        = string
  default     = "prod"

  validation {
    condition     = can(regex("^[a-z0-9-]+$", var.environment))
    error_message = "environment must use lower-case letters, numbers, and hyphens."
  }
}

variable "instance_type" {
  description = "EC2 instance type. t3.micro is the free-tier target."
  type        = string
  default     = "t3.micro"
}

variable "ami_id" {
  description = "Optional AMI ID. Empty uses the latest Ubuntu 24.04 x86_64 AMI."
  type        = string
  default     = ""
}

variable "vpc_cidr" {
  description = "CIDR block for the dedicated VPC."
  type        = string
  default     = "10.42.0.0/16"
}

variable "subnet_cidr" {
  description = "CIDR block for the public subnet."
  type        = string
  default     = "10.42.1.0/24"
}

variable "ssh_cidr" {
  description = "Optional SSH source CIDR. Empty disables inbound SSH. Prefer SSM Session Manager."
  type        = string
  default     = ""
}

variable "key_name" {
  description = "Optional EC2 key pair name. Empty disables SSH key login."
  type        = string
  default     = ""
}

variable "domain_name" {
  description = "Optional dashboard DNS name, for example sentinel.example.com."
  type        = string
  default     = ""
}

variable "letsencrypt_email" {
  description = "Optional email for Let's Encrypt. Empty skips automatic certificate request."
  type        = string
  default     = ""
}

variable "deepseek_api_key" {
  description = "DeepSeek API key."
  type        = string
  sensitive   = true
}

variable "api_auth_token" {
  description = "Cloud Sentinel operator token. Use at least 16 characters."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.api_auth_token) >= 16
    error_message = "api_auth_token must have at least 16 characters."
  }
}

variable "webhook_url" {
  description = "Optional Discord or Slack webhook URL."
  type        = string
  default     = ""
  sensitive   = true
}

variable "webhook_format" {
  description = "Webhook format: discord or slack."
  type        = string
  default     = "discord"

  validation {
    condition     = contains(["discord", "slack"], var.webhook_format)
    error_message = "webhook_format must be discord or slack."
  }
}

variable "alert_email" {
  description = "Optional email for CloudWatch alarms and AWS Budgets."
  type        = string
  default     = ""
}

variable "budget_limit_usd" {
  description = "Monthly AWS cost budget in USD."
  type        = number
  default     = 5
}

variable "backup_retention_days" {
  description = "Days to keep S3 database backups."
  type        = number
  default     = 14
}

variable "log_retention_days" {
  description = "Days to keep CloudWatch backend logs."
  type        = number
  default     = 14
}
