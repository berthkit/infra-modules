# No input has a default, and no input turns a protection off. A validation starts with
# var.x != null where null is not allowed: nullable = false would fail before expect_failures
# can see it. The other parts take a stand-in value, so a null never reaches a comparison.

variable "bucket_name" {
  description = "Name of the bucket, exactly as the tool gives it."
  type        = string
  validation {
    condition     = var.bucket_name != null && can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", coalesce(var.bucket_name, "-")))
    error_message = "bucket_name is 3 to 63 characters: a-z, 0-9, dot and hyphen, a letter or digit at both ends."
  }
}

variable "bucket_namespace" {
  description = "Namespace of the bucket name: account-regional or global."
  type        = string
  validation {
    condition     = var.bucket_namespace != null && contains(["account-regional", "global"], coalesce(var.bucket_namespace, "-"))
    error_message = "bucket_namespace is account-regional or global."
  }
}

variable "base_name" {
  description = "Base of the names of the alarm and the dashboard; the module adds a fixed suffix."
  type        = string
  validation {
    condition     = var.base_name != null && length(coalesce(var.base_name, "-")) <= 63 && can(regex("^[a-z][a-z0-9-]*[a-z0-9]$", coalesce(var.base_name, "-")))
    error_message = "base_name is 2 to 63 characters: a-z, 0-9 and hyphen, a letter first, no hyphen last."
  }
}

variable "versioning" {
  description = "Keep previous versions of objects. false after true suspends versioning; it never disables it."
  type        = bool
  validation {
    condition     = var.versioning != null
    error_message = "versioning is true or false."
  }
}

variable "expire_after_days" {
  description = "Days after which current objects expire; null: never."
  type        = number
  validation {
    condition     = var.expire_after_days == null ? true : var.expire_after_days >= 1 && var.expire_after_days <= 36500 && var.expire_after_days == floor(var.expire_after_days)
    error_message = "expire_after_days is null or a whole number of days from 1 to 36500."
  }
}

variable "noncurrent_expire_after_days" {
  description = "Days after which previous versions expire; null: never."
  type        = number
  validation {
    condition     = var.noncurrent_expire_after_days == null ? true : var.noncurrent_expire_after_days >= 1 && var.noncurrent_expire_after_days <= 36500 && var.noncurrent_expire_after_days == floor(var.noncurrent_expire_after_days)
    error_message = "noncurrent_expire_after_days is null or a whole number of days from 1 to 36500."
  }
}

variable "alarm_actions" {
  description = "ARNs of the SNS topics notified when the alarm changes state; [] until alarms have a recipient."
  type        = list(string)
  validation {
    condition     = var.alarm_actions != null && alltrue([for arn in(var.alarm_actions == null ? [] : var.alarm_actions) : can(regex("^arn:aws[a-z-]*:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]{1,256}(\\.fifo)?$", arn))])
    error_message = "alarm_actions is a list of SNS topic ARNs."
  }
}
