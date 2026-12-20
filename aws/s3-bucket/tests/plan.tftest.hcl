# The resources of the module under a mock provider: every fixed protection on the
# resource that reaches AWS (T1-T3, T6-T8, T10, T11, T13). Inputs: tests/inputs.tftest.hcl;
# the real policy document: tests/policy.tftest.hcl.

mock_provider "aws" {
  # Under a mock the document is a random string; the bucket policy needs JSON.
  override_data {
    target = data.aws_iam_policy_document.tls_only
    values = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

# The inputs of the blueprint bucket.
variables {
  bucket_name                  = "acme-shop-dev-files-123456789012-eu-west-1-an"
  bucket_namespace             = "account-regional"
  base_name                    = "acme-shop-dev-files"
  versioning                   = true
  expire_after_days            = null
  noncurrent_expire_after_days = 30
  alarm_actions                = []
}

run "protections" {
  command = plan

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.this.block_public_acls == true,
      aws_s3_bucket_public_access_block.this.block_public_policy == true,
      aws_s3_bucket_public_access_block.this.ignore_public_acls == true,
      aws_s3_bucket_public_access_block.this.restrict_public_buckets == true,
    ])
    error_message = "T1: the public access block has all four flags true."
  }

  assert {
    condition     = length(aws_s3_bucket_ownership_controls.this.rule) == 1 && aws_s3_bucket_ownership_controls.this.rule[0].object_ownership == "BucketOwnerEnforced"
    error_message = "T2: object ownership is BucketOwnerEnforced."
  }

  assert {
    condition = (
      length(aws_s3_bucket_server_side_encryption_configuration.this.rule) == 1
      && one(aws_s3_bucket_server_side_encryption_configuration.this.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "AES256"
      && one(aws_s3_bucket_server_side_encryption_configuration.this.rule).blocked_encryption_types == tolist(["SSE-C"])
    )
    error_message = "T3: SSE-S3 (AES256) with SSE-C blocked."
  }

  assert {
    condition     = aws_s3_bucket.this.force_destroy == false
    error_message = "T6: force_destroy is false."
  }

  assert {
    condition     = aws_s3_bucket.this.bucket == var.bucket_name && aws_s3_bucket.this.bucket_namespace == var.bucket_namespace
    error_message = "The bucket takes its exact name and namespace from the inputs."
  }
}

run "companions_belong_to_the_bucket" {
  command = plan

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.this.bucket == aws_s3_bucket.this.id,
      aws_s3_bucket_ownership_controls.this.bucket == aws_s3_bucket.this.id,
      aws_s3_bucket_server_side_encryption_configuration.this.bucket == aws_s3_bucket.this.id,
      aws_s3_bucket_policy.this.bucket == aws_s3_bucket.this.id,
      aws_s3_bucket_lifecycle_configuration.this.bucket == aws_s3_bucket.this.id,
      aws_s3_bucket_versioning.this[0].bucket == aws_s3_bucket.this.id,
    ])
    error_message = "T13: every companion resource points at the bucket of the module."
  }
}

run "versioning_on" {
  command = plan

  assert {
    condition     = length(aws_s3_bucket_versioning.this) == 1 && aws_s3_bucket_versioning.this[0].versioning_configuration[0].status == "Enabled"
    error_message = "T7: versioning = true gives one versioning resource, Enabled."
  }
}

run "versioning_off" {
  command = plan

  variables {
    versioning = false
  }

  assert {
    condition     = length(aws_s3_bucket_versioning.this) == 0
    error_message = "T7: versioning = false gives no versioning resource, never Disabled."
  }
}

run "lifecycle_without_expiry" {
  command = plan

  variables {
    noncurrent_expire_after_days = null
  }

  assert {
    condition = (
      length(aws_s3_bucket_lifecycle_configuration.this.rule) == 1
      && aws_s3_bucket_lifecycle_configuration.this.rule[0].id == "abort-incomplete-uploads"
      && aws_s3_bucket_lifecycle_configuration.this.rule[0].status == "Enabled"
      && length(aws_s3_bucket_lifecycle_configuration.this.rule[0].filter) == 1
      && aws_s3_bucket_lifecycle_configuration.this.rule[0].abort_incomplete_multipart_upload[0].days_after_initiation == 7
      && length(aws_s3_bucket_lifecycle_configuration.this.rule[0].expiration) == 0
      && length(aws_s3_bucket_lifecycle_configuration.this.rule[0].noncurrent_version_expiration) == 0
    )
    error_message = "T8: without expiry the one rule aborts incomplete uploads after 7 days, for the whole bucket."
  }
}

run "lifecycle_blueprint_bucket" {
  command = plan

  assert {
    condition = (
      [for rule in aws_s3_bucket_lifecycle_configuration.this.rule : rule.id] == ["abort-incomplete-uploads", "expire-noncurrent"]
      && aws_s3_bucket_lifecycle_configuration.this.rule[0].abort_incomplete_multipart_upload[0].days_after_initiation == 7
      && aws_s3_bucket_lifecycle_configuration.this.rule[1].noncurrent_version_expiration[0].noncurrent_days == 30
      && length(aws_s3_bucket_lifecycle_configuration.this.rule[1].expiration) == 0
    )
    error_message = "T8: the blueprint bucket gives the abort rule and previous versions expiring after 30 days."
  }
}

run "lifecycle_blueprint_bucket_scratch" {
  command = plan

  variables {
    versioning                   = false
    expire_after_days            = 7
    noncurrent_expire_after_days = null
  }

  assert {
    condition = (
      [for rule in aws_s3_bucket_lifecycle_configuration.this.rule : rule.id] == ["abort-incomplete-uploads", "expire-current"]
      && aws_s3_bucket_lifecycle_configuration.this.rule[1].expiration[0].days == 7
      && length(aws_s3_bucket_lifecycle_configuration.this.rule[1].noncurrent_version_expiration) == 0
    )
    error_message = "T8: the blueprint bucket-scratch gives the abort rule and current objects expiring after 7 days."
  }
}

run "outputs" {
  command = plan

  assert {
    condition     = output.bucket_name == var.bucket_name
    error_message = "T11: bucket_name is the name of the bucket."
  }

  assert {
    condition     = output.bucket_arn == aws_s3_bucket.this.arn && output.bucket_arn != ""
    error_message = "T11: bucket_arn is the ARN of the bucket."
  }
}

run "alarm_and_dashboard" {
  command = plan

  variables {
    alarm_actions = ["arn:aws:sns:eu-west-1:123456789012:alerts"]
  }

  assert {
    condition     = aws_cloudwatch_metric_alarm.size.alarm_name == "acme-shop-dev-files-s3-size" && aws_cloudwatch_dashboard.this.dashboard_name == "acme-shop-dev-files-s3"
    error_message = "T10: the alarm is <base>-s3-size and the dashboard <base>-s3."
  }

  assert {
    condition = (
      aws_cloudwatch_metric_alarm.size.alarm_actions == toset(var.alarm_actions)
      && aws_cloudwatch_metric_alarm.size.ok_actions == toset(var.alarm_actions)
      && aws_cloudwatch_metric_alarm.size.comparison_operator == "LessThanLowerOrGreaterThanUpperThreshold"
      && aws_cloudwatch_metric_alarm.size.threshold_metric_id == "band"
      && aws_cloudwatch_metric_alarm.size.treat_missing_data == "ignore"
      && aws_cloudwatch_metric_alarm.size.evaluation_periods == 1
    )
    error_message = "T10: the alarm notifies alarm_actions both ways on the two-sided anomaly band."
  }

  assert {
    condition = (
      one([for q in aws_cloudwatch_metric_alarm.size.metric_query : q.metric[0] if q.id == "size"]).dimensions == tomap({ BucketName = var.bucket_name, StorageType = "StandardStorage" })
      && one([for q in aws_cloudwatch_metric_alarm.size.metric_query : q.metric[0] if q.id == "size"]).metric_name == "BucketSizeBytes"
      && one([for q in aws_cloudwatch_metric_alarm.size.metric_query : [q.metric[0].period, q.metric[0].stat] if q.id == "size"]) == [86400, "Average"]
      && one([for q in aws_cloudwatch_metric_alarm.size.metric_query : q.expression if q.id == "band"]) == "ANOMALY_DETECTION_BAND(size, 2)"
    )
    error_message = "T10: the alarm watches BucketSizeBytes of this bucket, Standard storage."
  }

  assert {
    condition     = !strcontains(aws_cloudwatch_metric_alarm.size.alarm_description, var.bucket_name) && !strcontains(aws_cloudwatch_metric_alarm.size.alarm_description, var.base_name)
    error_message = "T10: the description of the alarm carries no value of the inputs."
  }

  assert {
    condition = (
      length(jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets) == 2
      && [for w in jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets : w.properties.metrics[0][3]] == [var.bucket_name, var.bucket_name]
      && [for w in jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets : [w.properties.metrics[0][1], w.properties.metrics[0][5], w.properties.period, w.properties.stat]] == [["BucketSizeBytes", "StandardStorage", 86400, "Average"], ["NumberOfObjects", "AllStorageTypes", 86400, "Average"]]
    )
    error_message = "T10: the dashboard has the size and the number of objects of this bucket."
  }
}
