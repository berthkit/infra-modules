# The validation of each input (T9): values at the limits pass, null where it is not
# allowed and values outside the contract fail.

mock_provider "aws" {
  override_data {
    target = data.aws_iam_policy_document.tls_only
    values = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

variables {
  bucket_name                  = "acme-shop-dev-files-123456789012-eu-west-1-an"
  bucket_namespace             = "account-regional"
  base_name                    = "acme-shop-dev-files"
  versioning                   = true
  expire_after_days            = null
  noncurrent_expire_after_days = 30
  alarm_actions                = []
}

run "limits_low" {
  command = plan

  variables {
    bucket_name                  = "abc"
    bucket_namespace             = "global"
    base_name                    = "ab"
    expire_after_days            = 1
    noncurrent_expire_after_days = 36500
    alarm_actions                = ["arn:aws-eusc:sns:eusc-de-east-1:123456789012:alerts"]
  }
}

run "limits_high" {
  command = plan

  variables {
    bucket_name                  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    base_name                    = "abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    expire_after_days            = 36500
    noncurrent_expire_after_days = 1
    alarm_actions                = ["arn:aws:sns:eu-west-1:123456789012:alerts", "arn:aws-us-gov:sns:us-gov-west-1:123456789012:alerts.fifo"]
  }
}

run "null_bucket_name" {
  command = plan

  variables {
    bucket_name = null
  }

  expect_failures = [var.bucket_name]
}

run "null_bucket_namespace" {
  command = plan

  variables {
    bucket_namespace = null
  }

  expect_failures = [var.bucket_namespace]
}

run "null_base_name" {
  command = plan

  variables {
    base_name = null
  }

  expect_failures = [var.base_name]
}

run "null_versioning" {
  command = plan

  variables {
    versioning = null
  }

  expect_failures = [var.versioning]
}

run "null_alarm_actions" {
  command = plan

  variables {
    alarm_actions = null
  }

  expect_failures = [var.alarm_actions]
}

run "days_zero_and_too_many" {
  command = plan

  variables {
    expire_after_days            = 0
    noncurrent_expire_after_days = 36501
  }

  expect_failures = [var.expire_after_days, var.noncurrent_expire_after_days]
}

run "days_too_many_and_zero" {
  command = plan

  variables {
    expire_after_days            = 36501
    noncurrent_expire_after_days = 0
  }

  expect_failures = [var.expire_after_days, var.noncurrent_expire_after_days]
}

run "days_not_whole" {
  command = plan

  variables {
    expire_after_days            = 1.5
    noncurrent_expire_after_days = 1.5
  }

  expect_failures = [var.expire_after_days, var.noncurrent_expire_after_days]
}

run "namespace_outside_the_list" {
  command = plan

  variables {
    bucket_namespace = "local"
  }

  expect_failures = [var.bucket_namespace]
}

run "names_too_long" {
  command = plan

  variables {
    base_name   = "abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    bucket_name = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }

  expect_failures = [var.base_name, var.bucket_name]
}

run "names_upper_case" {
  command = plan

  variables {
    base_name   = "Acme-shop"
    bucket_name = "aBc"
  }

  expect_failures = [var.base_name, var.bucket_name]
}

run "bucket_name_too_short_base_name_hyphen_last" {
  command = plan

  variables {
    bucket_name = "ab"
    base_name   = "ab-"
  }

  expect_failures = [var.bucket_name, var.base_name]
}

run "alarm_action_not_a_topic" {
  command = plan

  variables {
    alarm_actions = ["arn:aws:sqs:eu-west-1:123456789012:queue"]
  }

  expect_failures = [var.alarm_actions]
}
