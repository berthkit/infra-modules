# The real policy document, planned by the aws provider with fake keys and no network
# (docs/conventions.md, Tests). Asserts on the policy of the bucket, not on the data source.

provider "aws" {
  region                      = "eu-west-1"
  access_key                  = "offline"
  secret_key                  = "offline"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
  skip_requesting_account_id  = true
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

run "tls_only_policy" {
  command = plan

  assert {
    condition     = length(jsondecode(aws_s3_bucket_policy.this.policy).Statement) == 1
    error_message = "T4: the policy has exactly one statement."
  }

  assert {
    condition     = sort(keys(jsondecode(aws_s3_bucket_policy.this.policy).Statement[0])) == tolist(["Action", "Condition", "Effect", "Principal", "Resource", "Sid"])
    error_message = "T4: the statement has no NotAction, NotPrincipal or NotResource, and nothing else."
  }

  assert {
    condition = (
      jsondecode(aws_s3_bucket_policy.this.policy).Statement[0].Effect == "Deny"
      && jsondecode(aws_s3_bucket_policy.this.policy).Statement[0].Action == "s3:*"
      && jsondecode(aws_s3_bucket_policy.this.policy).Statement[0].Principal == "*"
    )
    error_message = "T4: Deny s3:* for every principal."
  }

  assert {
    condition = toset(jsondecode(aws_s3_bucket_policy.this.policy).Statement[0].Resource) == toset([
      "arn:aws:s3:::acme-shop-dev-files-123456789012-eu-west-1-an",
      "arn:aws:s3:::acme-shop-dev-files-123456789012-eu-west-1-an/*",
    ])
    error_message = "T4: the statement covers the bucket and its objects, nothing else."
  }

  assert {
    condition     = jsondecode(aws_s3_bucket_policy.this.policy).Statement[0].Condition == { Bool = { "aws:SecureTransport" = "false" } }
    error_message = "T4: the only condition is Bool aws:SecureTransport false."
  }
}

run "dashboard_region" {
  command = plan

  assert {
    condition     = [for w in jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets : w.properties.region] == ["eu-west-1", "eu-west-1"]
    error_message = "T10: the widgets take the region of the provider."
  }
}
