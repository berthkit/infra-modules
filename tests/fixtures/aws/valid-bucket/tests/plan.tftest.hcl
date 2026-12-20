provider "aws" {
  region                      = "eu-west-1"
  access_key                  = "offline"
  secret_key                  = "offline"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
  skip_requesting_account_id  = true
}

run "plan" {
  command = plan
  variables {
    bucket_name = "acme-shop-dev-data"
  }
  assert {
    condition     = jsondecode(data.aws_iam_policy_document.tls_only.json).Statement[0].Effect == "Deny"
    error_message = "The bucket policy denies requests without TLS."
  }
}
