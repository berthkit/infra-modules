# A fixture for the checks, not a module to use: one bucket and its TLS-only policy.
data "aws_partition" "current" {}

resource "aws_s3_bucket" "this" {
  # checkov:skip=CKV_AWS_18:Fixture of the checks; access logging is in the real module.
  # checkov:skip=CKV_AWS_21:Fixture of the checks; versioning is in the real module.
  # checkov:skip=CKV_AWS_144:Fixture of the checks; replication is out of scope.
  # checkov:skip=CKV_AWS_145:Fixture of the checks; KMS encryption is in the real module.
  # checkov:skip=CKV2_AWS_6:Fixture of the checks; the public access block is in the real module.
  # checkov:skip=CKV2_AWS_61:Fixture of the checks; lifecycle rules are in the real module.
  # checkov:skip=CKV2_AWS_62:Fixture of the checks; event notifications are out of scope.
  bucket = var.bucket_name
  lifecycle {
    prevent_destroy = true
  }
}
data "aws_iam_policy_document" "tls_only" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::${var.bucket_name}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "this" {
  bucket = aws_s3_bucket.this.id
  policy = data.aws_iam_policy_document.tls_only.json
}
