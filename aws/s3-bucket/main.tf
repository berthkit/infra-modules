# One bucket and its fixed protections. None of them is an input: the public access
# block, BucketOwnerEnforced, SSE-S3 with SSE-C blocked, the TLS-only policy,
# force_destroy = false and prevent_destroy (docs/conventions.md, Data protection).

data "aws_partition" "current" {}

resource "aws_s3_bucket" "this" {
  # checkov:skip=CKV_AWS_18:Access logging is deferred until before the first pilot.
  # checkov:skip=CKV_AWS_144:Cross-region replication needs a second region; out of scope.
  # checkov:skip=CKV2_AWS_62:Event notifications need a target; out of scope.
  # checkov:skip=CKV_AWS_145:SSE-S3 for parity with SSE-ONE of Scaleway; a customer key is a separate decision.
  bucket           = var.bucket_name
  bucket_namespace = var.bucket_namespace
  force_destroy    = false

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_ownership_controls" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  bucket                  = aws_s3_bucket.this.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    blocked_encryption_types = ["SSE-C"]
  }
}

# Created only for versioning = true; false after true deletes this resource, which leaves
# the bucket Suspended. The module never writes Disabled.
resource "aws_s3_bucket_versioning" "this" {
  count  = var.versioning ? 1 : 0
  bucket = aws_s3_bucket.this.id

  versioning_configuration {
    status = "Enabled"
  }
}

locals {
  # The rule for incomplete multipart uploads is always there (7 days, the same on Scaleway),
  # so the lifecycle configuration is never empty.
  lifecycle_rules = merge(
    { "abort-incomplete-uploads" = { abort = 7, current = null, noncurrent = null } },
    var.expire_after_days == null ? {} : {
      "expire-current" = { abort = null, current = var.expire_after_days, noncurrent = null }
    },
    var.noncurrent_expire_after_days == null ? {} : {
      "expire-noncurrent" = { abort = null, current = null, noncurrent = var.noncurrent_expire_after_days }
    },
  )
}

resource "aws_s3_bucket_lifecycle_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  dynamic "rule" {
    for_each = local.lifecycle_rules
    content {
      id     = rule.key
      status = "Enabled"
      filter {}

      dynamic "abort_incomplete_multipart_upload" {
        for_each = rule.value.abort == null ? [] : [rule.value.abort]
        content {
          days_after_initiation = abort_incomplete_multipart_upload.value
        }
      }

      dynamic "expiration" {
        for_each = rule.value.current == null ? [] : [rule.value.current]
        content {
          days = expiration.value
        }
      }

      dynamic "noncurrent_version_expiration" {
        for_each = rule.value.noncurrent == null ? [] : [rule.value.noncurrent]
        content {
          noncurrent_days = noncurrent_version_expiration.value
        }
      }
    }
  }
}

# ARNs from the input and the partition, so the document is known at plan time.
data "aws_iam_policy_document" "tls_only" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      "arn:${data.aws_partition.current.partition}:s3:::${var.bucket_name}",
      "arn:${data.aws_partition.current.partition}:s3:::${var.bucket_name}/*",
    ]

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
  bucket     = aws_s3_bucket.this.id
  policy     = data.aws_iam_policy_document.tls_only.json
  depends_on = [aws_s3_bucket_public_access_block.this]
}
