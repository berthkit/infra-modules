# One alarm and one dashboard per bucket. Names: base_name and a fixed suffix
# (docs/conventions.md, Suffixes). The description never carries a value of the inputs.

data "aws_region" "current" {}

# Daily BucketSizeBytes outside the anomaly band of 2 standard deviations, both ways. The
# anomaly model is created by CloudWatch on the first evaluation, outside OpenTofu.
resource "aws_cloudwatch_metric_alarm" "size" {
  alarm_name          = "${var.base_name}-s3-size"
  alarm_description   = "Size of the bucket (Standard storage) outside its expected band."
  comparison_operator = "LessThanLowerOrGreaterThanUpperThreshold"
  evaluation_periods  = 1
  threshold_metric_id = "band"
  treat_missing_data  = "ignore"
  alarm_actions       = var.alarm_actions
  ok_actions          = var.alarm_actions

  metric_query {
    id          = "size"
    return_data = true

    metric {
      namespace   = "AWS/S3"
      metric_name = "BucketSizeBytes"
      period      = 86400
      stat        = "Average"
      dimensions = {
        BucketName  = var.bucket_name
        StorageType = "StandardStorage"
      }
    }
  }

  metric_query {
    id          = "band"
    expression  = "ANOMALY_DETECTION_BAND(size, 2)"
    return_data = true
  }
}

resource "aws_cloudwatch_dashboard" "this" {
  dashboard_name = "${var.base_name}-s3"
  dashboard_body = jsonencode({
    widgets = [
      {
        type   = "metric"
        x      = 0
        y      = 0
        width  = 12
        height = 6
        properties = {
          title   = "Bucket size (Standard storage)"
          region  = data.aws_region.current.region
          period  = 86400
          stat    = "Average"
          metrics = [["AWS/S3", "BucketSizeBytes", "BucketName", var.bucket_name, "StorageType", "StandardStorage"]]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 0
        width  = 12
        height = 6
        properties = {
          title   = "Number of objects (all storage classes)"
          region  = data.aws_region.current.region
          period  = 86400
          stat    = "Average"
          metrics = [["AWS/S3", "NumberOfObjects", "BucketName", var.bucket_name, "StorageType", "AllStorageTypes"]]
        }
      },
    ]
  })
}
