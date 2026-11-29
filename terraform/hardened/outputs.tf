output "private_bucket" {
  value = aws_s3_bucket.data.bucket
}

output "log_bucket" {
  value = aws_s3_bucket.logs.bucket
}

output "cloudtrail_name" {
  value = aws_cloudtrail.main.name
}

output "guardduty_detector_id" {
  value = aws_guardduty_detector.main.id
}

output "developer_role_arn" {
  description = "Assume with MFA: aws sts assume-role --role-arn <arn> --serial-number <mfa-arn> --token-code <code>"
  value       = aws_iam_role.developer.arn
}

output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}
