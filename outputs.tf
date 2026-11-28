output "public_bucket" {
  description = "Name of the publicly readable bucket (Lab 01)"
  value       = aws_s3_bucket.public_data.bucket
}

output "public_object_url" {
  description = "Anyone on the internet can fetch this (Lab 01)"
  value       = "https://${aws_s3_bucket.public_data.bucket}.s3.amazonaws.com/exports/customers_2026.csv"
}

output "developer_access_key_id" {
  description = "Access key for the over-privileged csl-developer user (Lab 02)"
  value       = aws_iam_access_key.developer.id
}

output "developer_secret_access_key" {
  description = "Run: terraform output -raw developer_secret_access_key"
  value       = aws_iam_access_key.developer.secret
  sensitive   = true
}

output "developer_policy_arn" {
  value = aws_iam_policy.developer.arn
}

output "open_security_group_id" {
  description = "Security group with SSH/RDP open to 0.0.0.0/0 (Lab 03)"
  value       = aws_security_group.wide_open.id
}
