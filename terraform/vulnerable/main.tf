# ---------------------------------------------------------------------------
# Cloud Security Lab - VULNERABLE environment
#
# WARNING: This configuration is INTENTIONALLY INSECURE. Deploy it only in a
# dedicated sandbox AWS account you own, never in production or a shared
# account. Destroy it as soon as you finish the labs: `terraform destroy`.
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project     = "cloud-security-lab"
      Environment = "vulnerable"
      ManagedBy   = "terraform"
    }
  }
}

resource "random_id" "suffix" {
  byte_length = 4
}

data "aws_caller_identity" "current" {}

# ---------------------------------------------------------------------------
# MISCONFIG 1: Publicly readable S3 bucket with "sensitive" data
# (Lab 01) - Block Public Access disabled, bucket policy grants s3:GetObject
# to "*", no encryption config, no versioning, no access logging.
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "public_data" {
  bucket        = "csl-public-data-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "public_data" {
  bucket                  = aws_s3_bucket.public_data.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "public_read" {
  bucket     = aws_s3_bucket.public_data.id
  depends_on = [aws_s3_bucket_public_access_block.public_data]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = ["s3:GetObject", "s3:ListBucket"]
      Resource  = [aws_s3_bucket.public_data.arn, "${aws_s3_bucket.public_data.arn}/*"]
    }]
  })
}

# Fake data only - no real PII.
resource "aws_s3_object" "customer_export" {
  bucket       = aws_s3_bucket.public_data.id
  key          = "exports/customers_2026.csv"
  content_type = "text/csv"
  content      = <<-CSV
    customer_id,name,email,card_last4
    1001,Test User One,user1@example.com,0000
    1002,Test User Two,user2@example.com,1111
    1003,Test User Three,user3@example.com,2222
  CSV
}

resource "aws_s3_object" "backup_config" {
  bucket       = aws_s3_bucket.public_data.id
  key          = "backups/app-config.env"
  content_type = "text/plain"
  content      = "DB_HOST=db.internal.example\nDB_USER=app\nDB_PASSWORD=FAKE-lab-password-not-real\n"
}

# ---------------------------------------------------------------------------
# MISCONFIG 2: Over-privileged IAM user enabling privilege escalation
# (Lab 02) - "developer" can create new versions of a policy attached to
# itself (iam:CreatePolicyVersion) -> can grant itself AdministratorAccess.
# Long-lived access keys, no MFA.
# ---------------------------------------------------------------------------
resource "aws_iam_user" "developer" {
  name          = "csl-developer"
  force_destroy = true
}

resource "aws_iam_policy" "developer" {
  name        = "csl-developer-policy"
  description = "Looks harmless. Is not."
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadOnlyish"
        Effect   = "Allow"
        Action   = ["s3:List*", "s3:Get*", "ec2:Describe*", "iam:Get*", "iam:List*"]
        Resource = "*"
      },
      {
        Sid      = "PolicyMaintenance"
        Effect   = "Allow"
        Action   = ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"]
        Resource = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:policy/csl-developer-policy"
      }
    ]
  })
}

resource "aws_iam_user_policy_attachment" "developer" {
  user       = aws_iam_user.developer.name
  policy_arn = aws_iam_policy.developer.arn
}

resource "aws_iam_access_key" "developer" {
  user = aws_iam_user.developer.name
}

# ---------------------------------------------------------------------------
# MISCONFIG 3: Security group open to the world on SSH and RDP
# (Lab 03) - no instance is launched, so this costs nothing.
# ---------------------------------------------------------------------------
data "aws_vpc" "default" {
  default = true
}

resource "aws_security_group" "wide_open" {
  name        = "csl-wide-open"
  description = "Admin access from anywhere (insecure)"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "RDP from anywhere"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# MISCONFIG 4 (Lab 04): there is deliberately NO CloudTrail trail and NO
# GuardDuty detector in this environment. You will find that gap with the
# audit script and close it with the hardened configuration.
