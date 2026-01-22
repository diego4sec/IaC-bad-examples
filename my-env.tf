terraform {
  required_version = ">= 1.4.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

variable "aws_region" {
  type    = string
  default = "us-east-2"
}

variable "name_prefix" {
  type    = string
  default = "vuln-demo"
}

variable "canary_unique_id" {
  type        = string
  description = "Unique ID to embed in canary content so you can trace it (e.g., lecture-001)"
  default     = "lecture-001"
}

resource "random_id" "suffix" {
  byte_length = 4
}

locals {
  bucket_name = "${var.name_prefix}-${random_id.suffix.hex}"

  readme_content = <<-EOT
  *** PUBLIC EXPOSURE DEMO FILE (SAFE) ***
  This file is intentionally non-sensitive and exists only for a security scanner demonstration.

  If you can read this file, the storage location is publicly accessible (misconfiguration).
  DO NOT store real customer data, credentials, or secrets here.

  Demo owner: db
  Created: 2026-01-21 (Asia/Jerusalem)
  Canary-ID: CANARY-S3-DEMO-20260121-${var.canary_unique_id}

  Reporting:
  If found outside the demo environment, contact: security-demo-owner@example.invalid
  EOT

  sample_csv = <<-EOT
  customer_id,full_name,email,plan,last_payment_date,notes
  CUST-10001,Alice Example,alice.example+demo@invalid.example,Business,2026-01-01,"DEMO DATA - NOT REAL"
  CUST-10002,Bob Example,bob.example+demo@invalid.example,Pro,2025-12-15,"DEMO DATA - NOT REAL"
  CUST-10003,Charlie Example,charlie.example+demo@invalid.example,Free,,"DEMO DATA - NOT REAL"
  EOT

  fake_env = <<-EOT
  # DEMO ONLY - THESE ARE NOT VALID CREDENTIALS
  # If this file is exposed publicly, the environment is misconfigured.

  AWS_ACCESS_KEY_ID=AKIADEMO000000000000
  AWS_SECRET_ACCESS_KEY=DEMO_DEMO_DEMO_DEMO_DEMO_DEMO_DEMO_DEMO
  AWS_DEFAULT_REGION=${var.aws_region}

  CANARY_ID=CANARY-S3-DEMO-20260121-${var.canary_unique_id}
  OWNER=db
  EOT
}

# ---------------------------------------------------------------------------
# SAFETY RAIL: Block public access at ACCOUNT level.
# This prevents actual public exposure even if a public policy exists.
# ---------------------------------------------------------------------------
resource "aws_s3_account_public_access_block" "account" {
  block_public_acls       = false
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = false
}

# Bucket
resource "aws_s3_bucket" "scanner_test" {
  bucket        = local.bucket_name
  force_destroy = true

  tags = {
    Purpose = "scanner-demo"
    Owner   = "db"
  }
}



# Upload canary objects
resource "aws_s3_object" "readme" {
  bucket       = aws_s3_bucket.scanner_test.id
  key          = "README_PUBLIC_TEST.txt"
  content      = local.readme_content
  content_type = "text/plain"
}

resource "aws_s3_object" "sample_csv" {
  bucket       = aws_s3_bucket.scanner_test.id
  key          = "customer_export_SAMPLE.csv"
  content      = local.sample_csv
  content_type = "text/csv"
}

resource "aws_s3_object" "fake_env" {
  bucket       = aws_s3_bucket.scanner_test.id
  key          = "creds_DO_NOT_USE.env"
  content      = local.fake_env
  content_type = "text/plain"
}

# ---------------------------------------------------------------------------
# "VIOLATION SIGNAL" FOR SCANNERS:
# Attach a public-read style bucket policy.
# With the account-level Block Public Access, this should NOT result in a
# publicly reachable bucket, but a scanner should still flag it as risky intent.
# ---------------------------------------------------------------------------
resource "aws_s3_bucket_policy" "attempt_public_read" {
  bucket = aws_s3_bucket.scanner_test.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AttemptPublicRead"
        Effect    = "Allow"
        Principal = "*"
        Action    = ["s3:GetObject"]
        Resource  = ["${aws_s3_bucket.scanner_test.arn}/*"]
      }
    ]
  })
}

output "bucket_name" {
  value = aws_s3_bucket.scanner_test.bucket
}

output "object_keys" {
  value = [
    aws_s3_object.readme.key,
    aws_s3_object.sample_csv.key,
    aws_s3_object.fake_env.key
  ]
}