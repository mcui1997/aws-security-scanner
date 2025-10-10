# S3 Bucket Remediation - Terraform Template
# Apply security best practices to S3 buckets

# Example: Secure S3 bucket with encryption, versioning, and logging
resource "aws_s3_bucket" "secure_bucket" {
  bucket = "my-secure-bucket-name"  # Change this to your bucket name

  tags = {
    Name        = "Secure Bucket"
    Environment = "Production"
    ManagedBy   = "Terraform"
  }
}

# Enable versioning
resource "aws_s3_bucket_versioning" "versioning" {
  bucket = aws_s3_bucket.secure_bucket.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Enable default encryption (AES256)
resource "aws_s3_bucket_server_side_encryption_configuration" "encryption" {
  bucket = aws_s3_bucket.secure_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Alternative: Enable encryption with KMS
# resource "aws_s3_bucket_server_side_encryption_configuration" "kms_encryption" {
#   bucket = aws_s3_bucket.secure_bucket.id
#
#   rule {
#     apply_server_side_encryption_by_default {
#       sse_algorithm     = "aws:kms"
#       kms_master_key_id = aws_kms_key.s3_key.arn
#     }
#   }
# }

# Block all public access
resource "aws_s3_bucket_public_access_block" "block_public" {
  bucket = aws_s3_bucket.secure_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Enable access logging
resource "aws_s3_bucket_logging" "logging" {
  bucket = aws_s3_bucket.secure_bucket.id

  target_bucket = aws_s3_bucket.log_bucket.id
  target_prefix = "access-logs/"
}

# Log bucket (separate bucket to store access logs)
resource "aws_s3_bucket" "log_bucket" {
  bucket = "my-logs-bucket-name"  # Change this

  tags = {
    Name        = "Access Logs Bucket"
    Environment = "Production"
  }
}

# Block public access on log bucket
resource "aws_s3_bucket_public_access_block" "log_bucket_block" {
  bucket = aws_s3_bucket.log_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Outputs
output "secure_bucket_arn" {
  value       = aws_s3_bucket.secure_bucket.arn
  description = "ARN of the secured S3 bucket"
}

output "log_bucket_arn" {
  value       = aws_s3_bucket.log_bucket.arn
  description = "ARN of the logging bucket"
}