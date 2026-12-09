resource "aws_s3_bucket" "this" {
  bucket        = local.bucket_name
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "this" {
  bucket = aws_s3_bucket.this.id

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
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    id     = "expire-database-backups"
    status = "Enabled"

    filter {
      prefix = "backups/"
    }

    expiration {
      days = var.backup_retention_days
    }
  }
}

data "archive_file" "backend" {
  type        = "zip"
  source_dir  = "${path.module}/../../cloud-sentinel-backend"
  output_path = "${path.module}/.build/backend.zip"

  excludes = [
    "node_modules",
    "dist",
    "coverage",
    ".run",
    ".env.local",
    "*.db",
    "*.db-shm",
    "*.db-wal",
    "mock_logs/*.log",
  ]
}

data "archive_file" "aws_scripts" {
  type        = "zip"
  source_dir  = "${path.module}/../aws"
  output_path = "${path.module}/.build/aws-scripts.zip"
}

resource "aws_s3_object" "backend" {
  bucket       = aws_s3_bucket.this.id
  key          = "artifacts/backend.zip"
  source       = data.archive_file.backend.output_path
  etag         = filemd5(data.archive_file.backend.output_path)
  content_type = "application/zip"
}

resource "aws_s3_object" "aws_scripts" {
  bucket       = aws_s3_bucket.this.id
  key          = "artifacts/aws-scripts.zip"
  source       = data.archive_file.aws_scripts.output_path
  etag         = filemd5(data.archive_file.aws_scripts.output_path)
  content_type = "application/zip"
}
