output "instance_id" {
  description = "EC2 instance ID."
  value       = aws_instance.this.id
}

output "public_ip" {
  description = "Elastic public IPv4 address."
  value       = aws_eip.this.public_ip
}

output "public_dns" {
  description = "Public DNS name of the instance."
  value       = aws_instance.this.public_dns
}

output "dashboard_url" {
  description = "Public HTTPS dashboard URL served by CloudFront."
  value       = "https://${aws_cloudfront_distribution.this.domain_name}"
}

output "cloudfront_domain" {
  description = "CloudFront distribution domain name."
  value       = aws_cloudfront_distribution.this.domain_name
}

output "cloudfront_distribution_id" {
  description = "CloudFront distribution ID for cache invalidations."
  value       = aws_cloudfront_distribution.this.id
}

output "dashboard_local_url" {
  description = "Backend URL on the instance. Use SSM port forwarding to reach it."
  value       = "http://127.0.0.1:8501"
}

output "ssm_start_session" {
  description = "Command for a shell session through SSM Session Manager."
  value       = "aws ssm start-session --target ${aws_instance.this.id} --region ${local.region}"
}

output "ssm_port_forward" {
  description = "Command to forward the backend port to your workstation."
  value       = "aws ssm start-session --target ${aws_instance.this.id} --region ${local.region} --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"8501\"],\"localPortNumber\":[\"8501\"]}'"
}

output "ssm_parameter_prefix" {
  description = "SSM Parameter Store prefix for runtime secrets."
  value       = local.ssm_prefix
}

output "backup_bucket" {
  description = "S3 bucket for database backups and deployment artifacts."
  value       = aws_s3_bucket.this.id
}

output "cloudwatch_log_group" {
  description = "CloudWatch log group for sanitized backend logs."
  value       = aws_cloudwatch_log_group.backend.name
}

output "bootstrap_log_command" {
  description = "Command to read the first-boot log."
  value       = "aws ssm start-session --target ${aws_instance.this.id} --region ${local.region} --document-name AWS-StartInteractiveCommand --parameters '{\"command\":[\"sudo tail -n 200 /var/log/cloud-sentinel-bootstrap.log\"]}'"
}
