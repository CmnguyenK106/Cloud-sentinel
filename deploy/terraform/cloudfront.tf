# Public HTTPS entry point.
#
# CloudFront terminates TLS on its default *.cloudfront.net certificate, so no
# domain purchase and no certificate renewal are needed. It forwards plain HTTP
# to Nginx on the instance, and the security group accepts port 80 only from the
# CloudFront origin-facing managed prefix list.

data "aws_cloudfront_cache_policy" "disabled" {
  name = "Managed-CachingDisabled"
}

data "aws_cloudfront_origin_request_policy" "all_viewer" {
  name = "Managed-AllViewer"
}

resource "aws_cloudfront_distribution" "this" {
  enabled         = true
  is_ipv6_enabled = true
  comment         = "${local.name_prefix} dashboard"
  price_class     = "PriceClass_200"

  origin {
    # CloudFront rejects raw IP origins, and aws_instance.public_dns is captured
    # at launch, before the Elastic IP is attached, so it can be stale.
    # The EC2 public DNS name is deterministic from the Elastic IP.
    domain_name = "ec2-${replace(aws_eip.this.public_ip, ".", "-")}.${local.region}.compute.amazonaws.com"
    origin_id   = "ec2-origin"

    custom_origin_config {
      http_port                = 80
      https_port               = 443
      origin_protocol_policy   = "http-only"
      origin_ssl_protocols     = ["TLSv1.2"]
      origin_read_timeout      = 60
      origin_keepalive_timeout = 5
    }
  }

  default_cache_behavior {
    target_origin_id         = "ec2-origin"
    viewer_protocol_policy   = "redirect-to-https"
    allowed_methods          = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods           = ["GET", "HEAD"]
    cache_policy_id          = data.aws_cloudfront_cache_policy.disabled.id
    origin_request_policy_id = data.aws_cloudfront_origin_request_policy.all_viewer.id
    compress                 = false
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = true
  }

  depends_on = [aws_eip_association.this]
}
