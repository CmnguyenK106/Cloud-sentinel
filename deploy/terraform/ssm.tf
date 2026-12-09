resource "aws_ssm_parameter" "llm_base_url" {
  name      = "${local.ssm_prefix}/LLM_BASE_URL"
  type      = "String"
  value     = "https://api.deepseek.com"
  overwrite = true
}

resource "aws_ssm_parameter" "llm_model" {
  name      = "${local.ssm_prefix}/LLM_MODEL"
  type      = "String"
  value     = "deepseek-flash"
  overwrite = true
}

resource "aws_ssm_parameter" "llm_api_key" {
  name      = "${local.ssm_prefix}/LLM_API_KEY"
  type      = "SecureString"
  value     = var.deepseek_api_key
  overwrite = true
}

resource "aws_ssm_parameter" "api_auth_token" {
  name      = "${local.ssm_prefix}/API_AUTH_TOKEN"
  type      = "SecureString"
  value     = var.api_auth_token
  overwrite = true
}

resource "aws_ssm_parameter" "webhook_url" {
  count = var.webhook_url == "" ? 0 : 1

  name      = "${local.ssm_prefix}/WEBHOOK_URL"
  type      = "SecureString"
  value     = var.webhook_url
  overwrite = true
}

resource "aws_ssm_parameter" "webhook_format" {
  count = var.webhook_url == "" ? 0 : 1

  name      = "${local.ssm_prefix}/WEBHOOK_FORMAT"
  type      = "String"
  value     = var.webhook_format
  overwrite = true
}
