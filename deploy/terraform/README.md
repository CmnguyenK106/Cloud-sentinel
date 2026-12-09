# Terraform Deployment

This directory deploys Cloud Sentinel to one AWS EC2 instance with Terraform.

The host bootstrap scripts in `deploy/aws/` are not committed. Terraform uploads
them from that local directory, and the instance downloads the archive from S3
at first boot. Create a `terraform.tfvars` from `terraform.tfvars.example`;
variables and state are ignored by git on purpose.

It creates:

- One VPC, public subnet, internet gateway, and route table.
- One `t3.micro` Ubuntu 24.04 EC2 instance.
- One Elastic IP.
- One security group. Port 80 is open only to the CloudFront origin-facing
  managed prefix list. Port 443 and port 8501 stay closed.
- Optional SSH on port 22 when `ssh_cidr` is set.
- One CloudFront distribution with the default `*.cloudfront.net` certificate.
- One IAM role and instance profile.
- SSM Session Manager support.
- One private S3 bucket for artifacts and backups.
- One CloudWatch log group.
- CloudWatch alarms.
- One AWS Budget.
- SSM Parameter Store entries for DeepSeek and operator secrets.

The EC2 `user_data` installs the backend, fetches the SSM secrets, and starts the service.
The local log node is not used on AWS.
The backend reads the real `/var/log/auth.log` and Nginx access log.

## Prerequisites

- Terraform 1.6 or newer
- AWS credentials with permission to create the resources
- DeepSeek API key
- Operator token with at least 16 characters
- Optional domain name for HTTPS
- Optional email for Let's Encrypt, CloudWatch alarms, and AWS Budgets

## Important Secret Warning

Terraform state contains the DeepSeek key and the operator token.
Do not commit the state file.
Use an encrypted remote backend for a shared deployment.
The `.gitignore` ignores:

- `*.tfstate`
- `terraform.tfvars`
- `.terraform/`
- `.build/`

## 0. AWS Credentials

If Terraform reports `No valid credential sources found`, the AWS provider
is not reading the `aws login` session.

Use the helper script. It exports the current AWS CLI credentials for Terraform:

```powershell
cd deploy/terraform
.\run-with-aws.ps1 init
.\run-with-aws.ps1 plan -out cloud-sentinel.tfplan
.\run-with-aws.ps1 apply cloud-sentinel.tfplan
```

You can also use SSO or standard IAM access keys.
Do not use root account keys for normal work.

## 1. Configure

```bash
cd deploy/terraform
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars`:

```hcl
deepseek_api_key = "..."
api_auth_token   = "..."
```

Keep `ssh_cidr = ""` to use SSM Session Manager only.
Set `key_name` and `ssh_cidr` only if you need SSH.

For a public HTTPS dashboard, set:

```hcl
domain_name       = "sentinel.example.com"
letsencrypt_email = "you@example.com"
```

The DNS record must point to the Elastic IP after apply.
The first certificate request may fail before DNS is ready.
The instance continues to run.
You can run Certbot later.

## 2. Init and Plan

```bash
terraform init
terraform plan -out cloud-sentinel.tfplan
```

## 3. Apply

```bash
terraform apply cloud-sentinel.tfplan
```

The apply creates the infrastructure.
The instance bootstrap can take several minutes.
It installs Node.js, Nginx, the AWS CLI, the CloudWatch agent, and the backend.

## 4. Connect

### Option A: Public HTTPS (CloudFront)

```bash
terraform output -raw dashboard_url
```

Open the printed `https://*.cloudfront.net` URL from any device.
CloudFront supplies the certificate, so no domain is required.
The security group accepts port 80 only from CloudFront's edge addresses.

Sign in with `api_auth_token` from `terraform.tfvars`.

### Option B: SSM shell

```bash
terraform output -raw ssm_start_session
```

Run the printed command.

### Option C: SSM port forwarding (admin only)

```bash
terraform output -raw ssm_port_forward
```

Run the printed command, then open:

```text
http://127.0.0.1:8501
```

This bypasses CloudFront and is useful for debugging the origin.
It is laptop-bound and depends on a live `aws` session.

#### Optional: a persistent tunnel

The CloudFront URL does not need the tunnel, so this is optional. A plain
`aws ssm start-session` dies when its terminal closes, when the laptop sleeps,
or when the AWS CLI session expires.

```powershell
cd D:\Cloud\assignment\deploy\terraform
.\port-forward.ps1                 # one-off, dies with the terminal
.\install-port-forward-task.ps1    # persistent scheduled task
```

`install-port-forward-task.ps1` registers the task
`CloudSentinelPortForward-8501`. It starts the tunnel at logon and retries every
two minutes if the tunnel exits. Pass `-Target <new-instance-id>` after the
instance is replaced.

The task runs `powershell.exe` in your desktop session, so a console window
stays open for as long as the tunnel lives. That is expected. Remove it when
you do not need localhost access:

```powershell
Get-ScheduledTask -TaskName CloudSentinelPortForward-8501 | Get-ScheduledTaskInfo
Stop-ScheduledTask -TaskName CloudSentinelPortForward-8501
Unregister-ScheduledTask -TaskName CloudSentinelPortForward-8501 -Confirm:$false
```

The tunnel still needs valid AWS credentials. The `aws login` session expires
after a few hours. When it does:

```powershell
aws login
```

The scheduled task then reconnects within two minutes on its own.
The public CloudFront URL does not need any of this.

### Option D: Your own domain

CloudFront's default certificate covers the public URL. To use your own name:

1. Point a DNS `A` record at the Elastic IP.
2. Request an ACM certificate in `us-east-1` for that name.
3. Attach it with `aliases` and `acm_certificate_arn` in `cloudfront.tf`.

## 5. Verify

On the instance:

```bash
sudo systemctl status cloud-sentinel
sudo systemctl status nginx
sudo tail -n 100 /var/log/cloud-sentinel-bootstrap.log
curl -fsS http://127.0.0.1:8501/healthz
curl -fsS http://127.0.0.1/healthz
```

Check the AI analysis:

```bash
sudo AWS_REGION=ap-southeast-1 \
  /opt/cloud-sentinel/deploy/fetch-ssm-secrets.sh

curl -H "Authorization: Bearer <API_AUTH_TOKEN>" \
  http://127.0.0.1:8501/api/llm/status
```

The response must show:

```json
{
  "reachable": true,
  "provider": "DeepSeek API",
  "model": "deepseek-flash"
}
```

Open the dashboard.
Sign in with `api_auth_token`.
Click **Run analysis now**.
Confirm a new incident.

## 6. Logs and Backups

Backend log:

```bash
sudo tail -f /var/log/cloud-sentinel/backend.log
```

CloudWatch log group:

```text
/cloud-sentinel/backend
```

Create the daily backup cron job:

```cron
15 2 * * * root BACKUP_BUCKET=<bucket> AWS_REGION=<region> /opt/cloud-sentinel/deploy/backup.sh
```

Get the bucket:

```bash
terraform output -raw backup_bucket
```

## 7. Destroy

```bash
terraform destroy
```

The S3 bucket is not force-destroyed.
Empty it first if you want Terraform to delete it.

## 8. Free Tier Notes

- `t3.micro` may be covered by the current AWS free plan or credits.
- Check your account type and region.
- AWS may charge for a public IPv4 address.
- Do not add NAT Gateway, ALB, RDS, or a Route 53 hosted zone for the free-tier demo.
- CloudWatch logs and S3 usage can exceed free limits over time.
- Keep the AWS Budget and Free Tier alerts enabled.

## 9. Limitations

- The first boot depends on S3, SSM, and the instance profile.
- A domain and certificate are still manual unless DNS already points to the Elastic IP.
- The bootstrap script is not a full configuration management system.
- The database has no migration framework.
- The log node is not deployed on AWS.
- The UI shows Host logs on AWS and hides the generator controls.
- `RETENTION_DAYS` has no scheduled purge job.
- Terraform state contains secrets. Protect it.

Use `../aws/README.md` for the manual runbook and troubleshooting.
