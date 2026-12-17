# AWS Deployment Readiness Guide

> **Note:** No AWS resources have been provisioned or deployed automatically. Follow these instructions when deploying to production with explicit authorization.

## 1. Recommended AWS Architecture

- **Compute (EC2 / Docker):**
  - Run the FastAPI backend container (`backend/Dockerfile`) behind an **Application Load Balancer (ALB)** terminating TLS (ACM certificate) on port `443` -> forwarding HTTP to EC2 instance port `8000` inside a private subnet.
  - Host the built React static bundle (`frontend/dist` via `npm run build` or `frontend/Dockerfile`) on **S3 + CloudFront** (or behind Nginx on EC2) with `VITE_API_BASE_URL` pointing to the ALB HTTPS domain.
- **Database:** MongoDB Atlas M10+ (or M0 for staging) connected over TLS (`tlsCAFile=certifi.where()`), with VPC peering / Atlas IP allowlist restricted to the EC2 NAT Gateway / Elastic IP.
- **Object Storage (S3):** Optional S3 bucket (`AWS_S3_BUCKET`) for archiving raw uploaded security log batches, PDF incident reports, and versioned Isolation Forest `.joblib` artifacts.
- **Secrets Management (AWS Secrets Manager):** Store `MONGODB_URI`, `JWT_SECRET_KEY`, `ANTHROPIC_API_KEY`, and `VOYAGE_API_KEY` in AWS Secrets Manager (`AWS_SECRETS_MANAGER_SECRET_ID`) and inject them as environment variables at container/systemd startup—never bake `.env` files into Docker images or AMIs.
- **Monitoring & Logging (CloudWatch):** Ship container stdout/stderr logs to Amazon CloudWatch Logs (`/cyber-threat-intel/backend`), configure ALB health checks on `GET /health` and readiness alarms on `GET /health/ready`, plus alarms on `5xx` and `429` rates.

## 2. VPC & Security Groups

- **ALB Security Group:** Inbound `443/tcp` (HTTPS) from trusted corporate CIDRs or public Internet; outbound `8000/tcp` to EC2 Backend Security Group.
- **Backend EC2 Security Group:** Inbound `8000/tcp` **only** from the ALB Security Group (never open `8000` to `0.0.0.0/0`); SSH (`22/tcp`) disabled in favor of AWS Systems Manager (SSM) Session Manager. Outbound `443/tcp` (Anthropic, Voyage AI, AWS APIs) and `27017/tcp` (MongoDB Atlas).

## 3. Minimum Least-Privilege IAM Policy (EC2 Instance Role)

Attach an IAM Role to the EC2 host with permissions scoped strictly to the platform's Secrets Manager secret, S3 bucket, and CloudWatch log group:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["secretsmanager:GetSecretValue"],
      "Resource": "arn:aws:secretsmanager:<region>:<account-id>:secret:cyber-threat-intel/*"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
      "Resource": [
        "arn:aws:s3:::<your-bucket-name>",
        "arn:aws:s3:::<your-bucket-name>/*"
      ]
    },
    {
      "Effect": "Allow",
      "Action": [
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents"
      ],
      "Resource": "arn:aws:logs:<region>:<account-id>:log-group:/cyber-threat-intel/*"
    }
  ]
}
```

## 4. Production Environment Checklist

- `ENVIRONMENT=production`
- `DEBUG=false`
- `CORS_ORIGINS=https://app.yourdomain.com` (never `*` with credentials)
- `RATE_LIMIT_ENABLED=true`
- `JWT_SECRET_KEY` (at least 32 random bytes)
- `MONGODB_URI`, `MONGODB_DB_NAME`
- `ANTHROPIC_API_KEY`, `VOYAGE_API_KEY`

## 5. Docker Build & Local Verification Commands

```bash
# Build backend container from repository root
docker build -f backend/Dockerfile -t cyber-threat-backend:latest .

# Build frontend container
docker build -f frontend/Dockerfile -t cyber-threat-frontend:latest .

# Run backend container supplying runtime env file (never bake .env into image)
docker run --rm -p 8000:8000 --env-file .env cyber-threat-backend:latest
```
