# Deploying AegisPay on AWS

## Option 1: AWS EC2 Free Tier (`t2.micro` / `t3.micro`) + Docker Compose (~10 mins, $0)

1. Launch an **Ubuntu 24.04** EC2 instance (`t2.micro`/`t3.micro`) and open inbound ports **22**, **80**, and **443** in the Security Group.
2. SSH in and install Docker & Docker Compose:
   ```bash
   curl -fsSL https://get.docker.com | sh
   sudo usermod -aG docker $USER
   newgrp docker
   ```
3. Clone your repo and start the production stack (Caddy + AegisPay + Redis):
   ```bash
   git clone https://github.com/CodeRAHULx/aegispay.git
   cd aegispay/deploy/aws
   docker compose -f docker-compose.prod.yml up -d --build
   ```
4. Open `http://<EC2_PUBLIC_IP>` in a browser to use the interactive playground and `/docs`.
   *(Point a domain's A-record at the EC2 IP and replace `:80` in `deploy/aws/Caddyfile` with your domain for automatic Let's Encrypt HTTPS.)*

## Option 2: AWS App Runner + Managed Redis

1. Push the container image to **Amazon ECR**:
   ```bash
   aws ecr create-repository --repository-name aegispay
   docker build -t aegispay:latest .
   docker tag aegispay:latest <ACCOUNT_ID>.dkr.ecr.<REGION>.amazonaws.com/aegispay:latest
   docker push <ACCOUNT_ID>.dkr.ecr.<REGION>.amazonaws.com/aegispay:latest
   ```
2. Create an App Runner service from ECR on port `8080` with health check `/healthz`.
3. Set `REDIS_URL` (e.g. AWS ElastiCache or Upstash TLS Redis) and `AEGIS_DEMO_MODE=true` (or `false` with strong `AEGIS_API_KEY` / `AEGIS_WEBHOOK_SECRET`).
