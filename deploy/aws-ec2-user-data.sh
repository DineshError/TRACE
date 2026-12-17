#!/bin/bash
# EC2 user data for TRACE on Amazon Linux 2023 (t3.small, ap-south-1).
# Paste this into "Advanced details > User data" when launching the instance.
# Replace REPO_URL with your public GitHub repository.
set -euxo pipefail
REPO_URL="https://github.com/YOUR-USER/YOUR-REPO.git"

dnf install -y git python3.11 python3.11-pip
git clone "$REPO_URL" /opt/trace
cd /opt/trace
python3.11 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m benchmark.run

cat > /etc/systemd/system/trace.service <<'UNIT'
[Unit]
Description=TRACE dashboard and API
After=network-online.target

[Service]
WorkingDirectory=/opt/trace
Environment=TRACE_DB=/opt/trace/data/trace.db
ExecStart=/opt/trace/.venv/bin/uvicorn trace_easm.api:app --host 0.0.0.0 --port 80
Restart=always

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now trace
