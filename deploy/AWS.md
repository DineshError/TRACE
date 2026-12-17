# Running TRACE on the hackathon AWS account

Region: Asia Pacific (Mumbai), ap-south-1. Live scanning stays off; the demo replays the Acme Lab data.

## Quick check in AWS CloudShell (no cost, no public link)

1. Console → CloudShell (icon at the top bar), region Mumbai.
2. Run:
   ```
   sudo dnf install -y python3.11 python3.11-pip git
   git clone https://github.com/YOUR-USER/YOUR-REPO.git trace && cd trace
   python3.11 -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   python -m benchmark.run
   python -m pytest -q
   python -m trace_easm scan --lab 1
   ```
CloudShell cannot open the dashboard in a browser; use EC2 below for that.

## Live demo on EC2

1. EC2 → Launch instance.
   * Name: `trace-demo`; add tags `Owner=<your name>`, `Project=<team name>`.
   * AMI: Amazon Linux 2023. Instance type: `t3.small` (allowed by the guardrails).
   * Key pair: proceed without a key pair (no SSH needed).
   * Network: default VPC, public subnet, auto-assign public IP on.
   * Security group: allow inbound **HTTP (80) from 0.0.0.0/0** only. Do not open 22.
   * Advanced details → User data: paste `deploy/aws-ec2-user-data.sh` with your repo URL.
2. Launch, wait about 5 minutes, then open `http://<public IPv4 address>/`.
3. If the page does not load: Instance → Actions → Monitor and troubleshoot → Get system log, and look for errors from pip or git.

Cost: a t3.small plus its public IPv4 address costs roughly USD 0.65 per day in Mumbai. **Stop the instance** after each session and terminate it after judging (section 10 of the user guide). A stopped instance keeps a small EBS charge.

Do not point live scans at domains you do not own; the guide treats that as a policy breach.
