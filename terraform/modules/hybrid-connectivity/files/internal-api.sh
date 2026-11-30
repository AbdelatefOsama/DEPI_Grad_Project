#!/bin/bash
# Demo "internal API" in the shared-services VPC (port 8080). No packages needed: Python ships with Amazon Linux 2023.
set -euo pipefail
mkdir -p /srv/api
cat > /srv/api/index.html <<'JSON'
{"service": "niletech-internal-api", "status": "ok", "reached_via": "PrivateLink (partner) or Transit Gateway (workload)"}
JSON
chmod -R a+rX /srv/api
cat > /etc/systemd/system/internal-api.service <<'UNIT'
[Unit]
Description=NileTech internal API (demo)
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 -m http.server 8080 --directory /srv/api
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
Restart=always

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now internal-api
