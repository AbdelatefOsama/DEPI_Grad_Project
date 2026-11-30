#!/bin/bash
# Simulated legacy data-centre system (port 80), reachable from AWS only over the Site-to-Site VPN.
set -euo pipefail
mkdir -p /srv/legacy
cat > /srv/legacy/index.html <<'HTML'
<!doctype html><title>NileTech legacy system</title><h1>NileTech on-premises legacy system</h1><p>Reached over IPsec: Transit Gateway &rarr; Site-to-Site VPN &rarr; strongSwan.</p>
HTML
chmod -R a+rX /srv/legacy
cat > /etc/systemd/system/legacy-web.service <<'UNIT'
[Unit]
Description=NileTech legacy system (demo)
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 -m http.server 80 --directory /srv/legacy
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
Restart=always

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now legacy-web
