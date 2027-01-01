#!/bin/bash
# Install or upgrade the platform on Amazon Linux 2023. Run as root from the unpacked release folder:
#   sudo ./deploy/install.sh
# Safe to run again for upgrades: it never overwrites /etc/niletech/platform.env or the database.
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
APP=/opt/niletech

echo "==> Packages"
dnf install -y -q nginx python3.11 >/dev/null

echo "==> Service user"
id niletech >/dev/null 2>&1 || useradd --system --home-dir /var/lib/niletech --shell /sbin/nologin niletech

echo "==> Application files"
install -d -m 0755 "$APP"
rm -rf "$APP/backend.new" "$APP/frontend.new"
cp -r "$SRC/backend" "$APP/backend.new"
cp -r "$SRC/frontend" "$APP/frontend.new"
rm -rf "$APP/backend.new/tests"
rm -rf "$APP/backend.old" "$APP/frontend.old"
[ -d "$APP/backend" ] && mv "$APP/backend" "$APP/backend.old"
[ -d "$APP/frontend" ] && mv "$APP/frontend" "$APP/frontend.old"
mv "$APP/backend.new" "$APP/backend"
mv "$APP/frontend.new" "$APP/frontend"
chown -R root:root "$APP"
chmod -R u=rwX,go=rX "$APP"

echo "==> Configuration"
install -d -m 0750 -o root -g niletech /etc/niletech
if [ ! -f /etc/niletech/platform.env ]; then
  install -m 0640 -o root -g niletech "$SRC/deploy/platform.env.example" /etc/niletech/platform.env
  echo "    created /etc/niletech/platform.env — fill in the WAF, CloudFront and Athena values"
fi
install -d -m 0700 -o niletech -g niletech /var/lib/niletech

echo "==> systemd and nginx"
install -m 0644 "$SRC/deploy/niletech-platform.service" /etc/systemd/system/niletech-platform.service
install -m 0644 "$SRC/deploy/niletech-backup.service" /etc/systemd/system/niletech-backup.service
install -m 0644 "$SRC/deploy/niletech-backup.timer" /etc/systemd/system/niletech-backup.timer
install -m 0644 "$SRC/deploy/nginx.conf" /etc/nginx/conf.d/niletech-security.conf
rm -f /etc/nginx/conf.d/default.conf
nginx -t
systemctl daemon-reload

echo "==> Admin command (sudo niletech check | migrate | sync-users | unlock EMAIL | reset-mfa EMAIL | copy-to-mysql)"
cat > /usr/local/bin/niletech <<'CLI'
#!/bin/bash
# Runs a platform command as the service user with the service configuration.
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "Run with sudo." >&2; exit 1; fi
exec sudo -u niletech env NT_ENV_FILE=/etc/niletech/platform.env NT_DATA_DIR=/var/lib/niletech \
  bash -c 'set -a; . /etc/niletech/platform.env; set +a; cd /opt/niletech/backend && exec python3.11 -m niletech "$@"' niletech "$@"
CLI
chmod 0755 /usr/local/bin/niletech

echo "==> Database migrations"
/usr/local/bin/niletech migrate

systemctl enable --now niletech-platform
systemctl restart niletech-platform
systemctl enable --now niletech-backup.timer
systemctl enable --now nginx
systemctl reload nginx

sleep 3
if curl -fsS http://127.0.0.1/healthz >/dev/null; then
  echo "==> Platform is up."
else
  echo "!! The health check failed. See: sudo journalctl -u niletech-platform -n 50" >&2
  exit 1
fi
if grep -qE '^NT_USER_ROSTER_PARAMETER=.+' /etc/niletech/platform.env; then
  echo
  echo "==> Accounts from the Terraform user list"
  # Not printed here: this output ends up in the install logs, and it holds temporary passwords.
  if /usr/local/bin/niletech sync-users >/dev/null; then
    echo "Applied. Read the temporary passwords of new accounts with: sudo niletech sync-users"
  else
    echo "!! Could not read the user list yet; the platform retries every 5 minutes." >&2
  fi
fi
if [ -f /var/lib/niletech/setup-token ]; then
  echo
  echo "First run: open the platform and create the first admin with this setup token:"
  echo "    $(cat /var/lib/niletech/setup-token)"
fi
