#!/bin/sh
# Prepared install script for deployment wiring. NOT run by the
# build; the operator runs it on the target box. Installs units and
# the example config (never overwriting an existing config), creates
# the pulpo system user if absent, and prints the next steps.
# Grants no authority: lanes stay as the config file names them.
set -eu
if [ "$(id -u)" -ne 0 ]; then
  echo "run as root on the target box" >&2; exit 1
fi
id pulpo >/dev/null 2>&1 || useradd --system --home /var/lib/pulpo \
  --shell /usr/sbin/nologin pulpo
install -d -o pulpo -g pulpo -m 0700 /var/lib/pulpo /etc/pulpo
for unit in pulpo-firstboot.service pulpo-kernel.service \
            pulpo-control-center.service pulpo-portal.service; do
  install -m 0644 "installer/systemd/$unit" "/etc/systemd/system/$unit"
done
if [ ! -f /etc/pulpo/deployment.toml ]; then
  install -m 0640 -o root -g pulpo \
    installer/deployment.toml.example /etc/pulpo/deployment.toml
  echo "example config installed; edit lanes/bind before enabling"
else
  echo "existing /etc/pulpo/deployment.toml kept untouched"
fi
systemctl daemon-reload
echo "next: pulpo deploy firstboot && pulpo deploy check && systemctl enable --now pulpo-firstboot pulpo-kernel pulpo-control-center"
echo "portal: set [lanes] portal=true + [portal] bind, touch /etc/pulpo/portal-enabled, enable pulpo-portal"
