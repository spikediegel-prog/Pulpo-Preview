# HTML Control Center (ISO payload)

Replaces the old Qt Control Center .deb in the ISO (2026-12-13).
Stdlib agent serves the HTML frontend on 127.0.0.1:8765 with a
per-user token (~/.config/pulpo-control-center-html/token, 0600,
generated first run). Installed to /usr/lib/pulpo-control-center-html,
run as the pulpo-control-center user service (enabled for all users),
opened from the tray icon (Ayatana AppIndicator) or the applications
menu via /usr/bin/pulpo-control-center. Observer posture: consequential
actions go through Pulpo's permit gate; gate-flagged settings are
recorded as proposals, never silently applied.
