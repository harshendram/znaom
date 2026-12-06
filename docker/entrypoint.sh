#!/bin/sh
# Start Kavach as an unprivileged user, even when the judges mount a root-owned audit volume.
set -eu

AUDIT_PATH="${KAVACH_AUDIT_PATH:-/data/audit/audit.jsonl}"
AUDIT_DIR="$(dirname "$AUDIT_PATH")"
mkdir -p "$AUDIT_DIR"

if [ "$(id -u)" = "0" ]; then
  # Give the service account the audit directory, then drop privileges for good.
  chown kavach:kavach "$AUDIT_DIR" 2>/dev/null || true
  if setpriv --reuid=kavach --regid=kavach --init-groups test -w "$AUDIT_DIR"; then
    exec setpriv --reuid=kavach --regid=kavach --init-groups --inh-caps=-all kavach serve "$@"
  fi
  # The mount does not allow the service account to write (e.g. root-squashed NFS). An audit log that cannot be
  # written is worse than running as root, so keep running and say so loudly.
  echo "kavach: WARNING: $AUDIT_DIR is not writable by uid 10001; running as root" >&2
fi
exec kavach serve "$@"
