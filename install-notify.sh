#!/usr/bin/env bash
# Install only the per-user crash notifier.  Use this after switching from the
# user crash collector to the system faultlab-crashd service.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
unit_dir=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
notify_unit=$unit_dir/faultlab-crash-notify.service
notify_timer=$unit_dir/faultlab-crash-notify.timer
notify_state=${FAULTLAB_NOTIFY_STATE_DIR:-$HOME/.local/state/faultlab-crash-notify}
notify_interval=${FAULTLAB_NOTIFY_INTERVAL:-15s}

if [[ $EUID -eq 0 ]]; then
    echo "install-notify.sh: run as your normal user, not root" >&2
    exit 1
fi
if [[ ! -x $here/bin/faultlab-crash-notify ]]; then
    echo "install-notify.sh: $here/bin/faultlab-crash-notify is missing" >&2
    exit 1
fi

install -d -m 0755 "$unit_dir" "$HOME/.local/bin"
install -d -m 0700 "$notify_state"
python3 - "$here/systemd/faultlab-crash-notify.user.service.in" \
    "$notify_unit" "$here/bin/faultlab-crash-notify" "$notify_state" <<'PY'
import sys
from pathlib import Path
template, target, exec_path, state_dir = sys.argv[1:5]
text = Path(template).read_text()
text = text.replace("@EXEC@", exec_path).replace("@STATE_DIR@", state_dir)
Path(target).write_text(text)
PY
python3 - "$here/systemd/faultlab-crash-notify.user.timer.in" \
    "$notify_timer" "$notify_interval" <<'PY'
import sys
from pathlib import Path
template, target, interval = sys.argv[1:4]
Path(target).write_text(
    Path(template).read_text().replace("@INTERVAL@", interval)
)
PY
chmod 0644 "$notify_unit" "$notify_timer"
ln -sfn "$here/bin/faultlab-crash-notify" "$HOME/.local/bin/faultlab-crash-notify"

systemctl --user daemon-reload
systemctl --user enable --now faultlab-crash-notify.timer
echo "installed faultlab-crash-notify.timer"
echo "state:   $notify_state"
echo "disable: systemctl --user disable --now faultlab-crash-notify.timer"
