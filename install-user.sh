#!/usr/bin/env bash
# Install a per-user crash collector for machines where the system unit has not
# been installed yet.  No root is required.  Use --disable before switching to
# the system-wide service.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
conf=${FAULTLAB_CONF:-/etc/faultlab/config}

show_help() {
    cat <<EOF
usage: ./install-user.sh [--dir PATH] [--disable]

  --dir PATH   crash store (default: \$HOME/faultlab-crashes)
  --disable    stop and remove the user service and crash notifier
EOF
}

crash_dir=${FAULTLAB_CRASH_DIR:-$HOME/faultlab-crashes}
action=install
while [[ $# -gt 0 ]]; do
    case $1 in
    --dir) crash_dir=${2:?missing value}; shift 2 ;;
    --disable) action=disable; shift ;;
    -h | --help) show_help; exit 0 ;;
    *) echo "install-user.sh: unknown argument: $1" >&2; show_help >&2; exit 2 ;;
    esac
done

unit_dir=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
unit=$unit_dir/faultlab-crashd.service
dropin_dir=$unit_dir/faultlab-crashd.service.d
notify_unit=$unit_dir/faultlab-crash-notify.service
notify_timer=$unit_dir/faultlab-crash-notify.timer
notify_state=${FAULTLAB_NOTIFY_STATE_DIR:-$HOME/.local/state/faultlab-crash-notify}
notify_interval=${FAULTLAB_NOTIFY_INTERVAL:-15s}

if [[ $action == disable ]]; then
    systemctl --user disable --now faultlab-crash-notify.timer 2>/dev/null || true
    systemctl --user disable --now faultlab-crashd.service 2>/dev/null || true
    rm -f "$unit" "$notify_unit" "$notify_timer"
    rm -rf "$dropin_dir"
    systemctl --user daemon-reload
    echo "removed user faultlab-crashd service and crash notifier"
    exit 0
fi

if [[ $EUID -eq 0 ]]; then
    echo "install-user.sh: run as your normal user, not root" >&2
    exit 1
fi
if systemctl is-active --quiet faultlab-crashd.service 2>/dev/null; then
    echo "install-user.sh: system faultlab-crashd is already active" >&2
    echo "use 'sudo faultlab-crashes status' instead" >&2
    exit 1
fi
if [[ ! -x $here/bin/faultlab-crashd ]]; then
    echo "install-user.sh: $here/bin/faultlab-crashd is missing" >&2
    exit 1
fi
if [[ ! -x $here/bin/faultlab-crash-notify ]]; then
    echo "install-user.sh: $here/bin/faultlab-crash-notify is missing" >&2
    exit 1
fi

safe=""
if [[ -r $conf ]]; then
    # shellcheck disable=SC1090
    . "$conf"
    if [[ -n ${SAFE_CPUS:-} ]]; then
        safe=${SAFE_CPUS//,/ }
    fi
fi

install -d -m 0700 "$crash_dir"
install -d -m 0755 "$unit_dir"
python3 - "$here/systemd/faultlab-crashd.user.service.in" "$unit" \
    "$here/bin/faultlab-crashd" "$crash_dir" <<'PY'
import sys
from pathlib import Path
template, target, exec_path, crash_dir = sys.argv[1:5]
text = Path(template).read_text()
text = text.replace("@EXEC@", exec_path).replace("@CRASH_DIR@", crash_dir)
Path(target).write_text(text)
PY
chmod 0644 "$unit"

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
install -d -m 0700 "$notify_state"

rm -rf "$dropin_dir"
if [[ -n $safe ]]; then
    install -d -m 0755 "$dropin_dir"
    cat >"$dropin_dir/50-faultlab-cpus.conf" <<EOF
[Service]
CPUAffinity=$safe
EOF
    chmod 0644 "$dropin_dir/50-faultlab-cpus.conf"
fi

systemctl --user daemon-reload
systemctl --user enable --now faultlab-crashd.service
systemctl --user restart faultlab-crashd.service
systemctl --user enable --now faultlab-crash-notify.timer
if [[ ! -d $HOME/.local/bin ]]; then
    install -d -m 0755 "$HOME/.local/bin"
fi
ln -sfn "$here/bin/faultlab-crashes" "$HOME/.local/bin/faultlab-crashes"
ln -sfn "$here/bin/faultlab-crash-notify" "$HOME/.local/bin/faultlab-crash-notify"

echo "installed user faultlab-crashd.service and crash notifier"
echo "crash store: $crash_dir"
echo "inspect:     faultlab-crashes status"
if [[ -d /var/log/faultlab/crashes ]] && [[ ! -w /var/log/faultlab/crashes ]]; then
    echo "system store exists; use 'sudo faultlab-crashes list' for those incidents"
fi
