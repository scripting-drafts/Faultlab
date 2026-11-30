#!/usr/bin/env bash
# Remove Faultlab: stop the services, restore GRUB, delete the installed files
# and clean per-user collectors. Crash evidence is preserved unless --purge.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ ! -r $here/lib/faultlab-common.sh ]]; then
    echo "uninstall.sh: missing $here/lib/faultlab-common.sh" >&2
    exit 1
fi
# shellcheck source=lib/faultlab-common.sh
. "$here/lib/faultlab-common.sh"

conf=/etc/faultlab/config
lib=/usr/local/lib/faultlab
legacy_lib=/usr/local/lib/fault-injection-rig
unit_root=/etc/systemd/system

dry_run=0
assume_yes=0
purge=0
all_users=0
do_grub=1
grub_failed=0
grub_ok=0

usage() {
    cat <<'EOF'
usage: sudo ./uninstall.sh [--dry-run] [--yes] [--purge] [--all-users] [--no-grub]

Remove the system-wide Faultlab install, per-user crash collectors, systemd
units and CPU fencing, then restore the pre-Faultlab GRUB configuration.

  --dry-run    show every action without changing anything (no root required)
  --yes        do not ask for confirmation
  --purge      also delete GRUB backups, crash evidence in /var/log/faultlab*,
               the default ~/faultlab-crashes store and notifier state
  --all-users  clean per-user installs for every local user
               (default: only the user that invoked sudo)
  --no-grub    leave /etc/default/grub and the generated GRUB config untouched

Crash evidence is kept by default. Custom per-user crash stores created with
install-user.sh --dir are never removed.
EOF
}

say() { printf '%s\n' "$*"; }
warn() { printf 'uninstall.sh: %s\n' "$*" >&2; }
die() {
    warn "$*"
    exit 1
}

run() {
    if ((dry_run)); then
        printf 'would run:'
        printf ' %q' "$@"
        printf '\n'
    else
        "$@"
    fi
}

remove_file() {
    local path
    for path in "$@"; do
        [[ -e $path || -L $path ]] || continue
        if ((dry_run)); then
            say "would remove: $path"
        else
            rm -f -- "$path"
            say "removed: $path"
        fi
    done
}

remove_tree() {
    local path
    for path in "$@"; do
        [[ -e $path || -L $path ]] || continue
        if ((dry_run)); then
            say "would remove tree: $path"
        else
            rm -rf -- "$path"
            say "removed tree: $path"
        fi
    done
}

remove_empty_dir() {
    local path
    for path in "$@"; do
        [[ -d $path ]] || continue
        if ((dry_run)); then
            say "would remove directory if empty: $path"
        elif rmdir -- "$path" 2>/dev/null; then
            say "removed empty directory: $path"
        fi
    done
}

grub_has_params() {
    grep -qE '(^|[[:space:]])(isolcpus|nohz_full|rcu_nocbs|irqaffinity)=' "$1"
}

strip_grub_params() {
    local path=$1
    sed -i -E \
        -e 's/[[:space:]]+(isolcpus|nohz_full|rcu_nocbs|irqaffinity)=[^"[:space:]]*//g' \
        -e 's/"(isolcpus|nohz_full|rcu_nocbs|irqaffinity)=[^"[:space:]]*[[:space:]]*/"/g' \
        -e 's/(GRUB_CMDLINE_LINUX_DEFAULT=")[[:space:]]+/\1/' \
        -e 's/[[:space:]]+"/"/' \
        "$path"
}

find_grub_backup() {
    local candidate newest="" clean=""
    for candidate in /etc/default/grub.faultlab.[0-9]*; do
        [[ -f $candidate ]] || continue
        newest=$candidate
        if ! grub_has_params "$candidate"; then
            clean=$candidate
        fi
    done
    printf '%s\n' "${clean:-$newest}"
}

user_manager_ready() {
    local uid=$1
    [[ -d /run/user/$uid && -S /run/user/$uid/bus ]]
}

as_user_systemctl() {
    local user=$1 uid=$2 home=$3
    shift 3
    command -v runuser >/dev/null 2>&1 || return 1
    runuser -u "$user" -- env \
        HOME="$home" \
        XDG_RUNTIME_DIR="/run/user/$uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
        systemctl --user "$@"
}

while (($#)); do
    case $1 in
    --dry-run) dry_run=1 ;;
    --yes | -y) assume_yes=1 ;;
    --purge) purge=1 ;;
    --all-users) all_users=1 ;;
    --no-grub) do_grub=0 ;;
    -h | --help)
        usage
        exit 0
        ;;
    *)
        warn "unknown argument: $1"
        usage >&2
        exit 2
        ;;
    esac
    shift
done

if ((dry_run == 0)); then
    ((EUID == 0)) || die "run with sudo (or use --dry-run)"
fi

if command -v dpkg-query >/dev/null 2>&1; then
    pkg_status=$(dpkg-query -W -f='${Status}' faultlab 2>/dev/null || true)
    if [[ $pkg_status == *"install ok installed"* ]]; then
        if ((dry_run)); then
            warn "the faultlab Debian package is installed; use 'sudo apt remove faultlab'"
        else
            die "the faultlab Debian package is installed; run 'sudo apt remove faultlab' first"
        fi
    fi
fi

config_value() {
    local key=$1
    [[ -r $conf ]] || return 0
    sed -n "s/^${key}=//p" "$conf" | tail -n 1
}

# Read only the CPU seeds; never execute the installed config as root.
FAULT_CPU=$(config_value FAULT_CPU)
FAULT_CPUS=$(config_value FAULT_CPUS)

fault_cpus=""
if [[ -n ${FAULT_CPU:-} ]] && fl_cpu_exists "$FAULT_CPU"; then
    fault_cpus=$(fl_siblings "$FAULT_CPU")
elif [[ -n ${FAULT_CPUS:-} ]]; then
    fault_cpus=$FAULT_CPUS
fi

users=()
add_user() {
    local u=$1 home existing
    [[ -n $u && $u != root ]] || return 0
    getent passwd "$u" >/dev/null 2>&1 || return 0
    home=$(getent passwd "$u" | cut -d: -f6)
    [[ -n $home && -d $home ]] || return 0
    for existing in "${users[@]}"; do
        [[ $existing == "$u" ]] && return 0
    done
    users+=("$u")
}

if [[ -n ${SUDO_USER:-} ]]; then
    add_user "$SUDO_USER"
elif ((EUID != 0)) && [[ -n ${USER:-} ]]; then
    add_user "$USER"
fi
if ((all_users)); then
    while IFS=: read -r name _ uid _ _ home _; do
        [[ $uid =~ ^[0-9]+$ ]] || continue
        if ((uid >= 1000 && uid < 60000)); then
            add_user "$name"
        fi
    done </etc/passwd
fi

backup=$(find_grub_backup)

say "Faultlab uninstall plan:"
say "  system units:  faultlab-crashd.service, faultlab-retire.service, faultlab.slice"
say "  system files:  $lib, $legacy_lib, /usr/local/sbin/faultlab*"
say "  configuration: /etc/faultlab"
if ((do_grub)); then
    if [[ -n $backup ]]; then
        say "  GRUB:          restore $backup and strip isolation parameters"
    else
        say "  GRUB:          strip isolation parameters (no clean backup found)"
    fi
else
    say "  GRUB:          left untouched (--no-grub)"
fi
if ((${#users[@]})); then
    say "  user installs: ${users[*]}"
else
    say "  user installs: none selected (use --all-users to scan)"
fi
if ((purge)); then
    say "  purge:         GRUB backups, /var/log/faultlab* and default"
    say "                 ~/faultlab-crashes stores"
else
    say "  evidence:      preserved in /var/log/faultlab (use --purge to delete)"
fi
say

if ((dry_run == 0 && assume_yes == 0)); then
    [[ -t 0 ]] || die "no terminal for confirmation; re-run with --yes"
    prompt="Uninstall Faultlab"
    if ((purge)); then
        prompt+=" and purge its data"
    fi
    prompt+="? Type 'yes' to continue: "
    read -r -p "$prompt" answer || die "confirmation aborted"
    [[ $answer == yes ]] || {
        say "aborted"
        exit 1
    }
fi

say "stopping services"
if command -v systemctl >/dev/null 2>&1; then
    run systemctl stop faultlab.slice || true
    run systemctl disable --now faultlab-retire.service || true
    run systemctl disable --now faultlab-crashd.service || true
else
    warn "systemctl not found; removing unit files without stopping services"
fi

if ((dry_run == 0)) && command -v systemctl >/dev/null 2>&1 &&
    systemctl is-active --quiet faultlab-crashd.service 2>/dev/null; then
    warn "faultlab-crashd.service did not stop; sending SIGKILL"
    systemctl kill --signal=SIGKILL faultlab-crashd.service 2>/dev/null || true
    systemctl stop faultlab-crashd.service 2>/dev/null || true
fi

if [[ -n $fault_cpus ]]; then
    if ((dry_run)); then
        say "would bring fault CPUs $fault_cpus online"
    else
        FAULT_CPUS=$fault_cpus
        fl_online_fault_cpus ||
            warn "some fault CPUs could not be brought online; reboot to clear isolation"
    fi
fi

if ((dry_run == 0)) && command -v systemctl >/dev/null 2>&1 &&
    systemctl is-active --quiet faultlab-crashd.service 2>/dev/null; then
    warn "faultlab-crashd.service is still active; purge may be incomplete"
fi

user_has_faultlab() {
    local unit_dir=$1 item
    for item in "$unit_dir"/faultlab-* "$unit_dir"/*.wants/faultlab-*; do
        [[ -e $item || -L $item ]] && return 0
    done
    return 1
}

cleanup_user() {
    local user=$1 uid home unit_dir unit units
    uid=$(id -u "$user" 2>/dev/null) || {
        warn "skipping unknown user: $user"
        return 0
    }
    home=$(getent passwd "$user" | cut -d: -f6)
    [[ -n $home && -d $home ]] || {
        warn "skipping $user: no home directory"
        return 0
    }
    unit_dir=$home/.config/systemd/user
    if ! user_has_faultlab "$unit_dir" &&
        [[ ! -L $home/.local/bin/faultlab-crashes ]]; then
        return 0
    fi

    say "user $user:"
    if ((dry_run)); then
        say "  would stop and disable faultlab-* user units"
    elif [[ $EUID -eq 0 ]] && user_manager_ready "$uid"; then
        units=$(as_user_systemctl "$user" "$uid" "$home" \
            list-unit-files 'faultlab-*' --no-legend 2>/dev/null |
            awk '{print $1}') || units=""
        for unit in $units; do
            case $unit in
            *.timer)
                as_user_systemctl "$user" "$uid" "$home" disable --now "$unit" ||
                    true
                ;;
            esac
        done
        for unit in $units; do
            case $unit in
            *.timer) ;;
            *)
                as_user_systemctl "$user" "$uid" "$home" disable --now "$unit" ||
                    true
                ;;
            esac
        done
    else
        say "  no active systemd user manager; removing unit files only"
    fi

    for unit in "$unit_dir"/faultlab-* "$unit_dir"/*.wants/faultlab-*; do
        [[ -e $unit || -L $unit ]] || continue
        if [[ -d $unit && ! -L $unit ]]; then
            continue
        fi
        remove_file "$unit"
    done
    for unit in "$unit_dir"/faultlab-*.d; do
        [[ -d $unit && ! -L $unit ]] || continue
        remove_tree "$unit"
    done

    if ((dry_run == 0)) && [[ $EUID -eq 0 ]] && user_manager_ready "$uid"; then
        as_user_systemctl "$user" "$uid" "$home" daemon-reload || true
    fi

    for unit in "$home/.local/bin"/faultlab-*; do
        [[ -e $unit || -L $unit ]] || continue
        if [[ -L $unit ]]; then
            target=$(readlink -- "$unit")
            case $target in
            *faultlab* | *Faultlab*) remove_file "$unit" ;;
            *) warn "left $unit (points to $target)" ;;
            esac
        else
            say "  left $unit (not managed by Faultlab; remove it manually if unwanted)"
        fi
    done
    if ((purge)); then
        remove_tree "$home/.local/state/faultlab-crash-notify"
    fi
}

for user in "${users[@]}"; do
    cleanup_user "$user"
done

say "removing systemd units"
remove_file \
    "$unit_root/faultlab.slice" \
    "$unit_root/faultlab-retire.service" \
    "$unit_root/faultlab-crashd.service" \
    "$unit_root/faultlab.slice.d/50-faultlab-cpus.conf" \
    "$unit_root/faultlab-crashd.service.d/50-faultlab-cpus.conf" \
    "$unit_root/system.slice.d/50-faultlab-allowedcpus.conf" \
    "$unit_root/user.slice.d/50-faultlab-allowedcpus.conf"
for unit in "$unit_root"/*.wants/faultlab-*; do
    [[ -e $unit || -L $unit ]] || continue
    remove_file "$unit"
done
remove_empty_dir "$unit_root/faultlab.slice.d" \
    "$unit_root/faultlab-crashd.service.d"

if command -v systemctl >/dev/null 2>&1; then
    run systemctl daemon-reload || warn "systemctl daemon-reload failed"
fi

restore_grub() {
    local restore rc=0
    if ! ((do_grub)); then
        warn "GRUB left untouched (--no-grub); isolation parameters may remain"
        return 0
    fi
    if [[ ! -f /etc/default/grub ]]; then
        warn "/etc/default/grub not found; skipping GRUB restore"
        return 0
    fi

    restore=$(find_grub_backup)
    if [[ -n $restore ]]; then
        if ((dry_run)); then
            say "would restore: $restore -> /etc/default/grub"
        else
            cp -a -- "$restore" /etc/default/grub
            say "restored: $restore"
        fi
    elif grub_has_params /etc/default/grub; then
        if ((dry_run)); then
            say "would back up /etc/default/grub and strip faultlab parameters"
        else
            cp -a -- /etc/default/grub /etc/default/grub.faultlab-uninstall-before
            say "no clean GRUB backup found; stripping faultlab parameters"
        fi
    else
        say "no faultlab parameters in /etc/default/grub"
    fi

    if ((dry_run)); then
        say "would strip any remaining faultlab parameters from /etc/default/grub"
        say "would run update-grub (or grub-mkconfig) and clean /boot/grub/grub.cfg"
        return 0
    fi

    strip_grub_params /etc/default/grub
    if command -v update-grub >/dev/null 2>&1; then
        update-grub || rc=$?
    elif command -v grub-mkconfig >/dev/null 2>&1; then
        grub-mkconfig -o /boot/grub/grub.cfg || rc=$?
    else
        warn "neither update-grub nor grub-mkconfig found; regenerate GRUB manually"
        rc=1
    fi
    if [[ -f /boot/grub/grub.cfg ]]; then
        sed -i -E \
            's/[[:space:]]+(isolcpus|nohz_full|rcu_nocbs|irqaffinity)=[^[:space:]"]*//g' \
            /boot/grub/grub.cfg || warn "could not clean /boot/grub/grub.cfg"
    fi
    if ((rc != 0)); then
        warn "GRUB regeneration failed; run update-grub before rebooting"
        grub_failed=1
    else
        grub_ok=1
    fi
}

restore_grub

say "removing installed files"
for tool in /usr/local/sbin/faultlab*; do
    [[ -L $tool ]] || continue
    target=$(readlink -m -- "$tool")
    case $target in
    "$lib"/* | "$legacy_lib"/*) remove_file "$tool" ;;
    *) warn "left $tool (points to $target)" ;;
    esac
done
if [[ -f /usr/local/sbin/faultlab-usb-restore &&
    ! -L /usr/local/sbin/faultlab-usb-restore ]]; then
    remove_file /usr/local/sbin/faultlab-usb-restore
fi
remove_tree "$lib" "$legacy_lib"

say "removing configuration"
remove_tree /etc/faultlab

if ((purge)); then
    say "purging data"
    remove_tree /var/log/faultlab /var/log/faultlab-mce.log \
        /var/log/faultlab-usb-restore.log
    for user in "${users[@]}"; do
        home=$(getent passwd "$user" | cut -d: -f6)
        store=$home/faultlab-crashes
        if [[ ! -d $store ]]; then
            continue
        fi
        if [[ -f $store/index.jsonl || -f $store/qa.jsonl ||
            -f $store/README.txt ]]; then
            remove_tree "$store"
        else
            warn "not removing unrecognized directory: $store"
        fi
    done
    if ((dry_run)); then
        remove_file /etc/default/grub.faultlab*
    elif ((do_grub && grub_ok == 1)); then
        remove_file /etc/default/grub.faultlab*
    elif ((do_grub)); then
        warn "keeping GRUB backups because the GRUB update did not succeed"
    else
        warn "keeping GRUB backups because --no-grub was used"
    fi
else
    if [[ -d /var/log/faultlab ]]; then
        say "preserved crash evidence: /var/log/faultlab"
    fi
fi

say
if ((dry_run)); then
    say "dry run complete; nothing changed"
    exit 0
fi
if ((grub_failed != 0)); then
    warn "Faultlab files were removed, but GRUB regeneration failed"
    exit 1
fi
say "Faultlab uninstalled."
if ((do_grub)); then
    say "Reboot to clear the kernel isolation parameters."
else
    say "GRUB was left untouched; remove the isolation parameters manually."
fi
if [[ -d /var/log/faultlab ]]; then
    say "Crash evidence preserved in /var/log/faultlab (use --purge to delete)."
fi
