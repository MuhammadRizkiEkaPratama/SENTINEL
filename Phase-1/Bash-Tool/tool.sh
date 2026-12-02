#!/bin/bash
# SENTINEL - Linux Security Auditor
# Phase 1, Bash tool
# This script is read-only: it only reads system information.

# --- Result counters ---
# Every check reports one result: PASS, WARNING, or INFO.
pass_count=0
warn_count=0
info_count=0

# --- Helper functions ---
# $1 is the first argument given to the function (the message text).
report_pass() {
    echo "[PASS]    $1"
    pass_count=$((pass_count + 1))
}

report_warn() {
    echo "[WARNING] $1"
    warn_count=$((warn_count + 1))
}

report_info() {
    echo "[INFO]    $1"
    info_count=$((info_count + 1))
}
# --- Help message ---
usage() {
    echo "SENTINEL - Linux Security Auditor"
    echo ""
    echo "Usage: bash tool.sh [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  -h, --help          Show this help message and exit"
    echo "  -o, --output FILE   Save the report to FILE instead of the screen"
    echo ""
    echo "Exit codes:"
    echo "  0  Audit finished, no warnings"
    echo "  1  Audit finished, at least one warning found"
    echo "  2  Invalid option or error"
}

# --- Read command-line arguments ---
output_file=""

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        -o|--output)
            if [ -z "$2" ]; then
                echo "Error: --output needs a file name" >&2
                exit 2
            fi
            output_file="$2"
            shift 2
            ;;
        *)
            echo "Error: unknown option: $1" >&2
            echo "Try: bash tool.sh --help" >&2
            exit 2
            ;;
    esac
done

# If an output file was requested, make sure we can write to it.
if [ -n "$output_file" ]; then
    if ! touch "$output_file" 2>/dev/null; then
        echo "Error: cannot write to file: $output_file" >&2
        exit 2
    fi
fi

run_audit() {

# --- Section A: System information ---
get_os_name() {
    # /etc/os-release is a standard file that describes the Linux distribution
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        echo "$PRETTY_NAME"
    else
        echo "Unknown (/etc/os-release not found)"
    fi
}

echo "SENTINEL - Linux Security Auditor Report"
echo "Generated: $(date '+%Y-%m-%d %H:%M:%S')"
echo ""

echo "=== System Information ==="
report_info "OS: $(get_os_name)"
report_info "Hostname: $(hostname)"
report_info "Kernel: $(uname -r)"
report_info "Uptime: $(uptime -p)"

# --- Section B: User security audit ---
# The file is stored in a variable so we can test with a fake file later.
passwd_file="/etc/passwd"

echo ""
echo "=== User Security Audit ==="

# awk splits each line by ":" ; field 3 is the UID, field 1 is the username.
uid0_users=$(awk -F: '$3 == 0 {print $1}' "$passwd_file")

extra_uid0=0
for user in $uid0_users; do
    if [ "$user" != "root" ]; then
        report_warn "Non-root account with UID 0: $user"
        extra_uid0=$((extra_uid0 + 1))
    fi
done

if [ "$extra_uid0" -eq 0 ]; then
    report_pass "Only root has UID 0"
fi
# Regular (human) accounts normally have a UID of 1000 or higher.
# 65534 is the special "nobody" account, so we exclude it.
regular_users=$(awk -F: '$3 >= 1000 && $3 < 65534 {print $1}' "$passwd_file")

if [ -z "$regular_users" ]; then
    report_info "No regular user accounts found"
else
    for user in $regular_users; do
        report_info "Regular user account: $user"
    done
fi

# An empty second field means the account has NO password.
no_password_users=$(awk -F: '$2 == "" {print $1}' "$passwd_file")

if [ -z "$no_password_users" ]; then
    report_pass "No accounts with an empty password field"
else
    for user in $no_password_users; do
        report_warn "Account with empty password field: $user"
    done
fi

# Members of the "sudo" group can run commands as root.
# getent reads the group database; field 4 is the list of members.
sudo_members=$(getent group sudo | cut -d: -f4)

if [ -z "$sudo_members" ]; then
    report_info "No users in the sudo group"
else
    report_info "Members of the sudo group: $sudo_members"
fi

# NOPASSWD in the sudo configuration means sudo without a password.
sudoers_file="/etc/sudoers"

if [ ! -r "$sudoers_file" ]; then
    report_info "Cannot read $sudoers_file (run as root for a full check)"
elif grep -q "NOPASSWD" "$sudoers_file"; then
    report_warn "NOPASSWD rule found in $sudoers_file"
else
    report_pass "No NOPASSWD rule found in $sudoers_file"
fi

# --- Section C: Firewall status ---
echo ""
echo "=== Firewall Status ==="

if ! command -v ufw > /dev/null 2>&1; then
    # No ufw command: this does NOT mean the firewall is off.
    report_info "UFW is not installed (UFW status not checked)"
else
    # "ufw status" needs root. Without root it prints an error, which we hide.
    ufw_status=$(ufw status 2>/dev/null | head -n 1)

    if [ -z "$ufw_status" ]; then
        report_info "UFW is installed but its status cannot be read (run as root)"
    elif [ "$ufw_status" = "Status: active" ]; then
        report_pass "UFW is active"
    else
        report_warn "UFW is installed but not active ($ufw_status)"
    fi
fi
# Other firewall tools. Reading their rules needs root, so here we only
# report which ones are available on this system.
other_tool_found=0

for fw_tool in nft iptables; do
    if command -v "$fw_tool" > /dev/null 2>&1; then
        report_info "$fw_tool is available (run as root to inspect its rules)"
        other_tool_found=1
    fi
done

if [ "$other_tool_found" -eq 0 ]; then
    report_info "No other firewall tool (nft, iptables) found"
fi
# --- Section D: SSH configuration ---
echo ""
echo "=== SSH Configuration ==="

sshd_config="/etc/ssh/sshd_config"

# Print the value of an SSH option (for example PermitRootLogin).
# $1 is the option name. Commented lines (starting with #) are ignored
# because their first word is "#Option", not "Option".
get_ssh_setting() {
    awk -v name="$1" '$1 == name {print $2; exit}' "$sshd_config"
}

if [ ! -f "$sshd_config" ]; then
    report_info "SSH server config not found: $sshd_config (SSH server may not be installed)"
elif [ ! -r "$sshd_config" ]; then
    report_info "Cannot read $sshd_config (permission denied)"
else
    root_login=$(get_ssh_setting "PermitRootLogin")

    if [ -z "$root_login" ]; then
        report_info "PermitRootLogin is not set (OpenSSH default applies)"
    elif [ "$root_login" = "no" ]; then
        report_pass "PermitRootLogin is set to no"
    elif [ "$root_login" = "yes" ]; then
        report_warn "PermitRootLogin is set to yes (direct root login allowed)"
    else
        report_info "PermitRootLogin is set to $root_login"
    fi
fi
# --- Section E: File permission audit ---
echo ""
echo "=== File Permission Audit ==="

# Look for world-writable files or directories in one folder.
# $1 = folder to scan, $2 = type: f (files) or d (directories)
# -xdev stays on one filesystem, "! -perm -1000" skips sticky-bit folders (like /tmp).
check_world_writable() {
    if [ "$2" = "f" ]; then
        label="files"
    else
        label="directories"
    fi

    found=$(find "$1" -xdev -type "$2" -perm -0002 ! -perm -1000 2>/dev/null)

    if [ -z "$found" ]; then
        report_pass "No world-writable $label in $1"
    else
        count=$(echo "$found" | wc -l)
        report_warn "$count world-writable $label in $1 (first 5 shown below)"
        echo "$found" | head -n 5
    fi
}

# The scan is limited to these two folders on purpose.
for scan_dir in /etc /home; do
    check_world_writable "$scan_dir" f
    check_world_writable "$scan_dir" d
done
# --- Section F: Security summary ---
total_checks=$((pass_count + warn_count + info_count))

echo ""
echo "=== Security Summary ==="
echo "PASS:          $pass_count"
echo "WARNING:       $warn_count"
echo "INFO:          $info_count"
echo "Total results: $total_checks"
}

# --- Run the audit ---
if [ -n "$output_file" ]; then
    run_audit > "$output_file"
    echo "Report saved to: $output_file"
else
    run_audit
fi


# --- Exit status ---
# 1 if at least one WARNING was found, otherwise 0
if [ "$warn_count" -gt 0 ]; then
    exit 1
fi
exit 0
