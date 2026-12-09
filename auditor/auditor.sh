#!/bin/bash
# SENTINEL host auditor: read-only checks of accounts, sudo rules, password policy,
# firewall, open ports, SSH server settings, kernel settings, and file permissions.
# Prints a text or JSON report.
set -u

# Paths can be replaced from outside, so tests can point them at small fake files.
PASSWD_FILE="${PASSWD_FILE:-/etc/passwd}"
GROUP_FILE="${GROUP_FILE:-/etc/group}"
SUDOERS_FILE="${SUDOERS_FILE:-/etc/sudoers}"
SUDOERS_DIR="${SUDOERS_DIR:-/etc/sudoers.d}"
SSHD_CONFIG="${SSHD_CONFIG:-/etc/ssh/sshd_config}"
SSHD_CONFIG_DIR="${SSHD_CONFIG_DIR:-/etc/ssh/sshd_config.d}"
SCAN_DIRS="${SCAN_DIRS:-/etc /home}"
LOGIN_DEFS="${LOGIN_DEFS:-/etc/login.defs}"
SHADOW_FILE="${SHADOW_FILE:-/etc/shadow}"
PROC_SYS_DIR="${PROC_SYS_DIR:-/proc/sys}"
SUID_DIRS="${SUID_DIRS:-/}"

EXIT_CLEAN=0
EXIT_WARNINGS=1
EXIT_ERROR=2

# CIS benchmarks recommend that passwords expire after 365 days or fewer.
MAX_PASSWORD_DAYS=365

# CIS benchmarks recommend 4 or fewer authentication attempts per SSH connection.
# OpenSSH allows 6 when MaxAuthTries is not set.
MAX_AUTH_TRIES=4
SSHD_DEFAULT_MAX_AUTH_TRIES=6

# Kernel settings and the values CIS benchmarks recommend for a host that is not a router.
KERNEL_SETTINGS=(
    "net.ipv4.ip_forward 0"
    "net.ipv4.conf.all.accept_redirects 0"
    "net.ipv4.conf.all.send_redirects 0"
    "net.ipv4.conf.all.accept_source_route 0"
    "net.ipv4.tcp_syncookies 1"
    "kernel.randomize_va_space 2"
)

# Programs that GTFOBins (https://gtfobins.org) lists as able to start a shell,
# read, or write any file when they have the SUID bit.
GTFOBINS_SUID=(
    bash sh dash zsh ksh csh env find awk gawk mawk perl python php lua node
    vim nano less more cp mv tee dd rsync nmap gdb strace busybox
)

declare -A SECTION_TITLES=(
    [system]="System Information"
    [accounts]="User Security Audit"
    [firewall]="Firewall Status"
    [network]="Open Ports"
    [ssh]="SSH Configuration"
    [kernel]="Kernel Settings"
    [permissions]="File Permission Audit"
)

# One entry per result; the same index links the arrays together.
result_sections=()
result_levels=()
result_ids=()
result_messages=()
result_details=()
current_section=""

usage() {
    cat <<'EOF'
SENTINEL - Linux Security Auditor

Usage: bash auditor.sh [OPTIONS]

Options:
  -h, --help          Show this help message and exit
  -o, --output FILE   Save the report to FILE instead of the screen
      --json          Print the report as JSON

Exit codes:
  0  Audit finished, no warnings
  1  Audit finished, at least one warning found
  2  Invalid option or error
EOF
}

# report LEVEL ID MESSAGE [DETAILS]
# LEVEL is PASS, WARNING, or INFO. DETAILS is an optional list, one item per line.
report() {
    result_sections+=("$current_section")
    result_levels+=("$1")
    result_ids+=("$2")
    result_messages+=("$3")
    result_details+=("${4:-}")
}

count_level() {
    local level count=0
    for level in "${result_levels[@]}"; do
        if [ "$level" = "$1" ]; then
            count=$((count + 1))
        fi
    done
    echo "$count"
}

# Share of PASS among PASS and WARNING results, rounded, from 0 to 100. INFO results
# are left out: they mean "not checked" or "for information", not good or bad.
# USR-01 is always PASS or WARNING, so the total is never 0.
hardening_index() {
    local pass warning total
    pass=$(count_level PASS)
    warning=$(count_level WARNING)
    total=$((pass + warning))
    echo $(((pass * 100 + total / 2) / total))
}

check_system() {
    current_section=system
    local os_name="Unknown (/etc/os-release not found)"
    if [ -r /etc/os-release ]; then
        # shellcheck source=/dev/null
        os_name=$(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")
    fi
    report INFO SYS-01 "OS: $os_name"
    report INFO SYS-02 "Hostname: $(hostname)"
    report INFO SYS-03 "Kernel: $(uname -r)"
    report INFO SYS-04 "Uptime: $(uptime -p)"
}

check_accounts() {
    current_section=accounts
    local user extra_uid0 regular_users no_password sudo_members
    # Without this file USR-01 and USR-03 would find nothing and report a false PASS.
    if [ ! -r "$PASSWD_FILE" ]; then
        echo "Error: cannot read $PASSWD_FILE; the account checks need it" >&2
        exit "$EXIT_ERROR"
    fi
    extra_uid0=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' "$PASSWD_FILE")
    if [ -z "$extra_uid0" ]; then
        report PASS USR-01 "Only root has UID 0"
    else
        while read -r user; do
            report WARNING USR-01 "Non-root account with UID 0: $user"
        done <<< "$extra_uid0"
    fi

    # Human accounts start at UID 1000; 65534 is the "nobody" account.
    regular_users=$(awk -F: '$3 >= 1000 && $3 < 65534 {names = names sep $1; sep = ", "}
        END {print names}' "$PASSWD_FILE")
    report INFO USR-02 "Regular user accounts: ${regular_users:-none}"

    no_password=$(awk -F: '$2 == "" {print $1}' "$PASSWD_FILE")
    if [ -z "$no_password" ]; then
        report PASS USR-03 "No accounts with an empty password field"
    else
        while read -r user; do
            report WARNING USR-03 "Account with empty password field: $user"
        done <<< "$no_password"
    fi

    sudo_members=$(awk -F: '$1 == "sudo" {print $4}' "$GROUP_FILE")
    report INFO USR-04 "Members of the sudo group: ${sudo_members:-none}"
}

check_sudo_rules() {
    current_section=accounts
    local files=("$SUDOERS_FILE") file matches
    if [ ! -r "$SUDOERS_FILE" ]; then
        report INFO USR-05 "Cannot read $SUDOERS_FILE (run as root for a full check)"
        return
    fi
    for file in "$SUDOERS_DIR"/*; do
        if [ -f "$file" ] && [ -r "$file" ]; then
            files+=("$file")
        fi
    done
    # Skip comment lines; -H prints the file name in front of each match.
    matches=$(grep -H -E '^[[:space:]]*[^#[:space:]].*NOPASSWD' "${files[@]}")
    if [ -z "$matches" ]; then
        report PASS USR-05 "No NOPASSWD rule in $SUDOERS_FILE or $SUDOERS_DIR"
    else
        report WARNING USR-05 "NOPASSWD rule found: sudo without a password" "$matches"
    fi
}

check_password_age() {
    current_section=accounts
    local max_days
    if [ ! -r "$LOGIN_DEFS" ]; then
        report INFO PWD-01 "Cannot read $LOGIN_DEFS (password age not checked)"
        return
    fi
    # Comment lines start with "#", so their first field never matches.
    max_days=$(awk '$1 == "PASS_MAX_DAYS" {print $2; exit}' "$LOGIN_DEFS")
    if [ -z "$max_days" ]; then
        report WARNING PWD-01 "PASS_MAX_DAYS is not set (passwords never expire)"
    elif [[ "$max_days" =~ ^[0-9]+$ ]] && [ "$max_days" -le "$MAX_PASSWORD_DAYS" ]; then
        report PASS PWD-01 "PASS_MAX_DAYS is $max_days"
    else
        report WARNING PWD-01 \
            "PASS_MAX_DAYS is $max_days; $MAX_PASSWORD_DAYS or fewer is recommended"
    fi
}

check_shadow_mode() {
    current_section=accounts
    local mode
    if [ ! -e "$SHADOW_FILE" ]; then
        report INFO PWD-02 "Not found: $SHADOW_FILE"
        return
    fi
    mode=$(stat -c '%a' "$SHADOW_FILE")
    # 027 = group write and all "other" bits. Password hashes must stay private.
    if (( 8#$mode & 8#027 )); then
        report WARNING PWD-02 "$SHADOW_FILE has mode $mode; 640 or stricter is recommended"
    else
        report PASS PWD-02 "$SHADOW_FILE has mode $mode"
    fi
}

check_firewall() {
    current_section=firewall
    local ufw_status tool other_tool_found=0
    if ! command -v ufw > /dev/null; then
        # No ufw command does not mean the firewall is off.
        report INFO FW-01 "UFW is not installed (UFW status not checked)"
    else
        # "ufw status" needs root. Without root it prints nothing on stdout.
        ufw_status=$(ufw status 2> /dev/null | head -n 1)
        if [ -z "$ufw_status" ]; then
            report INFO FW-01 "UFW is installed but its status cannot be read (run as root)"
        elif [ "$ufw_status" = "Status: active" ]; then
            report PASS FW-01 "UFW is active"
        else
            report WARNING FW-01 "UFW is installed but not active ($ufw_status)"
        fi
    fi

    for tool in nft iptables; do
        if command -v "$tool" > /dev/null; then
            report INFO FW-02 "$tool is available (run as root to inspect its rules)"
            other_tool_found=1
        fi
    done
    if [ "$other_tool_found" -eq 0 ]; then
        report INFO FW-02 "No other firewall tool (nft, iptables) found"
    fi
}

# Ports on loopback addresses (127.x, ::1, %lo) only accept connections from this host.
# The program name is only shown for programs this user may inspect (all, as root).
check_open_ports() {
    current_section=network
    local ports
    if ! command -v ss > /dev/null; then
        report INFO NET-01 "ss is not installed (open ports not checked)"
        return
    fi
    ports=$(ss -H -tulpn 2> /dev/null | awk '
        $5 ~ /^(127\.|\[::1\]|\[::ffff:127\.)/ || $5 ~ /%lo:/ { next }
        {
            name = ""
            if (match($0, /users:\(\("[^"]+"/)) name = " " substr($0, RSTART + 9, RLENGTH - 10)
            print $1 " " $5 name
        }' | sort -u)
    if [ -z "$ports" ]; then
        report PASS NET-01 "No port is open to the network"
    else
        report INFO NET-01 "Ports open to the network: $(wc -l <<< "$ports")" "$ports"
    fi
}

# Print the value of one SSH server setting in lowercase, or nothing when unset.
# sshd keeps the first value it reads, and Ubuntu includes sshd_config.d/*.conf at
# the top of sshd_config, so those files are read first. Names are not case
# sensitive. Lines after "Match" only apply to some connections, so they are skipped.
ssh_setting() {
    local files=() file
    for file in "$SSHD_CONFIG_DIR"/*.conf; do
        if [ -r "$file" ]; then
            files+=("$file")
        fi
    done
    files+=("$SSHD_CONFIG")
    awk -v name="${1,,}" '
        FNR == 1 { in_match = 0 }
        tolower($1) == "match" { in_match = 1 }
        !in_match && tolower($1) == name { print tolower($2); exit }
    ' "${files[@]}"
}

check_ssh() {
    current_section=ssh
    if [ ! -f "$SSHD_CONFIG" ]; then
        report INFO SSH-00 \
            "SSH server config not found: $SSHD_CONFIG (SSH server may not be installed)"
    elif [ ! -r "$SSHD_CONFIG" ]; then
        report INFO SSH-00 "Cannot read $SSHD_CONFIG (permission denied)"
    else
        check_ssh_settings
    fi
}

check_ssh_settings() {
    local value default_text
    value=$(ssh_setting PermitRootLogin)
    case "$value" in
        no) report PASS SSH-01 "PermitRootLogin is no" ;;
        yes) report WARNING SSH-01 "PermitRootLogin is yes (root can log in with a password)" ;;
        "") report INFO SSH-01 \
                "PermitRootLogin is not set (OpenSSH default: no password login for root)" ;;
        *) report INFO SSH-01 "PermitRootLogin is $value" ;;
    esac

    value=$(ssh_setting PasswordAuthentication)
    if [ "$value" = no ]; then
        report PASS SSH-02 "PasswordAuthentication is no (keys only)"
    else
        report WARNING SSH-02 \
            "PasswordAuthentication is ${value:-not set (default yes)} (passwords can be guessed)"
    fi

    value=$(ssh_setting PermitEmptyPasswords)
    if [ "$value" = yes ]; then
        report WARNING SSH-03 "PermitEmptyPasswords is yes"
    else
        report PASS SSH-03 "PermitEmptyPasswords is ${value:-not set (default no)}"
    fi

    default_text="not set (default $SSHD_DEFAULT_MAX_AUTH_TRIES)"
    value=$(ssh_setting MaxAuthTries)
    if [[ "$value" =~ ^[0-9]+$ ]] && [ "$value" -le "$MAX_AUTH_TRIES" ]; then
        report PASS SSH-04 "MaxAuthTries is $value"
    else
        report WARNING SSH-04 \
            "MaxAuthTries is ${value:-$default_text}; $MAX_AUTH_TRIES or fewer is recommended"
    fi
}

# Read the running values from /proc/sys: net.ipv4.ip_forward is net/ipv4/ip_forward.
check_kernel() {
    current_section=kernel
    local setting name expected value good=0 bad=0
    for setting in "${KERNEL_SETTINGS[@]}"; do
        read -r name expected <<< "$setting"
        if ! value=$(cat "$PROC_SYS_DIR/${name//.//}" 2> /dev/null); then
            report INFO KRN-01 "Cannot read $name"
        elif [ "$value" = "$expected" ]; then
            good=$((good + 1))
        else
            report WARNING KRN-01 "$name is $value; $expected is recommended"
            bad=$((bad + 1))
        fi
    done
    if [ "$good" -gt 0 ] && [ "$bad" -eq 0 ]; then
        report PASS KRN-01 "All $good kernel settings have the recommended value"
    fi
}

# -xdev stays on one filesystem; "! -perm -1000" skips sticky-bit folders such as /tmp.
check_world_writable() {
    local dir=$1 type=$2 label=directories found status count
    if [ "$type" = f ]; then
        label=files
    fi
    found=$(find "$dir" -xdev -type "$type" -perm -0002 ! -perm -1000 2> /dev/null)
    status=$?
    if [ -n "$found" ]; then
        count=$(wc -l <<< "$found")
        report WARNING PERM-01 "World-writable $label in $dir: $count (first 5 listed)" \
            "$(head -n 5 <<< "$found")"
    elif [ "$status" -ne 0 ]; then
        # find fails when it cannot open a folder, so an empty result proves nothing.
        report INFO PERM-01 "Some folders in $dir could not be read (run as root for a full check)"
    else
        report PASS PERM-01 "No world-writable $label in $dir"
    fi
}

# A SUID or SGID program runs with the rights of its owner or group, often root.
check_suid() {
    local dir=$1 found status file name note=""
    found=$(find "$dir" -xdev -type f -perm /6000 2> /dev/null)
    status=$?
    if [ "$status" -ne 0 ]; then
        note=" (some folders could not be read; run as root for a full check)"
    fi
    if [ -z "$found" ]; then
        if [ "$status" -ne 0 ]; then
            report INFO PERM-02 "No SUID or SGID files found in $dir$note"
        else
            report PASS PERM-02 "No SUID or SGID files in $dir"
        fi
        return
    fi
    found=$(sort <<< "$found")
    report INFO PERM-02 "SUID or SGID files in $dir: $(wc -l <<< "$found")$note" "$found"
    while IFS= read -r file; do
        # Drop the version from the name: python3.12 and vim.basic become python and vim.
        name=${file##*/}
        name=${name%%[0-9.]*}
        if [[ " ${GTFOBINS_SUID[*]} " == *" $name "* ]]; then
            report WARNING PERM-02 "SUID or SGID program on GTFOBins: $file"
        fi
    done <<< "$found"
}

check_permissions() {
    current_section=permissions
    local scan_dirs dir
    read -ra scan_dirs <<< "$SCAN_DIRS"
    for dir in "${scan_dirs[@]}"; do
        if [ ! -d "$dir" ]; then
            report INFO PERM-01 "Not scanned: $dir is not a directory"
            continue
        fi
        check_world_writable "$dir" f
        check_world_writable "$dir" d
    done
    read -ra scan_dirs <<< "$SUID_DIRS"
    for dir in "${scan_dirs[@]}"; do
        if [ ! -d "$dir" ]; then
            report INFO PERM-02 "Not scanned: $dir is not a directory"
            continue
        fi
        check_suid "$dir"
    done
}

print_text_report() {
    local i line section=""
    echo "SENTINEL - Linux Security Auditor Report"
    echo "Generated: $generated_at"
    for i in "${!result_levels[@]}"; do
        if [ "${result_sections[i]}" != "$section" ]; then
            section=${result_sections[i]}
            printf '\n=== %s ===\n' "${SECTION_TITLES[$section]}"
        fi
        printf '%-9s %s %s\n' "[${result_levels[i]}]" "${result_ids[i]}" "${result_messages[i]}"
        if [ -n "${result_details[i]}" ]; then
            while IFS= read -r line; do
                printf '          %s\n' "$line"
            done <<< "${result_details[i]}"
        fi
    done
    printf '\n=== Security Summary ===\n'
    echo "PASS:          $(count_level PASS)"
    echo "WARNING:       $(count_level WARNING)"
    echo "INFO:          $(count_level INFO)"
    echo "Hardening index: $(hardening_index)/100"
    echo "Total results: ${#result_levels[@]}"
}

# JSON strings cannot hold raw quotes, backslashes, or control characters.
json_escape() {
    local text=$1
    text=${text//\\/\\\\}
    text=${text//\"/\\\"}
    text=${text//$'\t'/\\t}
    text=${text//$'\n'/\\n}
    text=${text//[[:cntrl:]]/?}
    printf '%s' "$text"
}

# Turn a list with one item per line into JSON array items: "a", "b"
json_list() {
    local line separator=""
    if [ -z "$1" ]; then
        return
    fi
    while IFS= read -r line; do
        printf '%s"%s"' "$separator" "$(json_escape "$line")"
        separator=", "
    done <<< "$1"
}

print_json_report() {
    local i separator=""
    local item='{"section": "%s", "id": "%s", "level": "%s", "message": "%s", "details": [%s]}'
    printf '{\n  "generated": "%s",\n  "host": "%s",\n' \
        "$generated_at" "$(json_escape "$(hostname)")"
    printf '  "summary": {"pass": %d, "warning": %d, "info": %d, "hardening_index": %d},\n' \
        "$(count_level PASS)" "$(count_level WARNING)" "$(count_level INFO)" \
        "$(hardening_index)"
    printf '  "results": [\n'
    for i in "${!result_levels[@]}"; do
        # The format is the fixed item template above, not outside text.
        # shellcheck disable=SC2059
        printf "%s    $item" \
            "$separator" "${result_sections[i]}" "${result_ids[i]}" "${result_levels[i]}" \
            "$(json_escape "${result_messages[i]}")" "$(json_list "${result_details[i]}")"
        separator=$',\n'
    done
    printf '\n  ]\n}\n'
}

print_report() {
    if [ "$format" = json ]; then
        print_json_report
    else
        print_text_report
    fi
}

# Sets the globals output_file and format.
parse_args() {
    output_file=""
    format=text
    while [ $# -gt 0 ]; do
        case "$1" in
            -h|--help) usage; exit "$EXIT_CLEAN" ;;
            --json) format=json; shift ;;
            -o|--output)
                if [ -z "${2:-}" ]; then
                    echo "Error: --output needs a file name" >&2
                    exit "$EXIT_ERROR"
                fi
                output_file=$2
                shift 2
                ;;
            *)
                echo "Error: unknown option: $1" >&2
                echo "Try: bash auditor.sh --help" >&2
                exit "$EXIT_ERROR"
                ;;
        esac
    done
}

main() {
    parse_args "$@"
    if [ -n "$output_file" ] && ! touch "$output_file" 2> /dev/null; then
        echo "Error: cannot write to file: $output_file" >&2
        exit "$EXIT_ERROR"
    fi

    generated_at=$(date '+%Y-%m-%d %H:%M:%S')
    check_system
    check_accounts
    check_sudo_rules
    check_password_age
    check_shadow_mode
    check_firewall
    check_open_ports
    check_ssh
    check_kernel
    check_permissions

    if [ -n "$output_file" ]; then
        print_report > "$output_file"
        echo "Report saved to: $output_file"
    else
        print_report
    fi
    if [ "$(count_level WARNING)" -gt 0 ]; then
        exit "$EXIT_WARNINGS"
    fi
    exit "$EXIT_CLEAN"
}

main "$@"
