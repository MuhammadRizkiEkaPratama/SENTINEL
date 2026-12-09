#!/bin/bash
# SENTINEL host auditor: read-only checks of accounts, sudo rules, firewall,
# SSH server settings, and file permissions. Prints a text or JSON report.
set -u

# Paths can be replaced from outside, so tests can point them at small fake files.
PASSWD_FILE="${PASSWD_FILE:-/etc/passwd}"
GROUP_FILE="${GROUP_FILE:-/etc/group}"
SUDOERS_FILE="${SUDOERS_FILE:-/etc/sudoers}"
SUDOERS_DIR="${SUDOERS_DIR:-/etc/sudoers.d}"
SSHD_CONFIG="${SSHD_CONFIG:-/etc/ssh/sshd_config}"
SSHD_CONFIG_DIR="${SSHD_CONFIG_DIR:-/etc/ssh/sshd_config.d}"
SCAN_DIRS="${SCAN_DIRS:-/etc /home}"

EXIT_CLEAN=0
EXIT_WARNINGS=1
EXIT_ERROR=2

declare -A SECTION_TITLES=(
    [system]="System Information"
    [accounts]="User Security Audit"
    [firewall]="Firewall Status"
    [ssh]="SSH Configuration"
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
    local value
    value=$(ssh_setting PermitRootLogin)
    case "$value" in
        no) report PASS SSH-01 "PermitRootLogin is no" ;;
        yes) report WARNING SSH-01 "PermitRootLogin is yes (root can log in with a password)" ;;
        "") report INFO SSH-01 "PermitRootLogin is not set (OpenSSH default: keys only)" ;;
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

    # CIS benchmarks recommend 4 or fewer authentication attempts per connection.
    value=$(ssh_setting MaxAuthTries)
    if [[ "$value" =~ ^[0-9]+$ ]] && [ "$value" -le 4 ]; then
        report PASS SSH-04 "MaxAuthTries is $value"
    else
        report WARNING SSH-04 \
            "MaxAuthTries is ${value:-not set (default 6)}; 4 or fewer is recommended"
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
    printf '  "summary": {"pass": %d, "warning": %d, "info": %d},\n  "results": [\n' \
        "$(count_level PASS)" "$(count_level WARNING)" "$(count_level INFO)"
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
    check_firewall
    check_ssh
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
