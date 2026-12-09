#!/bin/bash
# SENTINEL: run the host audit and the SSH log analysis, then print one report.
set -u

ROOT=$(cd "$(dirname "$0")" && pwd)
EXIT_ERROR=2

usage() {
    cat <<'EOF'
SENTINEL - host audit and SSH log analysis in one report

Usage: ./sentinel.sh [OPTIONS] [-- ANALYZER_OPTIONS]

Options:
  -h, --help        Show this help message and exit
  -l, --log FILE    SSH log to read; repeat for more files, - reads standard input
                    (default: every /var/log/auth.log* file)
  -o, --output FILE Also save the report as Markdown
  -b, --baseline FILE
                    Compare the host audit with FILE and list what changed;
                    if FILE does not exist, save this audit there
  --              Pass the rest to analyzer.py, for example: -- --since 2026-12-01

Run with sudo for a full audit: /etc/sudoers can only be read by root,
and /var/log/auth.log by root or the adm group.

Exit codes:
  0  No HIGH or WARNING findings
  1  At least one HIGH or WARNING finding
  2  Invalid option or error
EOF
}

fail() {
    echo "Error: $1" >&2
    exit "$EXIT_ERROR"
}

need_value() {
    if [ -z "${2:-}" ]; then
        fail "$1 needs a file name"
    fi
}

# Sets the globals log_files, report_options, and analyzer_options.
parse_args() {
    log_files=()
    report_options=()
    analyzer_options=()
    while [ $# -gt 0 ]; do
        case "$1" in
            -h|--help) usage; exit 0 ;;
            -l|--log) need_value "$@"; log_files+=("$2"); shift 2 ;;
            -o|--output) need_value "$@"; report_options+=(--markdown "$2"); shift 2 ;;
            -b|--baseline) need_value "$@"; report_options+=(--baseline "$2"); shift 2 ;;
            --) shift; analyzer_options=("$@"); break ;;
            *) fail "unknown option: $1 (try ./sentinel.sh --help)" ;;
        esac
    done
    # The analyzer would print its help into the discarded output and write no report.
    for option in "${analyzer_options[@]}"; do
        case "$option" in
            -h|--help) fail "for the analyzer options run: python3 analyzer/analyzer.py --help" ;;
        esac
    done
}

find_default_logs() {
    local file
    for file in /var/log/auth.log*; do
        if [ -f "$file" ]; then
            log_files+=("$file")
        fi
    done
    if [ "${#log_files[@]}" -eq 0 ]; then
        fail "no /var/log/auth.log* found; use --log FILE, or pipe journalctl into --log -"
    fi
}

main() {
    local audit_status ssh_status
    parse_args "$@"
    if [ "${#log_files[@]}" -eq 0 ]; then
        find_default_logs
    fi

    # Global, not local: the EXIT trap runs after main has returned.
    work=$(mktemp -d) || fail "cannot create a temporary folder"
    trap 'rm -rf "$work"' EXIT

    # Each tool prints its own error message; exit code 2 means it could not finish.
    bash "$ROOT/auditor/auditor.sh" --json --output "$work/audit.json" > /dev/null
    audit_status=$?
    python3 "$ROOT/analyzer/analyzer.py" "${log_files[@]}" "${analyzer_options[@]}" \
        --output "$work/ssh.json" > /dev/null
    ssh_status=$?
    if [ "$audit_status" -ge "$EXIT_ERROR" ] || [ "$ssh_status" -ge "$EXIT_ERROR" ]; then
        exit "$EXIT_ERROR"
    fi

    # The combined report decides the final exit code: 0 clean, 1 findings.
    python3 "$ROOT/analyzer/combined_report.py" "$work/audit.json" "$work/ssh.json" \
        "${report_options[@]}"
}

main "$@"
