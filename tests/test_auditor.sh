#!/bin/bash
# Tests for auditor/auditor.sh. Each test builds small fake system files,
# runs the auditor on them, and checks one line of the report.
# Run from the repository root: bash tests/test_auditor.sh
set -u

AUDITOR="$(cd "$(dirname "$0")/.." && pwd)/auditor/auditor.sh"
tests_run=0
tests_failed=0

# Fake files for a well-configured host. A test changes only what it needs.
setup() {
    fake=$(mktemp -d)
    mkdir "$fake/sudoers.d" "$fake/sshd_config.d" "$fake/scan"
    printf 'root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n' \
        > "$fake/passwd"
    printf 'sudo:x:27:alice\n' > "$fake/group"
    printf 'root ALL=(ALL:ALL) ALL\n# alice ALL=(ALL) NOPASSWD: ALL\n' > "$fake/sudoers"
    printf 'PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\n' \
        > "$fake/sshd_config"
}

# PATH leaves out /usr/sbin, so this machine's ufw, nft, or iptables cannot
# change the result.
run_auditor() {
    output=$(PATH=/usr/bin:/bin \
        PASSWD_FILE="$fake/passwd" GROUP_FILE="$fake/group" \
        SUDOERS_FILE="$fake/sudoers" SUDOERS_DIR="$fake/sudoers.d" \
        SSHD_CONFIG="$fake/sshd_config" SSHD_CONFIG_DIR="$fake/sshd_config.d" \
        SCAN_DIRS="$fake/scan" bash "$AUDITOR" "$@" 2>&1)
    status=$?
    rm -rf "$fake"
}

check() {
    local name=$1 passed=$2 line
    tests_run=$((tests_run + 1))
    if [ "$passed" = yes ]; then
        echo "ok   $name"
    else
        tests_failed=$((tests_failed + 1))
        echo "FAIL $name"
        while IFS= read -r line; do
            echo "     | $line"
        done <<< "$output"
    fi
}

expect() {
    local name=$1 line=$2 expected_status=$3
    if grep -qF -- "$line" <<< "$output" && [ "$status" -eq "$expected_status" ]; then
        check "$name" yes
    else
        check "$name (want exit $expected_status and: $line)" no
    fi
}

setup
run_auditor
expect "clean host passes" "[PASS]    USR-01 Only root has UID 0" 0
expect "commented NOPASSWD is ignored" "[PASS]    USR-05 No NOPASSWD rule" 0

setup
echo 'toor:x:0:0::/root:/bin/bash' >> "$fake/passwd"
run_auditor
expect "second UID 0 account" "[WARNING] USR-01 Non-root account with UID 0: toor" 1

setup
echo '%admins ALL=(ALL) NOPASSWD: ALL' > "$fake/sudoers.d/90-admins"
run_auditor
expect "NOPASSWD in sudoers.d" "sudoers.d/90-admins:%admins ALL=(ALL) NOPASSWD: ALL" 1

setup
echo 'PasswordAuthentication yes' > "$fake/sshd_config.d/50-cloud-init.conf"
run_auditor
expect "sshd_config.d is read first" "[WARNING] SSH-02 PasswordAuthentication is yes" 1

setup
printf 'permitrootlogin YES\nPasswordAuthentication no\nMaxAuthTries 3\n' > "$fake/sshd_config"
run_auditor
expect "SSH names ignore case" "[WARNING] SSH-01 PermitRootLogin is yes" 1

setup
printf 'Match User backup\n    PasswordAuthentication yes\n' >> "$fake/sshd_config"
run_auditor
expect "Match blocks are skipped" "[PASS]    SSH-02 PasswordAuthentication is no" 0

setup
printf 'PermitRootLogin no\nPasswordAuthentication no\n' > "$fake/sshd_config"
run_auditor
expect "MaxAuthTries default is too high" "MaxAuthTries is not set (default 6)" 1

setup
rm "$fake/sshd_config"
run_auditor
expect "no SSH server" "[INFO]    SSH-00 SSH server config not found" 0

setup
touch "$fake/scan/shared.txt"
chmod o+w "$fake/scan/shared.txt"
run_auditor
expect "world-writable file" "World-writable files in $fake/scan: 1" 1

setup
rmdir "$fake/scan"
run_auditor
expect "missing folder is not a PASS" \
    "[INFO]    PERM-01 Not scanned: $fake/scan is not a directory" 0

# root can open any folder, so this case only exists for normal users.
if [ "$(id -u)" -ne 0 ]; then
    setup
    mkdir "$fake/scan/locked"
    chmod 000 "$fake/scan/locked"
    run_auditor
    expect "unreadable folder is not a PASS" "Some folders in $fake/scan could not be read" 0
fi

setup
touch "$fake/scan/a \"quoted\" \\ name"
chmod o+w "$fake/scan/"*
run_auditor --json
if python3 -c 'import json, sys; json.load(sys.stdin)' <<< "$output" 2> /dev/null \
    && grep -qF 'quoted\" \\ name' <<< "$output" && [ "$status" -eq 1 ]; then
    check "JSON stays valid with quotes and backslashes" yes
else
    check "JSON stays valid with quotes and backslashes" no
fi

setup
run_auditor --bogus
expect "unknown option" "Error: unknown option: --bogus" 2
setup
run_auditor --output
expect "--output without a file" "Error: --output needs a file name" 2

echo
echo "$tests_run tests, $tests_failed failed"
[ "$tests_failed" -eq 0 ]
