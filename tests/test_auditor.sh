#!/bin/bash
# Tests for auditor/auditor.sh. Each test builds small fake system files,
# runs the auditor on them, and checks one line of the report.
# Run from the repository root: bash tests/test_auditor.sh
set -u

AUDITOR="$(cd "$(dirname "$0")/.." && pwd)/auditor/auditor.sh"
tests_run=0
tests_failed=0

# set_sysctl NAME VALUE writes a fake /proc/sys file, e.g. net.ipv4.ip_forward
# becomes sys/net/ipv4/ip_forward.
set_sysctl() {
    local path="$fake/sys/${1//.//}"
    mkdir -p "${path%/*}"
    echo "$2" > "$path"
}

# Fake files for a well-configured host. A test changes only what it needs.
setup() {
    fake=$(mktemp -d)
    mkdir "$fake/sudoers.d" "$fake/sshd_config.d" "$fake/scan" "$fake/bin"
    printf 'root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n' \
        > "$fake/passwd"
    printf 'sudo:x:27:alice\n' > "$fake/group"
    printf 'root ALL=(ALL:ALL) ALL\n# alice ALL=(ALL) NOPASSWD: ALL\n' > "$fake/sudoers"
    printf 'PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\n' \
        > "$fake/sshd_config"
    printf '# PASS_MAX_DAYS 99999\nPASS_MAX_DAYS\t90\n' > "$fake/login.defs"
    touch "$fake/shadow"
    chmod 640 "$fake/shadow"
    set_sysctl net.ipv4.ip_forward 0
    set_sysctl net.ipv4.conf.all.accept_redirects 0
    set_sysctl net.ipv4.conf.all.send_redirects 0
    set_sysctl net.ipv4.conf.all.accept_source_route 0
    set_sysctl net.ipv4.tcp_syncookies 1
    set_sysctl kernel.randomize_va_space 2
    # A fake "ss" that prints ss.txt, so the open ports do not depend on this machine.
    printf '#!/bin/sh\ncat "%s/ss.txt"\n' "$fake" > "$fake/bin/ss"
    chmod +x "$fake/bin/ss"
    printf '%s\n' 'tcp LISTEN 0 4096 127.0.0.1:631 0.0.0.0:*' \
        'udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*' 'tcp LISTEN 0 128 [::1]:25 [::]:*' \
        > "$fake/ss.txt"
}

# PATH leaves out /usr/sbin, so this machine's ufw, nft, or iptables cannot
# change the result.
run_auditor() {
    output=$(PATH="$fake/bin:/usr/bin:/bin" \
        PASSWD_FILE="$fake/passwd" GROUP_FILE="$fake/group" \
        SUDOERS_FILE="$fake/sudoers" SUDOERS_DIR="$fake/sudoers.d" \
        SSHD_CONFIG="$fake/sshd_config" SSHD_CONFIG_DIR="$fake/sshd_config.d" \
        SCAN_DIRS="$fake/scan" LOGIN_DEFS="$fake/login.defs" SHADOW_FILE="$fake/shadow" \
        PROC_SYS_DIR="$fake/sys" SUID_DIRS="$fake/scan" bash "$AUDITOR" "$@" 2>&1)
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
expect "commented login.defs line is ignored" "[PASS]    PWD-01 PASS_MAX_DAYS is 90" 0
expect "loopback ports are not listed" "[PASS]    NET-01 No port is open to the network" 0
expect "safe kernel settings" "[PASS]    KRN-01 All 6 kernel settings have the recommended value" 0

setup
printf 'PASS_MIN_DAYS 0\n' > "$fake/login.defs"
run_auditor
expect "password age not set" \
    "[WARNING] PWD-01 PASS_MAX_DAYS is not set (passwords never expire)" 1

setup
printf 'PASS_MAX_DAYS 99999\n' > "$fake/login.defs"
run_auditor
expect "password age too long" "[WARNING] PWD-01 PASS_MAX_DAYS is 99999; 365 or fewer" 1

setup
chmod 644 "$fake/shadow"
run_auditor
expect "shadow readable by all users" "[WARNING] PWD-02 $fake/shadow has mode 644" 1

setup
rm "$fake/shadow"
run_auditor
expect "missing shadow is not a PASS" "[INFO]    PWD-02 Not found: $fake/shadow" 0

setup
echo 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))' >> "$fake/ss.txt"
run_auditor
expect "port open to the network" "[INFO]    NET-01 Ports open to the network: 1" 0
expect "program name is shown" "          tcp 0.0.0.0:22 sshd" 0

setup
set_sysctl net.ipv4.conf.all.accept_redirects 1
run_auditor
expect "unsafe kernel setting" \
    "[WARNING] KRN-01 net.ipv4.conf.all.accept_redirects is 1; 0 is recommended" 1

setup
rm "$fake/sys/kernel/randomize_va_space"
run_auditor
expect "missing kernel setting is not a PASS" \
    "[INFO]    KRN-01 Cannot read kernel.randomize_va_space" 0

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
printf 'PasswordAuthentication no\nMaxAuthTries 3\n' > "$fake/sshd_config"
run_auditor
expect "PermitRootLogin default" \
    "[INFO]    SSH-01 PermitRootLogin is not set (OpenSSH default: no password login for root)" 0

setup
printf 'PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 5\n' > "$fake/sshd_config"
run_auditor
expect "MaxAuthTries above 4" "[WARNING] SSH-04 MaxAuthTries is 5; 4 or fewer is recommended" 1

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
run_auditor
expect "no SUID files" "[PASS]    PERM-02 No SUID or SGID files in $fake/scan" 0

setup
touch "$fake/scan/passwd"
chmod 4755 "$fake/scan/passwd"
run_auditor
expect "SUID file is listed" "[INFO]    PERM-02 SUID or SGID files in $fake/scan: 1" 0
expect "SUID file path is shown" "          $fake/scan/passwd" 0

setup
touch "$fake/scan/find"
chmod 4755 "$fake/scan/find"
run_auditor
expect "SUID shell escape" "[WARNING] PERM-02 SUID or SGID program on GTFOBins: $fake/scan/find" 1

setup
touch "$fake/scan/python3.12"
chmod 2755 "$fake/scan/python3.12"
run_auditor
expect "SGID with version number" \
    "[WARNING] PERM-02 SUID or SGID program on GTFOBins: $fake/scan/python3.12" 1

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
run_auditor
expect "no warnings give index 100" "Hardening index: 100/100" 0

# The clean host has 14 PASS results. Here two become WARNING: 12 / 14 = 85.7, so 86.
setup
printf 'PASS_MAX_DAYS 99999\n' > "$fake/login.defs"
set_sysctl net.ipv4.ip_forward 1
run_auditor
expect "index is the PASS share" "Hardening index: 86/100" 1

# 13 PASS and 1 WARNING: 13 / 14 = 92.9, so 93.
setup
set_sysctl net.ipv4.ip_forward 1
run_auditor --json
expect "index in JSON" '"hardening_index": 93}' 1

# An unreadable passwd file must stop the audit, not give a PASS for USR-01.
setup
rm "$fake/passwd"
run_auditor
expect "missing passwd file is an error" "Error: cannot read $fake/passwd" 2

setup
run_auditor --bogus
expect "unknown option" "Error: unknown option: --bogus" 2
setup
run_auditor --output
expect "--output without a file" "Error: --output needs a file name" 2

echo
echo "$tests_run tests, $tests_failed failed"
[ "$tests_failed" -eq 0 ]
