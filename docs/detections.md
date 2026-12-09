# How SENTINEL decides

SENTINEL makes two kinds of findings. The analyzer reads SSH logs and rates each source IP.
The auditor reads host settings and marks each one PASS, WARNING, or INFO. This page shows
how each decision is made, which default it uses, and when it can be wrong.

Contents:

1. [SSH log rules](#1-ssh-log-rules)
2. [Host checks](#2-host-checks)
3. [Limits](#3-limits)

| Level | Comes from | Exit code |
| --- | --- | --- |
| HIGH | SSH log: a pattern that matches an attack | 1 |
| WARNING | Host audit: a weak setting | 1 |
| MEDIUM | SSH log: repeated failures below the threshold | 0 |
| PASS, INFO | Either: fine, or for information only | 0 |

## 1. SSH log rules

### 1.1 From a log line to a rating

```mermaid
flowchart LR
    L["Log line"] --> Q{"sshd Failed or<br/>Accepted line?"}
    Q -- no --> N["Counted in the<br/>summary only"]
    Q -- yes --> A{"From an --allow<br/>network?"}
    A -- yes --> N
    A -- no --> T["Added to the<br/>timeline of its IP"]
    T --> R["Rate the IP"]
    T --> C["Check logins<br/>after failures"]
```

Only `Failed <method>` lines (such as `Failed password` and `Failed publickey`) and
`Accepted` lines from `sshd` or `sshd-session` go into the timelines:

```text
Dec  9 10:01:22 lab sshd[812]: Failed password for root from 203.0.113.7 port 50122 ssh2
Dec  9 10:01:25 lab sshd[812]: Failed password for invalid user admin from 203.0.113.7 port 50130 ssh2
Dec  9 10:01:30 lab sshd[812]: Failed publickey for deploy from 203.0.113.7 port 50141 ssh2
```

sshd also writes `Invalid user` and `Connection closed ... [preauth]` for the same attempt.
Those lines are counted in the summary but not rated; counting them as well would turn one
wrong password into two or three failures. A `message repeated 4 times: [ Failed ... ]` line
counts as 4 failures.

### 1.2 The 5-minute window

All counts are per IP, inside a window of 5 minutes (`--window`). The window slides over the
IP's failures, and the busiest position is the one that counts. One test in
`tests/test_analyzer.py` sends six failures two minutes apart:

```text
10:00   10:02   10:04   10:06   10:08   10:10
  x       x       x       x       x       x
  |---- 5 minutes ----|                          at most 3 failures in any window
```

With the default window the peak is 3, so the IP is MEDIUM. With `--window 10` the peak is 6
and the IP is HIGH. A patient attacker can stay under the threshold; see [Limits](#3-limits).

Syslog timestamps have no year. The analyzer uses the current year, or last year for a date
that has not come yet. `--year` sets it.

### 1.3 Rating one IP

```mermaid
flowchart TD
    W["Busiest window of one IP"] --> U{"5 or more<br/>usernames?"}
    U -- yes --> SP["HIGH T1110.003<br/>password spraying"]
    U -- no --> F{"5 or more<br/>failures?"}
    F -- yes --> G["HIGH T1110.001<br/>password guessing"]
    F -- no --> M{"2 to 4<br/>failures?"}
    M -- yes --> ME["MEDIUM"]
    M -- no --> I["INFO: one failure"]
```

Spraying is checked first. Five usernames tried once each are also five failures, and
"spraying" says more about the attack than "guessing".

#### Password spraying, T1110.003

| | |
| --- | --- |
| Fires when | one IP tries 5 or more different usernames in the window |
| Option | `--spray-users N` |
| MITRE | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) |

The attacker tries one or two common passwords on many accounts. Each account sees only one
failure, so a lockout per account never triggers. Names such as `admin`, `test`, `oracle`,
and `ubuntu` are typical. The recorded attack in `tests/fixtures/openssh10_spraying.log`
tries six of them.

It can be wrong on a shared jump host where several people mistype their own names.

#### Password guessing, T1110.001

| | |
| --- | --- |
| Fires when | one IP fails 5 or more times in the window, with fewer than 5 usernames |
| Option | `--threshold N` |
| MITRE | [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |

This is the classic attack on `root` or one known account. It can be wrong for a person who
mistypes a password five times, a backup job with an old password that retries quickly, or
many users behind one NAT address.

#### MEDIUM and INFO

An IP with 2 to 4 failures in its busiest window is MEDIUM. An IP with one failure is INFO,
which is usually a typo. INFO ratings are listed only with `--verbose`, because a server on
the internet sees many of them.

### 1.4 Login after failures, T1078

| | |
| --- | --- |
| Fires when | a login succeeds after 5 or more failures from the same IP in the window before it |
| Option | uses `--threshold` and `--window` |
| MITRE | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |

```mermaid
sequenceDiagram
    participant A as 203.0.113.30
    participant S as sshd on the host
    A->>S: 10:00:01 to 10:00:06, six wrong passwords
    S-->>A: Failed password (x6)
    A->>S: 10:00:07, password for deploy
    S-->>A: Accepted
    Note over S: 6 failures in the 5 minutes before: HIGH T1078
```

A password attack that ends in a login may mean the attacker found the password, so this is
the finding to read first. Check with the owner of the account, then look at what the
session did with `last`, `journalctl -u ssh`, and the shell history.

Three details of the rule:

- Failures in the same second as the login are not counted. Syslog cannot show which came
  first within one second.
- Each failure is used for one login only. A second login needs five new failures.
- The failures can be for any username. Attackers often guess several accounts and then
  get in on one of them.

It can be wrong for the same person who mistyped five times and then got it right.

### 1.5 Trusted networks

`--allow NETWORK` leaves out an address or a CIDR network. Its events are counted in the
summary but never rated. Use it for the office or home network, and keep in mind that an
attacker inside that network is not reported either.

## 2. Host checks

```mermaid
flowchart LR
    subgraph AUD["auditor.sh"]
        A["Accounts and sudo"]
        P["Password policy"]
        F["Firewall and ports"]
        S["SSH server"]
        K["Kernel settings"]
        R["File permissions"]
    end
    AUD --> L["PASS, WARNING, INFO"]
    L --> I["Hardening index"]
    L --> E["Exit code"]
```

The auditor only reads. When it cannot read something without `sudo`, the result is INFO,
never a PASS it cannot prove.

### 2.1 Accounts and sudo

| ID | Looks at | WARNING when |
| --- | --- | --- |
| USR-01 | UID 0 in `/etc/passwd` | an account other than root has UID 0 |
| USR-02 | regular accounts, UID 1000 to 65533 | never; a list to check |
| USR-03 | empty password field in `/etc/passwd` | any account has one |
| USR-04 | members of the `sudo` group | never; a list to check |
| USR-05 | `NOPASSWD` in `/etc/sudoers` and `/etc/sudoers.d/*` | a rule that is not a comment has it |

UID 0 is root whatever the account is called, so a second UID 0 account is a quiet way to
keep root access. A `NOPASSWD` rule makes anyone who takes over that account root without a
password ([T1548.003](https://attack.mitre.org/techniques/T1548/003/)).

### 2.2 Password policy

| ID | Looks at | WARNING when |
| --- | --- | --- |
| PWD-01 | `PASS_MAX_DAYS` in `/etc/login.defs` | not set, or more than 365 |
| PWD-02 | mode of `/etc/shadow` | the group can write it, or other users have any access |

CIS benchmarks recommend that passwords expire within 365 days. Ubuntu ships 99999, which
means never. The value only applies to accounts created later; `chage -l USER` shows an
existing account.

`/etc/shadow` holds the password hashes. Anyone who can read it can try to crack them on
their own machine ([T1003.008](https://attack.mitre.org/techniques/T1003/008/)). The check
warns when `mode & 027` is not 0, which allows 640 and anything stricter.

### 2.3 Firewall and open ports

| ID | Looks at | WARNING when |
| --- | --- | --- |
| FW-01 | `ufw status` | UFW is installed but not active |
| FW-02 | `nft` and `iptables` | never; their rules are not read |
| NET-01 | `ss -tulpn` | never; a list to check |

NET-01 lists every port that listens on an address other than loopback. Only the owner knows
which services should be reachable, so it never warns. Without `sudo` the program names of
other users' ports are missing.

### 2.4 SSH server

sshd keeps the first value it reads. On Ubuntu, `sshd_config` includes
`/etc/ssh/sshd_config.d/*.conf` at its start, so those files are read first. The auditor reads
them in the same order, ignores case in setting names, and skips `Match` blocks.

| ID | Setting | WARNING when |
| --- | --- | --- |
| SSH-01 | `PermitRootLogin` | `yes` |
| SSH-02 | `PasswordAuthentication` | anything but `no`; the default is yes |
| SSH-03 | `PermitEmptyPasswords` | `yes` |
| SSH-04 | `MaxAuthTries` | not set (default 6) or more than 4 |

SSH-02 is the setting behind every SSH log rule above: without passwords there is nothing to
guess. SSH-04 follows the CIS limit of 4 tries per connection.

### 2.5 Kernel settings

KRN-01 reads the running values from `/proc/sys`. It writes one WARNING for each setting that
differs, or one PASS when every readable setting matches. The values follow the CIS
benchmarks for a host that is not a router. CIS also lists the `default` and IPv6 versions of
these settings; KRN-01 checks only the six below.

| Setting | Recommended | Reason |
| --- | --- | --- |
| `net.ipv4.ip_forward` | 0 | the host does not pass traffic between networks |
| `net.ipv4.conf.all.accept_redirects` | 0 | ICMP redirects cannot change the routing table |
| `net.ipv4.conf.all.send_redirects` | 0 | the host does not tell others how to route |
| `net.ipv4.conf.all.accept_source_route` | 0 | a sender cannot pick the route of its packets |
| `net.ipv4.tcp_syncookies` | 1 | the host keeps answering during a SYN flood |
| `kernel.randomize_va_space` | 2 | memory addresses are random (ASLR) |

Docker hosts and routers need `ip_forward` set to 1. The two redirect settings are 1 by
default on many Linux systems, WSL2 among them.

### 2.6 File permissions

| ID | Looks at | WARNING when |
| --- | --- | --- |
| PERM-01 | world-writable files and folders in `/etc` and `/home` | any are found; the first 5 are listed |
| PERM-02 | SUID and SGID files on the root filesystem | the program is on the GTFOBins SUID list |

Folders with the sticky bit, such as `/tmp`, are skipped by PERM-01 because every user is
meant to write there.

A SUID program runs with the rights of its owner, often root. `passwd`, `su`, and `sudo`
need this, so PERM-02 lists every SUID and SGID file as INFO and warns only for programs that
[GTFOBins](https://gtfobins.org/) lists as able to open a shell or read and write
any file, such as `find`, `vim`, `python3`, and `bash`
([T1548.001](https://attack.mitre.org/techniques/T1548/001/)). Version numbers are removed
first, so `python3.12` is compared as `python`.

### 2.7 Hardening index

```text
hardening index = PASS / (PASS + WARNING) x 100, rounded
```

INFO is left out and every check counts the same. Compare runs of the same host made the
same way, both with `sudo` or both without. It is not comparable with scores from other
tools.

## 3. Limits

- A slow attack, under 5 failures in every 5-minute window, is rated MEDIUM or INFO. Try
  `--window 60` to look for one.
- An attack spread over many addresses (a botnet) is rated per IP, so each IP can stay under
  the threshold.
- Only sshd lines are read.
- PERM-02 compares names, not file contents. A shell copied under another name is listed but
  not flagged.
- The host checks look at settings. They do not look for traces of a past break-in, such as
  changed programs, unknown cron jobs, or rootkits.
