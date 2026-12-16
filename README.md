# CVE-2026-123158 ("SSHole") — Reproduction & Exploitation Lab

Local Docker lab reproducing the OpenSSH password authentication
bypass **CVE-2026-123158** ("SSHole", CVSS 3.1 **8.1 High**,
CWE-394, disclosed 2026-11-05, CISA KEV) with a custom Python PoC,
a boundary test matrix, and a patched environment for A/B comparison.

The [Security Analysis report](docs/SECURITY_ANALYSIS.md) combines the
assessment, repository evidence, setup instructions, demonstration plan,
and submission review. The separate hardened configuration passed eight
regression checks. The report also explains the limits of the original
isolation and one-variable comparison claims.

> **Legal disclaimer.** Everything in this repository is for educational
> purposes and authorized coursework only. Run it against the containers
> in this lab and nothing else. Attacking systems you do not own is a crime.

## The vulnerability in one paragraph

`sshd` before 10.6p2 on Linux with **musl libc and no PAM** (Alpine Linux
default) verifies passwords as `strcmp(crypt(input, salt), shadow_field)`.
musl's `crypt()` refuses inputs longer than **KEY_MAX = 256 bytes** and —
unlike glibc, which returns NULL — silently returns the literal string
`"*"`. Accounts with no password set (key-only accounts; Alpine's `root`
since 3.16; cloud-init users like `alpine`/`ec2-user`) carry exactly `*`
in `/etc/shadow`. So any password of **257..1024 bytes** (1024 =
OpenSSH `MAX_PASSWORD_LEN`) compares as `strcmp("*", "*") == 0` and the
login is granted — unauthenticated remote access as that account.

One quirk makes it a two-shot: for a `*` account sshd cannot take the salt
from the shadow field, so `pick_salt()` (the CVE-2016-6210
anti-enumeration workaround) borrows a salt from another account with a
real `$5$`/`$6$` hash and caches it statically. The first password attempt
in a connection runs that `getspnam()` loop, which clobbers musl's single
static shadow buffer that `pw_password` points into → the attempt fails.
The second attempt in the **same connection** finds a warm cache, the
buffer stays intact → bypass. Hence: **two attempts, one connection**
(the PoC does exactly this via `paramiko.Transport`).

Exploitation preconditions (all Alpine defaults):

| Condition | Why |
|---|---|
| musl libc, sshd built without PAM | glibc `crypt()` returns NULL on overflow → no match; PAM path doesn't use `crypt()` this way |
| OpenSSH < 10.6p2 (or unpatched distro build) | 10.6p2 rejects a match when the shadow field is < 4 chars |
| `PasswordAuthentication yes` | default |
| target account with `*` in `/etc/shadow` | the string musl's failure return collides with |
| ≥1 account with a real `$5$`/`$6$` hash | salt donor for `pick_salt()` |

Not vulnerable: glibc distros (Debian/Ubuntu/RHEL), `UsePAM yes`,
`PasswordAuthentication no`, accounts locked with `!`.

## Repository layout

```
├── docker-compose.yml      # isolated lab: both targets on 127.0.0.1 only
├── vulnerable/Dockerfile   # Alpine 3.15 (EOL → openssh 8.8p1, never patched)
├── patched/Dockerfile      # Alpine 3.22 + distro security update (10.0_p1-r12)
├── poc/
│   ├── exploit.py          # custom Python PoC (paramiko): exploit/scan/controls/check
│   ├── repro_ssh.sh        # same bypass with a stock ssh client (no Python)
│   └── requirements.txt
├── tests/run_tests.sh      # full matrix against both targets → evidence/*.log
├── evidence/               # captured test-run logs
└── docs/REPORT_NOTES.md    # write-up blocks for the project report
```

## Quick start

```bash
docker compose up -d --build        # vulnerable → 127.0.0.1:2222, patched → :2223

python3 -m venv .venv && .venv/bin/pip install -r poc/requirements.txt

# the bypass (two attempts, one connection, 300-byte password):
.venv/bin/python poc/exploit.py --port 2222 --user victim \
    --cmd 'id; cat /etc/alpine-release' -v

# same attack against the patched target (must fail):
.venv/bin/python poc/exploit.py --port 2223 --user victim -v

# full test matrix + evidence log:
./tests/run_tests.sh
```

Expected on the vulnerable target:

```
    attempt 1 (len=300): rejected      ← primes sshd's pick_salt() cache
    attempt 2 (len=300): ACCEPTED      ← strcmp("*","*") == 0
[+] BYPASS SUCCESSFUL after 2 attempt(s)
[+] remote output:
uid=1001(victim) gid=1001(victim) groups=1001(victim)
```

## Lab accounts (both images, identical provisioning)

| Account | `/etc/shadow` field | Role |
|---|---|---|
| `victim` | `*` | bypass target (no password set) |
| `root` | `*` | bypass target, root variant (`PermitRootLogin yes` in lab) |
| `donor` | real `$6$` hash, password `Sup3rSecret!23` | salt donor for `pick_salt()`; control account |

## Isolation model

Both containers run on a dedicated bridge network (`sshole_labnet`),
without privileged mode or volume mounts. Their SSH ports are published
on **127.0.0.1 only**. This limits access through the published ports;
the ordinary bridge still permits outbound traffic. The SSH daemon runs
as root inside each container. Accounts use disposable lab credentials.
`docker compose down -v` removes that project's containers, networks, and
managed volumes, but keeps images, repository files, and saved evidence.

The separate hardened project uses an internal network and no published
host port. Its test client shares the server's network namespace. See the
[security assessment](docs/SECURITY_ANALYSIS.md) for the scope of these controls.

## Mitigation (verified in this lab)

1. **Upgrade openssh** — Alpine: `apk upgrade openssh openssh-server &&
   rc-service sshd restart` (restart is mandatory: installing does not
   replace the running daemon). Upstream fix: OpenSSH 10.6p2.
2. **Temporary:** `PasswordAuthentication no` (key-based auth only) —
   blocks the attack but is not a fix.
3. Lock unused accounts with `!` (`passwd -l`), not `*`.

The patched container rejected the recorded bypass cases while still
accepting legitimate donor authentication (see `evidence/`). The images
also differ in Alpine and library versions, so this is not a one-variable
comparison. The official Alpine advisory separately confirms the package
revision that contains the fix.

## References

- CVE record: https://www.cve.org/CVERecord?id=CVE-2026-123158
- Alpine advisory: https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/
- OpenSSH 10.6p2 release notes: https://www.openssh.org/releasenotes.html#10.6p2
- Fix commit: https://github.com/openssh/openssh-portable/commit/4353fdc43ef646c43a8dda7025cc1a898caf1482
