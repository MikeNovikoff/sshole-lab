# Security analysis

Assessment date: 16 December 2026. Recorded evidence times use UTC.

The Security Analysis work added a separate hardened SSH configuration and tested it against the original lab. The saved regression run passed all eight checks. The original vulnerable, patched, and PoC files were preserved.

## Recorded result

Command:

```bash
bash tests/security_regression.sh
```

Recorded terminal output:

```text
PASS  authorized-before
PASS  unauthorized-key
PASS  password-disabled
PASS  victim-denied
PASS  root-denied
PASS  direct-forwarding
PASS  remote-forwarding
PASS  authorized-after
PASS=8 FAIL=0 ERROR=0
```

The valid donor key worked before and after the rejection tests. An untrusted key, password-only login, excluded users, and both forwarding requests were rejected. These are recorded functional checks, not a full security audit. The final shell exit of the whole suite was not captured separately.

Full sources: [terminal recording](../evidence/security-analysis/inspection-20261215T224949Z.txt) and [per-case results](../evidence/security-analysis/regression-20261216T002348Z-11447/results.tsv).

The sections below show the commands, selected real outputs, what they mean, and a link to the complete source. No sample values have been substituted for recorded results.

- [Role and evidence scope](#scope-and-evidence)
- [Configuration comparison](#configuration-comparison)
- [Patch check](#patch-check)
- [Implemented mitigations](#what-the-hardening-changes)
- [Commands and recorded outputs](#command-and-output-review)
- [Limits and remaining risks](#limits-and-remaining-risks)
- [Setup and regression procedure](#setup-and-regression-procedure)
- [Demonstration handoff](#demonstration-plan)
- [Complete artifact inventory](#artifact-inventory)

## Scope and evidence

The Security Analysis role covered configuration review, mitigation, comparative testing, log analysis, and demonstration preparation. The team had already built the environment and PoC. Neither PoC file was changed for this work.

The original vulnerable and patched services remain in `docker-compose.yml`. Hardening uses a separate Compose project and a separate SSH configuration. Practical tests used only local lab containers.

The findings use saved repository artifacts. Configuration files describe the intended policy. Parsed settings show what sshd read. Client and server logs record the observed decisions. Full references are collected in the artifact inventory at the end.



External advisories are used to check the patch. They do not replace the local test evidence. Expected outputs in the setup and demonstration sections describe a future run; they are not extra observed results.

The local terminal recording shows x86_64 containers, and the team log records an x86_64 Linux host. The regression script selects the `lima-sshole-x86` Docker context. These records support a functional comparison. They do not establish equal host performance.

## Configuration comparison

Baseline values below come from the package inventory and `sshd -T` output in the [terminal recording](../evidence/security-analysis/inspection-20261215T224949Z.txt), with package versions also shown in the [team log](../evidence/test-run-20261215-093655.log). Hardened values come from the saved [effective configuration](../evidence/security-analysis/regression-20261216T002348Z-11447/effective-config.txt). Network and port declarations are in the [baseline Compose file](../docker-compose.yml) and [hardened Compose file](../docker-compose.hardened.yml).

| Item | Vulnerable | Patched | Hardened |
|---|---|---|---|
| Alpine | 3.15.11 | 3.22.8 | Same image as patched |
| OpenSSH package | 8.8_p1-r1 | 10.0_p1-r12 | Same image as patched |
| musl | 1.2.2-r9 | 1.2.5-r13 | Same image as patched |
| Password authentication | Enabled | Enabled | Disabled |
| Keyboard interactive authentication | Enabled | Enabled | Disabled |
| Public key authentication | Enabled | Enabled | Required |
| Root login policy | Allowed | Allowed | Denied |
| User allowlist | None | None | `donor` only |
| Empty passwords | Denied | Denied | Denied |
| TCP forwarding | Denied | Denied | Denied |
| Agent and Unix socket forwarding | Allowed | Allowed | Denied |
| All SSH forwarding disabled | No | No | Yes |
| Authentication attempts per connection | 6 | 6 | 3 |
| Login grace time | 120 seconds | 120 seconds | 30 seconds |
| Sessions per connection | 10 | 10 | 2 |
| Unauthenticated connection limit | `10:30:100` | `10:30:100` | `5:30:10` |
| Source penalties | Feature unavailable | Disabled for baseline testing | Enabled |
| Logging | VERBOSE | VERBOSE | VERBOSE |
| Published SSH port | Loopback 2222 | Loopback 2223 | None |
| Docker network | Ordinary bridge | Ordinary bridge | Internal bridge |

The baselines already had useful controls. They rejected empty passwords, checked key file permissions, disabled TCP and X11 forwarding, logged authentication events, and published SSH on loopback. They did not require keys or limit login to named users. Root password login was deliberately enabled for the lab.

Two claims in the original environment notes need care. First, the vulnerable and patched images differ in Alpine, musl, OpenSSL, and OpenSSH versions. This is not a one-variable experiment. Second, publishing on loopback limits access through those published ports. It does not block outbound traffic from an ordinary Docker bridge.

## Patch check

The [Alpine advisory](https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/) lists `10.0_p1-r11` as the fixed package for Alpine 3.22. The installed package was `10.0_p1-r12`, a later revision on that branch. It therefore includes the distribution's fix for this issue.

The [OpenSSH 10.6p2 release notes](https://www.openssh.org/releasenotes.html#10.6p2) describe the upstream workaround for the password bypass on affected musl systems without PAM. Alpine backported that fix. An `OpenSSH_10.0` banner alone does not tell us whether the backport is installed.

Alpine also says to restart the daemon after updating. This lab started a new daemon from the patched image. Package installation alone would not prove that a running daemon had picked up a fix. Disabling password authentication is an additional mitigation, not a reason to stop applying updates.

## What the hardening changes

The [separate SSH configuration](../hardening/sshd_config) requires a public key and allows only `donor`. It also denies root login explicitly. Root-owned key files keep the normal login user from changing the server's authorized key list.

`DisableForwarding yes` closes SSH forwarding features. The individual forwarding settings make the intended policy clear too. User environment files and SSH rc files are disabled. The authentication and session limits reduce how much work one connection can request.

The effective server output confirms the main policy:

```text
permitrootlogin no
passwordauthentication no
kbdinteractiveauthentication no
disableforwarding yes
allowusers donor
authenticationmethods publickey
```

Full command output: [effective-config.txt](../evidence/security-analysis/regression-20261216T002348Z-11447/effective-config.txt).

The [hardened Compose file](../docker-compose.hardened.yml) uses the patched image without rebuilding it. It mounts the hardening directory read-only and sets `no-new-privileges`. Startup validates the configuration before running `sshd`. A separate host key is generated in the container; recreating the container changes that key.

The hardened server has no published host port. Its network is declared `internal: true`, which Docker describes as externally isolated. The test client shares the server's network namespace and connects to loopback port 22. This also explains why the hardened logs show `127.0.0.1`, while baseline logs show a bridge address. See [Docker's network reference](https://docs.docker.com/reference/compose-file/networks/#internal) and [container networking guide](https://docs.docker.com/engine/network/#container-networks).

The [terminal recording](../evidence/security-analysis/inspection-20261215T224949Z.txt) also contains these runtime inspection outputs. Whitespace is normalized here:

```text
Internal=true
NoNewPrivs: 1
/run/lab-hardening RW=false
```

Those outputs support the declared network, privilege, and mount controls. They do not test every network path or prove that the container cannot reach any host service. No external connectivity probe was run during this review.

## Command and output review

Review date: 16 December 2026. This section reviews the actual files and command outputs saved in the repository. It includes the earlier manual checks and the later regression run. No SSH tests or Docker workloads were started during this document review.

### How to read the command evidence

The main source for the manual checks is [inspection-20261215T224949Z.txt](../evidence/security-analysis/inspection-20261215T224949Z.txt). It contains terminal control codes, shell history screens, repeated command text, prompts, and output. Commands below are cleaned up for reading. Output excerpts keep the recorded values. Alignment and control characters are omitted. The raw recording stays unchanged.

The later regression run has separate client and server files. Those are linked by case below. Commands marked **review check** were run while preparing this report. Their stdout, stderr, and exit codes are saved in [review-checks.txt](../evidence/security-analysis/review-checks.txt). They are not presented as student-run authentication tests.

### 1. Time, running containers, and published ports

Recorded command:

```bash
date -u
docker --context lima-sshole-x86 compose ps -a
```

Recorded outputs include:

```text
Tue Dec 15 22:49:57 UTC 2026
sshole-patched      sshole-patched:latest      Up 14 minutes   127.0.0.1:2223->22/tcp
sshole-vulnerable   sshole-vulnerable:latest   Up 14 minutes   127.0.0.1:2222->22/tcp
```

The table is an excerpt of the recorded `compose ps` output. It shows that both baseline services were running and published on loopback. It does not show blocked outbound traffic. A later `date -u` returned `Tue Dec 15 23:58:14 UTC 2026`. The regression environment file records `Wed Dec 16 00:23:49 UTC 2026`. Keep those runs separate when discussing their timing.

### 2. Architecture, OS, OpenSSH, and musl

These commands were run inside the baseline container shells:

```bash
uname -m
cat /etc/alpine-release
apk list --installed openssh openssh-server musl
```

Vulnerable output:

```text
x86_64
3.15.11
openssh-8.8_p1-r1 x86_64 {openssh} (BSD) [installed]
openssh-server-8.8_p1-r1 x86_64 {openssh} (BSD) [installed]
musl-1.2.2-r9 x86_64 {musl} (MIT) [installed]
```

Patched output:

```text
x86_64
3.22.8
musl-1.2.5-r13 x86_64 {musl} (MIT) [installed]
openssh-10.0_p1-r12 x86_64 {openssh} (SSH-OpenSSH) [installed]
openssh-server-10.0_p1-r12 x86_64 {openssh} (SSH-OpenSSH) [installed]
```

The first vulnerable query used `apk info -v openssh openssh-server`. It printed package descriptions and sizes. The later `apk list --installed` output above supplies the version evidence. The vulnerable shell also printed warnings that the Alpine repository indexes were unavailable locally. Those warnings do not cancel the installed-package records and do not prove that the configured mirrors were permanently unavailable.

### 3. Syntax validation and effective SSH settings

Recorded baseline commands:

```bash
/usr/sbin/sshd -t
echo "Configuration validation exit code: $?"
/usr/sbin/sshd -T
```

Both baseline syntax checks returned:

```text
Configuration validation exit code: 0
```

The effective baseline outputs include these shared values:

```text
logingracetime 120
maxauthtries 6
maxsessions 10
permitrootlogin yes
pubkeyauthentication yes
passwordauthentication yes
kbdinteractiveauthentication yes
permitemptypasswords no
strictmodes yes
allowtcpforwarding no
allowagentforwarding yes
disableforwarding no
allowstreamlocalforwarding yes
loglevel VERBOSE
maxstartups 10:30:100
```

Patched additionally reported `persourcepenalties no`. This separates a successful syntax check from the security policy itself: valid syntax did not mean the baseline was hardened.

Recorded hardened commands used the separate file:

```bash
/usr/sbin/sshd -t -f /run/lab-hardening/sshd_config
echo "Configuration validation exit code: $?"
/usr/sbin/sshd -T -f /run/lab-hardening/sshd_config
```

The hardened syntax check also returned exit code 0. Its full parsed output is preserved separately in [effective-config.txt](../evidence/security-analysis/regression-20261216T002348Z-11447/effective-config.txt). Relevant lines are:

```text
logingracetime 30
maxauthtries 3
maxsessions 2
permitrootlogin no
pubkeyauthentication yes
passwordauthentication no
kbdinteractiveauthentication no
permituserrc no
allowtcpforwarding no
allowagentforwarding no
disableforwarding yes
allowstreamlocalforwarding no
allowusers donor
authenticationmethods publickey
maxstartups 5:30:10
permituserenvironment no
```

The saved output expands source penalties into their component values, including `authfail:5`, `noauth:1`, and `min:15`. That shows the parsed setting. It does not prove that a source was actively blocked during these tests.

### 4. Host keys, known hosts, and the donor public key

Recorded command in each baseline shell:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

The matching key fingerprints are also confirmed by the **review check** `ssh-keygen -lf evidence/security-analysis/known_hosts`:

```text
256 SHA256:a/kKjYKXB5PVPU4UexLEk5PC/O1v1aEkKAijIX200ro [127.0.0.1]:2223 (ED25519)
256 SHA256:PSy6h07cVidl8welGYcuRfsNDWcztHfjIOUBBs8It+A [127.0.0.1]:2222 (ED25519)
```

The terminal recording shows the same fingerprints in the SSH confirmation prompts. This ties the manual baseline connections to the inspected host keys. The [known_hosts artifact](../evidence/security-analysis/known_hosts) contains only public server keys.

The hardened host-key command was:

```bash
ssh-keygen -lf /etc/ssh/hardened_host_ed25519_key.pub
```

Recorded output:

```text
256 SHA256:Qgb11HQad2Nj7eoGn9OfH686r/TN1lGH8m+PTYn8XiE root@ac729d802fc9 (ED25519)
```

The manual hardened client accepted that same fingerprint. It is a historical server key, not a value to assume after container recreation.

The **review check** `ssh-keygen -lf hardening/donor.pub` returned:

```text
256 SHA256:K637fAqT//C7Cq5TGQGlW8l2nTmbx+O1FztZiXt9Iww sshole-lab-donor (ED25519)
```

The authorized server logs contain this donor fingerprint. The host fingerprint identifies the server. The donor fingerprint identifies the client key. They serve different purposes.

### 5. Legitimate and incorrect baseline passwords

The recorded manual SSH command used port 2223 for patched and port 2222 for vulnerable:

```bash
ssh -F /dev/null \
  -o HostKeyAlgorithms=ssh-ed25519 \
  -o UserKnownHostsFile=evidence/security-analysis/known_hosts \
  -o PreferredAuthentications=password \
  -o NumberOfPasswordPrompts=1 \
  -o ConnectTimeout=15 \
  -p 2223 donor@127.0.0.1 id
```

The command was repeated for the correct and incorrect password on each service. The recording contains these outcomes:

| Service | Credential case | Recorded client output | Recorded exit code |
|---|---|---|---|
| Patched, 2223 | Correct donor password | `uid=1000(donor) gid=1000(donor) groups=1000(donor)` | 0 |
| Patched, 2223 | Incorrect donor password | `Permission denied (publickey,password,keyboard-interactive).` | 255 |
| Vulnerable, 2222 | Correct donor password | `uid=1000(donor) gid=1000(donor) groups=1000(donor)` | 0 |
| Vulnerable, 2222 | Incorrect donor password | `Permission denied (publickey,password,keyboard-interactive).` | 255 |

The corresponding log command was `docker --context lima-sshole-x86 compose logs --no-color --timestamps --tail=40 patched`, then the same command for `vulnerable`. Selected recorded server events are:

```text
2026-12-15T22:59:13.576011312Z Accepted password for donor from 172.18.0.1 port 56840 ssh2
2026-12-15T22:59:35.866752755Z Failed password for donor from 172.18.0.1 port 36362 ssh2
2026-12-15T23:01:37.437987164Z Accepted password for donor from 172.18.0.1 port 55552 ssh2
2026-12-15T23:01:57.231237661Z Failed password for donor from 172.18.0.1 port 47250 ssh2
```

The first pair is patched; the second is vulnerable. These controls show that ordinary password authentication worked and rejected an incorrect password on both baselines. They do not prove that the bypass is fixed on vulnerable. The old server's post-quantum warning concerns key exchange and is separate from authentication.

### 6. Existing PoC results and its client environment

The [team log](../evidence/test-run-20261215-093655.log) contains the original broader test run. The local recording contains a later vulnerable/patched comparison. This review analyzed those outputs and did not rerun or alter the PoC.

| Saved local case | Recorded result | Recorded process exit |
|---|---|---|
| Vulnerable victim case | First authentication rejected, later authentication accepted; command output identified `uid=1001(victim)` | 0 |
| Patched victim case | Both authentication attempts rejected; no victim command result | 1 |
| Hardened stock-client case | `victim@127.0.0.1: Permission denied (publickey).` | 255 |

These exits belong to different programs. Python exit 1 and SSH exit 255 are not interchangeable test verdicts. The hardened case was refused while only public key authentication was offered. It did not exercise password hashing and therefore does not separately prove the package fix.

The terminal recording also contains the Python dependency installation output and `.venv/bin/python -m pip freeze`:

```text
bcrypt==5.1.0
cffi==2.1.1
cryptography==51.0.1
invoke==3.0.3
paramiko==5.1.0
pycparser==3.12
PyNaCl==1.6.2
```

These versions describe the local PoC client at that time. The [requirements file](../poc/requirements.txt) is a version range, not a complete lockfile. The [team test driver](../tests/run_tests.sh) and [original notes](REPORT_NOTES.md) explain the older test matrix; the raw team log is the result artifact.

Before the stock-client script was copied into the manual test client, the recording shows host and container checksum outputs with the same digest:

```text
117deb508f070c368bcd75519d46a04f619dc43d7789df7b7952add4bafd357e  poc/repro_ssh.sh
117deb508f070c368bcd75519d46a04f619dc43d7789df7b7952add4bafd357e  /tmp/repro_ssh.sh
```

This supports that the copied script matched the repository file. It does not make the PoC's disabled host-key checking a safe general client setting.

### 7. Hardened startup and the shared image

The recording contains the image-tag step, `compose -f docker-compose.hardened.yml config --quiet`, startup, `ps -a`, and server logs. The configuration check printed no diagnostics. Startup reported the network created and container started. `ps -a` showed `sshole-hardened` using `sshole-patched:security-analysis-base`, with `22/tcp` and no published host port. Server output included:

```text
Server listening on 0.0.0.0 port 22.
Server listening on :: port 22.
```

An earlier local setup expected host port 2224, but the internal-network setup did not publish that port. The final [Compose artifact](../docker-compose.hardened.yml) has no `ports` section. The working tests use a client sharing the hardened network namespace instead. The current report does not count host port 2224 as a tested endpoint.

Recorded image check:

```bash
docker --context lima-sshole-x86 inspect sshole-patched sshole-hardened \
  --format '{{.Name}} {{.Image}}'
```

[environment.txt](../evidence/security-analysis/regression-20261216T002348Z-11447/environment.txt) preserves the same comparison during the regression run:

```text
Wed Dec 16 00:23:49 UTC 2026
/sshole-patched sha256:999bae350eba7ce8beb4dc45b5d9dcf2ec6409f4aa742d4afc47e359a4f24729
/sshole-hardened sha256:999bae350eba7ce8beb4dc45b5d9dcf2ec6409f4aa742d4afc47e359a4f24729
```

This proves the recorded containers used the same image ID. Their runtime configuration and network layout still differ.

### 8. Manual hardened authentication and account restrictions

The manual client used the disposable donor key, selected public key authentication, and connected to loopback port 22 inside the shared network namespace. Its first authorized command returned:

```text
uid=1000(donor) gid=1000(donor) groups=1000(donor)
SSH exit code: 0
```

The recording then shows the donor public key copied to temporary root and victim authorized-key files. `ssh-keygen -lf` on both files printed the donor fingerprint shown in check 4. This establishes that those accounts had a provisioned key during the manual rejection checks.

The recorded `labssh` wrapper supplied the common local client options. Its cases and outputs were:

| Recorded case | Output | Exit label and value |
|---|---|---|
| Untrusted key as donor | `donor@127.0.0.1: Permission denied (publickey).` | `Unauthorized-key exit code: 255` |
| Password-only method | Only `publickey` advertised, followed by permission denied | `Password-only exit code: 255` |
| Valid key as victim | `victim@127.0.0.1: Permission denied (publickey).` | `Excluded-user exit code: 255` |
| Valid key as root | `root@127.0.0.1: Permission denied (publickey).` | `Root-login exit code: 255` |
| Valid key as donor after failures | `uid=1000(donor) gid=1000(donor) groups=1000(donor)` | `Final authorized-login exit code: 0` |

The later regression server logs explicitly name `AllowUsers` for root and victim. This confirms account restriction as the reason in that run. It does not isolate `PermitRootLogin no` from the allowlist. The recording also contains the command removing the manual temporary account key files. That command produced no diagnostic output; a separate post-removal listing was not captured.

### 9. Manual forwarding checks and final valid access

The recording contains a direct forwarding request using `-W 127.0.0.1:22` after public key authentication. A later pair of tests used the recorded `/tmp/sshole-test.conf`:

```bash
ssh -v -F /tmp/sshole-test.conf -W 127.0.0.1:22 hardened-lab </dev/null
ssh -v -F /tmp/sshole-test.conf -o ExitOnForwardFailure=yes \
  -R 127.0.0.1:0:127.0.0.1:22 hardened-lab id
```

Recorded outcomes:

```text
Authenticated to 127.0.0.1 ([127.0.0.1]:22) using "publickey".
channel 0: open failed: administratively prohibited: open failed
Direct-forwarding exit code: 255
```

```text
Authenticated to 127.0.0.1 ([127.0.0.1]:22) using "publickey".
Error: remote port forwarding failed for listen port 0
Remote-forwarding exit code: 255
```

The final authorized `id` returned donor's identity and `Final authorized-login exit code: 0`. A refusal after successful authentication is stronger evidence of a forwarding policy than exit 255 alone. The tests used loopback destinations. They did not probe external hosts.

### 10. Runtime network, privilege, and mount outputs

Recorded commands:

```bash
docker --context lima-sshole-x86 network inspect \
  sshole-hardening_hardened_labnet --format 'Internal={{.Internal}}'
docker --context lima-sshole-x86 exec sshole-hardened \
  grep NoNewPrivs /proc/1/status
docker --context lima-sshole-x86 inspect sshole-hardened \
  --format '{{range .Mounts}}{{.Destination}} RW={{.RW}}{{println}}{{end}}'
```

Recorded output, with whitespace normalized:

```text
Internal=true
NoNewPrivs: 1
/run/lab-hardening RW=false
```

These outputs confirm the inspected runtime flags. They are not an outbound connectivity test, a container escape test, or proof that existing root privilege was removed.

### 11. Full regression result and all paired logs

Recorded command: `bash tests/security_regression.sh`.

The terminal recording ends with these results, and [results.tsv](../evidence/security-analysis/regression-20261216T002348Z-11447/results.tsv) supplies the corresponding SSH exit codes:

```text
PASS  authorized-before
PASS  unauthorized-key
PASS  password-disabled
PASS  victim-denied
PASS  root-denied
PASS  direct-forwarding
PASS  remote-forwarding
PASS  authorized-after
PASS=8 FAIL=0 ERROR=0
```

The following are the actual SSH invocations inside the disposable regression client. The driver adds Docker execution and a 30-second timeout around each one. The excerpts come from the saved files; unrelated debug lines are omitted. Each excerpt is followed by its full-log link.

#### Valid key before the rejection tests

Command inside the regression client:

```bash
ssh -v -F /tmp/client.conf -i /tmp/donor hardened-lab id -un
```

Recorded output:

```text
Authenticated to 127.0.0.1 ([127.0.0.1]:22) using "publickey".
donor
debug1: Exit status 0
```

The expected key authenticated, and the command returned the donor account name. This is the positive control before testing restrictions.

Full client log: [authorized-before.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/authorized-before.client.log).

#### Untrusted key rejected

Command inside the regression client:

```bash
ssh -v -F /tmp/client.conf -i /tmp/untrusted hardened-lab id -un
```

Recorded output:

```text
debug1: Offering public key: /tmp/untrusted ED25519 SHA256:fFJGABzi67VszIW1Azs9pv+hVyGxDlgkkW9EnQJBJh8 explicit
donor@127.0.0.1: Permission denied (publickey).
```

The client offered the untrusted key and received an authentication refusal. The saved result is exit 255.

Full client log: [unauthorized-key.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/unauthorized-key.client.log).

#### Password authentication unavailable

Command inside the regression client:

```bash
ssh -v -F /tmp/client.conf \
  -o PreferredAuthentications=password \
  -o PubkeyAuthentication=no \
  -o KbdInteractiveAuthentication=no \
  -o BatchMode=no -o NumberOfPasswordPrompts=0 \
  hardened-lab id -un
```

Recorded output:

```text
debug1: Authentications that can continue: publickey
donor@127.0.0.1: Permission denied (publickey).
```

Only public key authentication was offered. The password-only client could not continue. This checks the disabled method; it does not test a password against the stored hash.

Full client log: [password-disabled.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/password-disabled.client.log).

#### Excluded user rejected

Command inside the regression client:

```bash
ssh -v -F /tmp/client.conf -i /tmp/donor -l victim hardened-lab id -un
```

Recorded output:

```text
2026-12-16T00:24:38.301574077Z User victim from 127.0.0.1 not allowed because not listed in AllowUsers
```

The server names the allowlist as the reason for rejecting victim, even though a valid public key had been provisioned for the test.

Full server log: [victim-denied.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/victim-denied.server.log).

#### Root rejected

Command inside the regression client:

```bash
ssh -v -F /tmp/client.conf -i /tmp/donor -l root hardened-lab id -un
```

Recorded output:

```text
2026-12-16T00:24:59.460095986Z User root from 127.0.0.1 not allowed because not listed in AllowUsers
```

The allowlist also rejects root. This verifies the combined access policy. It does not isolate the effect of PermitRootLogin.

Full server log: [root-denied.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/root-denied.server.log).

#### Direct forwarding refused after authentication

Command inside the regression client:

```bash
ssh -v -F /tmp/client.conf -i /tmp/donor -W 127.0.0.1:22 hardened-lab
```

Recorded output:

```text
Authenticated to 127.0.0.1 ([127.0.0.1]:22) using "publickey".
channel 0: open failed: administratively prohibited: open failed
```

Authentication succeeded first. The server then rejected the forwarding channel, so this is a policy refusal rather than a failed login.

Full client log: [direct-forwarding.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/direct-forwarding.client.log).

#### Remote forwarding refused after authentication

Command inside the regression client:

```bash
ssh -v -F /tmp/client.conf -i /tmp/donor \
  -o ExitOnForwardFailure=yes \
  -R 127.0.0.1:0:127.0.0.1:22 hardened-lab id -un
```

Recorded output:

```text
Authenticated to 127.0.0.1 ([127.0.0.1]:22) using "publickey".
Error: remote port forwarding failed for listen port 0
```

The client authenticated, but the remote forwarding request failed. The saved SSH exit is 255.

Full client log: [remote-forwarding.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/remote-forwarding.client.log).

#### Valid key still works after the rejection tests

Command inside the regression client:

```bash
ssh -v -F /tmp/client.conf -i /tmp/donor hardened-lab id -un
```

Recorded output:

```text
Authenticated to 127.0.0.1 ([127.0.0.1]:22) using "publickey".
donor
debug1: Exit status 0
```

The final command still ran as donor and returned exit status 0. The earlier refusals did not leave the authorized user locked out at the end of this run.

Full client log: [authorized-after.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/authorized-after.client.log).


<details>
<summary>Show the complete regression log links</summary>

| Case | Result | SSH exit | Client output | Server output |
|---|---|---|---|---|
| `authorized-before` | PASS | 0 | [authorized-before.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/authorized-before.client.log) | [authorized-before.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/authorized-before.server.log) |
| `unauthorized-key` | PASS | 255 | [unauthorized-key.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/unauthorized-key.client.log) | [unauthorized-key.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/unauthorized-key.server.log) |
| `password-disabled` | PASS | 255 | [password-disabled.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/password-disabled.client.log) | [password-disabled.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/password-disabled.server.log) |
| `victim-denied` | PASS | 255 | [victim-denied.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/victim-denied.client.log) | [victim-denied.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/victim-denied.server.log) |
| `root-denied` | PASS | 255 | [root-denied.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/root-denied.client.log) | [root-denied.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/root-denied.server.log) |
| `direct-forwarding` | PASS | 255 | [direct-forwarding.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/direct-forwarding.client.log) | [direct-forwarding.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/direct-forwarding.server.log) |
| `remote-forwarding` | PASS | 255 | [remote-forwarding.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/remote-forwarding.client.log) | [remote-forwarding.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/remote-forwarding.server.log) |
| `authorized-after` | PASS | 0 | [authorized-after.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/authorized-after.client.log) | [authorized-after.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/authorized-after.server.log) |

</details>

Each client log records the selected SSH method, connection details, and outcome. Each server log records the corresponding authentication events. In particular:

- The untrusted-key server log says `Failed publickey for donor` and identifies a different key fingerprint.
- The password-only client log offers only `publickey`. Its server log records a connection closed before password authentication.
- Root and victim server logs say `not allowed because not listed in AllowUsers`.
- Both forwarding client logs show successful public key authentication before refusal.
- Both authorized client logs print `donor` and `Exit status 0`; server logs identify the expected donor key.

The source penalty entries are deferred. They were not observed actively blocking the tests. The suite's 20-second waits and final authorized control reduce that source of confusion. Same-second server log windows can overlap, so a file can contain events from the preceding connection too.

The recorded per-case SSH exits are complete. A separate final shell exit for the whole suite is not captured in the saved run. The eight-row summary must not be used to invent one, because cleanup happens afterward.

### 12. Regression client ID and cleanup output

The [client-id artifact](../evidence/security-analysis/regression-20261216T002348Z-11447/client-id.txt) contains the Docker ID returned when the disposable client was created:

```text
c5d25c1bb121f8b075137661788cc325f393dc947dce6895ffa94e77836b4533
```

The [cleanup artifact](../evidence/security-analysis/regression-20261216T002348Z-11447/cleanup.log) contains the removal confirmation:

```text
sshole-regression-20261216T002348Z-11447
```

These are different identifiers for the same intended test client: a Docker ID and the name constructed by the script. The cleanup file records no error. The script also removes temporary root and victim public-key files and its host temporary directory, but those removals do not have separate saved success messages. No fresh inspection of container or fixture absence was made during the document review.

### 13. Saved review-command outputs

These checks were run during report preparation. The complete transcript, including stdout, stderr, and each exit code, is [review-checks.txt](../evidence/security-analysis/review-checks.txt).

| Review command or check | Saved output | Exit code or result |
|---|---|---|
| `git rev-parse HEAD` | `6ae739197cd95f21a971ce39d3f576222e2f9d80` | 0 |
| `git diff --exit-code 6ae739197cd95f21a971ce39d3f576222e2f9d80 --` followed by the baseline, PoC, original test, notes, and team log paths | Empty stdout and stderr | 0; those paths match the reference commit |
| `git check-ignore .lab-keys/donor_ed25519` | `.lab-keys/donor_ed25519` | 0 |
| `git ls-files .lab-keys` | Empty stdout and stderr | 0; no tracked key files under that directory |
| `ssh-keygen -lf evidence/security-analysis/known_hosts` | The two baseline host fingerprints in check 4 | 0 |
| `ssh-keygen -lf hardening/donor.pub` | The donor fingerprint in check 4 | 0 |
| `shasum -a 256 poc/exploit.py poc/repro_ssh.sh tests/security_regression.sh` | The three digests below | 0 |
| `bash -n tests/security_regression.sh` | Empty stdout and stderr | 0; syntax accepted |
| `docker --context lima-sshole-x86 compose -f docker-compose.hardened.yml config --quiet` | Empty stdout and stderr | 0; Compose configuration accepted |
| `git diff --check` | Empty stdout and stderr | 0; tracked diff passed the whitespace check |
| `shasum -a 256 -c evidence/security-analysis/SHA256SUMS` | All 26 named files returned `OK`; full list in the saved transcript | 0 |
| Pattern scan of tracked and non-ignored files | `Private key marker matches: []`, `Common credential token matches: []` | No matching private key headers or common token patterns |

Recorded review-time digest output:

```text
9de670b8ce6d73afc7d019db4264c1ad5bbea0dab4969ecde52ff47e5c36d045  poc/exploit.py
117deb508f070c368bcd75519d46a04f619dc43d7789df7b7952add4bafd357e  poc/repro_ssh.sh
0ca7068ad773ac5f443bc74cc4943ab267c89f5e83bcb33c0e16d290e6f70e57  tests/security_regression.sh
```

The baseline comparison covers `docker-compose.yml`, both Dockerfiles, `poc`, `tests/run_tests.sh`, `docs/REPORT_NOTES.md`, and the original team evidence log. The clean comparison supports that these files were preserved. Hashes identify the reviewed bytes. Neither check proves who originally ran the commands.

The pattern scan found a SHA-512 crypt hash only in `evidence/test-run-20261215-093655.log`. It belongs to the disposable donor account. The baseline Dockerfiles already contain that account's known test password. The raw log was not redacted or rewritten. Do not reuse the credential outside this lab.

The ignored client private key was not copied into evidence. Public keys, fingerprints, local addresses, container IDs, and usernames remain in the evidence because they help identify the test. A pattern scan cannot prove that every possible secret is absent.

### 14. Integrity scope, gaps, and handover

The original [SHA256SUMS](../evidence/security-analysis/SHA256SUMS) covers 26 fixed files. Its entries include all 21 regression files, the team log, hardened Compose, SSH policy, donor public key, and regression script. It does not cover every file in the 43-file inventory. In particular, the terminal recording, known-hosts file, report, evidence index, new inventory, and new review transcript are outside that original manifest. It has not been silently expanded to look like a test-time record.

The [evidence index](../evidence/security-analysis/README.md) explains the bundle layout. The [artifact inventory](../evidence/security-analysis/ARTIFACT_INVENTORY.tsv) lists all submitted paths. Those indexes describe evidence; they are not extra authentication tests. Review-time checksums detect later changes to covered files but do not prove authorship or establish an independent original timestamp.

The student's initial VM provisioning and Docker engine inspection do not have separate saved transcripts in this inventory. The team log does identify Docker 29.1.3 on its Linux host, but that is a different run. This review does not reconstruct missing outputs from conversation history. The supplied files also do not establish active source-penalty blocking, load resistance, every forwarding subtype, or independently isolated root-login enforcement.

The implementation, assessment, command-output review, and demonstration plan are prepared. The eight recorded regression cases passed. A live demonstration rehearsal and presentation remain pending. A fresh setup was not rerun during the document review, and no files were committed or published.

## Limits and remaining risks

- This is a functional test, not a load test or a full audit. Connection limits, session limits, agent forwarding, Unix socket forwarding, and tunnel settings were not each tested separately.
- Hardening changed several settings and the network layout together. The results show the combined policy works. They do not measure each setting's separate effect.
- Key theft still matters. Anyone with the donor private key can act as donor. The unencrypted key used here is disposable lab material and must not be used elsewhere.
- Donor still has shell access. Disabling SSH forwarding does not prevent an authorized user from writing a program that makes network connections. The [OpenSSH manual](https://man.openbsd.org/sshd_config) explains this limit.
- The SSH daemon still runs as root inside the container. `no-new-privileges` does not remove existing privilege. Docker, Lima, the host, and anyone with Docker access remain part of the trust boundary.
- The baseline Dockerfiles generate host keys during image builds. Separate containers made from one image can share those keys. Hardened uses a different key, but it does not persist across container replacement.
- Base tags and package repositories can change. A later build may install different packages. The saved image ID identifies this comparison; it is not an immutable build recipe or an archived image.
- The existing PoC does not establish server identity with the same pinned-key check as the regression suite. A failed PoC run alone can also mean a connection or setup problem. Its outcome needs working controls and server logs.
- Authentication logs may make an unauthorized login look like an ordinary accepted password. They do not normally record the supplied password length. For this issue, review accepted password logins against account state rather than treating every accepted event as legitimate. This follows the [Alpine detection guidance](https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/).

For deployment, keep OpenSSH and the OS supported and updated. Keep password login disabled where keys meet the access needs. Give each user a separate key and remove it when access ends. Keep the allowlist small and keep logs outside the container if they need to survive removal.

## Setup and regression procedure

This guide starts from the team's existing local lab. It creates a separate hardened service and runs ordinary SSH policy checks. It does not change the vulnerable or patched service definitions.

### Before starting

Run commands from the repository root. You need Docker Compose, Bash, `ssh-keygen`, and the `lima-sshole-x86` Docker context. The team's `sshole-patched` container must already exist. The recorded environment used an x86_64 Lima VM.

```bash
cd /Users/rom.m.ivanov/Workflow/sshole-lab
docker context inspect lima-sshole-x86
docker --context lima-sshole-x86 inspect sshole-patched \
  --format 'Image={{.Image}} Status={{.State.Status}}'
```

On another machine, use that clone's path. The current regression script selects `lima-sshole-x86` explicitly, so a different context needs a local adjustment. The hardening directory must also be accessible to the Docker engine through Lima's host directory sharing.

### Use the same image as patched

Tag the image already used by the patched container. This avoids comparing hardening against a newer package build by accident.

```bash
docker --context lima-sshole-x86 image tag \
  "$(docker --context lima-sshole-x86 inspect sshole-patched --format '{{.Image}}')" \
  sshole-patched:security-analysis-base
```

Check installed packages if the team's environment has changed. A banner alone is not enough to check Alpine backports.

```bash
docker --context lima-sshole-x86 exec sshole-patched \
  apk list --installed openssh openssh-server musl
```

The recorded patched package was `10.0_p1-r12`. For a newer environment, check its branch and version against the [Alpine advisory](https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/) before calling it patched. Do not silently attach new results to the old report.

### Prepare a disposable client key

Keep the current key if it exists. In a fresh clone, generate a new one and copy only its public half into `hardening`.

```bash
mkdir -p .lab-keys
chmod 700 .lab-keys
if [ ! -f .lab-keys/donor_ed25519 ]; then
  ssh-keygen -q -t ed25519 -N '' \
    -C sshole-lab-donor -f .lab-keys/donor_ed25519
fi
chmod 600 .lab-keys/donor_ed25519
ssh-keygen -y -f .lab-keys/donor_ed25519 > hardening/donor.pub
chmod 755 hardening
chmod 644 hardening/donor.pub hardening/sshd_config
ssh-keygen -lf hardening/donor.pub
git check-ignore .lab-keys/donor_ed25519
```

The private key has no passphrase so automated checks can use it. It belongs only in this lab. Do not copy it into evidence or commit it. The public key is safe to keep in the repository. A newly generated key will have a different fingerprint from the recorded run.

### Start hardened

```bash
docker --context lima-sshole-x86 compose \
  -f docker-compose.hardened.yml config --quiet
docker --context lima-sshole-x86 compose \
  -f docker-compose.hardened.yml up -d --force-recreate
docker --context lima-sshole-x86 compose \
  -f docker-compose.hardened.yml ps
docker --context lima-sshole-x86 logs --tail 10 sshole-hardened
```

Expected: `sshd` is listening inside the container. There is no host port 2224. The test client reaches port 22 by sharing the hardened container's network namespace. A new container gets a new host key; the suite retrieves its public key through Docker for each run.

Recreating hardened is useful after a configuration or public key change. Save any needed old container logs first. The bind mount is read-only from inside the container, but files can still be changed from the host.

### Check the runtime settings

```bash
docker --context lima-sshole-x86 exec sshole-hardened \
  /usr/sbin/sshd -t -f /run/lab-hardening/sshd_config
docker --context lima-sshole-x86 exec sshole-hardened \
  /usr/sbin/sshd -T -f /run/lab-hardening/sshd_config
docker --context lima-sshole-x86 inspect sshole-patched sshole-hardened \
  --format '{{.Name}} {{.Image}}'
docker --context lima-sshole-x86 network inspect \
  sshole-hardening_hardened_labnet --format 'Internal={{.Internal}}'
docker --context lima-sshole-x86 exec sshole-hardened \
  grep NoNewPrivs /proc/1/status
docker --context lima-sshole-x86 inspect sshole-hardened \
  --format '{{range .Mounts}}{{.Destination}} RW={{.RW}}{{println}}{{end}}'
```

Expected: valid configuration, matching image IDs, `Internal=true`, `NoNewPrivs: 1`, and `RW=false` for `/run/lab-hardening`. These are structural checks. They do not prove every possible network path is blocked.

### Run the regression suite

Run one copy at a time. Avoid other SSH traffic during the run, because all test clients use the same source address.

```bash
bash tests/security_regression.sh
echo "Regression suite exit code: $?"
```

Expected: eight passes, zero failures, zero errors, and exit code 0. The suite takes about two minutes. It writes a new directory under `evidence/security-analysis`, prints its path, and removes its temporary client and account key fixtures on exit.

Both the summary and the exit code matter. Cleanup can fail after a passing summary. Read `cleanup.log` and the terminal output if the exit code is not zero. The earlier saved run contains a client removal confirmation in that file and no recorded cleanup error, but its final shell exit code was not supplied separately.

`FAIL` means the observed behavior did not match the test. `ERROR` means the check could not establish the intended result, for example because of a timeout or failed connection. Neither is evidence that a mitigation passed.

If the suite reports an earlier root or victim fixture, inspect it first. Remove only a fixture known to belong to an earlier manual lab test. The script refuses to overwrite an existing file at either location.

### Save evidence and stop

Keep each run's `results.tsv`, client logs, server logs, effective configuration, and environment file together. Do not edit raw logs to make a run look successful. If results change, keep both runs and explain the change.

After saving any logs needed for the report, stop just the hardened project:

```bash
docker --context lima-sshole-x86 compose \
  -f docker-compose.hardened.yml down
```

The original project remains separate. Removing containers does not remove files in the repository, saved evidence, Docker images, or the private client key.

## Demonstration plan

This is the prepared running order. It has not been rehearsed as part of the document review. Allow about six minutes, including the regression run.

The [setup procedure](#setup-and-regression-procedure) covers starting the hardened service and preparing the disposable key. Do that before presenting. Keep the existing saved evidence available in case the live environment has a problem.

### 1. State the scope

Say: “The team built the vulnerable lab and PoC. My part was to check the patch, add a separate hardened configuration, and test that legitimate access still works while restricted actions fail.”

Show the three configuration paths:

```bash
git status --short
cat docker-compose.hardened.yml
cat hardening/sshd_config
```

Point out that the original Dockerfiles and PoC have not changed. Hardened uses a separate project, requires a key, and allows only donor. It has no published host SSH port.

### 2. Explain the baseline result

Open the existing team evidence and the [configuration comparison](#configuration-comparison) above. Show the saved unauthorized victim login on vulnerable, the matching rejection on patched, and the valid donor control. Use those saved results rather than running the exploit during this security analysis demonstration.

Say: “A failed login alone is not enough. We also need to know that the server was reachable and valid access still worked.”

Show the advisory link in the assessment. Explain that Alpine's fixed revision is `10.0_p1-r11`, while this run used `10.0_p1-r12`. The older upstream banner does not mean the backport is missing.

### 3. Run the defensive checks

```bash
docker --context lima-sshole-x86 inspect sshole-patched sshole-hardened \
  --format '{{.Name}} {{.Image}}'
bash tests/security_regression.sh
echo "Regression suite exit code: $?"
```

Expected: matching image IDs, eight passes, and exit code 0. While the suite waits between failures, explain the cases. It checks valid key access, an untrusted key, disabled password login, excluded users, and two forwarding requests. The final login checks that valid access still works.

### 4. Show why the refusals count

Use the evidence directory printed by the live run. Open `results.tsv`, then show these small parts of its logs:

- `root-denied.server.log` and `victim-denied.server.log`: the server names `AllowUsers` as the reason for denial.
- `direct-forwarding.client.log`: successful public key authentication, followed by an administrative refusal.
- `remote-forwarding.client.log`: successful authentication, followed by the forwarding refusal.
- `authorized-after.client.log`: output `donor` and a successful command result.

Say: “Root was denied by the allowlist here. That does not separately prove the root-login setting. And the source-penalty messages are deferred penalties, not proof of active blocking.”

### 5. State the limits

The vulnerable and patched images use different OS and library versions. The official advisory supports the patch check, but this is not a one-variable experiment. Hardened also has a different network layout.

The key is still a credential that can be stolen. Donor still has a shell. The daemon still starts as root inside the container. Connection limits were configured, but no load test was done.

### If the live run fails

Keep its output and logs. A connection error is not a passed rejection test. Show the previous saved run and identify its date clearly. Do not present old evidence as a fresh live result.

The teammate responsible for the demonstration can rehearse this sequence. Check that the temporary fixtures are gone, the context is correct, the key matches the current server setup, and the saved evidence is easy to find. The Security Analysis handoff supplies the mitigation commands and evidence.

## Artifact inventory

The inventory covers **43 tracked and non-ignored project files**. Each file has a link and a role below. The same list is saved as [ARTIFACT_INVENTORY.tsv](../evidence/security-analysis/ARTIFACT_INVENTORY.tsv). Ignored `.lab-keys`, `.venv`, and Git's internal files are outside this submission inventory. The private key is discussed under the credential checks.

Regression log names in this table belong to `evidence/security-analysis/regression-20261216T002348Z-11447/`.

<details>
<summary>Show all 43 artifact references and their roles</summary>

| Artifact | Role in the review |
|---|---|
| [.gitignore](../.gitignore) | Excludes disposable client private keys and the local Python environment |
| [README.md](../README.md) | Project entry point and link to the combined report |
| [docker-compose.hardened.yml](../docker-compose.hardened.yml) | Separate hardened service, mount, privilege and network declarations |
| [docker-compose.yml](../docker-compose.yml) | Unchanged vulnerable and patched service definitions |
| [docs/REPORT_NOTES.md](../docs/REPORT_NOTES.md) | Original team write-up; its comparison and isolation claims need the report qualifications |
| [docs/SECURITY_ANALYSIS.md](../docs/SECURITY_ANALYSIS.md) | Combined assessment, command-output review, setup and demonstration plan |
| [evidence/security-analysis/ARTIFACT_INVENTORY.tsv](../evidence/security-analysis/ARTIFACT_INVENTORY.tsv) | Complete path inventory of tracked and non-ignored project artifacts at review time |
| [evidence/security-analysis/README.md](../evidence/security-analysis/README.md) | Index and explanation of saved evidence |
| [evidence/security-analysis/SHA256SUMS](../evidence/security-analysis/SHA256SUMS) | Original review-time manifest for 26 fixed evidence and implementation files |
| [evidence/security-analysis/inspection-20261215T224949Z.txt](../evidence/security-analysis/inspection-20261215T224949Z.txt) | Raw student terminal recording of local commands and their outputs |
| [evidence/security-analysis/known_hosts](../evidence/security-analysis/known_hosts) | Public host keys for local baseline SSH ports 2222 and 2223 |
| [authorized-after.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/authorized-after.client.log) | SSH client output for authorized-after |
| [authorized-after.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/authorized-after.server.log) | SSH server events for authorized-after |
| [authorized-before.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/authorized-before.client.log) | SSH client output for authorized-before |
| [authorized-before.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/authorized-before.server.log) | SSH server events for authorized-before |
| [cleanup.log](../evidence/security-analysis/regression-20261216T002348Z-11447/cleanup.log) | Disposable regression client removal confirmation |
| [client-id.txt](../evidence/security-analysis/regression-20261216T002348Z-11447/client-id.txt) | Docker ID of the disposable regression client |
| [direct-forwarding.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/direct-forwarding.client.log) | SSH client output for direct-forwarding |
| [direct-forwarding.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/direct-forwarding.server.log) | SSH server events for direct-forwarding |
| [effective-config.txt](../evidence/security-analysis/regression-20261216T002348Z-11447/effective-config.txt) | Parsed hardened sshd settings |
| [environment.txt](../evidence/security-analysis/regression-20261216T002348Z-11447/environment.txt) | UTC run time and exact patched/hardened image IDs |
| [password-disabled.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/password-disabled.client.log) | SSH client output for password-disabled |
| [password-disabled.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/password-disabled.server.log) | SSH server events for password-disabled |
| [remote-forwarding.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/remote-forwarding.client.log) | SSH client output for remote-forwarding |
| [remote-forwarding.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/remote-forwarding.server.log) | SSH server events for remote-forwarding |
| [results.tsv](../evidence/security-analysis/regression-20261216T002348Z-11447/results.tsv) | Per-case verdicts and SSH exit codes |
| [root-denied.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/root-denied.client.log) | SSH client output for root-denied |
| [root-denied.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/root-denied.server.log) | SSH server events for root-denied |
| [unauthorized-key.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/unauthorized-key.client.log) | SSH client output for unauthorized-key |
| [unauthorized-key.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/unauthorized-key.server.log) | SSH server events for unauthorized-key |
| [victim-denied.client.log](../evidence/security-analysis/regression-20261216T002348Z-11447/victim-denied.client.log) | SSH client output for victim-denied |
| [victim-denied.server.log](../evidence/security-analysis/regression-20261216T002348Z-11447/victim-denied.server.log) | SSH server events for victim-denied |
| [evidence/security-analysis/review-checks.txt](../evidence/security-analysis/review-checks.txt) | Saved stdout, stderr and exit codes for 11 file-review commands, plus a pattern scan |
| [evidence/test-run-20261215-093655.log](../evidence/test-run-20261215-093655.log) | Original team package inventory, PoC outcomes, controls and server events |
| [hardening/donor.pub](../hardening/donor.pub) | Public donor identity used in the regression run |
| [hardening/sshd_config](../hardening/sshd_config) | Separate defensive SSH policy |
| [patched/Dockerfile](../patched/Dockerfile) | Original patched image and lab account provisioning |
| [poc/exploit.py](../poc/exploit.py) | Existing team PoC, unchanged and not rerun by this review |
| [poc/repro_ssh.sh](../poc/repro_ssh.sh) | Existing stock-client PoC, unchanged; copied-script hashes recorded |
| [poc/requirements.txt](../poc/requirements.txt) | Original PoC dependency requirement |
| [tests/run_tests.sh](../tests/run_tests.sh) | Original team test driver for the baseline evidence |
| [tests/security_regression.sh](../tests/security_regression.sh) | Defensive regression commands, result checks and cleanup |
| [vulnerable/Dockerfile](../vulnerable/Dockerfile) | Original vulnerable image and lab account provisioning |

</details>

The original report notes are supporting team documentation. They are not a substitute for raw results. Their claims about a one-variable comparison and complete isolation need the qualifications given in this report.

<details>
<summary>Show the evidence source index</summary>

| Repository artifact | What it supports |
|---|---|
| [Team test log](../evidence/test-run-20261215-093655.log) | Original baseline inventory, PoC outcomes, legitimate authentication controls, and server events |
| [Local terminal recording](../evidence/security-analysis/inspection-20261215T224949Z.txt) | Local package inventory, effective baseline settings, and recorded runtime flags |
| [Regression environment](../evidence/security-analysis/regression-20261216T002348Z-11447/environment.txt) | Run time and matching patched/hardened image IDs |
| [Effective hardened configuration](../evidence/security-analysis/regression-20261216T002348Z-11447/effective-config.txt) | Parsed authentication, access, forwarding, and connection policies |
| [Regression results](../evidence/security-analysis/regression-20261216T002348Z-11447/results.tsv) | Eight case results and their SSH exit codes |
| [Regression client and server logs](../evidence/security-analysis/regression-20261216T002348Z-11447/) | Authentication decisions and forwarding refusals behind each result |
| [Public donor key](../hardening/donor.pub) | Identity accepted in the authorized regression cases |
| [Cleanup log](../evidence/security-analysis/regression-20261216T002348Z-11447/cleanup.log) | Removal confirmation for the disposable regression client |
| [Checksum manifest](../evidence/security-analysis/SHA256SUMS) | Review-time hashes of 26 evidence and implementation files |
| [Complete artifact inventory](../evidence/security-analysis/ARTIFACT_INVENTORY.tsv) | All 43 tracked and non-ignored project files and their roles |
| [Saved document-review checks](../evidence/security-analysis/review-checks.txt) | Stdout, stderr, and exit codes for the file checks performed during report preparation |

</details>
