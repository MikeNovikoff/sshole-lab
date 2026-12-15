# CVE-2026-123158 ("SSHole") — PATCHED environment
#
# Alpine 3.22 with the distribution-specific security update for openssh
# (10.0_p1-r11 per the Alpine advisory; upstream fix is OpenSSH 10.6p2,
# commit 4353fdc43ef6 — auth-passwd.c rejects a crypt() match when the
# shadow field is shorter than 4 characters, i.e. "*" can never match).
#
# Provisioning and sshd configuration are IDENTICAL to the vulnerable
# image, so the two environments differ in exactly one variable:
# the openssh package version.
FROM alpine:3.22

RUN apk add --no-cache openssh openssh-server \
 && apk upgrade --no-cache openssh openssh-server openssh-client \
 && ssh-keygen -A

RUN adduser -D donor \
 && echo 'donor:Sup3rSecret!23' | chpasswd \
 && adduser -D victim \
 && sed -i 's/^victim:[^:]*/victim:*/' /etc/shadow \
 && sed -i 's/^root:[^:]*/root:*/' /etc/shadow

# PerSourcePenalties no — METHODOLOGY, not negligence: OpenSSH 10.x
# rate-limits sources that produce failed auths (penalty after the very
# first failure). Our own test matrix would trip it and later probes
# (including positive controls) would be dropped by the rate limiter
# instead of being judged by the auth logic. We disable it to isolate
# the single variable under test — the CVE-2026-123158 fix. The penalty
# behavior is documented separately in docs/REPORT_NOTES.md as a bonus
# defense-in-depth finding. (OpenSSH 8.8 has no such feature, so the
# vulnerable image cannot carry this line — unknown keywords are fatal.)
RUN printf '%s\n' \
 'PasswordAuthentication yes' \
 'PermitEmptyPasswords no' \
 'PermitRootLogin yes' \
 'MaxAuthTries 6' \
 'PerSourcePenalties no' \
 'LogLevel VERBOSE' \
 >> /etc/ssh/sshd_config

EXPOSE 22

ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e"]
