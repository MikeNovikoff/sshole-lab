# CVE-2026-123158 ("SSHole") — VULNERABLE environment
#
# Alpine 3.15 is an EOL branch: its openssh package never received the
# security update, so `apk add openssh-server` reproducibly installs a
# pre-10.6p2 sshd built against musl libc WITHOUT PAM — exactly the
# affected configuration from the Alpine advisory (2026-11-05).
#
# Accounts provisioned below:
#   donor  — real password ($6$-style hash in /etc/shadow). REQUIRED:
#            sshd's pick_salt() (CVE-2016-6210 anti-enumeration workaround)
#            borrows a salt from an account with a valid $5$/$6$ hash when
#            the target account's shadow field is "*".
#   victim — "*" in /etc/shadow (no password set, key-only style account).
#            This is the bypass target.
#   root   — also forced to "*" (matches Alpine >=3.16 default) to demo
#            the root-login variant.
FROM alpine:3.15

RUN apk add --no-cache openssh openssh-server \
 && ssh-keygen -A

RUN adduser -D donor \
 && echo 'donor:Sup3rSecret!23' | chpasswd \
 && adduser -D victim \
 && sed -i 's/^victim:[^:]*/victim:*/' /etc/shadow \
 && sed -i 's/^root:[^:]*/root:*/' /etc/shadow

# Explicit preconditions of the vulnerability, all Alpine defaults:
#   PasswordAuthentication yes  — password logins on
#   PermitEmptyPasswords no     — empty passwords still rejected (the bug
#                                 is NOT an empty-password bug)
#   PermitRootLogin yes         — only for the root variant demo; OpenSSH
#                                 blocks root *password* auth by default
#                                 (prohibit-password) regardless of the bug
RUN printf '%s\n' \
 'PasswordAuthentication yes' \
 'PermitEmptyPasswords no' \
 'PermitRootLogin yes' \
 'MaxAuthTries 6' \
 'LogLevel VERBOSE' \
 >> /etc/ssh/sshd_config

EXPOSE 22

# -D foreground, -e log to stderr so `docker logs` captures auth events
ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e"]
