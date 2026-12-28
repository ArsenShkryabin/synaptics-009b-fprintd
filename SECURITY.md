# Security Policy

This project is a biometric authentication stack (fingerprint capture, matching, and
PAM/fprintd integration). Security reports are taken seriously.

## Reporting a vulnerability

**Do not open a public issue** for security problems. Use GitHub's private
vulnerability reporting:

1. Open the repository's **Security** tab.
2. Click **Report a vulnerability** and describe the issue, affected version/commit,
   and reproduction steps.

Please remove biometric templates, raw sensor frames, `certstore.bin`, pairing keys,
and other secrets from logs and attachments. Share them only if a maintainer asks and
provides a private channel.

## In scope

- Bypass or weakening of fingerprint verification/enrollment guards.
- D-Bus authentication/authorization flaws in `syna-fprintd`.
- Credential, pairing-material, or template leaks (file permissions, logs, temp files).
- Privilege escalation through `install.sh`, systemd units, udev rules, or hooks.
- Memory-safety or denial-of-service issues in the Rust/Python components.

## Out of scope

- Attacks requiring physical access to an already-unlocked machine.
- Issues in upstream `fprintd`, PAM, systemd-logind, or the kernel, unless this project
  misuses them.
- Reports containing real fingerprint data or other personal biometric information.

## Supported versions

Fixes are made on `main` and included in the next release. If you need a backport,
mention it in the advisory.
