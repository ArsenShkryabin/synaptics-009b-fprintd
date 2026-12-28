# Contributing

Thanks for helping improve `synaptics-009b-fprintd`! This is a hardware-adjacent
driver touching biometric authentication, so careful testing and clear reports matter
more than volume of changes.

## Ways to contribute

- **Hardware reports** — working or failing laptops with the `06cb:009b` sensor.
- **Bug reports** — enrollment/verification failures, suspend/resume issues,
  packaging problems on your distro.
- **Pull requests** — bug fixes, portability fixes, documentation, tests.
- **Reverse-engineering notes** — protocol observations backed by logs or captures.

## Before opening a PR

1. Discuss larger changes in an issue first so the design is agreed on.
2. Keep each commit focused; use conventional commit subjects
   (`fix(verify): ...`, `feat(enroll): ...`, `docs(readme): ...`).
3. Preserve upstream attribution when you build on someone else's work
   (`Co-authored-by:` or a merge commit). The project is licensed under
   GPL-3.0-or-later, and all contributions are accepted under that license.
4. Run the local checks when Rust is available:

   ```bash
   cargo check --workspace --locked
   cargo test --workspace --locked
   ```

   The workspace needs the extracted neural model files under
   `synaptics-prometheus-qm/data/` (see `install.sh` or the CI workflow) and the
   firmware modules under `synaptics-prometheus/data/fw_modules/`.
5. If the change touches capture, enrollment, verification, or the D-Bus daemon,
   test it on real hardware when possible and describe the result in the PR.

## Security and biometric data

- **Never attach** captured fingerprint templates, raw frames, `certstore.bin`,
  or logs containing biometric data to public issues or PRs. Describe statistics or
  redact captures instead.
- Changes that weaken verification or enrollment guards need measurements and a
  clear threat-analysis rationale; they are reviewed conservatively.
- Report security problems privately through GitHub's **Report a vulnerability**
  (Security → Advisories) rather than a public issue; see [`SECURITY.md`](SECURITY.md).

## What a good bug report contains

- Laptop model, distro/kernel, and `lsusb` line for the `06cb:009b` device.
- Firmware versions from the device status page (if available).
- Exact commands and what happened; relevant `journalctl -u fprintd` lines with
  biometric data removed.
- Whether the issue reproduces in both `polled 0x51` and stream mode
  (`SYNA_STREAM=1` in `/etc/synaptics/fprintd.env`).

## Community

Be respectful and constructive. Maintainers and contributors are volunteers;
hardware debugging takes time. Credit contributors in pull requests and release
notes.
