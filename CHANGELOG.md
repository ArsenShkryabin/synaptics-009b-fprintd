# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions use
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-28

### Added

- Adaptive idle noise-floor calibration for the EP `0x82` stream path: samples idle
  frames, derives per-unit variance/range thresholds (median + MAD-based sigma,
  hysteresis), rejects contaminated calibration samples, and keeps legacy constants
  as fallback.
- `syna-tool calibrate` to force a fresh noise-floor measurement; the calibrated
  baseline is cached per boot in `/run/synaptics-009b/noise-floor`.
- Polled `0x51` Identify enrollment (now the default) with automatic fallback to
  the stream path; shared capture/matching helpers between enroll and verify.
- Persistent configuration via `/etc/synaptics/fprintd.env` and systemd
  `EnvironmentFile`: `SYNA_STREAM`, `SYNA_ENROLL_STREAM`, `SYNA_VERIFY_STREAM`, plus
  `SYNA_NOISE_DEBUG`, `SYNA_VERIFY_DEBUG`, `SYNA_VERIFY_ITERS`.
- Support for the confirmed MSI Prestige 15 A10SC (`MS-16S3`) hardware row.
- `LICENSE` (GPL-3.0-or-later), `CONTRIBUTING.md`, `CHANGELOG.md`, issue/PR
  templates, and a `cargo test` CI step.

### Changed

- Verify uses the sensor-gated polled `0x51` path as primary with stream fallback,
  adaptive idle backoff, one-touch strict gate, and canonical Identify re-arm flags.
- Enrollment targets up to 16 accepted views and tracks distinct accepted views;
  pending D-Bus stop/unknown-error handling and finger-name validation were
  hardened.
- The bundled GUI advances enrollment prompts during polled enrollment (no
  lift-off signal) and reports redundant views as retry-scan.
- udev rule drops `GROUP="wheel"` and relies on `uaccess` (fixes systems without a
  `wheel` group, e.g. Ubuntu).
- Documentation updated for the polled-first capture model, configuration, and
  troubleshooting.

### Fixed

- Sensor stale-state handling defaults to Soft policy to avoid disruptive reboots
  on exit; SIGTERM/SIGINT stops an active `syna-tool` cleanly.
- Suspend/resume restart race and redundant sleep delays.
- Enrollment gallery guard retained after review so mismatched fingers cannot be
  mixed into one template.
- `synaptics-009b` packaging updates the env-file backup and drop-in service.

### Thanks

- **Cory Omand** ([@comand](https://github.com/comand)) for the adaptive noise-floor
  calibration, polled-first enrollment refactor, environment configuration, udev
  fix, and GUI/prompt improvements, tested on an MSI Prestige 15 A10SC.

## [0.2.0] - 2026-11-08

### Added

- 100% Linux-native USB pairing and standalone driver workflow.
- Multi-touch enrollment with live variance telemetry and Touch ID-style PyQt6 GUI.
- Offline template inspection and diagnostic examples (`verify_diag`, `dump_raw`,
  `inspect_blob`).
- D-Bus caller authorization and stricter handling of pairing material and
  biometric templates.
- AUR packaging, CI workflow, hardware matrix, and FAQ.

### Fixed

- Capture fault handling (`0x0450`), restart behavior, and sleep-hook handling.

## [0.1.1] - 2026-11-06

### Fixed

- Sensor deadlock on timeout: signal handling, USB command timeouts, and sleep hook.

## [0.1.0] - 2026-11-03

### Added

- Initial stable release: Linux driver and drop-in `fprintd` D-Bus service for the
  Synaptics Prometheus `06cb:009b` sensor.

[Unreleased]: https://github.com/ArsenShkryabin/synaptics-009b-fprintd/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/ArsenShkryabin/synaptics-009b-fprintd/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/ArsenShkryabin/synaptics-009b-fprintd/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/ArsenShkryabin/synaptics-009b-fprintd/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/ArsenShkryabin/synaptics-009b-fprintd/releases/tag/v0.1.0
