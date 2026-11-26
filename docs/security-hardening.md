# Security hardening — 2026-11-06

Branch: `fix/security-hardening` (based on `known-good-2026-11-06`)

This page records what was hardened, what was verified on the live `06cb:009b`
sensor, and which compromises are still deliberate because they keep the
working setup alive.

## 1. Applied changes

| Commit | Change |
|---|---|
| `004d5bc` | Recorded the known-good baseline (`docs/known-good-baseline.md`). |
| `3cf67d4` | D-Bus caller authorization in `daemon/syna-fprintd`; added `daemon/test-auth-bypass.sh`. |
| `769f964` | Private template/certstore permissions in the Rust store, `syna-tool` umask, `install.sh`, and the AUR install hook. |
| `fd11e0c` | The optional 009a capture-oracle test now skips when its large fixtures are absent, so a clean checkout compiles. |

Details:

- Every user-facing Device method resolves the D-Bus `sender` to a UID.
  A normal caller may only act for its own account. Root may act for any
  account, which is required by `pam_fprintd` under `sudo`.
- `Claim`, `VerifyStart`, `EnrollStart`, `DeleteEnrolledFinger*`, and
  `ListEnrolledFingers` no longer fall back to a hardcoded user (`dhh`/UID
  1000). An empty username means "the caller".
- `Release`, `VerifyStop`, and `EnrollStop` are limited to the claimant (or
  root).
- `syna-tool` is resolved with `shutil.which`, so both `/usr/local/bin`
  (`install.sh`) and `/usr/bin` (AUR) work.
- Template store roots and per-user directories are `0700`; template files
  are `0600`. `syna-tool` also sets `umask 077`. Existing live files were
  tightened with `chmod` / `find` and are now `700`/`600`.
- `install.sh` fails loudly if no pairing certstore is available instead of
  installing a daemon that cannot verify anything.

## 2. Live verification (same sensor, same template)

After installing the patched daemon and `syna-tool`:

```text
$ ./daemon/test-auth-bypass.sh
== positive: claim self ==
== positive: list own prints ==
== negative: claim root ==
== negative: list root's prints ==
== positive: release ==
OK: caller authorization is enforced.

$ fprintd-list dhh
 - #0: left-index-finger

$ fprintd-verify -f left-index-finger
Verify result: verify-match (done)
```

The successful frame in the journal:

```text
VERIFY: diff=189 anchors=2 score=1733/1200 consensus=false strict=false matched=true
Signal: VerifyFingerSelected(left-index-finger)
Signal: VerifyFingerMatched(left-index-finger)
Signal: VerifyStatus(verify-match, True)
```

`strict` is the DLL-faithful gate (`consensus.found && score > threshold`).
It was **false** on a genuine match. The current working verification
therefore depends on the `score >= threshold` fallback in
`synaptics-prometheus-qm/src/matcher.rs`. Removing that fallback now would
break the sensor. The code has a comment at the decision site and this page
is the regression record.

## 3. Capture-fault (`0x0450`) and matcher anchor-ranking fixes

### `0x0450` (`CaptureAlreadyArmed`)

- Commit `89d943f` had added `0x0450` to `RawFrame::is_ok` and `FrameCapturer::capture_one`,
  causing `capture_one` to block on a bulk EP-`0x82` read on a rejected arm *before*
  `Session::capture_one_recovering` (`Status::requests_sensor_reboot_retry()`) could reboot
  (`0x05`) and re-arm. That also broke two unit tests
  (`capture_one_skips_read_on_bad_arm`, `capture_one_recovering_reboots_and_rearms_once_on_capture_fault`).
- Restored `0x0000 | 0x0412` as the armed-OK predicate so a `0x0450` fault immediately skips the
  bulk read and triggers the single soft-reboot + re-arm recovery path.

### Matcher empty-compare sentinels & anchor comparator (`0x1800078d0`, `0x1800088a0`)

Disassembly of `synaWudfBioUsb.dll` revealed two bugs in the QM matcher port:

1. **`CompareRecord::empty` (`0x1800078d0` / `0x180004480`):** when `descriptor_match_loop` finds
   `count == 0` gallery matches, the DLL skips the three feature kernels and leaves `workRec` slots
   `+0x68` (`hamming_mean`), `+0x6c` (`hamming_median`), `+0x70` (`coverage_scalar`), `+0x84`
   (`coverage_buckets[4]`), `+0x98` (`angle_avg_all`), and `+0x9c` (`angle_avg_class0`) at their
   `0x7fff` sentinel values. The port previously filled all of them with `0`, which `znorm_feature`
   mapped to `-1.6` ("zero Hamming distance / perfect match"), inflating scores on 0-matchloop anchors.
2. **`sort_anchor_order` (`0x1800088a0` in `syna_qm_score_features@0x1800088d0`):** the DLL's
   `qsort` comparator ranks anchors by **`work[+0x68]` (`compare.hamming_mean`) ascending** first and
   **`work[+0x60]` (`match_count`) descending** second. The port previously ranked by
   `match_count` descending then local RANSAC `avg_dist` (`+0x5c`) ascending, ignoring `+0x68`.
   On the real enrolled `07.tmpl`, fixing both raised shifted-view self-scores (`view[0]: 637 → 3000`,
   `view[1]: 0 → 1743`) and cross-view genuine scores (`view[1]→view[3]: 0 → 2328`,
   `view[3]→view[0]: 0 → 2694` with `consensus=true`).
3. **Geometric consensus leave-one-out transform picker (`0x18000c0f0`, `0x18000c1c0`, `0x18000c430`,
   `0x18000c460`) and exact DLL decision rule (`0x1801015a2`):**
   - Ported `vote_grid_add_reference`, `apply_transform_vote`, `accumulate_votes`, and
     `consensus_pick_transform_gated` from `synaWudfBioUsb.dll` into `consensus.rs`.
   - Replaced the ad-hoc `|| (consensus.found && score >= 800)` bypass in `matcher.rs` with the
     DLL's exact `score > threshold` decision rule (`syna_qm_match_core@0x180100620` at `0x1801015a2`,
     where `consensus.found` sets `result->strong_flag` `+0x0c`).

## 4. Test status

- `cargo test --release` (entire workspace: unit + integration + examples) — **435 passed, 0 failed**.
- `python3 -m py_compile daemon/syna-fprintd` and
  `bash -n daemon/test-auth-bypass.sh` pass.

## 5. Installed live state

| Item | SHA-256 |
|---|---|
| `/usr/local/bin/syna-fprintd` | `00c42fb3abc1c2e35bdfb2c1314071c874c308022ae7713697016d3e6ae78bab` |
| `/usr/local/bin/syna-tool` | `a4a7f39b068b4e4db4aba2f8fe1e220160dc487791f1f5ed69c3f7acd64033c6` |
| `/etc/synaptics/certstore.bin` | unchanged `93dfe0f1…` |
| `/var/lib/fprint/synaptics/1000/07.tmpl` | unchanged `d091675b…` |

The known-good binaries are also stored, root-only, in
`/root/syna-known-good-2026-11-06/bin/`.

## 6. Rollback

```bash
sudo install -m 755 /root/syna-known-good-2026-11-06/bin/syna-fprintd \
  /usr/local/bin/syna-fprintd
sudo install -m 755 /root/syna-known-good-2026-11-06/bin/syna-tool \
  /usr/local/bin/syna-tool
sudo systemctl restart fprintd
fprintd-list dhh
```

The pairing material and template do not need to be restored for this
rollback; their permissions may stay `600`/`700`.

## 7. 2026-11-14 — lock-screen false accept fixed

### Incident

On 2026-11-13 at 15:24:07 another person's finger unlocked the laptop. The
third attempt of that PAM session accepted on score alone:

```text
VERIFY: diff=243 anchors=61 score=2469/1200 consensus=false strict=false matched=true
```

The live 10-view template also contained weak views with 26, 40, 63 and 80
minutiae (self-scores 897, 1035, 1408 and 1664).

### Root cause

`syna-tool verify` accepted `MatchOutcome.matched`, i.e. the QM matcher's
`decision = score > threshold`. The geometric-consensus result
(`consensus.found`, the DLL's `strong_flag`) was computed and logged as
`strict`, but was **not** part of the acceptance decision.

A wrong finger can produce locally similar minutiae and a high MLP score while
the correspondences do not agree on one global alignment. Every wrong-finger
frame captured on 2026-11-14 had `consensus=false` — including scores **1909,
1724, 1685, 2298, 2242, 1969, 1930 and 1876**. Under the old score-only rule
the 1909, 1724 and 1685 frames would have unlocked the machine.

This was a deliberate speed tradeoff from the 2026-11-06 hardening: `strict`
was false on genuine matches before the anchor-ranking fixes in section 3, so
verification kept the score-only path. The anchor fixes made consensus
reliable, but the decision site was never tightened.

### Fix (`syna-tool verify`)

- **Strict gate is mandatory:** `consensus.found && score > threshold`.
- **Two strict captures** within 15 seconds are required before reporting
  `MATCH`; one lucky frame is not enough.
- Probes with **< 60 minutiae** are ignored.
- Gallery views with **< 80 minutiae** are ignored at verify time.
- Enrollment drops views with **< 80 minutiae** and refuses to store a
  template with fewer than 4 strong views.
- The live template's weak views (26/40/63/80) were removed; 6 strong views
  remain.

### Live verification (same sensor, same finger)

| Scenario | Result |
|---|---|
| User's left index, two touches | `2734/1200 consensus=true`, then `2509/1200 consensus=true` → `MATCH` |
| `fprintd-verify -f left-index-finger` | `verify-match (done)` |
| Lock screen (PAM) after two touches | unlocked |
| Other person's finger, 5 touches | best `1909/1200`, all `consensus=false` → `NO_MATCH` |
| Old score-only rule on those frames | would have accepted 1909, 1724, 1685 |

### Installed live state

| Item | Value |
|---|---|
| `/usr/local/bin/syna-tool` | `f38c939423b47079ba9f7ec3b8ce482d365abacd3134c29096d40b21505370b7` |
| `/var/lib/fprint/synaptics/1000/07.tmpl` | 6 views, 8148 bytes (filtered) |
| `/etc/pam.d/omarchy-lock-fingerprint` | restored after the impostor test |
| Pre-fix binary | `/root/syna-known-good-2026-11-06/bin/syna-tool.pre-hardening-2026-11-14` |
| Pre-fix template | `/root/syna-known-good-2026-11-06/07.tmpl.pre-hardening-2026-11-14` |

### UX note

Unlocking now requires **two touches** (or one longer touch that produces two
strict frames). Everything else is unchanged: the first strict frame is
usually produced within 1–2 seconds, password fallback still works, and the
reader stays idle otherwise.

## 8. 2026-11-27 — one-touch strict verify, enrollment guard & suspend recovery

### Root causes addressed

1. **Two-touch delay vs. one-touch strict gate:** requiring two separate strict
   captures slowed down lock-screen unlock, while dropping geometry or relaxing
   into score-only risked false accepts (e.g., another finger scored `1879/1200`
   with `valid=false consensus=false`).
2. **Contaminated multi-view enrollment:** `syna-tool enroll` previously
   accepted any dense sample whose redundancy score was low, allowing a different
   finger touched during enrollment to be stored as another view.
3. **Post-suspend `no app-data record in reply` loop:** after `System Suspend`,
   `syna-tool verify` could receive `transient frame error: malformed response:
   no app-data record in reply` on every iteration until timeout (`NO_MATCH`).

### Changes

- **`synaptics-prometheus-qm/src/matcher.rs` (`template_cache.rs`, `lib.rs`):**
  - Compute geometric consensus whenever `valid_match` (`find_valid_match`)
    passes, even when the top-2 MLP score is below `MINUTIA_STRONG_SCORE`
    (`1988`), and expose `valid_match`, `compare_match_count`, and
    `compare_hamming_mean` in `MatchDiagnostics`.
  - Precompute probe neighbor contexts once per frame (`PreparedProbe`) and
    share immutable descriptor grids via `Arc<[u8]>`.
- **`synaptics-prometheus/src/bin/syna-tool.rs`:**
  - **One-touch strict gate:** accept the first frame satisfying
    `valid_match && consensus.found && consensus.peak >= 16 && score >= 400`.
  - **Enrollment consistency guard:** target 12 views (`>= 80` minutiae each)
    and reject any sample that does not share geometric consensus
    (`valid_match && consensus.found && peak >= 12` or ungated `peak >= 16`)
    with at least one already-accepted view of the same finger.
  - **Suspend recovery:** after 5 consecutive `capture` errors in `verify`,
    close and re-bootstrap the USB sensor session (up to 3 times per verify).

### Live verification (clean 12-view template)

| Scenario | Result |
|---|---|
| `left-index-finger` (one touch, `9998` & `1000`) | `view=3 anchors=51 score=2775/1200 valid=true consensus=true peak=51` → `MATCH` |
| Other finger (~10 s, 70 iters against `9998`) | all frames `valid=false consensus=false peak=0` (max score `1879/1200`) → `NO_MATCH` |
| Lock screen after `System Suspend` | `0` transient frame errors; `view=1 anchors=22 score=1282/1200 valid=true peak=22` → unlocked |

### Installed live state

| Item | Value |
|---|---|
| `/usr/local/bin/syna-tool` | `fcdf649cbf1437cc61958f481286c6abb5bc4cc001c244e127db83dcd27e8674` |
| `/var/lib/fprint/synaptics/1000/07.tmpl` | 12 views, 14448 bytes (`0600 root:root`) |
