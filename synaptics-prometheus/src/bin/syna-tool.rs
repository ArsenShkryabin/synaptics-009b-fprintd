use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use synaptics_biometric::{ConditionedImage, EnrollSession, HostBiometricBackend};
use synaptics_prometheus::capture::{
    CaptureOpts, CaptureOutcome, CaptureSession, PolledFrame, SyncFrameLayout,
};
use synaptics_prometheus::capture_prog::ArmOverrides;
use synaptics_prometheus::capture_prog::capture_spec::{ArmProgram, CaptureMode};
use synaptics_prometheus::reconstruct::{ReconParams, reconstruct_sync_frame};
use synaptics_prometheus::session::{BootstrapOptions, DeviceContext, Session};
use synaptics_prometheus::template_store::TemplateStore;
use synaptics_prometheus::transport::Transport;
use synaptics_prometheus::NusbTransport;
use synaptics_prometheus_qm::matcher::{MatchDiagnostics, diagnose_prepared_probe};
use synaptics_prometheus_qm::types::MatchLevel as QmMatchLevel;
use synaptics_prometheus_qm::{EnrolledTemplate, PreparedProbe, PreparedView, QmBackend, Template};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn sig_handler(_: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

const TEMPLATE_DIR: &str = "/var/lib/fprint/synaptics";
const CERTSTORE_PATH: &str = "/etc/synaptics/certstore.bin";

/// Pairing material path: the installed certstore if present, else a local `certstore.bin`
/// in the working directory (for development runs from the repo).
fn certstore_path() -> &'static str {
    if PathBuf::from(CERTSTORE_PATH).exists() {
        CERTSTORE_PATH
    } else {
        "certstore.bin"
    }
}

/// Parse an environment flag value: `1`/`true`/`yes`/`on` (case-insensitive) is true;
/// anything else (e.g. `0`, `false`, empty) is false.
fn parse_env_flag(value: &std::ffi::OsStr) -> bool {
    let text = value.to_string_lossy();
    matches!(
        text.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn resolve_force_stream(command: Option<bool>, shared: Option<bool>) -> bool {
    command.or(shared).unwrap_or(false)
}

/// Whether to force stream capture instead of the default polled path. A per-command
/// variable (`SYNA_ENROLL_STREAM` / `SYNA_VERIFY_STREAM`) wins when set, even to a falsey
/// value (so `=0` restores polled for that command); otherwise the shared `SYNA_STREAM`
/// applies. Unset everywhere means polled.
fn force_stream_requested(command_var: &str) -> bool {
    resolve_force_stream(
        std::env::var_os(command_var).map(|v| parse_env_flag(&v)),
        std::env::var_os("SYNA_STREAM").map(|v| parse_env_flag(&v)),
    )
}

/// A probe with fewer minutiae than this is too sparse to identify a finger reliably.
/// The 2026-11-13 false accept carried 61 anchors (so at least 61 probe minutiae); junk
/// frames we have captured sit below 60, so this gate only removes noise, not security.
const MIN_VERIFY_PROBE_MINUTIAE: usize = 60;

/// Gallery views below this many minutiae cannot support a trustworthy template and are
/// skipped at verify time. The live 10-view template had views with 26/40/63 minutiae.
const MIN_VERIFY_VIEW_MINUTIAE: usize = 80;

/// Every accepted frame must have at least this many anchor transforms voting for one
/// translation. Genuine short taps produced peaks of 30 and 36, a genuine held touch 19, and
/// the genuine one-touch test 70. Another finger's false accept reached only 6.
const VERIFY_MIN_CONSENSUS_PEAK: u8 = 16;

/// Minimal MLP score for moderate geometric peaks (16..23); rejects coincidental alignments.
const VERIFY_MIN_SCORE: u32 = 400;

/// High-confidence geometric consensus peak that bypasses the MLP score floor when
/// `valid_match` already holds (live lock-screen touches produced `peak=21, score=0` and
/// `peak=46, score=124` while wrong fingers never exceeded `peak=9` with `valid_match`).
const VERIFY_HIGH_PEAK_OVERRIDE: u8 = 24;

/// A strict match requires descriptor validity, geometric consensus, and either a strong
/// peak+score pair or an overwhelming geometric consensus peak (`>= 24`).
fn is_strict_match(d: &MatchDiagnostics) -> bool {
    strict_gate(d.valid_match, d.consensus, d.score)
}

fn strict_gate(
    valid_match: bool,
    consensus: synaptics_prometheus_qm::consensus::Consensus,
    score: u32,
) -> bool {
    valid_match
        && consensus.found
        && ((consensus.peak >= VERIFY_MIN_CONSENSUS_PEAK && score >= VERIFY_MIN_SCORE)
            || consensus.peak >= VERIFY_HIGH_PEAK_OVERRIDE)
}

/// Adaptive polling backoff during idle lock-screen waits: zero delay while a finger is
/// touching, short 60ms delay right after touch/startup, and 180ms once the sensor stays idle.
fn idle_poll_delay_ms(idle_streak: usize) -> u64 {
    if idle_streak == 0 {
        0
    } else if idle_streak < 5 {
        60
    } else {
        180
    }
}

// ---------------------------------------------------------------------------
// Adaptive noise floor
//
// Idle variance differs by ~10x between 06cb:009b units (one test unit idled around
// var ~114, another around 1200-1450), so fixed thresholds tuned to a single sensor
// either never arm or fire constantly. Instead, sample the sensor's own idle frames at
// startup and derive the thresholds from that baseline (median + k * robust sigma).
// ---------------------------------------------------------------------------

/// Number of idle frames sampled to estimate the sensor's noise floor.
const NOISE_CALIBRATION_FRAMES: usize = 16;
/// Leading frames discarded before sampling (sensor settling after arming).
const NOISE_CALIBRATION_WARMUP: usize = 4;

/// Maximum plausible median range (max minus min pixel) for a clear sensor. Finger
/// frames sit above this (~160-200 on tested units) while idle is far lower (quiet unit
/// ~67; the noisy unit's pre-calibration touch threshold was 175). A uniformly high
/// calibration window is a held finger, which the bimodal check alone cannot see.
const NOISE_MAX_IDLE_RANGE: f64 = 150.0;

/// Per-boot cache of the measured noise floor (on tmpfs, cleared at reboot so a
/// replaced sensor is recalibrated). `syna-tool calibrate` refreshes it on demand.
const NOISE_FLOOR_CACHE_PATH: &str = "/run/synaptics-009b/noise-floor";

/// Legacy fixed thresholds from the pre-calibration code. Used only as a fallback when the
/// idle noise-floor calibration fails to produce a stable baseline.
const LEGACY_FINGER_DOWN_VARIANCE: f64 = 1800.0;
const LEGACY_FINGER_UP_VARIANCE: f64 = 1450.0;
const LEGACY_FINGER_DOWN_RANGE: f64 = 175.0;

/// Statistics of the sensor's idle output, measured at startup.
#[derive(Clone, Copy, Debug)]
struct NoiseFloor {
    variance_median: f64,
    variance_sigma: f64,
    range_median: f64,
    range_sigma: f64,
}

impl NoiseFloor {
    /// Variance above which a frame counts as "finger down" (median + 4 robust sigmas).
    fn finger_down_variance(&self) -> f64 {
        self.variance_median + 4.0 * self.variance_sigma
    }

    /// Variance below which a lifted finger is recognised (median + 2 sigmas; hysteresis).
    fn finger_up_variance(&self) -> f64 {
        self.variance_median + 2.0 * self.variance_sigma
    }

    /// Range (max minus min pixel) above which a verified frame counts as "finger down".
    fn finger_down_range(&self) -> f64 {
        self.range_median + 4.0 * self.range_sigma
    }

    fn from_samples(mut variances: Vec<f64>, mut ranges: Vec<f64>) -> Option<Self> {
        if variances.len() < NOISE_CALIBRATION_FRAMES / 2 || variances.len() != ranges.len() {
            return None;
        }
        let variance_median = median(&mut variances);
        let range_median = median(&mut ranges);
        if range_median > NOISE_MAX_IDLE_RANGE {
            return None;
        }
        // A finger (or other disturbance) during calibration makes the sample set bimodal:
        // the median sits well above the quietest frames. Reject so the caller retries.
        let variance_min = variances.iter().copied().fold(f64::INFINITY, f64::min);
        let range_min = ranges.iter().copied().fold(f64::INFINITY, f64::min);
        if variance_median > variance_min * 1.8 + 20.0 || range_median > range_min * 1.8 + 8.0 {
            return None;
        }
        Some(Self {
            variance_median,
            variance_sigma: robust_sigma(&variances, variance_median),
            range_median,
            range_sigma: robust_sigma(&ranges, range_median),
        })
    }

    fn to_cache_string(&self) -> String {
        format!(
            "{:.6} {:.6} {:.6} {:.6}\n",
            self.variance_median, self.variance_sigma, self.range_median, self.range_sigma
        )
    }

    fn from_cache_str(text: &str) -> Option<Self> {
        let values: Vec<f64> = text
            .split_whitespace()
            .map(|s| s.parse::<f64>().ok())
            .collect::<Option<_>>()?;
        if values.len() != 4 {
            return None;
        }
        let floor = Self {
            variance_median: values[0],
            variance_sigma: values[1],
            range_median: values[2],
            range_sigma: values[3],
        };
        (floor.variance_median.is_finite()
            && floor.variance_median >= 0.0
            && floor.variance_sigma.is_finite()
            && floor.variance_sigma > 0.0
            && floor.range_median.is_finite()
            && floor.range_median >= 0.0
            && floor.range_median <= NOISE_MAX_IDLE_RANGE
            && floor.range_sigma.is_finite()
            && floor.range_sigma > 0.0)
            .then_some(floor)
    }
}

fn load_noise_floor_cache() -> Option<NoiseFloor> {
    let text = std::fs::read_to_string(NOISE_FLOOR_CACHE_PATH).ok()?;
    NoiseFloor::from_cache_str(&text)
}

fn save_noise_floor_cache(floor: &NoiseFloor) {
    let path = Path::new(NOISE_FLOOR_CACHE_PATH);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    if std::fs::write(path, floor.to_cache_string()).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }
}

fn median(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(|a, b| a.total_cmp(b));
    let n = values.len();
    if n % 2 == 1 {
        values[n / 2]
    } else {
        (values[n / 2 - 1] + values[n / 2]) / 2.0
    }
}

/// MAD-based sigma estimate, with a floor so a perfectly steady baseline still leaves a
/// detection margin (5% of the centre value, or 1.0, whichever is larger).
fn robust_sigma(samples: &[f64], center: f64) -> f64 {
    let mut deviations: Vec<f64> = samples.iter().map(|v| (v - center).abs()).collect();
    let mad = median(&mut deviations);
    (1.4826 * mad).max(center.abs() * 0.05).max(1.0)
}

/// Return the cached per-boot noise floor when available, otherwise sample the sensor
/// and cache the result. Used by the enroll and verify stream paths.
fn calibrate_noise_floor<T: Transport>(
    capture: &mut CaptureSession<'_, T>,
    program: &ArmProgram,
    layout: SyncFrameLayout,
    params: ReconParams,
    sync_frames: u32,
    on_unstable: impl FnMut(),
) -> Option<NoiseFloor> {
    if let Some(floor) = load_noise_floor_cache() {
        eprintln!("CALIBRATE: using cached baseline");
        return Some(floor);
    }
    sample_noise_floor(capture, program, layout, params, sync_frames, on_unstable)
}

/// Sample idle stream frames and estimate the sensor's noise floor. Retries if the sample
/// set looks contaminated (e.g. a finger resting on the sensor during calibration), calling
/// `on_unstable` each time so the caller can prompt the user to clear the sensor.
/// On success the result is written to the per-boot cache. `syna-tool calibrate` calls this
/// directly to ignore an existing cache. Returns `None` if no stable baseline could be
/// collected; the caller falls back to the legacy fixed thresholds.
fn sample_noise_floor<T: Transport>(
    capture: &mut CaptureSession<'_, T>,
    program: &ArmProgram,
    layout: SyncFrameLayout,
    params: ReconParams,
    sync_frames: u32,
    mut on_unstable: impl FnMut(),
) -> Option<NoiseFloor> {
    for round in 0..3 {
        if round == 0 {
            eprintln!(
                "CALIBRATE: sampling {NOISE_CALIBRATION_FRAMES} idle frames (keep the sensor clear)..."
            );
        }
        let mut variances = Vec::with_capacity(NOISE_CALIBRATION_FRAMES);
        let mut ranges = Vec::with_capacity(NOISE_CALIBRATION_FRAMES);
        let mut attempts = 0usize;
        while variances.len() < NOISE_CALIBRATION_FRAMES
            && attempts < NOISE_CALIBRATION_FRAMES + NOISE_CALIBRATION_WARMUP * 4
        {
            attempts += 1;
            if STOP_REQUESTED.load(Ordering::SeqCst) {
                return None;
            }
            let outcome = match capture.capture(program, CaptureOpts::stream(sync_frames), || {
                !STOP_REQUESTED.load(Ordering::SeqCst)
            }) {
                Ok(o) => o,
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
            };
            if let CaptureOutcome::Stream(raw) = outcome {
                if let Some(img) = reconstruct_sync_frame(&raw.bytes, layout, params) {
                    if attempts <= NOISE_CALIBRATION_WARMUP {
                        continue; // settling frames after arming
                    }
                    let px = &img.pixels;
                    let n = px.len() as f64;
                    let mean = px.iter().map(|&p| p as f64).sum::<f64>() / n;
                    let var = px
                        .iter()
                        .map(|&p| (p as f64 - mean).powi(2))
                        .sum::<f64>()
                        / n;
                    let (lo, hi) = px
                        .iter()
                        .fold((255u8, 0u8), |(lo, hi), &p| (lo.min(p), hi.max(p)));
                    variances.push(var);
                    ranges.push((hi - lo) as f64);
                    if variances.len() % 4 == 0 && variances.len() < NOISE_CALIBRATION_FRAMES {
                        eprintln!(
                            "CALIBRATE: {}/{} idle frames",
                            variances.len(),
                            NOISE_CALIBRATION_FRAMES
                        );
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(60));
        }

        match NoiseFloor::from_samples(variances, ranges) {
            Some(floor) => {
                save_noise_floor_cache(&floor);
                return Some(floor);
            }
            None => {
                eprintln!(
                    "CALIBRATE: round {round} unstable sample (keep the sensor clear); retrying"
                );
                on_unstable();
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    None
}

/// One bootstrapped sensor session plus the context needed to arm captures. Both the
/// enroll and verify paths open the sensor through this so bootstrap and calibration
/// inputs are set up identically.
struct SensorRig {
    session: Session<NusbTransport>,
    ctx: DeviceContext,
}

impl SensorRig {
    fn open(certstore: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut session = Session::open_nusb(certstore)?;
        let ctx = session.bootstrap_with(BootstrapOptions::default())?;
        Ok(Self { session, ctx })
    }

    fn capture(&mut self) -> CaptureSession<'_, NusbTransport> {
        CaptureSession::new(
            &mut self.session,
            self.ctx.cfg.clone(),
            self.ctx.factory_cal_values.clone(),
            self.ctx.vendor_cal.clone(),
            self.ctx.st8,
            self.ctx.st9,
        )
    }
}

/// Outcome of one polled `0x51` identify arm plus finger-gated frame read.
enum PolledStep {
    /// A finger-gated frame was read.
    Frame(PolledFrame),
    /// The wait elapsed without a frame on a benign arm status; the caller may re-arm and
    /// wait again.
    NoFrame { arm_status: u16 },
    /// The arm failed with a non-benign status; the caller should stop using polled mode.
    ArmFailed { arm_status: u16 },
    /// The transport errored; the caller should stop using polled mode.
    TransportError(String),
}

/// Benign polled arm statuses: `0x0000` armed/ready, `0x0412` finger-settling. Any other
/// status is a hard arm failure.
fn polled_arm_status_benign(arm_status: u16) -> bool {
    arm_status == 0x0000 || arm_status == 0x0412
}

/// Arm the Identify program (unless the current arm is still valid and `force_rearm` is
/// false) and wait up to `wait` for one finger-gated `0x51` frame.
fn polled_step<T: Transport>(
    capture: &mut CaptureSession<'_, T>,
    program: &ArmProgram,
    force_rearm: bool,
    wait: Duration,
) -> PolledStep {
    let mut opts = CaptureOpts::polled(
        synaptics_prometheus::capture::MatcherSubmode::PolledIdentify,
        true,
    );
    opts.force_rearm = force_rearm;
    let stop_at = std::time::Instant::now() + wait;
    let result = capture.capture(program, opts, || {
        !STOP_REQUESTED.load(Ordering::SeqCst) && std::time::Instant::now() < stop_at
    });
    match result {
        Ok(CaptureOutcome::Polled(f)) => PolledStep::Frame(f),
        Ok(CaptureOutcome::NoFrame { arm_status }) => {
            if polled_arm_status_benign(arm_status) {
                PolledStep::NoFrame { arm_status }
            } else {
                PolledStep::ArmFailed { arm_status }
            }
        }
        Ok(_) => PolledStep::NoFrame { arm_status: 0x0000 },
        Err(e) => PolledStep::TransportError(format!("{e}")),
    }
}

/// A conditioned frame plus the probe template extracted from it.
struct ExtractedProbe {
    template: Template,
    /// On-chip conditioned pixels; enrollment also feeds these to `add_sample`.
    conditioned: Vec<u8>,
}

fn conditioned_image(pixels: &[u8], width: usize, height: usize) -> ConditionedImage<'_> {
    ConditionedImage {
        pixels,
        width: width as u16,
        height: height as u16,
        stride: width as u16,
    }
}

/// Run the on-chip conditioning pass over raw sensor pixels and extract the matcher's
/// probe template. Logs extraction/parse failures and returns `None` (caller skips frame).
fn condition_and_extract_probe(
    backend: &QmBackend,
    raw_pixels: &[u8],
    width: usize,
    height: usize,
) -> Option<ExtractedProbe> {
    let cond = synaptics_prometheus::reconstruct::condition_onchip(raw_pixels, None, width, height);
    let blob = match backend.extract_template(conditioned_image(&cond.pixels, width, height)) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("EXTRACT_ERROR: {e:?}");
            return None;
        }
    };
    let template = match Template::from_blob(&blob) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("PROBE_PARSE_ERROR: {e:?}");
            return None;
        }
    };
    Some(ExtractedProbe {
        template,
        conditioned: cond.pixels,
    })
}

/// Emit a `PROGRESS:` line the daemon forwards as an fprintd EnrollStatus signal.
fn emit_progress(event: &str) {
    println!("PROGRESS:{event}");
    let _ = std::io::stdout().flush();
}

/// Minimum number of strong views a freshly enrolled template must retain.
const MIN_ENROLL_VIEWS: usize = 4;
/// Views accepted before an enrollment is finalized at all (the session's own completion
/// may end the capture loop sooner).
const MIN_ENROLL_ACCEPT_VIEWS: usize = 8;
/// Enrollment view target (each accepted touch adds one view).
const TARGET_VIEWS: usize = 16;
/// Overall wall-clock budget for polled-mode enrollment before giving up.
const POLLED_ENROLL_BUDGET: Duration = Duration::from_secs(120);

/// Minimum geometric agreement required for an enrollment sample against any already-accepted
/// view of the same finger. Rejects accidental touches from a different finger without blocking
/// valid shifted views of the enrolled finger.
const ENROLL_MIN_VALID_PEAK: u8 = 12;
const ENROLL_MIN_UNGATED_PEAK: u8 = 16;

fn enroll_sample_matches_gallery(
    probe: &Template,
    gallery: &[PreparedView],
    w: i32,
    h: i32,
) -> (bool, u8) {
    if gallery.is_empty() {
        return (true, 0);
    }
    let prepared_probe = PreparedProbe::from_template(probe);
    let mut best_peak = 0u8;
    for view in gallery {
        let d = diagnose_prepared_probe(probe, &prepared_probe, view, QmMatchLevel::Level1, w, h);
        if d.valid_match && d.consensus.found && d.consensus.peak >= ENROLL_MIN_VALID_PEAK {
            return (true, d.consensus.peak);
        }
        let xforms: Vec<_> = d
            .anchors
            .iter()
            .filter(|an| an.is_anchor)
            .map(|an| an.transform.to_xform_record(1))
            .collect();
        let ungated =
            synaptics_prometheus_qm::consensus::geometric_consensus_pick(&xforms, w, h);
        if ungated.found && ungated.peak >= ENROLL_MIN_UNGATED_PEAK {
            return (true, ungated.peak);
        }
        best_peak = best_peak.max(d.consensus.peak).max(ungated.peak);
    }
    (false, best_peak)
}

/// Outcome of feeding one raw frame into [`EnrollState::handle_raw_probe`].
enum ProbeDisposition {
    /// Frame was unusable (too sparse or extraction failed); caller keeps waiting.
    Skipped,
    /// Frame was dense enough and fed into the enrollment session.
    Fed { complete: bool },
}

/// Shared enrollment state: the biometric session, the accepted-view gallery used to
/// reject mismatched fingers, and the target view count. Both the polled and stream
/// capture loops feed it through [`Self::handle_raw_probe`].
struct EnrollState {
    session: Box<dyn EnrollSession>,
    accepted_views: usize,
    accepted_templates: Vec<PreparedView>,
    target_views: usize,
}

impl EnrollState {
    fn new(backend: &QmBackend, target_views: usize) -> Self {
        Self {
            session: backend.new_enrollment(),
            accepted_views: 0,
            accepted_templates: Vec::new(),
            target_views,
        }
    }

    fn accepted_views(&self) -> usize {
        self.accepted_views
    }

    fn is_complete(&self) -> bool {
        self.accepted_views >= self.target_views || self.session.is_complete()
    }

    fn finalize(self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        Ok(self.session.finalize()?)
    }

    /// Condition a raw frame, extract its probe template, and drive the enrollment. Emits
    /// the user-facing `PROGRESS:` lines the daemon forwards as EnrollStatus signals.
    fn handle_raw_probe(
        &mut self,
        backend: &QmBackend,
        raw_pixels: &[u8],
        width: usize,
        height: usize,
    ) -> ProbeDisposition {
        let Some(ExtractedProbe {
            template: probe,
            conditioned,
        }) = condition_and_extract_probe(backend, raw_pixels, width, height)
        else {
            return ProbeDisposition::Skipped;
        };
        if probe.minutiae.len() < MIN_VERIFY_VIEW_MINUTIAE {
            // Finger may still be settling on the sensor; wait for a denser frame.
            return ProbeDisposition::Skipped;
        }

        let (same_finger, match_peak) = enroll_sample_matches_gallery(
            &probe,
            &self.accepted_templates,
            width as i32,
            height as i32,
        );
        if !same_finger {
            // Keep the gallery guard: without it a second finger (or a badly smeared
            // touch) can be enrolled into the same template and weaken verification.
            // Legitimately shifted views should still pass the geometric consensus;
            // if a unit rejects too many, tune ENROLL_MIN_UNGATED_PEAK instead of
            // dropping the guard.
            eprintln!(
                "ENROLL: rejecting mismatched finger (minutiae={}, max_peak={match_peak})",
                probe.minutiae.len()
            );
            emit_progress("enroll-retry-scan:0");
            return ProbeDisposition::Fed { complete: false };
        }

        match self
            .session
            .add_sample(conditioned_image(&conditioned, width, height))
        {
            Ok(prog) => {
                if prog.accepted {
                    self.accepted_views = prog.views;
                    self.accepted_templates
                        .push(PreparedView::from_template(probe));
                    eprintln!(
                        "ENROLL: accepted view {}/{} (peak={match_peak})",
                        self.accepted_views, self.target_views
                    );
                    let pct = ((self.accepted_views * 100) / self.target_views).min(100);
                    emit_progress(&format!("enroll-stage-passed:{pct}"));
                } else {
                    // `enroll-duplicate` means "finger already enrolled" to clients like
                    // GNOME Settings; a redundant view is just a retry, not a duplicate print.
                    emit_progress("enroll-retry-scan:0");
                }
                ProbeDisposition::Fed {
                    complete: self.is_complete(),
                }
            }
            Err(e) => {
                eprintln!("enroll sample error: {e}");
                emit_progress("enroll-retry-scan:0");
                ProbeDisposition::Fed { complete: false }
            }
        }
    }
}

/// Extract a probe template from raw pixels and match it against enrolled views under
/// the strict geometric gate.
fn match_raw_probe(
    backend: &QmBackend,
    raw_pixels: &[u8],
    width: usize,
    height: usize,
    templates: &[(u8, Vec<PreparedView>)],
    tag: &str,
) -> Option<u8> {
    let ExtractedProbe {
        template: probe, ..
    } = condition_and_extract_probe(backend, raw_pixels, width, height)?;
    let probe_min = probe.minutiae.len();
    if probe_min < MIN_VERIFY_PROBE_MINUTIAE {
        eprintln!("VERIFY: skip sparse probe ({probe_min} < {MIN_VERIFY_PROBE_MINUTIAE} minutiae)");
        return None;
    }
    let prepared_probe = PreparedProbe::from_template(&probe);
    let w = width as i32;
    let h = height as i32;
    for (st, views) in templates {
        let mut best: Option<(usize, MatchDiagnostics)> = None;
        for (vi, view) in views.iter().enumerate() {
            let d = diagnose_prepared_probe(
                &probe,
                &prepared_probe,
                view,
                QmMatchLevel::Level1,
                w,
                h,
            );
            if is_strict_match(&d) {
                best = Some((vi, d));
                break;
            }
            if best.as_ref().is_none_or(|(_, b)| d.score > b.score) {
                best = Some((vi, d));
            }
        }
        let Some((vi, d)) = best else {
            continue;
        };
        let strict = is_strict_match(&d);
        let best_cmp = d
            .anchors
            .iter()
            .filter_map(|a| {
                a.compare_match_count
                    .map(|mc| (mc, a.compare_hamming_mean.unwrap_or(-1)))
            })
            .max();
        eprintln!(
            "VERIFY({tag}): probe_min={probe_min} view={vi} anchors={} score={}/{} valid={} consensus={} peak={} cmp={best_cmp:?} strict={strict}",
            d.anchor_count, d.score, d.threshold, d.valid_match, d.consensus.found, d.consensus.peak,
        );
        if strict {
            eprintln!(
                "VERIFY: one-touch strict match for {} (score={}, peak={}, valid={})",
                subtype_to_name(*st),
                d.score,
                d.consensus.peak,
                d.valid_match
            );
            return Some(*st);
        }
    }
    None
}

fn subtype_to_name(subtype: u8) -> &'static str {
    match subtype {
        1 => "right-thumb",
        2 => "right-index-finger",
        3 => "right-middle-finger",
        4 => "right-ring-finger",
        5 => "right-little-finger",
        6 => "left-thumb",
        7 => "left-index-finger",
        8 => "left-middle-finger",
        9 => "left-ring-finger",
        10 => "left-little-finger",
        _ => "unknown",
    }
}

fn name_to_subtype(name: &str) -> Option<u8> {
    match name {
        "right-thumb" => Some(1),
        "right-index-finger" => Some(2),
        "right-middle-finger" => Some(3),
        "right-ring-finger" => Some(4),
        "right-little-finger" => Some(5),
        "left-thumb" => Some(6),
        "left-index-finger" => Some(7),
        "left-middle-finger" => Some(8),
        "left-ring-finger" => Some(9),
        "left-little-finger" => Some(10),
        "any" => Some(0),
        _ => None,
    }
}

/// Parse an enrolled blob and keep only views dense enough to identify a finger reliably.
/// Weak views are the easiest way to get a high score from a wrong finger, so they are
/// excluded from verification instead of being trusted on a single lucky alignment.
fn strong_enrolled_views(blob: &[u8]) -> Result<Vec<Template>, String> {
    let enrolled = EnrolledTemplate::from_blob(blob)
        .map_err(|e| format!("invalid enrolled template: {e:?}"))?;
    let mut views = enrolled.views;
    views.retain(|v| v.minutiae.len() >= MIN_VERIFY_VIEW_MINUTIAE);
    Ok(views)
}

/// Persist-time hygiene: strip weak views from a finalized enrollment. Refuses to store a
/// template with too few strong views, so the next enrollment cannot recreate the current
/// 26/40/63-minutiae junk views.
fn filter_enrollment_blob(blob: &[u8]) -> Result<Vec<u8>, String> {
    let enrolled = EnrolledTemplate::from_blob(blob)
        .map_err(|e| format!("invalid enrolled template: {e:?}"))?;
    let total = enrolled.views.len();
    let views: Vec<Template> = enrolled
        .views
        .into_iter()
        .filter(|v| v.minutiae.len() >= MIN_VERIFY_VIEW_MINUTIAE)
        .collect();
    eprintln!(
        "enroll: kept {}/{} views with >= {} minutiae",
        views.len(),
        total,
        MIN_VERIFY_VIEW_MINUTIAE
    );
    if views.len() < MIN_ENROLL_VIEWS {
        return Err(format!(
            "only {} strong views (need {})",
            views.len(),
            MIN_ENROLL_VIEWS
        ));
    }
    EnrolledTemplate { views }
        .to_blob()
        .map_err(|e| format!("serialize template: {e:?}"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Templates are biometric data. Even when `syna-tool` is run directly
    // (not through the root daemon), never create them world-readable.
    unsafe {
        libc::umask(0o077);
        libc::signal(libc::SIGTERM, sig_handler as *const () as usize);
        libc::signal(libc::SIGINT, sig_handler as *const () as usize);
    }

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: syna-tool <pair|calibrate|enroll|verify|list|delete|inspect> ...");
        std::process::exit(1);
    }

    let cmd = &args[1];
    let store = TemplateStore::open(TEMPLATE_DIR)?;

    match cmd.as_str() {
        "pair" => {
            let out_path = args.get(2).map(|s| s.as_str()).unwrap_or(CERTSTORE_PATH);
            let reuse_key = args.iter().any(|a| a == "--reuse-existing");
            let host_sk = if reuse_key && Path::new(CERTSTORE_PATH).exists() {
                let existing = std::fs::read(CERTSTORE_PATH)?;
                let st = synaptics_crypto::pairing::parse_cert_store(&existing)?;
                st.priv_blob.as_deref().and_then(|pb| {
                    synaptics_crypto::pairing::unseal_host_key(
                        pb,
                        &synaptics_crypto::crypto::derive_gwk(b""),
                    )
                    .ok()
                })
            } else {
                None
            };
            eprintln!("Pairing with 06cb:009b sensor (flashless path)...");
            let (mut dev, (vid, pid)) = synaptics_prometheus::RawDevice::open_any()?;
            eprintln!("Opened device {vid:04x}:{pid:04x}");
            let certstore_bytes =
                synaptics_prometheus::init::pair_009b_flashless(&mut dev, host_sk)?;
            if let Some(parent) = Path::new(out_path).parent() {
                std::fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
            std::fs::write(out_path, &certstore_bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(out_path, std::fs::Permissions::from_mode(0o600));
            }
            println!("PAIRED:{}", out_path);
        }
        "calibrate" => {
            let certstore = certstore_path();
            let sync_frames = 3;
            let spec = CaptureMode::Stream.spec_with(&ArmOverrides {
                sync_frames: Some(sync_frames),
                ..Default::default()
            });

            let mut rig = SensorRig::open(certstore)?;
            let layout = rig.ctx.cfg.sync_layout(sync_frames);
            let params =
                synaptics_prometheus::reconstruct::recon_params(rig.ctx.cfg.prog.program).unwrap();
            let mut capture = rig.capture();
            let (program, _) = capture.resolve(&spec).unwrap();

            // Always sample fresh: ignores any cached baseline and rewrites it on success.
            let noise =
                sample_noise_floor(&mut capture, &program, layout, params, sync_frames, || {});
            let _ = capture.finish();

            let Some(f) = noise else {
                eprintln!("CALIBRATE: failed (keep the sensor clear and retry)");
                std::process::exit(1);
            };
            eprintln!(
                "CALIBRATE: noise floor var_med={:.1} sigma={:.1} range_med={:.1} sigma={:.1} -> finger_down_var={:.1} finger_up_var={:.1} finger_down_range={:.1}",
                f.variance_median,
                f.variance_sigma,
                f.range_median,
                f.range_sigma,
                f.finger_down_variance(),
                f.finger_up_variance(),
                f.finger_down_range(),
            );
            eprintln!("CALIBRATE: wrote {}", NOISE_FLOOR_CACHE_PATH);
        }
        "list" => {
            if args.len() < 3 {
                eprintln!("Usage: syna-tool list <uid>");
                std::process::exit(1);
            }
            let uid: u32 = args[2].parse()?;
            if let Ok(entries) = store.list_fingers(uid) {
                for st in entries {
                    println!("{}", subtype_to_name(st));
                }
            }
        }
        "inspect" => {
            if args.len() < 3 {
                eprintln!("Usage: syna-tool inspect <uid> [finger_name]");
                std::process::exit(1);
            }
            let uid: u32 = args[2].parse()?;
            let filter_st = args.get(3).and_then(|s| name_to_subtype(s));
            let entries = store.list_fingers(uid)?;
            for st in entries {
                if let Some(want) = filter_st
                    && want != st
                {
                    continue;
                }
                let Some(stored) = store.load(uid, st)? else {
                    continue;
                };
                let enrolled = synaptics_prometheus_qm::EnrolledTemplate::from_blob(&stored.blob)
                    .map_err(|e| format!("invalid enrolled template: {e:?}"))?;
                println!(
                    "finger={} (subtype=0x{st:02x}) bytes={} views={}",
                    subtype_to_name(st),
                    stored.blob.len(),
                    enrolled.views.len()
                );
                for (vi, v) in enrolled.views.iter().enumerate() {
                    let mut shifted = v.clone();
                    for (mi, m) in shifted.minutiae.iter_mut().enumerate() {
                        m.x = m.x.saturating_add(3);
                        m.y = m.y.saturating_add(2);
                        m.descriptor[mi % 8] ^= 0x07;
                        m.descriptor[(mi + 3) % 8] ^= 0x13;
                    }
                    let ds = synaptics_prometheus_qm::diagnose(
                        &shifted,
                        v,
                        synaptics_prometheus_qm::types::MatchLevel::Level1,
                        synaptics_prometheus_qm::matcher::DEFAULT_IMAGE_W,
                        synaptics_prometheus_qm::matcher::DEFAULT_IMAGE_H,
                    );
                    println!(
                        "  view[{vi}]: minutiae={:3} split={:2} field_0c=0x{:04x} shifted(+3,+2): anchors={:3} score={:4}/{} cons=({},occ={},peak={})",
                        v.minutiae.len(),
                        v.split,
                        v.field_0c,
                        ds.anchor_count,
                        ds.score,
                        ds.threshold,
                        ds.consensus.found,
                        ds.consensus.occupied,
                        ds.consensus.peak,
                    );
                }
                for (i, a) in enrolled.views.iter().enumerate() {
                    for (j, b) in enrolled.views.iter().enumerate() {
                        if i == j {
                            continue;
                        }
                        let d = synaptics_prometheus_qm::diagnose(
                            a,
                            b,
                            synaptics_prometheus_qm::types::MatchLevel::Level1,
                            synaptics_prometheus_qm::matcher::DEFAULT_IMAGE_W,
                            synaptics_prometheus_qm::matcher::DEFAULT_IMAGE_H,
                        );
                        let xforms: Vec<_> = d
                            .anchors
                            .iter()
                            .filter(|an| an.is_anchor)
                            .map(|an| an.transform.to_xform_record(1))
                            .collect();
                        let ungated = synaptics_prometheus_qm::consensus::geometric_consensus_pick(
                            &xforms,
                            synaptics_prometheus_qm::matcher::DEFAULT_IMAGE_W,
                            synaptics_prometheus_qm::matcher::DEFAULT_IMAGE_H,
                        );
                        println!(
                            "  pair {i}->{j}: anchors={:2} score={:4}/{} gated_cons=({},occ={},peak={}) ungated_cons=({},occ={},peak={})",
                            d.anchor_count,
                            d.score,
                            d.threshold,
                            d.consensus.found,
                            d.consensus.occupied,
                            d.consensus.peak,
                            ungated.found,
                            ungated.occupied,
                            ungated.peak,
                        );
                    }
                }
            }
        }
        "delete" => {
            if args.len() < 3 {
                eprintln!("Usage: syna-tool delete <uid> [finger_name]");
                std::process::exit(1);
            }
            let uid: u32 = args[2].parse()?;
            if args.len() >= 4 {
                if let Some(st) = name_to_subtype(&args[3]) {
                    let _ = store.delete(uid, st);
                }
            } else if let Ok(entries) = store.list_fingers(uid) {
                for st in entries {
                    let _ = store.delete(uid, st);
                }
            }
            println!("OK");
        }
        "enroll" => {
            if args.len() < 4 {
                eprintln!("Usage: syna-tool enroll <uid> <finger_name>");
                std::process::exit(1);
            }
            let uid: u32 = args[2].parse()?;
            let finger_name = &args[3];
            let subtype = name_to_subtype(finger_name).ok_or("Invalid finger name")?;

            let certstore = certstore_path();
            let backend = QmBackend::new();
            let mut state = EnrollState::new(&backend, TARGET_VIEWS);

            // Polled identify is the sensor-gated vendor path (same as verify): one frame
            // per touch, no host-side noise thresholds. `SYNA_ENROLL_STREAM=1` (or the shared
            // `SYNA_STREAM=1`) forces the stream path; an arm failure falls back to it too.
            let force_stream = force_stream_requested("SYNA_ENROLL_STREAM");
            let mut run_stream = force_stream;
            let mut ready_printed = false;

            if !force_stream {
                let mut rig = SensorRig::open(certstore)?;
                let mut capture = rig.capture();
                let spec = CaptureMode::Identify.canonical();
                let (program, _) = capture.resolve(&spec).unwrap();

                println!("STATUS:READY");
                std::io::stdout().flush()?;
                ready_printed = true;

                let deadline = std::time::Instant::now() + POLLED_ENROLL_BUDGET;
                let mut attempt = 0usize;
                while !state.is_complete() && !STOP_REQUESTED.load(Ordering::SeqCst) {
                    let remaining =
                        deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        eprintln!(
                            "ENROLL: polled deadline reached ({} views accepted)",
                            state.accepted_views()
                        );
                        break;
                    }
                    let step = polled_step(
                        &mut capture,
                        &program,
                        attempt > 0,
                        remaining.min(Duration::from_secs(10)),
                    );
                    match step {
                        PolledStep::Frame(f) => {
                            match state.handle_raw_probe(
                                &backend,
                                &f.body,
                                f.header.width as usize,
                                f.header.height as usize,
                            ) {
                                ProbeDisposition::Fed { complete: true } => break,
                                ProbeDisposition::Fed { complete: false } => {
                                    // handle_raw_probe already emitted a stage/retry status;
                                    // complete=false alone needs no extra prompt here.
                                }
                                ProbeDisposition::Skipped => {
                                    emit_progress("enroll-retry-scan:0");
                                }
                            }
                        }
                        PolledStep::NoFrame { arm_status } => {
                            eprintln!(
                                "ENROLL(polled[{attempt}]): no frame (arm_status={arm_status:#06x})"
                            );
                        }
                        PolledStep::ArmFailed { arm_status } => {
                            eprintln!(
                                "ENROLL(polled[{attempt}]): no frame (arm_status={arm_status:#06x})"
                            );
                            eprintln!(
                                "enroll: polled arm failed ({arm_status:#06x}); falling back to stream"
                            );
                            run_stream = true;
                            break;
                        }
                        PolledStep::TransportError(e) => {
                            eprintln!("enroll: polled error ({e}); falling back to stream");
                            run_stream = true;
                            break;
                        }
                    }
                    attempt += 1;
                }
                let _ = capture.finish();
            }

            if run_stream && !state.is_complete() && !STOP_REQUESTED.load(Ordering::SeqCst) {
                let sync_frames = 3;
                let spec = CaptureMode::Stream.spec_with(&ArmOverrides {
                    sync_frames: Some(sync_frames),
                    ..Default::default()
                });

                let mut rig = SensorRig::open(certstore)?;
                let layout = rig.ctx.cfg.sync_layout(sync_frames);
                let params =
                    synaptics_prometheus::reconstruct::recon_params(rig.ctx.cfg.prog.program)
                        .unwrap();
                let mut capture = rig.capture();
                let (program, _) = capture.resolve(&spec).unwrap();

                // Measure this sensor's idle noise floor before waiting for touches so the
                // detection thresholds fit this unit (idle variance differs ~10x across
                // 06cb:009b units). Calibration happens before the first read, so the user
                // should keep the sensor clear for ~2 seconds.
                if ready_printed {
                    // A polled attempt already prompted for a touch; ask the user to clear
                    // the sensor before sampling the idle noise floor.
                    emit_progress("enroll-remove-and-retry:0");
                }
                let noise = calibrate_noise_floor(
                    &mut capture,
                    &program,
                    layout,
                    params,
                    sync_frames,
                    || emit_progress("enroll-remove-and-retry:0"),
                );
                let (finger_down_var, finger_up_var) = match &noise {
                    Some(f) => (f.finger_down_variance(), f.finger_up_variance()),
                    None => (LEGACY_FINGER_DOWN_VARIANCE, LEGACY_FINGER_UP_VARIANCE),
                };
                if let Some(f) = &noise {
                    eprintln!(
                        "ENROLL: noise floor var_med={:.1} sigma={:.1} range_med={:.1} sigma={:.1} -> finger_down={:.1} finger_up={:.1}",
                        f.variance_median,
                        f.variance_sigma,
                        f.range_median,
                        f.range_sigma,
                        finger_down_var,
                        finger_up_var
                    );
                } else {
                    eprintln!("ENROLL: noise calibration failed; using legacy thresholds");
                }

                if !ready_printed {
                    println!("STATUS:READY");
                    std::io::stdout().flush()?;
                }

                let mut finger_down = false;
                let noise_debug = std::env::var_os("SYNA_NOISE_DEBUG").is_some();
                let mut frame_count: u32 = 0;

                for _ in 0..1200 {
                    if STOP_REQUESTED.load(Ordering::SeqCst) {
                        eprintln!("enroll: stop requested via signal");
                        break;
                    }
                    let outcome =
                        match capture.capture(&program, CaptureOpts::stream(sync_frames), || {
                            !STOP_REQUESTED.load(Ordering::SeqCst)
                        }) {
                            Ok(o) => o,
                            Err(e) => {
                                if STOP_REQUESTED.load(Ordering::SeqCst) {
                                    break;
                                }
                                eprintln!("transient frame error: {e}");
                                std::thread::sleep(Duration::from_millis(50));
                                continue;
                            }
                        };
                    match outcome {
                        CaptureOutcome::Stream(raw) => {
                            if let Some(img) = reconstruct_sync_frame(&raw.bytes, layout, params) {
                                let px = &img.pixels;
                                let sum: u64 = px.iter().map(|&p| p as u64).sum();
                                let mean = sum as f64 / px.len() as f64;
                                let var = px.iter().map(|&p| (p as f64 - mean).powi(2)).sum::<f64>()
                                    / px.len() as f64;

                                frame_count += 1;
                                if noise_debug {
                                    let (lo, hi) = px
                                        .iter()
                                        .fold((255u8, 0u8), |(lo, hi), &p| (lo.min(p), hi.max(p)));
                                    eprintln!(
                                        "FRAME: n={frame_count} var={var:.1} range={} (down={finger_down_var:.1})",
                                        hi - lo
                                    );
                                }

                                if var >= finger_down_var && !finger_down {
                                    if let ProbeDisposition::Fed { complete } =
                                        state.handle_raw_probe(&backend, px, img.width, img.height)
                                    {
                                        finger_down = true;
                                        if complete {
                                            break;
                                        }
                                    }
                                } else if var <= finger_up_var && finger_down {
                                    finger_down = false;
                                    emit_progress("enroll-remove-and-retry:0");
                                }
                            }
                        }
                        _ => {}
                    }
                    std::thread::sleep(Duration::from_millis(80));
                }

                let _ = capture.finish();
            }

            if state.accepted_views() >= MIN_ENROLL_ACCEPT_VIEWS || state.is_complete() {
                let blob = state.finalize()?;
                let blob = match filter_enrollment_blob(&blob) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("enroll: rejecting weak template: {e}");
                        println!("DONE:enroll-failed");
                        std::io::stdout().flush()?;
                        std::process::exit(1);
                    }
                };
                store.store(uid, subtype, &blob)?;
                println!("DONE:enroll-completed");
                std::io::stdout().flush()?;
            } else {
                println!("DONE:enroll-failed");
                std::io::stdout().flush()?;
                std::process::exit(1);
            }
        }
        "verify" => {
            if args.len() < 4 {
                eprintln!("Usage: syna-tool verify <uid> <finger_name>");
                std::process::exit(1);
            }
            let uid: u32 = args[2].parse()?;
            let requested_finger = &args[3];
            let requested_subtype = name_to_subtype(requested_finger).unwrap_or(0);

            let enrolled_subtypes: Vec<u8> = if requested_subtype == 0 {
                store.list_fingers(uid).unwrap_or_default()
            } else {
                vec![requested_subtype]
            };

            let mut templates: Vec<(u8, Vec<PreparedView>)> = Vec::new();
            for st in enrolled_subtypes {
                if let Ok(Some(blob)) = store.load_blob(uid, st) {
                    match strong_enrolled_views(&blob) {
                        Ok(views) if !views.is_empty() => templates.push((
                            st,
                            views.into_iter().map(PreparedView::from_template).collect(),
                        )),
                        Ok(_) => eprintln!(
                            "VERIFY: finger {st} has no views with >= {MIN_VERIFY_VIEW_MINUTIAE} minutiae; skipped"
                        ),
                        Err(e) => eprintln!("VERIFY: finger {st} template invalid: {e}"),
                    }
                }
            }

            if templates.is_empty() {
                eprintln!("ERROR:no-enrolled-prints");
                std::process::exit(2);
            }

            let certstore = certstore_path();

            let backend = QmBackend::new();
            let mut matched_finger = None;
            let mut ready_printed = false;
            let force_stream = force_stream_requested("SYNA_VERIFY_STREAM");
            let mut fallback_to_stream = force_stream;

            // Primary path: Windows-style Polled 0x51 (EP-0x83 finger wait -> 144x56 frame).
            if !force_stream {
                let mut rig = SensorRig::open(certstore)?;
                let mut capture = rig.capture();
                let spec = CaptureMode::Identify.canonical();
                let (program, _) = capture.resolve(&spec).unwrap();

                println!("STATUS:READY");
                std::io::stdout().flush()?;
                ready_printed = true;

                let deadline = std::time::Instant::now() + Duration::from_secs(28);
                for attempt in 0..12 {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    if STOP_REQUESTED.load(Ordering::SeqCst) || remaining.is_zero() {
                        break;
                    }
                    let step = polled_step(
                        &mut capture,
                        &program,
                        attempt > 0,
                        remaining.min(Duration::from_secs(10)),
                    );
                    match step {
                        PolledStep::Frame(f) => {
                            if let Some(st) = match_raw_probe(
                                &backend,
                                &f.body,
                                f.header.width as usize,
                                f.header.height as usize,
                                &templates,
                                &format!("polled[{attempt}]"),
                            ) {
                                matched_finger = Some(st);
                                break;
                            }
                        }
                        PolledStep::NoFrame { arm_status } => {
                            eprintln!(
                                "VERIFY(polled[{attempt}]): no frame (arm_status={arm_status:#06x})"
                            );
                        }
                        PolledStep::ArmFailed { arm_status } => {
                            eprintln!(
                                "VERIFY(polled[{attempt}]): no frame (arm_status={arm_status:#06x})"
                            );
                            eprintln!(
                                "verify: polled arm failed ({arm_status:#06x}); falling back to stream"
                            );
                            fallback_to_stream = true;
                            break;
                        }
                        PolledStep::TransportError(e) => {
                            eprintln!("verify: polled error ({e}); falling back to stream");
                            fallback_to_stream = true;
                            break;
                        }
                    }
                }
                let _ = capture.finish();
            }

            if matched_finger.is_none() && fallback_to_stream && !STOP_REQUESTED.load(Ordering::SeqCst)
            {
                let sync_frames = 3;
                let spec = CaptureMode::Stream.spec_with(&ArmOverrides {
                    sync_frames: Some(sync_frames),
                    ..Default::default()
                });

                // One touch is enough: accept the first strict frame from the current contact.
                // Manual diagnostics: `SYNA_VERIFY_ITERS` lengthens the capture window and
                // `SYNA_VERIFY_DEBUG` logs every frame's contrast (including sub-threshold frames).
                let mut remaining_iters: usize = std::env::var("SYNA_VERIFY_ITERS")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(300);
                let debug_frames = std::env::var_os("SYNA_VERIFY_DEBUG").is_some();

                // After suspend/resume the sensor can briefly emit `no app-data record in reply`
                // on every frame until the USB session is re-bootstrapped. Reopen after 5 in a row.
                const MAX_VERIFY_REINITS: usize = 3;
                const CONSECUTIVE_ERRORS_BEFORE_REINIT: usize = 5;
                let mut idle_streak: usize = 0;
                // Measured once on the first stream session and reused across reinits.
                let mut range_threshold: Option<f64> = None;
                let mut calibration_attempted = false;

                for reinit in 0..=MAX_VERIFY_REINITS {
                    if STOP_REQUESTED.load(Ordering::SeqCst)
                        || matched_finger.is_some()
                        || remaining_iters == 0
                    {
                        break;
                    }

                    let mut rig = SensorRig::open(certstore)?;
                    let layout = rig.ctx.cfg.sync_layout(sync_frames);
                    let params =
                        synaptics_prometheus::reconstruct::recon_params(rig.ctx.cfg.prog.program)
                            .unwrap();
                    let mut capture = rig.capture();
                    let (program, _) = capture.resolve(&spec).unwrap();

                    if !calibration_attempted {
                        calibration_attempted = true;
                        if ready_printed {
                            // The polled path already prompted for a touch: ask the user to
                            // clear the sensor before sampling the idle noise floor.
                            emit_progress("verify-remove-and-retry");
                        }
                        range_threshold = calibrate_noise_floor(
                            &mut capture,
                            &program,
                            layout,
                            params,
                            sync_frames,
                            || emit_progress("verify-remove-and-retry"),
                        )
                        .map(|f| {
                            eprintln!(
                                "VERIFY: noise floor var_med={:.1} range_med={:.1} sigma={:.1} -> finger_down_range={:.1}",
                                f.variance_median,
                                f.range_median,
                                f.range_sigma,
                                f.finger_down_range()
                            );
                            f.finger_down_range()
                        });
                    }
                    let range_threshold = range_threshold.unwrap_or(LEGACY_FINGER_DOWN_RANGE);

                    if !ready_printed {
                        println!("STATUS:READY");
                        std::io::stdout().flush()?;
                        ready_printed = true;
                    }

                    let mut consecutive_errors: usize = 0;

                    while remaining_iters > 0 {
                        if STOP_REQUESTED.load(Ordering::SeqCst) {
                            eprintln!("verify: stop requested via signal");
                            break;
                        }
                        remaining_iters -= 1;

                        let outcome =
                            match capture.capture(&program, CaptureOpts::stream(sync_frames), || {
                                !STOP_REQUESTED.load(Ordering::SeqCst)
                            }) {
                                Ok(o) => {
                                    consecutive_errors = 0;
                                    o
                                }
                                Err(e) => {
                                    if STOP_REQUESTED.load(Ordering::SeqCst) {
                                        break;
                                    }
                                    consecutive_errors += 1;
                                    eprintln!("transient frame error: {e}");
                                    if consecutive_errors >= CONSECUTIVE_ERRORS_BEFORE_REINIT
                                        && reinit < MAX_VERIFY_REINITS
                                    {
                                        eprintln!(
                                            "verify: {consecutive_errors} consecutive frame errors; reinitializing sensor session"
                                        );
                                        break;
                                    }
                                    std::thread::sleep(Duration::from_millis(50));
                                    continue;
                                }
                            };
                        let mut sleep_idle = true;
                        match outcome {
                            CaptureOutcome::Stream(raw) => {
                                if let Some(img) = reconstruct_sync_frame(&raw.bytes, layout, params)
                                {
                                    let mut min = 255u8;
                                    let mut max = 0u8;
                                    for &p in &img.pixels {
                                        if p < min {
                                            min = p;
                                        }
                                        if p > max {
                                            max = p;
                                        }
                                    }
                                    let diff = max as i32 - min as i32;

                                    if (diff as f64) <= range_threshold {
                                        idle_streak = idle_streak.saturating_add(1);
                                        if debug_frames {
                                            eprintln!(
                                                "FRAME: diff={diff} (below threshold {range_threshold:.1})"
                                            );
                                        }
                                    }
                                    if (diff as f64) > range_threshold {
                                        idle_streak = 0;
                                        sleep_idle = false;
                                        if let Some(st) = match_raw_probe(
                                            &backend,
                                            &img.pixels,
                                            img.width,
                                            img.height,
                                            &templates,
                                            &format!("stream diff={diff}"),
                                        ) {
                                            matched_finger = Some(st);
                                            break;
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                        if sleep_idle {
                            let delay_ms = idle_poll_delay_ms(idle_streak.max(1));
                            std::thread::sleep(Duration::from_millis(delay_ms));
                        }
                    }

                    let _ = capture.finish();
                    if consecutive_errors >= CONSECUTIVE_ERRORS_BEFORE_REINIT
                        && reinit < MAX_VERIFY_REINITS
                        && !STOP_REQUESTED.load(Ordering::SeqCst)
                    {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            }

            if let Some(st) = matched_finger {
                println!("MATCH:{}", subtype_to_name(st));
                std::io::stdout().flush()?;
            } else {
                println!("NO_MATCH");
                std::io::stdout().flush()?;
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!("Unknown command: {cmd}");
            std::process::exit(1);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use synaptics_prometheus_qm::consensus::Consensus;

    fn consensus(found: bool, peak: u8) -> Consensus {
        Consensus {
            found,
            occupied: peak as usize,
            peak,
        }
    }

    #[test]
    fn strict_gate_accepts_only_strong_geometry() {
        assert!(strict_gate(true, consensus(true, 16), 400));
        assert!(strict_gate(true, consensus(true, 70), 2401));
        assert!(strict_gate(true, consensus(true, 24), 0));
        assert!(strict_gate(true, consensus(true, 46), 124));
        assert!(!strict_gate(true, consensus(true, 23), 399));
        assert!(!strict_gate(true, consensus(true, 15), 3000));
        assert!(!strict_gate(true, consensus(false, 70), 3000));
        assert!(!strict_gate(false, consensus(true, 70), 3000));
        assert!(!strict_gate(true, consensus(true, 16), 399));
    }

    #[test]
    fn idle_poll_delay_scales_with_streak() {
        assert_eq!(idle_poll_delay_ms(0), 0);
        assert_eq!(idle_poll_delay_ms(1), 60);
        assert_eq!(idle_poll_delay_ms(4), 60);
        assert_eq!(idle_poll_delay_ms(5), 180);
        assert_eq!(idle_poll_delay_ms(100), 180);
    }

    #[test]
    fn median_handles_odd_even_and_unsorted() {
        assert_eq!(median(&mut [3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&mut [4.0, 1.0, 3.0, 2.0]), 2.5);
        assert_eq!(median(&mut []), 0.0);
    }

    #[test]
    fn polled_arm_status_benign_only_accepts_ready_and_settling() {
        assert!(polled_arm_status_benign(0x0000));
        assert!(polled_arm_status_benign(0x0412));
        assert!(!polled_arm_status_benign(789)); // 0x0315, the hard arm failure seen live
        assert!(!polled_arm_status_benign(0xffff));
    }

    #[test]
    fn noise_floor_adapts_to_quiet_and_noisy_units() {
        // Quiet unit (measured live: idle var ~114, range ~65).
        let quiet = NoiseFloor::from_samples(
            vec![
                110.0, 114.0, 112.0, 116.0, 113.0, 115.0, 111.0, 114.0, 112.0, 113.0, 115.0,
                114.0, 110.0, 116.0, 113.0, 114.0,
            ],
            vec![
                65.0, 64.0, 66.0, 65.0, 65.0, 64.0, 66.0, 65.0, 65.0, 64.0, 66.0, 65.0, 65.0,
                64.0, 66.0, 65.0,
            ],
        )
        .expect("quiet baseline");
        assert!(quiet.finger_down_variance() > 130.0);
        assert!(quiet.finger_down_variance() < 200.0);
        assert!(quiet.finger_up_variance() < quiet.finger_down_variance());
        assert!(quiet.finger_down_range() > 65.0);
        assert!(quiet.finger_down_range() < 130.0);

        // Noisy unit (upstream's empirical idle var ~1200-1450, threshold 1800 down / 1450 up).
        let noisy = NoiseFloor::from_samples(
            vec![
                1200.0, 1380.0, 1410.0, 1240.0, 1390.0, 1420.0, 1210.0, 1400.0, 1430.0, 1220.0,
                1370.0, 1400.0, 1230.0, 1380.0, 1410.0, 1250.0,
            ],
            vec![
                110.0, 118.0, 126.0, 112.0, 120.0, 128.0, 111.0, 119.0, 127.0, 113.0, 121.0,
                125.0, 114.0, 122.0, 124.0, 116.0,
            ],
        )
        .expect("noisy baseline");
        assert!(noisy.finger_down_variance() > 1500.0);
        assert!(noisy.finger_down_variance() < 2300.0);
        assert!(noisy.finger_up_variance() > 1200.0);
        assert!(noisy.finger_up_variance() < noisy.finger_down_variance());
    }

    #[test]
    fn noise_floor_rejects_finger_during_calibration() {
        // Half the samples are finger-level: bimodal, must be rejected so the caller retries.
        let mut vars = vec![114.0; 8];
        vars.extend(vec![500.0; 8]);
        let mut ranges = vec![65.0; 8];
        ranges.extend(vec![175.0; 8]);
        assert!(NoiseFloor::from_samples(vars, ranges).is_none());
    }

    #[test]
    fn noise_floor_rejects_held_finger_baseline() {
        // A finger held through the whole window is uniform (not bimodal) but high-range.
        assert!(NoiseFloor::from_samples(vec![900.0; 16], vec![170.0; 16]).is_none());
    }

    #[test]
    fn noise_floor_cache_roundtrips_and_validates() {
        let floor = NoiseFloor {
            variance_median: 5.5,
            variance_sigma: 1.0,
            range_median: 67.5,
            range_sigma: 3.25,
        };
        let parsed = NoiseFloor::from_cache_str(&floor.to_cache_string()).expect("roundtrip");
        assert_eq!(parsed.variance_median, floor.variance_median);
        assert_eq!(parsed.variance_sigma, floor.variance_sigma);
        assert_eq!(parsed.range_median, floor.range_median);
        assert_eq!(parsed.range_sigma, floor.range_sigma);

        assert!(NoiseFloor::from_cache_str("1 2 3").is_none());
        assert!(NoiseFloor::from_cache_str("1 2 3 4 5").is_none());
        assert!(NoiseFloor::from_cache_str("1 0 60 3").is_none());
        assert!(NoiseFloor::from_cache_str("1 2 170 3").is_none());
        assert!(NoiseFloor::from_cache_str("1 2 nan 3").is_none());
    }

    #[test]
    fn env_flag_parsing_is_value_based() {
        use std::ffi::OsStr;
        assert!(parse_env_flag(OsStr::new("1")));
        assert!(parse_env_flag(OsStr::new("true")));
        assert!(parse_env_flag(OsStr::new("YES")));
        assert!(parse_env_flag(OsStr::new(" on ")));
        assert!(!parse_env_flag(OsStr::new("0")));
        assert!(!parse_env_flag(OsStr::new("false")));
        assert!(!parse_env_flag(OsStr::new("")));
    }

    #[test]
    fn command_stream_override_wins_over_shared() {
        assert!(!resolve_force_stream(None, None));
        assert!(resolve_force_stream(None, Some(true)));
        assert!(resolve_force_stream(Some(true), None));
        assert!(resolve_force_stream(Some(true), Some(false)));
        assert!(!resolve_force_stream(Some(false), Some(true)));
    }

    #[test]
    fn enroll_guard_accepts_empty_and_rejects_disjoint_gallery() {
        use synaptics_prometheus_qm::Minutia;
        let make_tmpl = |offset: u8| Template {
            descriptor: [offset; 8],
            minutiae: (0..24)
                .map(|i| Minutia {
                    x: (i * 5 + 10) % 130,
                    y: (i * 2 + 5) % 50,
                    angle_deg: (i as u16 % 12) * 15,
                    descriptor: [i.wrapping_add(offset); 8],
                })
                .collect(),
            split: 12,
            field_0c: 0,
        };
        let t0 = make_tmpl(0);
        assert_eq!(enroll_sample_matches_gallery(&t0, &[], 144, 56), (true, 0));

        let gallery = vec![PreparedView::from_template(t0.clone())];
        let disjoint = make_tmpl(128);
        let (ok, _) = enroll_sample_matches_gallery(&disjoint, &gallery, 144, 56);
        assert!(!ok);
    }
}
