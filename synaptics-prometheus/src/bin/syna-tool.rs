use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use synaptics_biometric::{ConditionedImage, HostBiometricBackend};
use synaptics_prometheus::capture::{CaptureOpts, CaptureOutcome, CaptureSession};
use synaptics_prometheus::capture_prog::ArmOverrides;
use synaptics_prometheus::capture_prog::capture_spec::CaptureMode;
use synaptics_prometheus::reconstruct::reconstruct_sync_frame;
use synaptics_prometheus::session::{BootstrapOptions, DeviceContext, Session};
use synaptics_prometheus::template_store::TemplateStore;
use synaptics_prometheus_qm::matcher::{MatchDiagnostics, diagnose_prepared_probe};
use synaptics_prometheus_qm::types::MatchLevel as QmMatchLevel;
use synaptics_prometheus_qm::{EnrolledTemplate, PreparedProbe, PreparedView, QmBackend, Template};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn sig_handler(_: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

const TEMPLATE_DIR: &str = "/var/lib/fprint/synaptics";
const CERTSTORE_PATH: &str = "/etc/synaptics/certstore.bin";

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

/// Minimum number of strong views a freshly enrolled template must retain.
const MIN_ENROLL_VIEWS: usize = 4;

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

/// Extract a probe template from conditioned pixels and match it against enrolled views
/// under the strict geometric gate.
fn match_conditioned_probe(
    backend: &QmBackend,
    pixels: &[u8],
    w: u16,
    h: u16,
    templates: &[(u8, Vec<PreparedView>)],
    tag: &str,
) -> Option<u8> {
    let cond_img = ConditionedImage {
        pixels,
        width: w,
        height: h,
        stride: w,
    };
    let probe_blob = match backend.extract_template(cond_img) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("EXTRACT_ERROR: {e:?}");
            return None;
        }
    };
    let probe = match Template::from_blob(&probe_blob) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("PROBE_PARSE_ERROR: {e:?}");
            return None;
        }
    };
    let probe_min = probe.minutiae.len();
    if probe_min < MIN_VERIFY_PROBE_MINUTIAE {
        eprintln!("VERIFY: skip sparse probe ({probe_min} < {MIN_VERIFY_PROBE_MINUTIAE} minutiae)");
        return None;
    }
    let prepared_probe = PreparedProbe::from_template(&probe);
    for (st, views) in templates {
        let mut best: Option<(usize, MatchDiagnostics)> = None;
        for (vi, view) in views.iter().enumerate() {
            let d = diagnose_prepared_probe(
                &probe,
                &prepared_probe,
                view,
                QmMatchLevel::Level1,
                w as i32,
                h as i32,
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
        eprintln!("Usage: syna-tool <pair|enroll|verify|list|delete|inspect> ...");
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

            let certstore = if PathBuf::from(CERTSTORE_PATH).exists() {
                CERTSTORE_PATH
            } else {
                "certstore.bin"
            };

            let mut session = Session::open_nusb(certstore)?;
            let ctx = session.bootstrap_with(BootstrapOptions::default())?;
            let DeviceContext {
                cfg,
                factory_cal_values: fcv,
                vendor_cal,
                st8,
                st9,
                ..
            } = ctx;

            let sync_frames = 3;
            let spec = CaptureMode::Stream.spec_with(&ArmOverrides {
                sync_frames: Some(sync_frames),
                ..Default::default()
            });

            let mut capture =
                CaptureSession::new(&mut session, cfg.clone(), fcv, vendor_cal, st8, st9);
            let (program, _) = capture.resolve(&spec).unwrap();

            let layout = cfg.sync_layout(sync_frames);
            let params = synaptics_prometheus::reconstruct::recon_params(cfg.prog.program).unwrap();

            let backend = QmBackend::new();
            let mut enroll = backend.new_enrollment();

            println!("STATUS:READY");
            std::io::stdout().flush()?;

            let mut accepted_views = 0;
            const TARGET_VIEWS: usize = 16;
            let mut accepted_templates: Vec<PreparedView> = Vec::new();
            let mut ready_for_touch = false;
            let mut finger_down = false;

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

                            // Empirical thresholds from live telemetry:
                            // Startup settling: var < 600
                            // Sensor empty/idle noise: 1200 <= var <= 1450
                            // Finger touching sensor: var >= 1800
                            if !ready_for_touch {
                                if (1100.0..=1450.0).contains(&var) {
                                    ready_for_touch = true;
                                }
                                continue;
                            }

                            if var >= 1800.0 && !finger_down {
                                let cond = synaptics_prometheus::reconstruct::condition_onchip(
                                    px, None, img.width, img.height,
                                );
                                let cond_img = ConditionedImage {
                                    pixels: &cond.pixels,
                                    width: img.width as u16,
                                    height: img.height as u16,
                                    stride: img.width as u16,
                                };
                                let probe = match backend.extract_template(cond_img) {
                                    Ok(blob) => match Template::from_blob(&blob) {
                                        Ok(t) => t,
                                        Err(e) => {
                                            eprintln!("enroll: probe parse error: {e:?}");
                                            continue;
                                        }
                                    },
                                    Err(e) => {
                                        eprintln!("enroll: extract error: {e}");
                                        continue;
                                    }
                                };
                                if probe.minutiae.len() < MIN_VERIFY_VIEW_MINUTIAE {
                                    // Finger may still be settling on the sensor; wait for a denser frame.
                                    continue;
                                }
                                finger_down = true;

                                let (same_finger, match_peak) = enroll_sample_matches_gallery(
                                    &probe,
                                    &accepted_templates,
                                    img.width as i32,
                                    img.height as i32,
                                );
                                if !same_finger {
                                    eprintln!(
                                        "ENROLL: rejecting mismatched finger (minutiae={}, max_peak={match_peak})",
                                        probe.minutiae.len()
                                    );
                                    println!("PROGRESS:enroll-retry-scan:0");
                                    std::io::stdout().flush()?;
                                    continue;
                                }

                                match enroll.add_sample(cond_img) {
                                    Ok(prog) => {
                                        if prog.accepted {
                                            accepted_views = prog.views;
                                            accepted_templates
                                                .push(PreparedView::from_template(probe));
                                            eprintln!(
                                                "ENROLL: accepted view {accepted_views}/{TARGET_VIEWS} (peak={match_peak})"
                                            );
                                            let pct =
                                                ((accepted_views * 100) / TARGET_VIEWS).min(100);
                                            println!("PROGRESS:enroll-stage-passed:{pct}");
                                            std::io::stdout().flush()?;
                                        } else if prog.redundant {
                                            println!("PROGRESS:enroll-duplicate:0");
                                            std::io::stdout().flush()?;
                                        } else {
                                            println!("PROGRESS:enroll-retry-scan:0");
                                            std::io::stdout().flush()?;
                                        }

                                        if accepted_views >= TARGET_VIEWS || enroll.is_complete() {
                                            break;
                                        }
                                    }
                                    Err(e) => {
                                        eprintln!("enroll sample error: {e}");
                                        println!("PROGRESS:enroll-retry-scan:0");
                                        std::io::stdout().flush()?;
                                    }
                                }
                            } else if var <= 1450.0 && finger_down {
                                finger_down = false;
                                println!("PROGRESS:enroll-remove-and-retry:0");
                                std::io::stdout().flush()?;
                            }
                        }
                    }
                    _ => {}
                }
                std::thread::sleep(Duration::from_millis(80));
            }

            let _ = capture.finish();

            if accepted_views >= 8 || enroll.is_complete() {
                let blob = enroll.finalize()?;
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

            let certstore = if PathBuf::from(CERTSTORE_PATH).exists() {
                CERTSTORE_PATH
            } else {
                "certstore.bin"
            };

            let backend = QmBackend::new();
            let mut matched_finger = None;
            let mut ready_printed = false;
            let force_stream = std::env::var_os("SYNA_VERIFY_STREAM").is_some();
            let mut fallback_to_stream = force_stream;

            // Primary path: Windows-style Polled 0x51 (EP-0x83 finger wait -> 144x56 frame).
            if !force_stream {
                let mut session = Session::open_nusb(certstore)?;
                let ctx = session.bootstrap_with(BootstrapOptions::default())?;
                let DeviceContext {
                    cfg,
                    factory_cal_values: fcv,
                    vendor_cal,
                    st8,
                    st9,
                    ..
                } = ctx;

                let mut capture =
                    CaptureSession::new(&mut session, cfg.clone(), fcv, vendor_cal, st8, st9);
                let spec_first = CaptureMode::Identify.canonical();
                let spec_next = CaptureMode::Identify.spec_with(&ArmOverrides {
                    recon_flags: Some(0x13),
                    ..Default::default()
                });
                let (prog_first, _) = capture.resolve(&spec_first).unwrap();
                let (prog_next, _) = capture.resolve(&spec_next).unwrap();

                println!("STATUS:READY");
                std::io::stdout().flush()?;
                ready_printed = true;

                let deadline = std::time::Instant::now() + Duration::from_secs(28);
                for attempt in 0..12 {
                    if STOP_REQUESTED.load(Ordering::SeqCst)
                        || std::time::Instant::now() >= deadline
                    {
                        break;
                    }
                    let prog = if attempt == 0 {
                        &prog_first
                    } else {
                        &prog_next
                    };
                    let mut opts = CaptureOpts::polled(
                        synaptics_prometheus::capture::MatcherSubmode::PolledIdentify,
                        true,
                    );
                    opts.force_rearm = attempt > 0;
                    let step_deadline = std::time::Instant::now() + Duration::from_secs(10);
                    let stop_at = step_deadline.min(deadline);

                    match capture.capture(prog, opts, || {
                        !STOP_REQUESTED.load(Ordering::SeqCst)
                            && std::time::Instant::now() < stop_at
                    }) {
                        Ok(CaptureOutcome::Polled(f)) => {
                            let cond_raw = synaptics_prometheus::reconstruct::condition_onchip(
                                &f.body,
                                None,
                                f.header.width as usize,
                                f.header.height as usize,
                            );
                            if let Some(st) = match_conditioned_probe(
                                &backend,
                                &cond_raw.pixels,
                                cond_raw.width as u16,
                                cond_raw.height as u16,
                                &templates,
                                &format!("polled[{attempt}]"),
                            ) {
                                matched_finger = Some(st);
                                break;
                            }
                        }
                        Ok(CaptureOutcome::NoFrame { arm_status }) => {
                            if arm_status != 0x0000 && arm_status != 0x0412 {
                                eprintln!(
                                    "verify: polled arm failed ({arm_status:#06x}); falling back to stream"
                                );
                                fallback_to_stream = true;
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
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

                for reinit in 0..=MAX_VERIFY_REINITS {
                    if STOP_REQUESTED.load(Ordering::SeqCst)
                        || matched_finger.is_some()
                        || remaining_iters == 0
                    {
                        break;
                    }

                    let mut session = Session::open_nusb(certstore)?;
                    let ctx = session.bootstrap_with(BootstrapOptions::default())?;
                    let DeviceContext {
                        cfg,
                        factory_cal_values: fcv,
                        vendor_cal,
                        st8,
                        st9,
                        ..
                    } = ctx;

                    let mut capture =
                        CaptureSession::new(&mut session, cfg.clone(), fcv, vendor_cal, st8, st9);
                    let (program, _) = capture.resolve(&spec).unwrap();
                    let layout = cfg.sync_layout(sync_frames);
                    let params =
                        synaptics_prometheus::reconstruct::recon_params(cfg.prog.program).unwrap();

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

                                    if diff <= 175 {
                                        idle_streak = idle_streak.saturating_add(1);
                                        if debug_frames {
                                            eprintln!("FRAME: diff={diff} (below threshold)");
                                        }
                                    }
                                    if diff > 175 {
                                        idle_streak = 0;
                                        sleep_idle = false;
                                        let cond =
                                            synaptics_prometheus::reconstruct::condition_onchip(
                                                &img.pixels,
                                                None,
                                                img.width,
                                                img.height,
                                            );
                                        if let Some(st) = match_conditioned_probe(
                                            &backend,
                                            &cond.pixels,
                                            img.width as u16,
                                            img.height as u16,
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
