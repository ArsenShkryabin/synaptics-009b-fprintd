//! Diagnostic: capture live frames, extract probes, and score them against the stored
//! multi-view template under four image orientations. Prints per-touch best scores so we can
//! tell "wrong finger / bad image" apart from "mirrored or rotated capture".
use std::io::Write;
use std::time::{Duration, Instant};
use synaptics_biometric::ConditionedImage;
use synaptics_prometheus::capture::{CaptureOpts, CaptureOutcome, CaptureSession};
use synaptics_prometheus::capture_prog::ArmOverrides;
use synaptics_prometheus::capture_prog::capture_spec::CaptureMode;
use synaptics_prometheus::reconstruct::{condition_onchip, reconstruct_sync_frame};
use synaptics_prometheus::session::{BootstrapOptions, DeviceContext, Session};
use synaptics_prometheus_qm::EnrolledTemplate;
use synaptics_prometheus_qm::types::MatchLevel;

fn flips(px: &[u8], w: usize, h: usize) -> Vec<(&'static str, Vec<u8>)> {
    let mut horiz = vec![0u8; px.len()];
    let mut vert = vec![0u8; px.len()];
    let mut rot = vec![0u8; px.len()];
    for y in 0..h {
        for x in 0..w {
            let v = px[y * w + x];
            horiz[y * w + (w - 1 - x)] = v;
            vert[(h - 1 - y) * w + x] = v;
            rot[(h - 1 - y) * w + (w - 1 - x)] = v;
        }
    }
    vec![
        ("normal", px.to_vec()),
        ("hflip", horiz),
        ("vflip", vert),
        ("rot180", rot),
    ]
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let template_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/var/lib/fprint/synaptics/1000/07.tmpl".into());
    let secs: u64 = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20);
    let raw = std::fs::read(&template_path)?;
    let payload = if raw.len() > 24 && &raw[0..4] == b"SPTS" {
        raw[24..].to_vec()
    } else {
        raw
    };
    let enrolled = EnrolledTemplate::from_blob(&payload)?;
    println!(
        ">>> template={template_path} views={}",
        enrolled.views.len()
    );

    let mut session = Session::open_nusb("/etc/synaptics/certstore.bin")?;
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
    let mut capture = CaptureSession::new(&mut session, cfg.clone(), fcv, vendor_cal, st8, st9);
    let (program, _) = capture.resolve(&spec).unwrap();
    let layout = cfg.sync_layout(sync_frames);
    let params = synaptics_prometheus::reconstruct::recon_params(cfg.prog.program).unwrap();

    println!(
        ">>> READY. В течение {secs} c прикладывай ПАЛЕЦ, которым сделан шаблон (left-index), 2-3 раза по 1-2 с."
    );
    std::io::stdout().flush()?;
    let start = Instant::now();
    let mut max_var = 0.0f64;
    let mut max_px: Vec<u8> = Vec::new();
    let mut max_dims = (0usize, 0usize);
    while start.elapsed() < Duration::from_secs(secs) {
        let outcome = match capture.capture(&program, CaptureOpts::stream(sync_frames), || true) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("ERR {e}");
                std::thread::sleep(Duration::from_millis(80));
                continue;
            }
        };
        if let CaptureOutcome::Stream(raw) = outcome {
            if let Some(img) = reconstruct_sync_frame(&raw.bytes, layout, params) {
                let (w, h) = (img.width, img.height);
                let px = &img.pixels;
                let mean = px.iter().map(|&p| p as f64).sum::<f64>() / px.len() as f64;
                let var =
                    px.iter().map(|&p| (p as f64 - mean).powi(2)).sum::<f64>() / px.len() as f64;
                let d = px.iter().max().copied().unwrap_or(0) as i32
                    - px.iter().min().copied().unwrap_or(0) as i32;
                if var > max_var {
                    max_var = var;
                    max_px = px.to_vec();
                    max_dims = (w, h);
                }
                println!(
                    "var={var:7.1} diff={d:3} min={} max={}",
                    px.iter().min().copied().unwrap_or(0),
                    px.iter().max().copied().unwrap_or(0)
                );
                if var >= 1600.0 {
                    let mut best = (0u32, String::new(), 0usize, 0usize);
                    let normal_only = std::env::var_os("SYNA_DIAG_NORMAL_ONLY").is_some();
                    for (name, variant) in flips(px, w, h) {
                        if normal_only && name != "normal" {
                            continue;
                        }
                        let cond = condition_onchip(&variant, None, w, h);
                        let ci = ConditionedImage {
                            pixels: &cond.pixels,
                            width: w as u16,
                            height: h as u16,
                            stride: w as u16,
                        };
                        if let Ok(probe) = synaptics_prometheus_qm::extractor::extract_template(ci)
                        {
                            for (vi, view) in enrolled.views.iter().enumerate() {
                                let d = synaptics_prometheus_qm::matcher::diagnose(
                                    &probe,
                                    view,
                                    MatchLevel::Level1,
                                    w as i32,
                                    h as i32,
                                );
                                if d.score > 300 {
                                    let best_cmp = d
                                        .anchors
                                        .iter()
                                        .filter_map(|a| {
                                            a.compare_match_count.map(|mc| {
                                                (mc, a.compare_hamming_mean.unwrap_or(-1))
                                            })
                                        })
                                        .max();
                                    let forced = if name == "normal" {
                                        let xforms: Vec<_> = d
                                            .anchors
                                            .iter()
                                            .filter(|a| a.is_anchor)
                                            .map(|a| a.transform.to_xform_record(1))
                                            .collect();
                                        Some(synaptics_prometheus_qm::consensus::geometric_consensus_pick(
                                            &xforms,
                                            w as i32,
                                            h as i32,
                                        ))
                                    } else {
                                        None
                                    };
                                    let forced_s = forced
                                        .map(|c| {
                                            format!(
                                                "forced=({},occ={},peak={})",
                                                c.found, c.occupied, c.peak
                                            )
                                        })
                                        .unwrap_or_default();
                                    println!(
                                        "  {name} view{vi}: score={:4} anchors={:2} valid={} gated=({},occ={},peak={}) {} cmp={:?} matched={}",
                                        d.score,
                                        d.anchor_count,
                                        d.valid_match,
                                        d.consensus.found,
                                        d.consensus.occupied,
                                        d.consensus.peak,
                                        forced_s,
                                        best_cmp,
                                        d.decision
                                    );
                                }
                                if d.score > best.0 {
                                    best = (
                                        d.score,
                                        format!(
                                            "{name} view{vi} anch={} matched={}",
                                            d.anchor_count, d.decision
                                        ),
                                        probe.minutiae.len(),
                                        vi,
                                    );
                                }
                            }
                        }
                    }
                    println!(
                        "var={var:7.1} best_score={:4}/1200 [{}] probe_min={}",
                        best.0, best.1, best.2
                    );
                    std::io::stdout().flush()?;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    if !max_px.is_empty() {
        let path = "/tmp/opencode/live_probe.pgm";
        let (w, h) = max_dims;
        let mut f = std::fs::File::create(path)?;
        write!(f, "P5\n{w} {h}\n255\n")?;
        f.write_all(&max_px)?;
        println!(">>> saved max-var frame (var={max_var:.1}) to {path}");
    }
    let _ = capture.finish();
    let _ = session.reboot_sensor();
    println!(">>> DONE");
    Ok(())
}
