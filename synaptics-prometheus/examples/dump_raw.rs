//! Diagnostic: dump one raw stream frame + reconstruction-stage stats.
use std::io::Write;
use synaptics_prometheus::capture::{CaptureOpts, CaptureOutcome, CaptureSession};
use synaptics_prometheus::capture_prog::capture_spec::CaptureMode;
use synaptics_prometheus::capture_prog::ArmOverrides;
use synaptics_prometheus::reconstruct::{recon_params, reconstruct_sync_stages};
use synaptics_prometheus::session::{BootstrapOptions, DeviceContext, Session};

fn stats(name: &str, b: &[u8]) {
    let (mut mn, mut mx, mut sum) = (255u8, 0u8, 0u64);
    let mut uniq = std::collections::BTreeSet::new();
    for &p in b {
        mn = mn.min(p); mx = mx.max(p); sum += p as u64; uniq.insert(p);
    }
    let mean = sum as f64 / b.len().max(1) as f64;
    let var = b.iter().map(|&p| (p as f64 - mean).powi(2)).sum::<f64>() / b.len().max(1) as f64;
    println!("{name}: len={} min={mn} max={mx} mean={mean:.2} var={var:.2} unique={} zeros={} ff={}",
        b.len(), uniq.len(), b.iter().filter(|&&p| p == 0).count(), b.iter().filter(|&&p| p == 0xff).count());
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut session = Session::open_nusb("/etc/synaptics/certstore.bin")?;
    let ctx = session.bootstrap_with(BootstrapOptions::default())?;
    let DeviceContext { cfg, factory_cal_values: fcv, vendor_cal, st8, st9, .. } = ctx;
    println!("program={:?} width={} height={}", cfg.prog.program, cfg.prog.width, cfg.prog.height);
    let sync_frames = 3;
    let spec = CaptureMode::Stream.spec_with(&ArmOverrides { sync_frames: Some(sync_frames), ..Default::default() });
    let mut capture = CaptureSession::new(&mut session, cfg.clone(), fcv, vendor_cal, st8, st9);
    let (program, _) = capture.resolve(&spec).ok_or("cannot resolve capture program")?;
    let layout = cfg.sync_layout(sync_frames);
    let params = recon_params(cfg.prog.program).unwrap();
    println!("resolved program={:?} lines_2d={} params={params:?}", program, layout.lines_2d);
    for attempt in 0..5 {
        let out = capture.capture(&program, CaptureOpts::stream(sync_frames), || true)?;
        if let CaptureOutcome::Stream(raw) = out {
            println!("attempt {attempt}: arm={:#06x}", raw.arm_status);
            stats("raw", &raw.bytes);
            std::fs::write("/tmp/opencode/raw_frame.bin", &raw.bytes)?;
            if let Some(stages) = reconstruct_sync_stages(&raw.bytes, layout, params) {
                stats("averaged", &stages.averaged);
                stats("image", &stages.image.pixels);
                let mut f = std::fs::File::create("/tmp/opencode/frame_image.pgm")?;
                write!(f, "P5\n{} {}\n255\n", stages.image.width, stages.image.height)?;
                f.write_all(&stages.image.pixels)?;
                std::fs::write("/tmp/opencode/averaged.bin", &stages.averaged)?;
            }
            break;
        }
    }
    let _ = capture.finish();
    let _ = session.reboot_sensor();
    Ok(())
}
