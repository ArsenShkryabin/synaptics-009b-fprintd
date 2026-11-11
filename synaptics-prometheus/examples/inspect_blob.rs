use std::path::Path;
use synaptics_prometheus_qm::EnrolledTemplate;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("usage: inspect_blob <file>")?;
    let raw = std::fs::read(Path::new(&path))?;
    let blob = if raw.len() > 24 && &raw[0..4] == b"SPTS" { raw[24..].to_vec() } else { raw };
    println!("file={path} bytes={}", blob.len());
    let enrolled = EnrolledTemplate::from_blob(&blob)?;
    println!("views={}", enrolled.views.len());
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
        println!("  view[{vi}]: minutiae={:3} split={:2} self_anchors={:3} self_score={:4}/{} cons={}",
            v.minutiae.len(), v.split, ds.anchor_count, ds.score, ds.threshold, ds.consensus.found);
    }
    for i in 0..enrolled.views.len() {
        for j in (i + 1)..enrolled.views.len() {
            let d = synaptics_prometheus_qm::diagnose(
                &enrolled.views[i],
                &enrolled.views[j],
                synaptics_prometheus_qm::types::MatchLevel::Level1,
                synaptics_prometheus_qm::matcher::DEFAULT_IMAGE_W,
                synaptics_prometheus_qm::matcher::DEFAULT_IMAGE_H,
            );
            println!("  pair {i}->{j}: anchors={:2} score={:4}/{} gated_cons={}",
                d.anchor_count, d.score, d.threshold, d.consensus.found);
        }
    }
    if let Some(path2) = std::env::args().nth(2) {
        let raw2 = std::fs::read(Path::new(&path2))?;
        let blob2 = if raw2.len() > 24 && &raw2[0..4] == b"SPTS" { raw2[24..].to_vec() } else { raw2 };
        let enrolled2 = EnrolledTemplate::from_blob(&blob2)?;
        println!(">>> Cross-matching with {path2} (views={}):", enrolled2.views.len());
        for (i, v1) in enrolled.views.iter().enumerate() {
            for (j, v2) in enrolled2.views.iter().enumerate() {
                let d = synaptics_prometheus_qm::diagnose(
                    v1,
                    v2,
                    synaptics_prometheus_qm::types::MatchLevel::Level1,
                    synaptics_prometheus_qm::matcher::DEFAULT_IMAGE_W,
                    synaptics_prometheus_qm::matcher::DEFAULT_IMAGE_H,
                );
                println!("  v1[{i}] vs v2[{j}]: anchors={:2} score={:4}/{} matched={}",
                    d.anchor_count, d.score, d.threshold, d.score > d.threshold);
            }
        }
    }
    Ok(())
}
