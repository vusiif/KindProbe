use std::io::{self, Read};
use std::time::Instant;

use kindprobe::{
    detect_bytes, DetectError, DetectOptions, DetectionCore, DetectionReport, DetectionStats,
    ExtensionStatus,
};

pub(crate) fn detect_stdin(options: &DetectOptions) -> Result<DetectionReport, DetectError> {
    let start = Instant::now();
    let limit = options.max_source_bytes_read;
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take(limit as u64)
        .read_to_end(&mut bytes)?;

    // A Take reader reaching its limit does not observe EOF on the underlying stream;
    // return immediately without blocking on an open pipe waiting for an extra byte.
    let mut report = if bytes.len() == limit {
        DetectionCore::budget_exceeded()
            .to_report(DetectionStats::default(), ExtensionStatus::Undetermined)
    } else {
        detect_bytes(&bytes, options)?
    };
    report.stats.source_bytes_read = bytes.len();
    report.stats.seek_count = 0;
    report.stats.duration_micros = start.elapsed().as_micros() as u64;
    Ok(report)
}
