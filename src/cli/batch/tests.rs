use super::super::i18n::AppLanguage;
use super::*;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Duration;

fn make_unit_temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "kindprobe_batch_unit_{}_{}",
        name,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn test_batch_parallel_workers_overlap_with_sync_barrier() {
    let root = make_unit_temp_dir("overlap");
    let files: Vec<PathBuf> = (0..4)
        .map(|i| {
            let p = root.join(format!("item_{:02}.txt", i));
            std::fs::write(&p, b"hello").unwrap();
            p
        })
        .collect();

    // Synchronization gate: at least 2 distinct worker threads MUST enter the detector
    // simultaneously before either can proceed; a serial loop would time out and fail.
    let arrived = Arc::new((Mutex::new(0usize), Condvar::new()));
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_batch_with_io(
        &files,
        false,
        true,
        Some(2),
        AppLanguage::English,
        &mut out,
        &mut err,
        |_path, _opts| {
            let now = active.fetch_add(1, Ordering::SeqCst) + 1;
            max_active.fetch_max(now, Ordering::SeqCst);

            let (lock, cv) = &*arrived;
            let mut cnt = lock.lock().unwrap();
            *cnt += 1;
            if *cnt < 2 {
                let (guard, timeout) = cv.wait_timeout(cnt, Duration::from_secs(3)).unwrap();
                cnt = guard;
                assert!(
                    !timeout.timed_out() || *cnt >= 2,
                    "workers did not execute concurrently within timeout"
                );
            } else {
                cv.notify_all();
            }
            drop(cnt);

            active.fetch_sub(1, Ordering::SeqCst);
            Ok(DetectionCore {
                format_id: Some("txt"),
                category: "text",
                container_id: None,
                identification: kindprobe::Identification::Format,
                verification: kindprobe::Verification::Structure,
                inspection: kindprobe::Inspection::Complete,
                recommended_extension: Some("txt"),
                accepted_extensions: &["txt"],
                primary_evidence: None,
                secondary_evidence: None,
                warning: None,
                candidate: None,
            })
        },
    );

    assert_eq!(code, 0);
    assert!(
        max_active.load(Ordering::SeqCst) >= 2,
        "expected >= 2 concurrent workers"
    );
    let lines: Vec<serde_json::Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);
    for (idx, line) in lines.iter().enumerate() {
        assert!(line["path"]
            .as_str()
            .unwrap()
            .ends_with(&format!("item_{:02}.txt", idx)));
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_batch_preserves_order_even_when_first_item_finishes_last() {
    let root = make_unit_temp_dir("order");
    let files: Vec<PathBuf> = (0..3)
        .map(|i| {
            let p = root.join(format!("seq_{:02}.txt", i));
            std::fs::write(&p, b"data").unwrap();
            p
        })
        .collect();

    // seq_01 and seq_02 must finish BEFORE seq_00 is released, yet output order stays [0, 1, 2].
    let gate = Arc::new((Mutex::new(0usize), Condvar::new()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_batch_with_io(
        &files,
        false,
        true,
        Some(3),
        AppLanguage::English,
        &mut out,
        &mut err,
        |path, _opts| {
            let name = path.file_name().unwrap().to_string_lossy();
            let (lock, cv) = &*gate;
            if name == "seq_00.txt" {
                let mut fast_done = lock.lock().unwrap();
                while *fast_done < 2 {
                    let (g, timeout) = cv.wait_timeout(fast_done, Duration::from_secs(3)).unwrap();
                    fast_done = g;
                    assert!(
                        !timeout.timed_out(),
                        "other workers failed to complete first"
                    );
                }
            } else {
                let mut fast_done = lock.lock().unwrap();
                *fast_done += 1;
                cv.notify_all();
            }
            Ok(DetectionCore {
                format_id: Some("txt"),
                category: "text",
                container_id: None,
                identification: kindprobe::Identification::Format,
                verification: kindprobe::Verification::Structure,
                inspection: kindprobe::Inspection::Complete,
                recommended_extension: Some("txt"),
                accepted_extensions: &["txt"],
                primary_evidence: None,
                secondary_evidence: None,
                warning: None,
                candidate: None,
            })
        },
    );

    assert_eq!(code, 0);
    let emitted_names: Vec<String> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            Path::new(v["path"].as_str().unwrap())
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        emitted_names,
        vec!["seq_00.txt", "seq_01.txt", "seq_02.txt"]
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_batch_write_failure_returns_exit_4() {
    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated pipe fail",
            ))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated flush fail",
            ))
        }
    }

    let root = make_unit_temp_dir("write_fail");
    let files: Vec<PathBuf> = (0..4)
        .map(|i| {
            let p = root.join(format!("w_{}.png", i));
            std::fs::write(&p, b"\x89PNG\r\n\x1a\n").unwrap();
            p
        })
        .collect();

    let mut err = Vec::new();
    let code = run_batch_with_io(
        &files,
        false,
        true,
        Some(2),
        AppLanguage::English,
        FailingWriter,
        &mut err,
        detect_path_core,
    );
    assert_eq!(code, 4);
    assert!(String::from_utf8_lossy(&err).contains("io.write_error"));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_batch_worker_panic_on_first_of_80_does_not_hang() {
    let root = make_unit_temp_dir("panic_80");
    let files: Vec<PathBuf> = (0..80)
        .map(|i| {
            let p = root.join(format!("p_{:03}.txt", i));
            std::fs::write(&p, b"hello").unwrap();
            p
        })
        .collect();

    let (done_tx, done_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_batch_with_io(
            &files,
            false,
            true,
            Some(4),
            AppLanguage::English,
            &mut out,
            &mut err,
            |path, _opts| {
                if path.file_name().unwrap().to_string_lossy() == "p_000.txt" {
                    panic!("simulated worker panic on first task");
                }
                Ok(DetectionCore {
                    format_id: Some("txt"),
                    category: "text",
                    container_id: None,
                    identification: kindprobe::Identification::Format,
                    verification: kindprobe::Verification::Structure,
                    inspection: kindprobe::Inspection::Complete,
                    recommended_extension: Some("txt"),
                    accepted_extensions: &["txt"],
                    primary_evidence: None,
                    secondary_evidence: None,
                    warning: None,
                    candidate: None,
                })
            },
        );
        let _ = done_tx.send((code, out, err));
    });

    let (code, out, err) = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("batch run must not hang when first of 80 tasks panics");
    assert_eq!(code, 1);
    let out_str = String::from_utf8_lossy(&out);
    let err_str = String::from_utf8_lossy(&err);
    assert!(
        out_str.contains("batch.worker_panic") || err_str.contains("batch.worker_panic"),
        "must report batch.worker_panic in output or stderr; out={out_str}, err={err_str}"
    );

    let _ = std::fs::remove_dir_all(&root);
}
