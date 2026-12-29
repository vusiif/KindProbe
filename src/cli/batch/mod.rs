mod format;
mod queue;
#[cfg(test)]
mod tests;
mod walker;

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, BufWriter, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Instant;

use kindprobe::budget::DetectOptions;
use kindprobe::facts::inspect_encoding_facts_path;
use kindprobe::model::DetectError;
#[cfg(test)]
use kindprobe::DetectionCore;
use kindprobe::{detect_path, detect_path_core};

use super::i18n::AppLanguage;
use format::{format_detect_result, format_error_record, report_write_error, BatchReport};
use queue::{
    BatchTask, BoundedWorkQueue, InFlightWindow, ProcessedItem, QueueCloseGuard, TaskPanicGuard,
};
use walker::{next_walk_event, WalkEvent};

fn emit_processed_item(
    item: ProcessedItem,
    out: &mut impl Write,
    err_out: &mut impl Write,
    identified: &mut usize,
    unknown: &mut usize,
    errors: &mut usize,
    total_files: &mut usize,
) -> io::Result<()> {
    *total_files += 1;
    *identified += item.id_inc;
    *unknown += item.unk_inc;
    *errors += item.err_inc;

    if !item.out_bytes.is_empty() {
        out.write_all(&item.out_bytes)?;
    }
    if !item.err_bytes.is_empty() {
        err_out.write_all(&item.err_bytes)?;
    }
    Ok(())
}

pub(crate) enum BatchOutput {
    Text,
    Jsonl,
    JsonlReport,
    FactsText,
    FactsJsonl,
}

pub(crate) fn run_batch(
    paths: &[PathBuf],
    recursive: bool,
    output: BatchOutput,
    jobs: Option<usize>,
    lang: AppLanguage,
) -> i32 {
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let out = BufWriter::with_capacity(64 * 1024, stdout.lock());
    let mut err_out = stderr.lock();
    match output {
        BatchOutput::JsonlReport => run_batch_with_io(
            paths,
            recursive,
            true,
            jobs,
            lang,
            out,
            &mut err_out,
            detect_path,
        ),
        BatchOutput::Text | BatchOutput::Jsonl => run_batch_with_io(
            paths,
            recursive,
            matches!(output, BatchOutput::Jsonl),
            jobs,
            lang,
            out,
            &mut err_out,
            detect_path_core,
        ),
        BatchOutput::FactsText | BatchOutput::FactsJsonl => run_batch_with_io(
            paths,
            recursive,
            matches!(output, BatchOutput::FactsJsonl),
            jobs,
            lang,
            out,
            &mut err_out,
            inspect_encoding_facts_path,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_batch_with_io<F, R, WOut, WErr>(
    paths: &[PathBuf],
    recursive: bool,
    jsonl_mode: bool,
    jobs: Option<usize>,
    lang: AppLanguage,
    mut out: WOut,
    err_out: &mut WErr,
    detector: F,
) -> i32
where
    F: Fn(&Path, &DetectOptions) -> Result<R, DetectError> + Sync,
    R: BatchReport,
    WOut: Write,
    WErr: Write,
{
    let start = Instant::now();
    let options = DetectOptions::default();

    let mut total_files: usize = 0;
    let mut identified: usize = 0;
    let mut unknown: usize = 0;
    let mut errors: usize = 0;
    let mut write_failed = false;
    let mut worker_panicked = false;

    let default_jobs = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 8);
    let requested_jobs = jobs.unwrap_or(default_jobs).clamp(1, 16);
    let single_regular_file_fast = paths.len() == 1 && !paths[0].is_dir();

    if requested_jobs <= 1 || single_regular_file_fast {
        let mut work_stack: Vec<(PathBuf, bool)> =
            paths.iter().rev().map(|p| (p.clone(), true)).collect();
        let mut pending_events = VecDeque::new();
        let mut line_out = Vec::with_capacity(256);
        let mut line_err = Vec::with_capacity(256);

        while let Some(ev) = next_walk_event(&mut work_stack, &mut pending_events, recursive) {
            line_out.clear();
            line_err.clear();
            let (id_inc, unk_inc, err_inc, format_res) = match ev {
                WalkEvent::File(path) => {
                    let res = detector(&path, &options);
                    match format_detect_result(
                        &path,
                        res,
                        jsonl_mode,
                        lang,
                        &mut line_out,
                        &mut line_err,
                    ) {
                        Ok((i, u, e)) => (i, u, e, Ok(())),
                        Err(e) => (0, 0, 1, Err(e)),
                    }
                }
                WalkEvent::Error {
                    path,
                    code,
                    message,
                } => {
                    let path_str = path.to_string_lossy();
                    let fmt_res = format_error_record(
                        &path_str,
                        code,
                        &message,
                        jsonl_mode,
                        lang,
                        &mut line_out,
                        &mut line_err,
                    );
                    (0, 0, 1, fmt_res)
                }
            };

            if let Err(e) = format_res {
                report_write_error(&e, lang, err_out);
                write_failed = true;
                break;
            }

            let item = ProcessedItem {
                seq: total_files,
                id_inc,
                unk_inc,
                err_inc,
                out_bytes: std::mem::take(&mut line_out),
                err_bytes: std::mem::take(&mut line_err),
            };
            if let Err(e) = emit_processed_item(
                item,
                &mut out,
                err_out,
                &mut identified,
                &mut unknown,
                &mut errors,
                &mut total_files,
            ) {
                report_write_error(&e, lang, err_out);
                write_failed = true;
                break;
            }
            if jsonl_mode && total_files == 1 {
                if let Err(e) = out.flush() {
                    report_write_error(&e, lang, err_out);
                    write_failed = true;
                    break;
                }
            }
        }
    } else {
        let num_threads = requested_jobs;
        let max_in_flight = (num_threads * 8).max(32);
        let work_queue = BoundedWorkQueue::<BatchTask>::new((num_threads * 4).max(16));
        let in_flight = InFlightWindow::new(max_in_flight);
        let (result_tx, result_rx) = mpsc::channel::<ProcessedItem>();

        let work_queue_ref = &work_queue;
        let in_flight_ref = &in_flight;
        let options_ref = &options;
        let detector_ref = &detector;
        let panic_count = AtomicUsize::new(0);
        let panic_count_ref = &panic_count;

        let join_panics = std::thread::scope(|s| {
            let producer_tx = result_tx.clone();
            let producer_handle = s.spawn(move || {
                let _close_guard = QueueCloseGuard(work_queue_ref);
                let mut work_stack: Vec<(PathBuf, bool)> =
                    paths.iter().rev().map(|p| (p.clone(), true)).collect();
                let mut pending_events = VecDeque::new();
                let mut next_seq = 0usize;

                while let Some(ev) =
                    next_walk_event(&mut work_stack, &mut pending_events, recursive)
                {
                    if !in_flight_ref.acquire() {
                        break;
                    }
                    let seq = next_seq;
                    next_seq += 1;
                    match ev {
                        WalkEvent::File(path) => {
                            if !work_queue_ref.push(BatchTask { seq, path }) {
                                in_flight_ref.release();
                                break;
                            }
                        }
                        WalkEvent::Error {
                            path,
                            code,
                            message,
                        } => {
                            let mut out_bytes = Vec::new();
                            let mut err_bytes = Vec::new();
                            let path_str = path.to_string_lossy();
                            let _ = format_error_record(
                                &path_str,
                                code,
                                &message,
                                jsonl_mode,
                                lang,
                                &mut out_bytes,
                                &mut err_bytes,
                            );
                            if producer_tx
                                .send(ProcessedItem {
                                    seq,
                                    id_inc: 0,
                                    unk_inc: 0,
                                    err_inc: 1,
                                    out_bytes,
                                    err_bytes,
                                })
                                .is_err()
                            {
                                in_flight_ref.release();
                                break;
                            }
                        }
                    }
                }
            });

            let mut worker_handles = Vec::with_capacity(num_threads);
            for _ in 0..num_threads {
                let worker_tx = result_tx.clone();
                worker_handles.push(s.spawn(move || {
                    while let Some(task) = work_queue_ref.pop() {
                        let mut guard = TaskPanicGuard {
                            seq: task.seq,
                            path: task.path,
                            completed: false,
                            tx: &worker_tx,
                            work_queue: work_queue_ref,
                            in_flight: in_flight_ref,
                            panicked: panic_count_ref,
                            jsonl_mode,
                            lang,
                        };
                        let mut out_bytes = Vec::with_capacity(160);
                        let mut err_bytes = Vec::new();
                        let res = catch_unwind(AssertUnwindSafe(|| {
                            detector_ref(&guard.path, options_ref)
                        }));
                        let (id_inc, unk_inc, err_inc, panicked_now) = match res {
                            Ok(det_res) => match format_detect_result(
                                &guard.path,
                                det_res,
                                jsonl_mode,
                                lang,
                                &mut out_bytes,
                                &mut err_bytes,
                            ) {
                                Ok((i, u, e)) => (i, u, e, false),
                                Err(e) => {
                                    let _ = writeln!(err_bytes, "Error [io.write_error]: {}", e);
                                    (0, 0, 1, false)
                                }
                            },
                            Err(_) => {
                                panic_count_ref.fetch_add(1, Ordering::SeqCst);
                                work_queue_ref.close();
                                in_flight_ref.close();
                                let path_str = guard.path.to_string_lossy();
                                let _ = format_error_record(
                                    &path_str,
                                    "batch.worker_panic",
                                    "worker thread panicked during detection",
                                    jsonl_mode,
                                    lang,
                                    &mut out_bytes,
                                    &mut err_bytes,
                                );
                                (0, 0, 1, true)
                            }
                        };
                        guard.completed = true;
                        if worker_tx
                            .send(ProcessedItem {
                                seq: guard.seq,
                                id_inc,
                                unk_inc,
                                err_inc,
                                out_bytes,
                                err_bytes,
                            })
                            .is_err()
                            || panicked_now
                        {
                            break;
                        }
                    }
                }));
            }
            drop(result_tx);

            let mut next_expected_seq = 0usize;
            let mut pending: BTreeMap<usize, ProcessedItem> = BTreeMap::new();
            let mut flushed_first = false;

            while let Ok(item) = result_rx.recv() {
                pending.insert(item.seq, item);
                while let Some(ready) = pending.remove(&next_expected_seq) {
                    in_flight_ref.release();
                    if let Err(e) = emit_processed_item(
                        ready,
                        &mut out,
                        err_out,
                        &mut identified,
                        &mut unknown,
                        &mut errors,
                        &mut total_files,
                    ) {
                        report_write_error(&e, lang, err_out);
                        write_failed = true;
                        work_queue_ref.close();
                        in_flight_ref.close();
                        break;
                    }
                    next_expected_seq += 1;
                }

                if write_failed {
                    break;
                }

                // Drain any already-queued items before flushing so live consumers see the first
                // line immediately without starving under a burst.
                while let Ok(more) = result_rx.try_recv() {
                    pending.insert(more.seq, more);
                    while let Some(ready) = pending.remove(&next_expected_seq) {
                        in_flight_ref.release();
                        if let Err(e) = emit_processed_item(
                            ready,
                            &mut out,
                            err_out,
                            &mut identified,
                            &mut unknown,
                            &mut errors,
                            &mut total_files,
                        ) {
                            report_write_error(&e, lang, err_out);
                            write_failed = true;
                            work_queue_ref.close();
                            in_flight_ref.close();
                            break;
                        }
                        next_expected_seq += 1;
                    }
                    if write_failed {
                        break;
                    }
                }
                if write_failed {
                    break;
                }

                if jsonl_mode && (!flushed_first || next_expected_seq > 0) {
                    if !flushed_first && next_expected_seq > 0 {
                        flushed_first = true;
                        if let Err(e) = out.flush() {
                            report_write_error(&e, lang, err_out);
                            write_failed = true;
                            work_queue_ref.close();
                            in_flight_ref.close();
                            break;
                        }
                    } else if next_expected_seq > 0 && pending.is_empty() {
                        if let Err(e) = out.flush() {
                            report_write_error(&e, lang, err_out);
                            write_failed = true;
                            work_queue_ref.close();
                            in_flight_ref.close();
                            break;
                        }
                    }
                }
            }

            if write_failed {
                drop(result_rx);
            }

            let mut panics = 0usize;
            if producer_handle.join().is_err() {
                panics += 1;
            }
            for handle in worker_handles {
                if handle.join().is_err() {
                    panics += 1;
                }
            }
            panics
        });

        let worker_panics = panic_count.load(Ordering::SeqCst) + join_panics;
        if worker_panics > 0 {
            worker_panicked = true;
            errors += join_panics;
            let _ = match lang {
                AppLanguage::Chinese => writeln!(
                    err_out,
                    "错误 [batch.worker_panic]: {} 个批处理工作线程异常终止",
                    worker_panics
                ),
                AppLanguage::English => writeln!(
                    err_out,
                    "Error [batch.worker_panic]: {} batch worker thread(s) panicked",
                    worker_panics
                ),
            };
        }
    }

    if !write_failed {
        if let Err(e) = out.flush() {
            report_write_error(&e, lang, err_out);
            write_failed = true;
        }
    }

    if !jsonl_mode {
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let rate = if elapsed_ms > 0.0 {
            (total_files as f64) / (elapsed_ms / 1000.0)
        } else {
            0.0
        };
        let _ = match lang {
            AppLanguage::Chinese => writeln!(
                err_out,
                "已扫描 {} 个文件，耗时 {:.2} ms ({:.0} files/s)：已识别 {}，未知 {}，错误 {}",
                total_files, elapsed_ms, rate, identified, unknown, errors
            ),
            AppLanguage::English => writeln!(
                err_out,
                "Scanned {} files in {:.2} ms ({:.0} files/s): {} identified, {} unknown, {} errors",
                total_files, elapsed_ms, rate, identified, unknown, errors
            ),
        };
    }

    if write_failed {
        4
    } else if worker_panicked {
        1
    } else if errors > 0 && identified == 0 && unknown == 0 {
        4
    } else {
        0
    }
}
