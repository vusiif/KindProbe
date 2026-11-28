use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Condvar, Mutex};

use super::super::i18n::AppLanguage;
use super::format::format_error_record;

struct QueueState<T> {
    items: VecDeque<T>,
    closed: bool,
    capacity: usize,
}

pub(super) struct BoundedWorkQueue<T> {
    state: Mutex<QueueState<T>>,
    not_empty: Condvar,
    not_full: Condvar,
}

impl<T> BoundedWorkQueue<T> {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(QueueState {
                items: VecDeque::with_capacity(capacity.max(1)),
                closed: false,
                capacity: capacity.max(1),
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
        }
    }

    pub(super) fn push(&self, item: T) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while guard.items.len() >= guard.capacity && !guard.closed {
            guard = self.not_full.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        if guard.closed {
            return false;
        }
        guard.items.push_back(item);
        self.not_empty.notify_one();
        true
    }

    pub(super) fn pop(&self) -> Option<T> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while guard.items.is_empty() && !guard.closed {
            guard = self
                .not_empty
                .wait(guard)
                .unwrap_or_else(|e| e.into_inner());
        }
        let item = guard.items.pop_front();
        if item.is_some() {
            self.not_full.notify_one();
        }
        item
    }

    pub(super) fn close(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }
}

struct WindowState {
    in_flight: usize,
    max_in_flight: usize,
    closed: bool,
}

pub(super) struct InFlightWindow {
    state: Mutex<WindowState>,
    available: Condvar,
}

impl InFlightWindow {
    pub(super) fn new(max_in_flight: usize) -> Self {
        Self {
            state: Mutex::new(WindowState {
                in_flight: 0,
                max_in_flight: max_in_flight.max(1),
                closed: false,
            }),
            available: Condvar::new(),
        }
    }

    pub(super) fn acquire(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while guard.in_flight >= guard.max_in_flight && !guard.closed {
            guard = self
                .available
                .wait(guard)
                .unwrap_or_else(|e| e.into_inner());
        }
        if guard.closed {
            return false;
        }
        guard.in_flight += 1;
        true
    }

    pub(super) fn release(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.available.notify_one();
    }

    pub(super) fn close(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        self.available.notify_all();
    }
}

pub(super) struct BatchTask {
    pub(super) seq: usize,
    pub(super) path: PathBuf,
}

pub(super) struct ProcessedItem {
    pub(super) seq: usize,
    pub(super) id_inc: usize,
    pub(super) unk_inc: usize,
    pub(super) err_inc: usize,
    pub(super) out_bytes: Vec<u8>,
    pub(super) err_bytes: Vec<u8>,
}

pub(super) struct QueueCloseGuard<'a>(pub(super) &'a BoundedWorkQueue<BatchTask>);
impl Drop for QueueCloseGuard<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

pub(super) struct TaskPanicGuard<'a> {
    pub(super) seq: usize,
    pub(super) path: PathBuf,
    pub(super) completed: bool,
    pub(super) tx: &'a mpsc::Sender<ProcessedItem>,
    pub(super) work_queue: &'a BoundedWorkQueue<BatchTask>,
    pub(super) in_flight: &'a InFlightWindow,
    pub(super) panicked: &'a AtomicUsize,
    pub(super) jsonl_mode: bool,
    pub(super) lang: AppLanguage,
}

impl Drop for TaskPanicGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.panicked.fetch_add(1, Ordering::SeqCst);
            self.work_queue.close();
            self.in_flight.close();
            let mut out_bytes = Vec::new();
            let mut err_bytes = Vec::new();
            let path_str = self.path.to_string_lossy();
            let _ = format_error_record(
                &path_str,
                "batch.worker_panic",
                "worker thread panicked during detection",
                self.jsonl_mode,
                self.lang,
                &mut out_bytes,
                &mut err_bytes,
            );
            let _ = self.tx.send(ProcessedItem {
                seq: self.seq,
                id_inc: 0,
                unk_inc: 0,
                err_inc: 1,
                out_bytes,
                err_bytes,
            });
        }
    }
}
