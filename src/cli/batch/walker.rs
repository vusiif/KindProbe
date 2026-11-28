use std::collections::VecDeque;
use std::path::PathBuf;

use super::format::error_code_for_io_error;

pub(super) enum WalkEvent {
    File(PathBuf),
    Error {
        path: PathBuf,
        code: &'static str,
        message: String,
    },
}

pub(super) fn next_walk_event(
    work_stack: &mut Vec<(PathBuf, bool)>,
    pending_events: &mut VecDeque<WalkEvent>,
    recursive: bool,
) -> Option<WalkEvent> {
    loop {
        if let Some(ev) = pending_events.pop_front() {
            return Some(ev);
        }

        let (path, is_root) = work_stack.pop()?;
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                return Some(WalkEvent::Error {
                    code: error_code_for_io_error(&e),
                    message: e.to_string(),
                    path,
                });
            }
        };

        let is_symlink_dir = meta.file_type().is_symlink() && path.is_dir();
        if is_symlink_dir {
            continue;
        }

        if meta.is_dir() && (recursive || is_root) {
            match std::fs::read_dir(&path) {
                Ok(rd) => {
                    let mut children: Vec<PathBuf> = Vec::new();
                    let mut dir_errors: Vec<WalkEvent> = Vec::new();
                    for res in rd {
                        match res {
                            Ok(entry) => {
                                let child_path = entry.path();
                                match entry.file_type() {
                                    Ok(ft) => {
                                        // Skip symlinked directories to avoid traversal cycles
                                        if ft.is_symlink() && child_path.is_dir() {
                                            continue;
                                        }
                                        if !recursive && ft.is_dir() {
                                            continue;
                                        }
                                        children.push(child_path);
                                    }
                                    Err(e) => {
                                        dir_errors.push(WalkEvent::Error {
                                            code: error_code_for_io_error(&e),
                                            message: e.to_string(),
                                            path: child_path,
                                        });
                                    }
                                }
                            }
                            Err(e) => {
                                dir_errors.push(WalkEvent::Error {
                                    code: error_code_for_io_error(&e),
                                    message: e.to_string(),
                                    path: path.clone(),
                                });
                            }
                        }
                    }
                    children.sort();
                    for child in children.into_iter().rev() {
                        work_stack.push((child, false));
                    }
                    for err_ev in dir_errors {
                        pending_events.push_back(err_ev);
                    }
                }
                Err(e) => {
                    return Some(WalkEvent::Error {
                        code: error_code_for_io_error(&e),
                        message: e.to_string(),
                        path,
                    });
                }
            }
            continue;
        }

        return Some(WalkEvent::File(path));
    }
}
