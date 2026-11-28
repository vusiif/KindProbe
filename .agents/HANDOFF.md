# KindProbe Handoff

## [已完成] (Completed)
- Split monolithic `src/cli/batch.rs` (1,183 lines) into focused submodules under `src/cli/batch/`: `mod.rs`, `format.rs`, `queue.rs`, `walker.rs`, and `tests.rs`.
- Extracted `src/detectors/zip_ooxml/apk_manifest.rs` from `src/detectors/zip_ooxml/packages.rs` (shrinking `packages.rs` from 593 lines to ~140 lines).
- Deduplicated `probe_signatures` in `src/detectors/signatures.rs` to delegate directly to `probe_signatures_core`, removing ~250 lines of duplicated dispatch logic.

## [当前状态] (Current State)
- Full fmt / clippy / test verification running on slimmed layout.

## [待办与阻塞] (Blockers & Next Steps)
- Continue slimming other large modules (`src/detectors/mod.rs`, `src/model.rs`, etc.) or push when requested.
