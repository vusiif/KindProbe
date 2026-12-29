> [!NOTE]
> **已归档（`toss-integration` 分支历史交接，2026-12-25 / `506f8aa`）**  
> 本文件记录的是旧 `toss-integration` 分支状态，其中提及的 `docs/TOSS_INTEGRATION_DELIVERY.md` 等文件不在当前 `main` 分支上。  
> 当前 `main` 分支（`001c112`）的主线交接文档请查阅 [`.agents/progress/HANDOFF.md`](progress/HANDOFF.md) 及最新全量审查报告 [`research/project-review-2026-12-29.md`](../research/project-review-2026-12-29.md)。

# KindProbe `toss-integration` Handoff

## [已完成] (Completed)
- **Phase 1–2 (Contract & Pruning)**: Established `toss-core` feature (`default-features = false, features = ["toss-core"]`), gated CLI/report/`serde`/`serde_json` and non-Toss detectors (`text`, `rules`) behind `full-detectors`/`report`/`cli`, retained `flate2` for `zip_ooxml`, and verified 0 diffs across all 21 Toss formats.
- **Phase 3 (I/O & Latency Optimization)**: Implemented sector-aligned `BufReader` for CFB (`-99.6%` reads on `synth_512k_doc.doc`, `22.8x` faster), EPUB direct fast path (`-80.8%` reads on `synth.epub`), and ZIP CD overlap reuse (`0 B` duplicate on large ZIPs).
- **Phase 4 (Dual-Platform Toss A/B)**: Verified Toss `2083869f` on Windows MSVC x64 (`toss.exe` `-495,104 B` / `-2.0%`, targeted/full/no-default PASS) and Linux x86_64 (`101` targeted, `343` `--all-features`, `144` `--no-default-features`, release check PASS).
- **Phase 5 (Delivery Report)**: Aggregated final delivery report in `docs/TOSS_INTEGRATION_DELIVERY.md` and `.agents/reports/doc_log_latest.md`.

## [当前状态] (Current State)
- `toss-integration` branch holds all verified uncommitted changes ready for review and commit.
- Toss reference repositories remain clean (`Cargo.toml` / `Cargo.lock` restored).

## [待办与阻塞] (Blockers & Next Steps)
- **Commit & Pin**: Review and commit `toss-integration` in `KindProbe`, then update Toss `Cargo.toml` (`rev = "<COMMIT_SHA>"`, `default-features = false, features = ["toss-core"]`) and `Cargo.lock`.
- **MSRV 1.92 CI Check**: Local verification ran on `rustc 1.99.x`; run Toss CI on Rust `1.92` before final merge.
