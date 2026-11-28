# KindProbe Handoff

## [已完成] (Completed)
- Slimmed `src/model.rs` (860 lines) into `src/model/{mod.rs, core.rs, tables.rs}` with shared invariant validation.
- Slimmed `src/detectors/mod.rs` (858 lines) into `src/detectors/{mod.rs, dmg.rs, slice.rs, stream.rs}` with shared truncated/header helpers.
- Slimmed `src/detectors/signatures.rs` (801 lines) by extracting `src/detectors/modern_binary.rs` and introducing `make_modern_core`.
- Slimmed `src/detectors/zip_ooxml/direct_reader.rs` (533 lines) & `src/detectors/zip_ooxml/mod.rs` (604 lines) by extracting `ooxml_fast.rs` and unifying CD package table matching in `packages.rs` (`check_cd_packages`).
- Slimmed `xml_html.rs` (725 lines) via `xml_subformats.rs`, and split `source_code/{infra_and_langs.rs, specialized_and_styles.rs, devops_and_idl.rs}` with `{infra_configs.rs, specialized_extra.rs, idl_and_diagrams.rs}`.

## [当前状态] (Current State)
- Verification running across all targets.

## [待办与阻塞] (Blockers & Next Steps)
- Auto-commit once checks pass.
