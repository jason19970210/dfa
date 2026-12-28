# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- An offline case workflow shared by MCP and the CLI with evidence IDs,
  digest checks, durable run history, content-addressed objects, row citations,
  search, duplicate matching, typed correlation, timelines and review labels.
- A portable HTML viewer, JSON and CSV export with optional label scoping,
  a five-platform demonstration and public memory comparison tests.
- iOS, Android, macOS, Windows and Linux file readers, including standalone
  browser history snapshots, and macOS memory operations.
- Optional raw image partition, directory and single-file extraction using
  separately installed Sleuth Kit tools. A private single-file alias
  isolates the source from automatic segment discovery. Detected split
  images fail with `disk_split_unsupported`.
- `--help` and `--version` for the CLI.
- Reproducible validation with pinned public images and symbols, known
  limitations and evidence-handling guidance.
- `npm run benchmark` prepares six synthetic inputs, a blank examiner
  worksheet and separate measured answers to 16 tasks from a checkout.
  An independent Python reviewer verifies the observations and scores
  paired examiner worksheets, including reference gaps and differences
  between runs.
- `DISCLAIMER.md`, `SECURITY.md`, this changelog.
- Continuous integration on Linux and macOS.

### Changed

- Volatility now runs with `-q`, so an error is no longer buried in progress
  output. The Volatility arguments are part of `argsHash`, so the same call
  hashes differently from a record written before this change.
- A new custody log is created with mode 0600. Existing logs keep their mode.
- Existing path-based calls keep their own journal and session pages.
  The report limits verification statements to checked journal links.
- `dfa_report_generate` accepts the original filename-only `name` or
  `output` in the configured report directory. Supply exactly one.
  Each finding now requires supporting custody references and a limitation.
- Input hashes are checked before analysis. File identity is checked
  across processing. Large integer output is preserved as decimal text.
- The plugin-existence test is reported as skipped, not passed, when no
  Volatility is configured.
- Warn when `linux.sockstat` returns missing IPv6 addresses. Case run
  pages surface retained notes. Validate complete host-specific socket
  digests as well as a shared comparison on the public Linux sample.
- Updated SDK, Zod and development dependencies. The package includes
  the Python readers, viewer, demo and operating documentation.

### Removed

- `windows.netstat` and `windows.handles` from the plugin allow-list. No tool
  ever exposed them.
- `eval/fixtures/batch1`: hashes and ground truth for memory dumps that are
  no longer available.

## [0.1.0] - 2026-11-12

First public version.

- MCP server exposing 26 Volatility 3 plugins (9 Windows, 17 Linux) as
  tools, run offline through a bounded process runner.
- Hash-chained custody log with verification.
- Self-contained HTML report, written without overwriting existing files.
- Untrusted-content provenance on evidence-derived results, typed errors,
  tool annotations.
- `dfir-investigate` agent skill.
