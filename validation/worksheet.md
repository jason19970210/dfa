# Offline examiner exercise · version 1

Use the six synthetic exports in `inputs/`. Verify each file against the
SHA-256 manifest in `inputs.json` before and after the exercise. Read
the inputs from a protected location. Record any discrepancies and stop
on a mismatch. Keep all processing offline.

## Independent workloads

- **Atlas, tasks A01–A10** covers the two crash reports, Android package
  export, Windows XML events and the smaller Linux journal export in
  `catalog.ndjson`. Treat each crash report's header and capture time
  as distinct timestamps. Count one creation time per Windows event, one
  update time per Android package and one realtime timestamp per Linux
  record. Leave a missing UTC offset unknown.
- **Load, tasks L01–L06** uses only `load.ndjson`, a separate Linux
  journal export. Input line numbers start at 1. A last line without a
  trailing newline is a record. Each `__REALTIME_TIMESTAMP` is a Unix
  microsecond value. Preserve precision and use the interval boundaries
  in the question.

## Record each run

1. Duplicate `worksheet.csv` for each product, version and run. Start
   from a fresh case. Record the operating system, hardware, enabled
   modules, timezone, indexing options and any assistance in your notes.
   Record ingest and indexing duration separately from question time.
2. Use the same exports across products. Document any preprocessing,
   manual reading or secondary program. Keep assisted answers separate
   from answers produced entirely by the tested application.
3. Use a result of **answered**, **unsupported**, **failed** or
   **not run**. Record the observed value and an exact supporting
   reference, such as the input name, line or record ID, field and
   report location. Record the precision displayed by the tool.
   Never substitute zero for a missing result.
4. Repeat with a new case. Retain both worksheets, logs and the scope
   of any filters. Report disagreement between runs. Preserve the
   original files and each output digest.

## Worksheet format

Keep the original column names, questions and task IDs. Save as a UTF-8
comma-separated file with all 16 tasks. Enter the product name, version
and run number (1 or 2) in the corresponding columns. Keep each value
consistent within a file. Enter nonnegative decimal seconds if available.
Leave the answer blank for anything other than `answered`. Include the
date and UTC offset on times, using `Z` for UTC. Preserve fractional
seconds and avoid automatic spreadsheet conversions.

Start the Notes field for each answer with `[native]` if the tested
application alone produced it, or `[assisted]` if a person or another
tool helped. Leave unclassified answers unmarked. Keep exact references
and describe any assistance after the marker.

## Evaluation

An independent reviewer compares the submitted answers to the withheld
key. Treat equivalent UTC representations as equal only when the
reported precision supports the exact instant. Count supported answers,
correct answers, wrong answers, unsupported tasks, errors and omissions
separately. Review evidence references independently. Keep automatic
processing time separate from examiner time. Findings apply only to
these synthetic exports, settings and tasks.
