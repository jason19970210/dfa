# Commercial workflow comparison

This is a comparison of documented workflows. The evidence for DFA is in
[the validation protocol](../VALIDATION.md) and [executable case example](../examples/demo.mjs).
No commercial application was run against the same samples. There are no
comparative claims about speed, recovery rate, detection, admissibility or
total cost.

| Examiner task | Commercial reference | DFA in this branch | Remaining work |
|---|---|---|---|
| Collect and preserve sources | [OpenText Forensic, formerly EnCase](https://www.opentext.com/products/forensic) covers acquisition and analysis | Register externally acquired regular files. Record acquisition details, verify SHA-256, log changes and keep source IDs across runs. | No device acquisition, hardware write blocking, imaging or validation of a collector |
| Examine files on a disk | [X-Ways Forensics](https://www.x-ways.net/forensics/) describes filesystem analysis and deleted files | List raw partition sector ranges and directory entries. Extract a bounded file or NTFS stream from a specific verified listing. Inspect its parent and digest. | No E01 or EX01 decoding, RAID, carving, unallocated-space search, comprehensive filesystem matrix or recovery guarantee |
| Identify repeated content | [X-Ways Forensics](https://www.x-ways.net/forensics/) describes hash databases | Check a supplied SHA-256 set against registered sources and derived files. Group duplicates without merging source records. | No bundled known-file database, whole-image hashing index or fuzzy comparison |
| Reconstruct an event sequence | [Magnet Axiom Timeline Explorer](https://www.magnetforensics.com/resources/using-the-new-timeline-explorer-in-magnet-axiom-3-0/) | Combine selected log, browser, crash, memory and filesystem time fields. Retain precision and timezone basis. Filter an explicit UTC interval and follow each result back to its row. | No automatic clock reconciliation, parser for every artifact type or automatic interpretation of a gap |
| Investigate a shared value | [Magnet Axiom Connections](https://www.magnetforensics.com/blog/axiom-connections-qa-part-1/) | Join typed values from two runs, inspect references, or find equal fields across an exported selection. | No entity resolution, identity attribution, multi-hop graph or automatic causal links |
| Hand off review | [Magnet Portable Case](https://www.magnetforensics.com/blog/the-power-of-portable-case-unleashing-evidence-discovery-for-all-investigators/) and [X-Ways evidence containers](https://www.x-ways.net/investigator/evidence_file_container.html) | Export a standalone read-only HTML snapshot with interactive review, labelled subsets, JSON or CSV. Print findings with the cited rows. | No native evidence container, export encryption, offline edits, reviewer synchronization or access revocation |
| Explain and reproduce a result | [OpenText Forensic](https://www.opentext.com/products/forensic) describes examiner review and reporting | Record the analysis arguments, engine information, source and output digests. Reopen rows without reanalysis, cite checked row hashes, verify external checkpoints and separate observations from hypotheses. | No independent validation of all parsers, attested time, signing infrastructure, multi-user audit service or support guarantee |

## Run a common exercise

Use [the examiner exercise](../VALIDATION.md#examiner-exercise) to
prepare two workloads, a fixed input manifest and a 16-question worksheet.
Give each reviewer the same files and a blank form. Keep the answer key
and DFA working cases separate. Use authorized installations of each
application and retain the version, settings, references and elapsed time
for both runs. [Score the two worksheets](../VALIDATION.md#score-the-worksheets)
and review references separately. Report untreated inputs, assisted
answers and inconsistent results separately. These are exported-artifact tasks. They cannot
measure device acquisition, recovery rates or coverage of native formats.

## What to measure next

1. **Repeatability.** Use the same immutable inputs on each supported host
   and retain versioned expectations. Track differences by field, row count,
   ancestry, timestamp and source association. Investigate failed runs.
2. **Recovery quality.** Measure extracted bytes against independently
   known originals across filesystems, fragmented, reused and truncated
   examples. Include false associations and refusals.
3. **Coverage.** Establish platform and version-specific cases, including
   real, redistributable mobile and macOS samples, before expanding format
   claims. Preserve expected negatives and incomplete acquisitions.
4. **Scale and review.** Measure wall time, peak memory, disk use, search
   latency, export limits and examiner agreement on identical workloads.
   Test corruption recovery and separate reviewer access before relying on
   multi-user or long-lived storage.
5. **Independent comparison.** An authorized lab with the relevant licenses
   should run the same dataset and task definitions on each product, document
   settings and blind the reviewer to the producing tool where feasible.
   A row count alone cannot measure forensic accuracy.
