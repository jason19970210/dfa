# Working a case

A case holds the evidence registry, analyses, citations and review exports.
Use a dedicated, protected local directory for `DFA_HOME`, read-only
storage for acquired files, and a separate place to keep trusted digests.
Anyone able to read the case directory can read its retained evidence data.

## From acquired file to finding

The following example uses a shell with `jq` for JSON construction and a
standalone `journalctl -o json` export. Replace the two directories and
supply the SHA-256 recorded by your acquisition process. For a training
run use [the demo](../README.md#try-a-case), which needs no external files.

```bash
export DFA_HOME=/cases/example/analysis
export DFA_EVIDENCE_DIR=/cases/example/acquired
export DFA_PYTHON_BIN="$PWD/.venv/bin/python"
export INPUT="$DFA_EVIDENCE_DIR/journal.ndjson"
export EXPECTED_SHA256=REPLACE_WITH_ACQUISITION_DIGEST
dfa_case_command() { node dist/main.js case "$1" -; }

case_id=$(jq -n '{title:"System log review",examiner:"Examiner A"}' |
  dfa_case_command create | jq -er .caseId)

evidence_id=$(jq -n --arg c "$case_id" --arg path "$INPUT" --arg sha "$EXPECTED_SHA256" \
  '{caseId:$c,kind:"artifact_file",target:"linux",path:$path,expectedSha256:$sha}' |
  dfa_case_command register | jq -er .evidenceId)

run_id=$(jq -n --arg c "$case_id" --arg e "$evidence_id" \
  '{caseId:$c,evidenceId:$e,operation:"dfa_linux_journal"}' |
  dfa_case_command analyze | jq -er .runId)

jq -n --arg c "$case_id" --arg r "$run_id" \
  '{caseId:$c,runId:$r,limit:20}' | dfa_case_command view
```

For an unverified original you can omit `expectedSha256`. The resulting
`hashStatus` is `established`. A match against a supplied digest records
`matched`. Optional `acquired` fields are `by`, `at` (ISO with offset),
`tool` and `source`. Confirm that the factual acquisition record agrees
with the entry. The examiner supplies this information.

Read the record before making a claim. The next commands assume the first
record exists and the examiner has confirmed the observation. Use a
returned row path verbatim. A path of `[3,2]` identifies the third child of
the fourth top-level row, with indexing starting at zero.

```bash
jq -n --arg c "$case_id" --arg r "$run_id" \
  '{caseId:$c,reference:{runId:$r,rowPath:[0]},label:"Reviewed"}' | dfa_case_command tag

jq -n --arg c "$case_id" --arg r "$run_id" \
  '{caseId:$c,kind:"observation",references:[{runId:$r,rowPath:[0]}],
    text:"The export contains a journal record with a realtime timestamp.",
    limitation:"Its relationship to an independent clock has not been established."}' |
  dfa_case_command finding

tip=$(jq -n --arg c "$case_id" '{caseId:$c,rehashSources:true}' |
  dfa_case_command verify | jq -er 'select(.ok == true) | .tipHash')

jq -n --arg c "$case_id" --arg tip "$tip" \
  '{caseId:$c,expectedTip:$tip,format:"html",label:"Reviewed"}' |
  dfa_case_command export
```

Check every command's exit status before continuing. Preserve `tipHash`,
the returned report `sha256`, the software version and the acquisition
digests independently. A later journal append changes the tip. To verify
a recipient's copy of an export, compare `shasum -a 256 /path/to/export` to
the digest received through a separate trusted channel before opening it.

With `rehashSources`, `sourceCheck` counts all checked, matched and failed
sources and identifies up to 100 failures by evidence ID and code. A missing
file does not suppress checks on the remaining files. Verification leaves
the journal unchanged. A concurrent change to the case returns
`case_snapshot_changed`. Recheck with the appropriate checkpoint.

## Review queries

The CLI and MCP accept the same argument object. Substitute the actual IDs
and add `caseId` to every query below.

| Action | Additional JSON fields | Interpretation |
|---|---|---|
| `search` | `{"query":"catalog","target":"linux"}` | Case-insensitive substring of normalized row JSON, including field names |
| `search` | `{"filter":{"column":"pid","equals":"42"}}` | Exact match with the same type. The string differs from the number |
| `timeline` | `{"from":"2025-04-19T09:35:00Z","to":"2025-04-19T10:00:00Z"}` | Includes the start and excludes the end |
| `correlate` | `{"left":{"runId":"<one>","column":"host"},"right":{"runId":"<two>","column":"host"}}` | Typed equality of nonempty scalar values, with up to 20 references per side per group |
| `hashes` | `{}` | Groups of registered sources or derived files with the same SHA-256 |
| `hashes` | `{"hashes":["<64 hex characters>"]}` | Match registered SHA-256 values. Rehash sources to check their current contents |
| `verify` | `{"expectedTip":"<64 hex characters>","rehashSources":true}` | Compare a trusted checkpoint and re-read every source |
| `export` | `{"label":"Reviewed","format":"json"}` | Selected rows, their review tags, applicable source metadata and findings whose citations all fall in the selection |

- `analyze` and the disk actions return the first page. Send their `next`
  to `view`. For `view`, `search`, `timeline`, `hashes` and `correlate` repeat
  the **same action** with the entire `next` object until it is absent.
  `case_snapshot_changed` means the journal changed. Start that query again.
- A page can contain a `rowFragment` in place of a large item. Concatenate
  consecutive fragments for the same offset, in order, and JSON-parse once.
  Check `notes` for limitations on the run, including missing IPv6
  addresses from `linux.sockstat`. Recheck those sockets on a Linux host.
  Pages contain up to 200 items within a 48 KiB row budget. Totals include
  child records. The initial run response requests up to 50 rows.
- Timelines use supported timestamp fields, keeping the original value,
  basis, precision and row reference. Multiple timestamp fields on one row
  can produce multiple events. Times without a known offset appear last and
  are excluded from UTC ranges. Never infer a device offset from the host.
- A matching field or digest cannot establish who performed an action.
  Check clocks, filters, capture times, omissions and competing explanations.
- HTML is a read-only snapshot. **Print report** prints the exported scope
  including cited rows. Interactive filters do not narrow the printout.
  Choose a label at export to limit disclosure. CSV contains rows only.
  Review even a selected report for sensitive data before distribution.

## Disk examination

Install [The Sleuth Kit](https://www.sleuthkit.org/sleuthkit/) separately.
Set `DFA_TSK_BIN_DIR` to its absolute bin directory or put the tools on the
executable path. Check `sleuthKit` with an unfiltered `dfa_doctor`.

Use a single, complete raw file. The disk engine may automatically join
adjacent files with specific names. DFA isolates its input and returns
`disk_split_unsupported` when it detects a potential second segment such
as `image.002` next to `image.001`. Preserve the original files. Use a
separately prepared and verified single-file export. An absent second
segment cannot establish that the supplied file is complete.

1. Register a raw file as `disk_image`. Use `partitions` with `caseId`,
   `evidenceId` and the known `sectorSize`, default 512 bytes. Choose a
   partition rather than a metadata or unallocated row. A filesystem-only
   image can begin at sector zero and lack a partition table.
2. Use `disk-list` with the same IDs and `sectorSize` plus an explicit
   `filesystem` (`fat`, `ntfs` or `ext`) and `startSector`. Offsets are
   sectors. For a subdirectory, pass its exact `directoryId`. FAT file
   times lack a known offset. Displayed precision is limited by `fls`.
3. Use `disk-extract` with the same case and evidence IDs, the
   `listingRunId` and the **string** `fileId` of one regular entry. NTFS
   stream IDs include the attribute and stream components. The maximum
   `maxBytes` is 67,108,864. Ambiguous or reallocated IDs are refused.
4. Check `derived.sha256`, its parent and locator. The returned
   `derived.evidenceId` works with compatible file operations. No
   evidence-supplied name becomes a destination path. A deleted entry's
   recovered bytes may be incomplete or may have been reused.

See [the test protocol](../VALIDATION.md) for reproducible examples.

## Recovery

An active case writer blocks a second writer. The next mutation can reclaim
a local lock with a demonstrably dead PID and mark unfinished runs
`interrupted`. Unknown, active or foreign owners require investigation.
Preserve a damaged journal and unreferenced objects before any intervention.
DFA does not repair a torn journal or silently discard incomplete work.
A process restart loses in-memory rollback checkpoints. Check the tip saved
outside the case before relying on a reopened investigation.
