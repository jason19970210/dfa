# Architecture

DFA exposes a local stdio MCP server and a CLI. It has two storage
models. A path-based analysis appends metadata to the shared journal and
keeps rows in a bounded session cache. A case registers evidence, writes
its own journal and keeps engine output on disk. A case export never
draws rows from another case or from the shared journal.

## Execution

```text
MCP client                    CLI case actions
    | stdio                         | in-memory MCP
    +-------------------------------+
                    |
            src/server/index.ts
             /               \
   session results         case tools
             \               /       \
           operations.ts             disk/adapter.ts
              /      \                       |
    Python readers    Volatility 3     mmls / fls / icat
```

1. `src/targets.ts` describes the five evidence platforms. The operation
   registry combines the memory and artifact catalogs. The same allowlist
   selects a reader for direct and case analyses. `src/case/catalog.ts`
   maps case CLI actions to registered tools. Integration tests compare
   discovery and documentation against MCP's actual list.
2. Validate the schema, operation, source kind, declared target and any
   optional filter. An evidence path must be absolute, resolve to a regular
   file and satisfy `DFA_EVIDENCE_DIR` when configured. The resolved path
   is passed to the engine. A derived file is addressed only by its hash
   inside the originating case.
3. `VerifiedEvidence` hashes the file before analysis and compares an
   expected digest when supplied. It checks device, inode, size, modification
   and change times around hashing and analysis. A case creates a fresh
   verifier for each run. Path-based calls may reuse a digest while
   identity and metadata match. Engines open paths independently. Use
   read-only storage with trusted parent directories.
4. `runCommand` and `runBinary` spawn argument arrays without a shell.
   Output caps, timeouts, cancellation, process-group termination and
   pipe-drain checks bound execution. Linux can apply address-space limits
   via `prlimit`. These measures do not provide a sandbox. One analysis
   runs per server at a time. Stdio EOF, SIGTERM and SIGINT close the MCP
   server so its active requests can cancel their child processes and
   record terminal events. A hard kill can still require case recovery.
   Keep the engines and their environment trusted.
5. A result has parsed rows, columns, source and execution information.
   Volatility JSON handling preserves unsafe integers as decimal strings
   and validates child arrays. Invalid and oversized output fails the run.
   A successful empty array is distinguishable from failure.

### Engines

- The standalone Python process runs with `-I -S -B`. Bundled readers use
  the standard library. SQLite readers reject companion files and use
  read-only immutable connections with trusted schema disabled. They
  expect an examiner-prepared consistent snapshot. Supported browser
  schemas return visits and a restricted projection of web locations.
- Volatility runs with `--offline`, its own cache under `DFA_HOME`,
  configured local symbols, an allowed plugin and optional validated PID.
  The help probe checks availability. It cannot predict whether symbols
  will match. No network sandbox is installed by DFA.
- The optional Sleuth Kit adapter uses `mmls`, `fls` and `icat` with raw
  input, explicit sector geometry, a fixed locale and UTC process timezone.
  TSK can discover neighboring segments from a filename even in raw mode.
  DFA checks for known second segments before and after the call. It gives
  TSK a temporary, randomly named `.raw` symlink inside the private case
  directory pointing to the verified file. The manifest records this alias
  in the actual arguments. The evidence ID identifies the original source.
  The alias is removed after the invocation. A hard kill may leave a link.
  FAT wall times remain unresolved. The adapter checks file ID uniqueness,
  declared size, entry type and reallocation status in a previously retained
  listing. Extraction stores bytes under their SHA-256. A recovered
  filename is always display data.

## Case storage

```text
DFA_HOME/cases/c_<random hex>/
  journal.jsonl              ordered case events
  objects/<sha256>           stdout, canonical rows, manifests, derived files
  exports/<random>.<format>  new HTML, JSON or CSV snapshots
  writer.lock                only while a mutation is active
```

Case directories use mode 0700 and new files use 0600, subject to the
host umask. Storage is unencrypted. Create a case only on a protected
local volume. An input can be read via its original path on later runs.
The registry does not copy original evidence. Deleting case storage can
destroy the only retained outputs and derived files.

- Creation writes the versioned header. Registration records origin
  information, size, SHA-256 and acquisition hash status. Failed
  registrations increment a counter. A detected content change on a run
  marks the affected source compromised and blocks further analysis of
  that registration.
- A case writer lease spans validation, engine execution and retention.
  Run events move from `running` to `succeeded`, `failed`, `cancelled` or
  `interrupted`. A successful terminal event references persisted,
  synchronized objects. Its manifest records the invocation, engine
  method and version, argument vector, host runtime, timing and digests.
  Failed runs record a code without exposing partial output as evidence.
- The next writer can recover a dead local PID and matching journal lock.
  It marks unfinished runs interrupted. Ambiguous locks and torn journals
  fail closed. Unexpected objects are reported and left in place.
- Reads reconstruct a case from its journal and verify objects by digest.
  Verification checks manifests, row counts and citation hashes. Source
  rehashing requires `rehashSources`. Caller-provided expected tips pin
  the checkpoint. Query continuations carry the current tip to detect
  changes between pages.

## Journals and trust

`CustodyLog` appends one JSON object per line. It verifies sequence,
framing, record fields, links and hashes before appending. A cooperating
writer uses an exclusive lock. Existing journal files must be regular
single-link files. The record digest is computed as follows.

```text
hash = SHA256(prevHash + canonicalJson(record without hash))
```

Canonical JSON sorts object keys recursively, preserves arrays and uses
an object with no prototype when copying fields. The first `prevHash` is
a fixed genesis string. Case records include versioned events and
recomputable event hashes. The shared journal stores metadata and the
digest of the full analysis. Its omitted output cannot be recovered
from that digest.

A trusted tip outside DFA is necessary to detect a complete rewrite or
tail truncation across restarts. In-process checkpoints help detect
prefix replacement while a log remains in memory. The case cache retains
up to 512 journal checkpoints. A later append creates a different valid
tip. There is no signature service or trusted clock.

MCP results that may include evidence, examiner input, journal data or
engine diagnostics carry an untrusted-content marker. Treat the marker
as guidance for the client. Never execute evidence-derived text.

## Review and reporting

- `src/case/rows.ts` walks each retained tree in order and cites a row
  by run ID, zero-based index path and SHA-256 of canonical fields
  excluding child rows. The output digest separately covers the tree.
  Typed predicates distinguish numbers and strings.
- `src/case/timeline.ts` maps recognized times to UTC when the basis is
  known, retaining fractional precision up to nanoseconds. UTC ranges are
  half-open. Missing offsets are unresolved. Correlation groups exact scalar
  values in two retained columns. These scans have explicit limits and
  do not build a permanent index.
- `src/case/export.ts` verifies referenced objects, filters rows by the
  requested label and removes findings with missing citations. A report
  excludes host argument vectors and registry paths. Fields, filenames,
  parameters and notes may still reveal sensitive information.
- The portable viewer embeds escaped JSON and a static script with a CSP
  hash. It constructs DOM text nodes for case data. No remote resources,
  scripts from the evidence or server are required. Printable findings
  include source rows. CSV escapes fields and guards formula prefixes.
- The separate legacy HTML report uses the shared journal and verified
  sequence numbers. The MCP writer refuses overwrites and symlinked
  destinations. See [case operations](docs/cases.md) and
  [validation](VALIDATION.md) for the tested limits.
