# Reproducing the validation

Development testing covers specific datasets and implementations. These
checks cannot establish the correctness of every parser on every OS build,
independent forensic validation or equivalence to another product.

## Quick checks

```bash
npm ci
npm run lint
npm run build
npm test
python3 -m unittest discover -s validation -p 'test_*.py'
npm run demo
```

The default suite uses synthetic inputs. With `DFA_VOL_BIN` configured it
also checks the real plugin inventory and synthetic Linux and Darwin
banner scans. The demonstration starts the server twice, reopens stored
results, checks five input digests, 56 rows, 54 UTC events, four
unresolved times, two findings and a smaller labelled selection. Open
the printed HTML locally and follow a citation to the original row.

## Examiner exercise

From a checkout after `npm ci`, run `npm run benchmark`. It uses the
bundled readers, Node.js and Python. The command prints the private output
directory and exits unsuccessfully on a mismatch. Each invocation creates
a new directory under `DFA_HOME` or the ignored `.dfa/` directory.

| Output | Intended use |
|---|---|
| `inputs/` and `inputs.json` | Six synthetic files with pinned SHA-256 values |
| `INSTRUCTIONS.md` and `worksheet.csv` | [Examiner instructions](validation/worksheet.md) and a blank worksheet for each product and run |
| `dfa-result.json` | Withheld answers, DFA observations, environment, timings, selected limits and the digest of the input manifest |
| `training-*/` and `cases/` | Private working cases for reviewing the results |

Share only the first two groups with an examiner before scoring. Make a
fresh worksheet per application and record preprocessing, unsupported
tasks and unsuccessful runs. The [workflow comparison](docs/comparison.md)
lists additional tests outside this exercise.

The [benchmark](validation/benchmark.mjs) reopens the five-platform
training case to check ten answers. It reads a separate synthetic
30,000-record journal via MCP over stdio to check six more. It measures
three queries each for typed search, timeline generation and late paging.
It also checks that an oversized HTML export fails explicitly, a labelled
one-row JSON export succeeds and source verification passes. The
[repeatability test](validation/benchmark.test.mjs) runs the exercise
twice and compares input hashes, the blank worksheet and the answers.

`elapsedMs.training` includes the entire demo subprocess and its server
restart. Load timings measure individual calls from the client through
the response on an already connected server. The three samples include
the first call. They use the same process and case. `retainedBytes`
counts logical bytes in the load case object directory only. Build time,
analyst effort, peak memory, disk allocation, overall case storage and
unrelated tools are outside these measurements. Do not compare these
durations to manual answer times or infer production performance.

## Optional browser checks

The [viewer exercise](validation/viewer.mjs) uses an isolated temporary
training case and disposable Playwright contexts. It checks search, the
first time bucket, navigation, citations, label and platform filters,
exact field matches, print styles and the absence of external requests.
It also checks the case-sensitive filenames and row and manifest hashes in
the print layout. Provision Playwright separately from the runtime.

```bash
export VIEWER_TEST="$HOME/dfa-viewer-test"
npm install --prefix "$VIEWER_TEST" --ignore-scripts playwright@1.66.1
"$VIEWER_TEST/node_modules/.bin/playwright" install chromium firefox webkit
NODE_PATH="$VIEWER_TEST/node_modules" npm run validate:viewer
```

Pass `-- chromium` to run a single engine. `DFA_TEST_CHROMIUM`,
`DFA_TEST_FIREFOX` and `DFA_TEST_WEBKIT` can select compatible local test
executables. The browser exercise passed on macOS in Chromium 153,
Firefox 162 and WebKit 27.2 at 1440×900, 1024×768 and 390×844.

## Public memory images

Use a fresh installation of Python 3.11 or 3.12, Node.js 22 or 24 and
`curl`. Allocate several GiB outside the repository. Provisioning is
explicit and uses the network. The analysis command uses the prepared
files, a temporary case and a local symbol cache.

```bash
python3 -m venv .venv
.venv/bin/pip install volatility3==2.28.2
export DFA_VOL_BIN="$PWD/.venv/bin/vol"
export DFA_PYTHON_BIN="$PWD/.venv/bin/python"
export DATA="$HOME/dfa-public-validation"
npm run validate:prepare -- "$DATA"
npm run validate -- "$DATA"
```

Use `npm run validate -- "$DATA" linux.pslist windows.pslist` for a
smaller check. The full run executes all 17 Linux and 9 Windows operations
twice through the real stdio MCP server, and once directly per MCP run.
The macOS memory operations have no full image in this set.

- [Volatility Foundation public test data v0.0.1](https://github.com/volatilityfoundation/volatility3-test-data/releases/tag/v0.0.1)
  provides the Linux sample, Windows 10 dump and symbols. The
  [source manifest](validation/sources.json) pins the compressed and
  extracted byte counts and SHA-256 values. The preparer refuses
  mismatches, records the named files, times and digests, and only
  unpacks specified members. Keep the symbol directory dedicated to
  these data. Do not commit images, symbols, output or case files.
- [Expected results](validation/expected.json) record the complete row
  multiset digests and counts. The [Linux](https://github.com/volatilityfoundation/volatility3/blob/v2.28.2/test/plugins/linux/linux.py#L17-L25)
  and [Windows](https://github.com/volatilityfoundation/volatility3/blob/v2.28.2/test/plugins/windows/windows.py#L20-L34)
  Volatility tests provide generic process-name checks. On these specific
  samples two direct runs showed PID 1 `init` among 133 Linux processes
  and PID 4 `System` among 120 Windows processes.
- The [comparison program](validation/compare.mjs) checks the retained
  stdout and typed row object against a separate `vol -r json` invocation
  and the pinned expectations. Every case analysis goes through MCP.
  The two process lists are also read through every MCP continuation.
- Comparison sorts object keys and independently sorts canonical sibling
  rows at every level of `__children`. It preserves parentage, multiplicity
  and scalar types, retaining large integers as decimal strings. It replaces
  the host-dependent `windows.info` Symbols file location with the SHA-256
  of the pinned file. All other fields are compared in full on each host.
  Linux socket results also have a [cross-host check](#linux-socket-addresses).
  SHA-256 of the JSON
  array of sorted canonical row strings is the comparison digest.
- A failed invocation, malformed response, changed input, missing operation,
  missing child tree, count or digest difference fails the run. The output
  records elapsed seconds per pair and raw byte equality as observations.
  Raw ordering can vary. The aggregate case is verified before cleanup.

In local development on macOS arm64 with Volatility 3 2.28.2, all 26
operations matched the direct engine in two passes on these samples.
This tests transfer and preservation of engine results. There is no
ground-truth claim about whether a particular system was compromised.
The [public validation workflow](.github/workflows/validation.yml) checks
the same expectations on hosted macOS and Ubuntu runners separately from
the fast unit suite. Consult the checks for the exact commit of interest.

### Linux socket addresses

On this Linux sample, two direct Volatility 3 v2.28.2 runs per host
returned 1,021 `linux.sockstat` rows on both macOS and Ubuntu ARM64.
The 72 `AF_INET6` rows differed in two fields. Both address fields were
null on macOS and populated on Ubuntu. The
[upstream address reader](https://github.com/volatilityfoundation/volatility3/blob/v2.28.2/volatility3/framework/symbols/linux/extensions/network.py#L547-L600)
compares the image's address family to the analysis host's socket
constants. In the tested environments Python reported `AF_INET6` as
30 on macOS and 10 on Ubuntu. Check IPv6 addresses on Linux.

The validator first compares every field to the direct engine and pins
the complete digest for the current host. It checks the number of IPv6 rows
with a missing address and the presence of DFA's warning. Neither host can
use the other's full digest. For an additional cross-host comparison only,
it makes a copy with `Source Addr` and `Destination Addr` set to null on
the IPv6 rows. The copy must match the same digest on both systems. The
other 25 operations use one digest each. DFA never substitutes addresses
in retained output or the report.

## Public raw filesystem images

Install The Sleuth Kit separately. Disk tests ran on macOS ARM64 with
4.15.0 and in a network-isolated Ubuntu 24.04 ARM64 guest with 4.12.1. In
the example below, replace the bin directory with the absolute directory
containing `fls`, `mmls` and `icat`. The preparer has a separate disk
selection so memory-only validation needs no disk engine or disk downloads.

```bash
export DFA_VALIDATION_DIR="$HOME/dfa-public-validation"
export DFA_TSK_BIN_DIR=/absolute/path/to/tsk/bin
npm run validate:prepare -- "$DFA_VALIDATION_DIR" --dataset disk
npm test -- src/case/disk.test.ts
```

The [DFTT FAT test 6](https://dftt.sourceforge.net/test6/index.html)
and [NTFS test 7](https://dftt.sourceforge.net/test7/index.html)
supply public undelete exercises. The [disk tests](src/case/disk.test.ts)
use read-only copies, check the original digests before and after, and
compare four selected deleted entries to expected SHA-256 values. They
also wrap the FAT fixture in a synthetic MBR at sector 2048 and verify
the offset through extraction. Another test splits the FAT fixture after
4096 bytes. A listing of the first part must fail with `disk_split_unsupported`
and retain no output even when the other part is present. These three
public image checks are skipped without both environment variables.

| Fixture | Selected file or stream ID | Expected SHA-256 of extracted bytes |
|---|---|---|
| FAT | `6` | `799f8870dbb8b31511e1cd8102a43c94bd8ba76b987d338d4ba05ee32269490f` |
| NTFS | `31-128-3` | `799f8870dbb8b31511e1cd8102a43c94bd8ba76b987d338d4ba05ee32269490f` |
| NTFS, alternate stream | `32-128-6` | `46ec753170adcc8fdbc4cf2d10ae042d5dbcf484c09146f0ba29ab621f246f0d` |
| NTFS | `37-128-1` | `edf171b5da0fba963e0954c31aa691b4fde032b8fd1dea2dec9923bb1bbf567f` |

The hashes are local regression values for those entries. Only evidence
from the individual test exercise can establish what should be recoverable.
An additional test builds a new 16 MiB synthetic ext4 file with
`mke2fs` 1.47.2 on macOS or 1.47.0 on Ubuntu. With `DFA_TSK_BIN_DIR` set, supply `DFA_MKE2FS_BIN` as
the absolute path to that program and rerun the disk tests. The test reads
a nested directory, extracts a journal export, analyzes it through the Linux
reader, checks the timeline and compares the derived digest to an independent
copy. No filesystem is mounted.

These tests do not establish complete undelete performance or correctness for other
partition schemes, images, names or sector sizes. See the upstream
[fls](https://www.sleuthkit.org/sleuthkit/man/fls.html) and
[icat](https://www.sleuthkit.org/sleuthkit/man/icat.html) manuals for
the underlying operations and [licenses](https://www.sleuthkit.org/sleuthkit/licenses.php)
before redistributing any binaries.
