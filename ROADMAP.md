# Roadmap

DFA is a digital forensics and incident response toolkit for offline evidence.
See the [README](README.md) for current behavior and [validation](VALIDATION.md)
for measured coverage. The following milestones describe work still needed
for broader use.

The work is tracked in
[issue #13](https://github.com/jason19970210/dfa/issues/13).

## How the toolkit is put together

- **One server owns the case.** Evidence, runs, retained results, findings
  and reports live in one case record, whatever engine produced them.
- **Engines are separate programs.** DFA starts existing, established tools
  as subprocesses with validated arguments. Each engine is installed
  separately by the user, and a missing engine disables only its own domain.
- **A domain has to add something.** Continuity of evidence across engines,
  reliable and reviewable execution, or findings an agent can assemble across
  domains and a person can check. Another name for an existing command is not
  enough.

## Done

- A five-platform catalog and a repeatable offline training case.
- Local workflows for evidence registration, retained results, hash matching,
  cross-source timelines, typed joins, labels, cited findings and portable review.
- A bounded raw disk adapter and selected FAT, NTFS and synthetic ext4 tests.
- Direct-engine comparisons for public Linux and Windows memory samples.

These are initial implementations. See [the comparison](docs/comparison.md)
for their scope. They do not close the full milestones below.

## Foundation

Track the outstanding acceptance criteria in their original issues.

1. **Validation on public memory images** (#3). DFA's tools run against the
   Volatility Foundation's public Linux and Windows 10 images on Linux and
   macOS, twice per host, and are compared with expected values and with
   Volatility's own output. It shows that DFA reports what Volatility
   reports; it is not a claim about detecting attacks.
2. **Core contracts** (#4). One registry of operations, a boundary between
   the core and the engines, and types for evidence kinds, file outputs and
   timestamps, so that a new domain is an adapter and not a rework.
3. **Cases and evidence registration** (#5). Evidence is registered in a
   case and hashed before anything is analysed; tools take an evidence ID;
   engine-neutral naming and migration of older tool contracts remain open.
4. **Durable run records** (#6). Every run, including failed, cancelled and
   interrupted ones, is recorded; one writer per case; crashes are detected.
5. **Retained results** (#7). Outputs are kept, so paging and filtering read
   the result of a run that already happened and a finding can point at the
   exact rows it rests on.
6. **Execution and report correctness** (#8). Cancellation, one analysis at
   a time, citations that are checked, a server log.
7. **A second domain, kept small** (#9). Directory listing and file
   extraction from a disk image with The Sleuth Kit, to show that the
   foundation is not memory-specific before anything is published.
8. **Windows symbol provisioning** (#10). One explicit command that fetches
   and records the symbols an image needs; analysis itself stays offline.
9. **Experimental prerelease on npm** (#12). The checkout uses Zod 4.
   Review the remaining migration and release criteria before publishing.

## Domain expansion after the foundation

Extend the existing bounded adapters and evaluate other engines in the
order below. Validate each engine, license and public fixture set before
claiming additional support.

1. **Disk and filesystem** with The Sleuth Kit: partitions, filesystem
   details, directory listing, file metadata, file extraction.
2. **Windows artifacts from disk** with Dissect: event logs, registry,
   Prefetch, Amcache, browser history; then Shimcache, LNK files, jump lists,
   the MFT and the USN journal.
3. **Timeline** with Plaso: a scoped timeline that keeps a reference to the
   source of every event.
4. **Packet captures** with TShark: summary, conversations, DNS, selected
   packets, transferred objects.
5. **YARA and indicator scanning** across registered evidence and extracted
   files.
6. **Linux, then macOS, artifacts from disk.**
7. **Exported cloud and SaaS logs**, offline.
8. **Mobile backups and exports.**
9. **Correlation across artifacts**: explicit, reviewable joins between
   cited observations.

More memory operations on the existing engine (registry hives in memory,
services, scheduled tasks, command history, handles) are added along the way.

## What DFA will not do

Acquire evidence, respond on a live system, remediate, run executables
recovered from evidence, repair or modify evidence, implement its own binary
format parsers, or present an agent's conclusion as established fact.
