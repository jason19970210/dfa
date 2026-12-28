import { platforms, type Target } from "../targets.js";
import { assertIntact, CustodyLog, type CustodyRecord } from "../custody/CustodyLog.js";
import { CaseSchema, FindingsSchema, type ReportCase, type ReportFinding } from "./schema.js";
export type { ReportCase, ReportFinding } from "./schema.js";

export interface GenerateReportOptions {
  custodyLog: CustodyLog;
  dfaVersion: string;
  case: ReportCase;
  findings: ReportFinding[];
  limitations?: string[];
  generatedAt?: string;
}

export function defaultLimitations(): string[] {
  return [
    "Each source reflects its own capture time and scope. A backup or export can omit activity and older versions.",
    "A snapshot may contain traces of earlier activity and miss short-lived processes or connections.",
    "A negative result is limited by the tools used and their coverage.",
    "Socket metadata alone cannot establish the contents of encrypted traffic.",
    "Inline results may be partial. A hash alone cannot establish which rows were reviewed.",
  ];
}

function esc(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function short(hash: string | undefined, n = 16): string {
  if (!hash) return "—";
  return hash.length > n ? `${hash.slice(0, n)}…` : hash;
}

interface EvidenceItem {
  evidenceHash: string;
  firstSeq: number;
  firstTs: string;
  tool: string;
  path?: string;
  operation?: string;
  target?: string;
}

function buildEvidenceInventory(records: CustodyRecord[]) {
  const sources = new Map<string, EvidenceItem>();
  const firstBySeq = new Map<number, number>();
  for (const r of records) {
    if (!r.evidenceHash) continue;
    const detail = (r.detail ?? {}) as Record<string, unknown>;
    // Historical memory records use image/plugin and predate target metadata.
    const path = detail.path ?? detail.image;
    const operation = detail.parser ?? detail.plugin;
    const target =
      typeof detail.target === "string" && Object.hasOwn(platforms, detail.target)
        ? platforms[detail.target as Target].label
        : undefined;
    // Different acquisitions can have byte-identical files. Preserve each
    // source path and the tool family selected for that analysis.
    const key = JSON.stringify([r.evidenceHash, typeof path === "string" ? path : undefined, target]);
    const first = sources.get(key);
    firstBySeq.set(r.seq, first?.firstSeq ?? r.seq);
    if (!first) {
      sources.set(key, {
        evidenceHash: r.evidenceHash,
        firstSeq: r.seq,
        firstTs: r.ts,
        tool: r.tool,
        path: typeof path === "string" ? path : undefined,
        operation: typeof operation === "string" ? operation : undefined,
        target,
      });
    }
  }
  return { inventory: [...sources.values()], firstBySeq };
}

const CSS = `
:root { --ink: #1a1a1a; --muted: #5c5c5c; --line: #d8d8d8; --ok: #0f6b2f; --bad: #a31212; --bg: #ffffff; --wash: #f6f6f4; }
* { box-sizing: border-box; }
body { overflow-wrap: anywhere; font-family: -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; color: var(--ink); background: var(--bg); margin: 0; padding: 0 0 4rem; line-height: 1.55; }
.wrap { max-width: 960px; margin: 0 auto; padding: 2rem 1.5rem; }
header.report-head { border-bottom: 3px solid var(--ink); padding-bottom: 1rem; margin-bottom: 1.5rem; }
header.report-head h1 { margin: 0 0 .25rem; font-size: 1.7rem; }
header.report-head .sub { color: var(--muted); font-size: .95rem; }
.banner { border: 2px solid; border-radius: 8px; padding: 1rem 1.25rem; margin: 1.5rem 0; }
.banner.ok { border-color: var(--ok); background: #eef7f0; }
.banner.bad { border-color: var(--bad); background: #fbeeee; }
.banner h2 { margin: 0 0 .4rem; font-size: 1.05rem; }
.banner.ok h2 { color: var(--ok); } .banner.bad h2 { color: var(--bad); }
.banner dl { display: grid; grid-template-columns: 11rem 1fr; gap: .15rem .75rem; margin: .5rem 0 0; font-size: .9rem; }
.banner dt { color: var(--muted); } .banner dd { margin: 0; font-family: ui-monospace, monospace; word-break: break-all; }
h2.sec { font-size: 1.2rem; border-bottom: 1px solid var(--line); padding-bottom: .35rem; margin: 2.2rem 0 1rem; }
table { width: 100%; border-collapse: collapse; font-size: .88rem; margin: .5rem 0 1rem; }
th, td { text-align: left; padding: .5rem .6rem; border: 1px solid var(--line); vertical-align: top; }
th { background: var(--wash); font-weight: 600; }
td.mono, .mono { font-family: ui-monospace, SFMono-Regular, monospace; font-size: .82rem; word-break: break-all; }
.finding { border: 1px solid var(--line); border-radius: 8px; padding: 1rem 1.2rem; margin: 1rem 0; }
.finding h3 { margin: 0 0 .5rem; font-size: 1rem; }
.conf { display: inline-block; font-size: .75rem; font-weight: 700; border-radius: 999px; padding: .1rem .6rem; margin-left: .5rem; vertical-align: middle; }
.conf.high { background: #eef7f0; color: var(--ok); border: 1px solid var(--ok); }
.conf.medium { background: #fff8e6; color: #8a5b00; border: 1px solid #c99a00; }
.conf.low { background: #fbeeee; color: var(--bad); border: 1px solid var(--bad); }
.kv { display: grid; grid-template-columns: 10rem 1fr; gap: .3rem .75rem; font-size: .92rem; }
.kv dt { color: var(--muted); } .kv dd { margin: 0; }
footer { margin-top: 3rem; border-top: 1px solid var(--line); padding-top: 1rem; color: var(--muted); font-size: .85rem; }
ul.tight li { margin-bottom: .35rem; }
@media print { body { padding: 0; } .wrap { max-width: none; padding: 0; } .banner { break-inside: avoid; } table, .finding { break-inside: avoid; } }
`;

export function generateReportHtml(opts: GenerateReportOptions): string {
  return renderReport(opts).html;
}

/** Keep the banner, timeline, citations and returned metadata on one snapshot. */
export function renderReport(opts: GenerateReportOptions) {
  const snapshot = opts.custodyLog.snapshot();
  const { records, verification, tipHash } = snapshot;
  const findings = FindingsSchema.parse(opts.findings);
  if (findings.length) assertIntact(snapshot);
  for (const finding of findings) {
    for (const seq of finding.evidence) {
      if (!records[seq - 1]?.evidenceHash) {
        throw new Error(`report_citation_invalid: no evidence-bearing analysis at custody seq ${seq}`);
      }
    }
  }
  const generatedAt = opts.generatedAt ?? new Date().toISOString();
  const { inventory, firstBySeq } = buildEvidenceInventory(records);
  const tools = [...new Set(records.map((r) => r.tool))].sort();
  const limitations = opts.limitations ?? defaultLimitations();
  const c = CaseSchema.parse(opts.case);

  const banner =
    verification.ok && !records.length
      ? `<div class="banner"><h2>No custody records</h2><p>There is no analysis to verify.</p></div>`
      : verification.ok
        ? `<div class="banner ok"><h2>✓ Journal links verified</h2>
       <dl>
         <dt>Records verified</dt><dd>${records.length}</dd>
         <dt>Chain tip hash</dt><dd>${esc(tipHash)}</dd>
         <dt>Verified at</dt><dd>${esc(generatedAt)}</dd>
       </dl>
       <p style="font-size:.85rem;color:var(--muted)">Store the tip separately to check for truncation or replacement. Verify with
       <span class="mono">dfa_custody_verify</span> or <span class="mono">dfa-agents report --verify</span>.</p></div>`
        : `<div class="banner bad"><h2>✗ JOURNAL VERIFICATION FAILED</h2>
       <p>First broken record: seq ${esc(verification.brokenAt ?? "?")} (${esc(verification.reason ?? "unknown reason")}).
       Only the verified prefix is shown. Investigate the break before relying on this report.</p></div>`;

  const evidenceRows =
    inventory.length > 0
      ? inventory
          .map(
            (e) => `<tr id="source-${e.firstSeq}">
          <td class="mono">${esc(e.evidenceHash)}</td>
          <td>${esc(e.target ?? "—")}</td>
          <td>${esc(e.path ?? "—")}</td>
          <td>${esc(e.operation ?? e.tool)}</td>
          <td class="mono">${esc(e.firstTs)}</td>
          <td>${esc(e.firstSeq)}</td>
        </tr>`,
          )
          .join("\n")
      : `<tr><td colspan="6" style="color:var(--muted)">No evidence-bearing tool calls recorded.</td></tr>`;

  const custodyRows = records
    .map(
      (r) => `<tr id="seq-${r.seq}">
        <td>${esc(r.seq)}</td>
        <td class="mono">${esc(r.ts)}</td>
        <td>${esc(r.tool)}</td>
        <td class="mono">${r.evidenceHash ? `<a href="#source-${firstBySeq.get(r.seq)}">${esc(short(r.evidenceHash))}</a>` : "—"}</td>
        <td class="mono">${esc(short(r.outputHash))}</td>
        <td>${esc(r.note ?? "")}</td>
      </tr>`,
    )
    .join("\n");

  const findingBlocks =
    findings.length > 0
      ? findings
          .map(
            (f) => `<div class="finding">
          <h3>${esc(f.id)}: ${esc(f.observation.slice(0, 90))}${
            f.confidence ? `<span class="conf ${esc(f.confidence)}">${esc(f.confidence.toUpperCase())}</span>` : ""
          }</h3>
          <dl class="kv">
            <dt>Observation</dt><dd>${esc(f.observation)}</dd>
            <dt>Evidence</dt><dd>${f.evidence.map((s) => `<a href="#seq-${s}">custody seq ${s}</a>`).join(", ")}</dd>
            <dt>Limitation</dt><dd>${esc(f.limitation ?? "—")}</dd>
          </dl>
        </div>`,
          )
          .join("\n")
      : `<p style="color:var(--muted)">No findings recorded.</p>`;

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>DFA Forensic Report — ${esc(c.id)}</title>
<style>${CSS}</style>
</head>
<body>
<div class="wrap">
<header class="report-head">
  <h1>DFA Forensic Report</h1>
  <div class="sub">Generated by DFA (Digital Forensics Anything) v${esc(opts.dfaVersion)} · ${esc(generatedAt)}</div>
</header>

${banner}

<h2 class="sec">1. Case information</h2>
<dl class="kv">
  <dt>Case ID</dt><dd>${esc(c.id)}</dd>
  <dt>Examiner</dt><dd>${esc(c.examiner)} <span style="color:var(--muted)">(human examiner of record; the agent acted as their tool)</span></dd>
  ${c.subject ? `<dt>Subject</dt><dd>${esc(c.subject)}</dd>` : ""}
  ${c.opened ? `<dt>Opened</dt><dd>${esc(c.opened)}</dd>` : ""}
  ${c.notes ? `<dt>Notes</dt><dd>${esc(c.notes)}</dd>` : ""}
</dl>

<h2 class="sec">2. Evidence inventory</h2>
<table>
  <thead><tr><th>Evidence SHA-256</th><th>Target</th><th>Evidence file</th><th>First examined by</th><th>First seen (UTC)</th><th>Custody seq</th></tr></thead>
  <tbody>${evidenceRows}</tbody>
</table>
<p style="font-size:.85rem;color:var(--muted)">Target identifies the selected analysis tools. Confirm the source OS independently. Compare each digest with the acquisition record and investigate any difference before relying on the analysis.</p>

<h2 class="sec">3. Chain of custody</h2>
<table>
  <thead><tr><th>Seq</th><th>Timestamp (UTC)</th><th>Tool</th><th>Evidence hash</th><th>Output hash</th><th>Note</th></tr></thead>
  <tbody>${custodyRows}</tbody>
</table>

<h2 class="sec">4. Methodology</h2>
<dl class="kv">
  <dt>Tools used</dt><dd class="mono">${tools.map(esc).join("<br>") || "—"}</dd>
  <dt>DFA version</dt><dd class="mono">${esc(opts.dfaVersion)}</dd>
  <dt>Evidence handling</dt><dd>DFA opens evidence read-only and records the SHA-256 of each input file in every custody record. A matching user-supplied digest is indicated in the note when checked. The examiner must establish the origin of that digest. DFA cannot verify hardware write protection. Timestamps come from the analysis host clock. Each successful analysis is recorded in the custody log with hashes of its arguments and output, chained to the previous record. Failed runs are not recorded.</dd>
</dl>

<h2 class="sec">5. Findings</h2>
${findingBlocks}

<h2 class="sec">6. Limitations</h2>
<ul class="tight">
${limitations.map((l) => `  <li>${esc(l)}</li>`).join("\n")}
</ul>

<footer>
  <p>This report checks links and hashes within the recorded journal. The examiner must verify acquisition, handling, completeness, clock accuracy and each interpretation independently.</p>
  <p>To re-verify: <span class="mono">dfa-agents report --verify --custody &lt;custody.jsonl&gt;</span> or the <span class="mono">dfa_custody_verify</span> MCP tool.</p>
</footer>
</div>
</body>
</html>
`;
  return {
    html,
    custodyRecords: records.length,
    chainOk: verification.ok && !records.length ? null : verification.ok,
    tipHash,
  };
}
