#!/usr/bin/env node
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { parseArgs } from "node:util";
import { ArtifactClient } from "./artifacts/ArtifactClient.js";
import { targetCatalog, TARGET_IDS, type Target } from "./targets.js";
import { checkEngines } from "./doctor.js";
import { custodyPath } from "./config.js";
import { Volatility3Client } from "./volatility3/Volatility3Client.js";
import { runStdioServer, DFA_VERSION } from "./server/index.js";

async function doctor(target?: Target): Promise<void> {
  const vol = new Volatility3Client();
  const artifacts = new ArtifactClient();
  const status = await checkEngines(vol, artifacts, target);
  console.log(
    JSON.stringify(
      {
        dfa: DFA_VERSION,
        node: process.version,
        volBin: status.volatility3 ? vol.volBin : undefined,
        pythonBin: artifacts.bin,
        ...status,
        custodyLog: custodyPath(),
      },
      null,
      2,
    ),
  );
  if (!status.ok) process.exitCode = 1;
}

async function reportCmd(rawArgs: string[]): Promise<void> {
  const { CustodyLog } = await import("./custody/CustodyLog.js");
  const { renderReport } = await import("./report/ReportGenerator.js");
  const { writeReportExclusive } = await import("./report/writeReport.js");
  const { CaseSchema, FindingsSchema } = await import("./report/schema.js");
  const usage = [
    "Usage: dfa-agents report --out <report.html> [--custody <log>] [--case '<json>'] [--findings '<json>']",
    "   or: dfa-agents report --verify [--custody <log>] [--expected-tip <sha256>]",
  ].join("\n");
  const { values } = parseArgs({
    args: rawArgs,
    options: {
      custody: { type: "string" },
      verify: { type: "boolean" },
      "expected-tip": { type: "string" },
      out: { type: "string" },
      case: { type: "string" },
      findings: { type: "string" },
    },
  });
  const logPath = values.custody ?? custodyPath();
  const log = new CustodyLog(logPath);
  const expectedTip = values["expected-tip"];
  if (
    values.verify &&
    !values.out &&
    values.case === undefined &&
    values.findings === undefined &&
    (expectedTip === undefined || /^[0-9a-f]{64}$/.test(expectedTip))
  ) {
    const verification = log.verificationSummary(expectedTip);
    console.log(JSON.stringify({ custody: logPath, ...verification }, null, 2));
    if (!verification.ok) process.exitCode = 1;
    return;
  }
  if (!values.out || values.verify || expectedTip !== undefined) {
    console.error(usage);
    process.exitCode = 2;
    return;
  }
  const reportCase = CaseSchema.parse(JSON.parse(values.case ?? '{"id":"UNFILED","examiner":"UNSET"}'));
  const findings = FindingsSchema.parse(JSON.parse(values.findings ?? "[]"));
  const { html, custodyRecords, ...metadata } = renderReport({
    custodyLog: log,
    dfaVersion: DFA_VERSION,
    case: reportCase,
    findings,
  });
  mkdirSync(dirname(values.out), { recursive: true, mode: 0o700 });
  writeReportExclusive(values.out, html, logPath);
  console.log(JSON.stringify({ report: values.out, records: custodyRecords, ...metadata }, null, 2));
  if (metadata.chainOk === false) process.exitCode = 1;
}

const USAGE = `Usage: dfa-agents [command]

Commands:
  serve     Run the MCP server on stdio (default)
  targets   List evidence targets and tools, optionally filtered by platform
  doctor    Check offline engines, optionally filtered by platform
  case      Run an offline case action (see "dfa-agents case --help")
  report    Write an HTML report from the custody log, or verify the log
            (run "dfa-agents report" for its options)

Options:
  -h, --help       Show this help
  -v, --version    Show the version`;

async function main(): Promise<void> {
  const cmd = process.argv[2] ?? "serve";
  if (cmd === "--help" || cmd === "-h") {
    console.log(USAGE);
    return;
  }
  if (cmd === "--version" || cmd === "-v") {
    console.log(DFA_VERSION);
    return;
  }
  if (cmd === "targets" || cmd === "doctor") {
    const filter = process.argv[3]?.toLowerCase();
    const target = TARGET_IDS.find((id) => id === filter);
    if ((filter !== undefined && !target) || process.argv.length > 4) {
      console.error(`Usage: dfa-agents ${cmd} [${TARGET_IDS.join("|")}]`);
      process.exitCode = 2;
      return;
    }
    if (cmd === "doctor") await doctor(target);
    else console.log(JSON.stringify(targetCatalog(target), null, 2));
    return;
  }
  if (cmd === "case") {
    const { caseCommand } = await import("./case/cli.js");
    return caseCommand(process.argv.slice(3));
  }
  if (cmd === "report") {
    await reportCmd(process.argv.slice(3));
    return;
  }
  if (cmd === "serve") {
    await runStdioServer();
    return;
  }
  console.error(`Unknown command: ${cmd}\n${USAGE}`);
  process.exitCode = 2;
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exitCode = 1;
});
