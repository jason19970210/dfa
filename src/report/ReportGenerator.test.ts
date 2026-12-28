import { readFileSync, writeFileSync } from "node:fs";
import { tempDir } from "../testing/tempDir.js";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CustodyLog } from "../custody/CustodyLog.js";
import { generateReportHtml } from "./ReportGenerator.js";
import { CaseSchema, FindingsSchema } from "./schema.js";

function seededLog(): CustodyLog {
  const dir = tempDir("dfa-report-");
  const log = new CustodyLog(join(dir, "custody.jsonl"));
  log.append({
    tool: "volatility3.info",
    args: { image: "/evidence/mem.img", plugin: "windows.info" },
    evidenceHash: "aaa".repeat(21) + "a",
    output: { OS: "Windows 11" },
    detail: { image: "/evidence/mem.img", plugin: "windows.info" },
  });
  log.append({
    tool: "volatility3.malfind",
    args: { image: "/evidence/mem.img", plugin: "windows.malfind" },
    evidenceHash: "aaa".repeat(21) + "a",
    output: [{ pid: 4242 }],
    detail: { image: "/evidence/mem.img", plugin: "windows.malfind" },
    note: "rows=1",
  });
  return log;
}

describe("generateReportHtml", () => {
  it("keeps distinct source paths and target families for byte-identical files", () => {
    const log = seededLog();
    for (const [image, target] of [
      ["/copy/mem.img", "macos"],
      ["/copy/mem.img", "linux"],
      ["/copy/mem.img", "linux"],
      ["/case-two/mem.img", "linux"],
    ]) {
      const detail = { image, target, plugin: "banners" };
      log.append({
        tool: `volatility3.${target}_info`,
        args: detail,
        detail,
        output: [],
        evidenceHash: "a".repeat(64),
      });
    }
    const html = generateReportHtml({
      custodyLog: log,
      dfaVersion: "t",
      case: { id: "C", examiner: "E" },
      findings: [],
    });
    expect(html.match(/<tr id="source-\d+"/g)).toEqual([1, 3, 4, 6].map((n) => `<tr id="source-${n}"`));
    expect(html.match(/href="#source-\d+"/g)).toEqual([1, 1, 3, 4, 4, 6].map((n) => `href="#source-${n}"`));
    expect(html).toContain("/case-two/mem.img");
    expect(html).toContain("macOS");
    expect(html).toContain("Linux");
  });

  it("limits the verification claim to the journal links", () => {
    const html = generateReportHtml({
      custodyLog: seededLog(),
      dfaVersion: "0.1.0-test",
      case: { id: "CASE-001", examiner: "J. Hsu", subject: " suspected intrusion" },
      findings: [
        {
          id: "F-01",
          observation: "Injected code region in pid 4242.",
          evidence: [2],
          limitation: "Memory-only view; persistence unknown.",
          confidence: "medium",
        },
      ],
    });
    for (const section of [
      "Journal links verified",
      "1. Case information",
      "2. Evidence inventory",
      "3. Chain of custody",
      "4. Methodology",
      "5. Findings",
      "6. Limitations",
      "CASE-001",
      "J. Hsu",
      "F-01",
      "custody seq 2",
    ]) {
      expect(html).toContain(section);
    }
    // No external resources — self-contained.
    expect(html).not.toMatch(/src="http/);
    expect(html).not.toMatch(/href="http/);
    // HTML-escaped: the subject had a leading space and no markup, but check esc works.
    expect(html).toContain("suspected intrusion");
  });

  it("shows a broken-chain banner when tampered", () => {
    const log = seededLog();
    const lines = readFileSync(log.path, "utf8").trim().split("\n");
    const rec = JSON.parse(lines[0]);
    rec.note = "forged note";
    lines[0] = JSON.stringify(rec);
    writeFileSync(log.path, lines.join("\n") + "\n");
    expect(log.verify().ok).toBe(false);
    const html = generateReportHtml({
      custodyLog: log,
      dfaVersion: "0.1.0-test",
      case: { id: "CASE-002", examiner: "J. Hsu" },
      findings: [],
    });
    expect(html).toContain("JOURNAL VERIFICATION FAILED");
  });

  it("escapes HTML in examiner-controlled fields", () => {
    const html = generateReportHtml({
      custodyLog: seededLog(),
      dfaVersion: "0.1.0-test",
      case: { id: "CASE-003", examiner: "<script>alert(1)</script>" },
      findings: [],
    });
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
  });

  it("escapes hostile custody fields, including seq", () => {
    const log = seededLog();
    const lines = readFileSync(log.path, "utf8").trim().split("\n");
    const rec = JSON.parse(lines[0]);
    rec.seq = "<img src=x onerror=alert(1)>";
    rec.tool = "<svg onload=alert(2)>";
    rec.note = "<b>n</b>";
    lines[0] = JSON.stringify(rec);
    writeFileSync(log.path, lines.join("\n") + "\n");
    const html = generateReportHtml({
      custodyLog: log,
      dfaVersion: "0.1.0-test",
      case: { id: "CASE-004", examiner: "E" },
      findings: [],
    });
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<svg");
    expect(html).not.toContain("<b>n</b>");
  });

  it("rejects malformed confidence values", () => {
    expect(() =>
      generateReportHtml({
        custodyLog: seededLog(),
        dfaVersion: "0.1.0-test",
        case: { id: "CASE-005", examiner: "E" },
        findings: [
          { id: "F-1", observation: "o", evidence: [1], limitation: "l", confidence: '"><script>x</script>' as "high" },
        ],
      }),
    ).toThrow();
  });

  it("has a restrictive CSP", () => {
    const html = generateReportHtml({
      custodyLog: seededLog(),
      dfaVersion: "t",
      case: { id: "C", examiner: "E" },
      findings: [],
    });
    expect(html).toContain(
      `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`,
    );
  });

  it("states evidence handling honestly", () => {
    const html = generateReportHtml({
      custodyLog: seededLog(),
      dfaVersion: "t",
      case: { id: "C", examiner: "E" },
      findings: [],
    });
    expect(html).not.toContain("No writes were made");
    expect(html).not.toMatch(/integrity is verified/i);
    expect(html).toContain("records the SHA-256 of each input file in every custody record");
    expect(html).toContain("matching user-supplied digest");
    expect(html).toContain("cannot verify hardware write protection");
    expect(html).toContain("Timestamps come from the analysis host clock");
    expect(html).toContain("Each successful analysis is recorded");
    expect(html).toContain("Failed runs are not recorded");
    expect(html).not.toContain("Each tool call is recorded");
    expect(html.toLowerCase()).not.toContain("court-ready");
  });
});

describe("report input schemas", () => {
  it("rejects bad findings", () => {
    expect(FindingsSchema.safeParse([{ id: "F", observation: "o", confidence: "certain" }]).success).toBe(false);
    expect(FindingsSchema.safeParse([{ id: "F", observation: "o", evidence: [0] }]).success).toBe(false);
    expect(
      FindingsSchema.safeParse([{ id: "F", observation: "o", evidence: [2], limitation: "l", confidence: "low" }])
        .success,
    ).toBe(true);
  });

  it("requires case id and examiner", () => {
    expect(CaseSchema.safeParse({ id: "C" }).success).toBe(false);
    expect(CaseSchema.safeParse({ id: "C", examiner: "E" }).success).toBe(true);
  });
});

describe("report evidence requirements", () => {
  it("rejects a finding with no citation or limitation", () => {
    for (const missing of [{}, { evidence: [] }, { evidence: [1] }, { evidence: [2], limitation: " " }]) {
      expect(FindingsSchema.safeParse([{ id: "F", observation: "observation", ...missing }]).success).toBe(false);
    }
  });

  it("refuses references to a missing record or a record without evidence", () => {
    const log = seededLog();
    log.append({ tool: "diagnostic", output: [], args: {} });
    for (const seq of [3, 4]) {
      expect(() =>
        generateReportHtml({
          custodyLog: log,
          dfaVersion: "test",
          case: { id: "C", examiner: "E" },
          findings: [{ id: "F", observation: "o", evidence: [seq], limitation: "l" }],
        }),
      ).toThrow(/^report_citation_invalid/);
    }
  });

  it("never renders findings on a broken chain", () => {
    const log = seededLog();
    writeFileSync(log.path, readFileSync(log.path, "utf8") + "{\n");
    expect(() =>
      generateReportHtml({
        custodyLog: log,
        dfaVersion: "test",
        case: { id: "C", examiner: "E" },
        findings: [{ id: "F", observation: "o", evidence: [1], limitation: "l" }],
      }),
    ).toThrow(/^custody_corrupt/);
  });

  it("does not present empty logs as verified evidence", () => {
    const log = seededLog();
    writeFileSync(log.path, "");
    const html = generateReportHtml({
      custodyLog: new CustodyLog(log.path),
      dfaVersion: "test",
      case: { id: "C", examiner: "E" },
      findings: [],
    });
    expect(html).not.toContain("Chain of custody intact");
    expect(html).toContain("No custody records");
  });
});
