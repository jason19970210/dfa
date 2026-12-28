import type { WorkflowTool } from "./catalog.js";
import { timeline, joinInput, correlate } from "./timeline.js";
import { exportReview } from "./export.js";
import { diskRun, partitionInput, directoryInput, extractInput } from "./disk.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { okResult, errorResult } from "../contracts/toolResult.js";
import * as m from "./model.js";
import { CaseStore } from "./store.js";
import { addFinding, addTag, analyzeCase, register, showCase, verifyCase } from "./service.js";
import { hashLookup } from "./hashes.js";
import { view } from "./rows.js";

export type Exclusive = <T>(fn: () => Promise<T>) => Promise<T>;
export function registerCaseTools(server: McpServer, version: string, exclusive: Exclusive) {
  function add<S extends z.ZodObject>(
    name: WorkflowTool,
    description: string,
    inputSchema: S,
    access: "read" | "write" | "run",
    handler: (q: z.infer<S>, signal: AbortSignal) => object | Promise<object>,
  ) {
    const read = access === "read";
    server.registerTool(
      name,
      {
        description,
        inputSchema: inputSchema as z.ZodObject,
        annotations: { readOnlyHint: read, openWorldHint: false, destructiveHint: false, idempotentHint: read },
      },
      async (args, { signal }) => {
        try {
          const work = async () => handler(args as z.infer<S>, signal);
          const data = access === "run" ? await exclusive(work) : await work();
          return okResult({ ...data }, "evidence");
        } catch (err) {
          return errorResult(err);
        }
      },
    );
  }
  add(
    "dfa_disk_partitions",
    "List sector ranges in a registered single-file raw disk image using mmls. Retains a case run.",
    partitionInput,
    "run",
    (q, signal) => diskRun(q, version, signal),
  );
  add(
    "dfa_disk_list_directory",
    "List entries in a single-file raw image by sector offset and optional directory ID. Retains a case run.",
    directoryInput,
    "run",
    (q, signal) => diskRun(q, version, signal),
  );
  add(
    "dfa_disk_extract_file",
    "Extract one file from a verified directory listing into a case as derived evidence. Never executes extracted data.",
    extractInput,
    "run",
    (q, signal) => diskRun(q, version, signal),
  );
  add(
    "dfa_case_export",
    "Write a new offline HTML review, JSON snapshot or CSV of rows. Optionally scope the export by label. Contains sensitive case data.",
    m.exportInput,
    "write",
    (q) => exportReview(q, version),
  );
  add(
    "dfa_case_create",
    "Create a private local case. Successful case runs retain potentially sensitive output on disk.",
    m.header,
    "write",
    (q) => CaseStore.create(q),
  );
  add("dfa_case_list", "List local cases and examiner metadata.", z.strictObject(m.pagination), "read", (q) =>
    CaseStore.list(q.offset, q.limit),
  );
  add("dfa_case_show", "List the evidence, runs, findings and review tags of one case.", m.caseInput, "read", (q) =>
    showCase(new CaseStore(q.caseId).snapshot()),
  );
  add(
    "dfa_evidence_register",
    "Hash and register an acquired file. Supply expectedSha256 from acquisition when available.",
    m.registration,
    "run",
    register,
  );
  add(
    "dfa_case_analyze",
    "Run an analysis named in dfa_targets against a registered evidence ID. Logs the run and retains the result. Use dfa_result_view to continue.",
    m.runInput,
    "run",
    (q, signal) => analyzeCase(q, version, signal),
  );
  add(
    "dfa_result_view",
    "Read verified retained rows and original row paths from one case run without starting an engine.",
    m.viewInput,
    "read",
    (q) => {
      const store = new CaseStore(q.caseId);
      return view(store, store.snapshot(), q);
    },
  );
  add(
    "dfa_case_hash_lookup",
    "Find matching registered or derived evidence by SHA-256, or group duplicates when hashes are omitted. Does not reread source bytes.",
    m.hashInput,
    "read",
    (q) => hashLookup(new CaseStore(q.caseId).snapshot(), q),
  );
  add(
    "dfa_case_search",
    "Search retained rows across a case with literal text, a typed exact field or a label. Preserve row paths.",
    m.searchInput,
    "read",
    (q) => {
      const store = new CaseStore(q.caseId);
      return view(store, store.snapshot(), q);
    },
  );
  add(
    "dfa_timeline",
    "Order retained evidence timestamps in UTC when the offset is known. The interval includes from and excludes to.",
    m.timelineInput,
    "read",
    (q) => {
      const store = new CaseStore(q.caseId);
      return timeline(store, store.snapshot(), q);
    },
  );
  add(
    "dfa_case_correlate",
    "Group matching typed values from two retained result columns with source row references.",
    joinInput,
    "read",
    (q) => {
      const store = new CaseStore(q.caseId);
      return correlate(store, store.snapshot(), q);
    },
  );
  add(
    "dfa_case_tag",
    "Attach a label and optional review note to one verified row. Appends to the case journal.",
    m.tagInput,
    "write",
    addTag,
  );
  add(
    "dfa_case_finding",
    "Save an observation, interpretation or hypothesis with a limitation and checked row citations.",
    m.findingInput,
    "write",
    addFinding,
  );
  add(
    "dfa_case_verify",
    "Check the journal, lifecycle, retained objects and citations. Optionally compare an external tip and rehash sources.",
    m.verifyInput,
    "read",
    verifyCase,
  );
}
