import { randomBytes } from "node:crypto";
import { z } from "zod";
import { TARGET_IDS } from "../targets.js";

export const id = (prefix: "c" | "e" | "r" | "f" | "t") => prefix + "_" + randomBytes(12).toString("hex");
export const caseId = z.string().regex(/^c_[0-9a-f]{24}$/);
export const evidenceId = z.string().regex(/^e_[0-9a-f]{24}$/);
export const runId = z.string().regex(/^r_[0-9a-f]{24}$/);
export const hash = z.string().regex(/^[a-f0-9]{64}$/);
export const target = z.enum(TARGET_IDS);
export const kind = z.enum(["artifact_file", "disk_image", "memory_image"]);
export const textField = (max = 256) => z.string().trim().min(1).max(max);
export const header = z.strictObject({ title: textField(), examiner: textField(), notes: textField(4096).optional() });
export const caseInput = z.strictObject({ caseId });
const acquired = z.strictObject({
  by: textField().optional(),
  at: z.iso.datetime({ offset: true }).optional(),
  tool: textField().optional(),
  source: textField(1024).optional(),
});
export const registration = caseInput.extend({
  path: z.string().min(1).max(8192).describe("Absolute path to one acquired regular file."),
  kind,
  target: target.optional(),
  expectedSha256: z
    .string()
    .regex(/^[a-fA-F0-9]{64}$/)
    .optional(),
  acquired: acquired.optional(),
});
export const runInput = caseInput.extend({
  evidenceId,
  operation: textField(128),
  pid: z.number().int().positive().optional(),
  domain: z
    .string()
    .min(1)
    .max(512)
    .regex(/^[^\0]+$/)
    .optional(),
});
export const rowPath = z.array(z.number().int().nonnegative()).min(1).max(257);
export const reference = z.strictObject({ runId, rowPath });
export const tagInput = caseInput.extend({ reference, label: textField(64), note: textField(2048).optional() });
export const findingInput = caseInput.extend({
  kind: z.enum(["observation", "interpretation", "hypothesis"]),
  text: textField(4096),
  limitation: textField(2048),
  references: z.array(reference).min(1).max(64),
});
export const verifyInput = caseInput.extend({ expectedTip: hash.optional(), rehashSources: z.boolean().optional() });
export const pagination = {
  offset: z.number().int().nonnegative().optional(),
  limit: z.number().int().min(1).max(200).optional(),
};
export const filter = z.strictObject({
  column: textField(256),
  equals: z.union([z.string().max(2048), z.number().finite(), z.boolean(), z.null()]),
});
export const filters = {
  expectedTip: hash.optional(),
  query: textField(512).optional(),
  filter: filter.optional(),
  label: textField(64).optional(),
  runId: runId.optional(),
  evidenceId: evidenceId.optional(),
  operation: textField(128).optional(),
  target: target.optional(),
};
export const searchInput = caseInput.extend({
  ...filters,
  ...pagination,
  fragmentOffset: z.number().int().nonnegative().optional(),
});
export const viewInput = searchInput.extend({ runId });
export const hashInput = searchInput
  .pick({ caseId: true, expectedTip: true, offset: true, limit: true, fragmentOffset: true })
  .extend({
    hashes: z
      .array(z.string().regex(/^[0-9a-fA-F]{64}$/))
      .min(1)
      .max(512)
      .optional()
      .describe("SHA-256 values to match. Omit for duplicate registered content."),
  });
export const timelineInput = searchInput.extend({
  from: z.iso.datetime({ offset: true }).optional(),
  to: z.iso.datetime({ offset: true }).optional(),
});
export const exportInput = caseInput.extend({
  format: z.enum(["html", "json", "csv"]),
  label: textField(64).optional(),
  expectedTip: hash.optional(),
});

const evidence = z.strictObject({
  evidenceId,
  kind,
  target: target.optional(),
  path: z.string().min(1),
  size: z.number().int().nonnegative(),
  sha256: hash,
  hashStatus: z.enum(["matched", "established", "derived"]),
  registeredAt: z.iso.datetime(),
  acquired: acquired.optional(),
  observed: z
    .strictObject({ device: z.string(), inode: z.string(), modifiedNs: z.string(), changedNs: z.string() })
    .optional(),
  parent: z
    .strictObject({
      evidenceId,
      runId,
      locator: textField(512),
      displayName: z.string().max(8192),
      deleted: z.boolean(),
    })
    .optional(),
});
const started = z.strictObject({
  runId,
  evidenceId,
  target: target.optional(),
  operation: textField(128),
  startedAt: z.iso.datetime(),
  status: z.literal("running"),
});
const completion = z.strictObject({
  runId,
  status: z.enum(["succeeded", "failed", "cancelled", "interrupted"]),
  endedAt: z.iso.datetime(),
  errorCode: z.string().optional(),
  outputHash: hash.optional(),
  stdoutHash: hash.optional(),
  rows: z.number().int().nonnegative().optional(),
  manifestHash: hash.optional(),
  derived: evidence.optional(),
});
const annotation = tagInput.omit({ caseId: true }).extend({ tagId: z.string(), rowHash: hash });
const finding = findingInput.omit({ caseId: true }).extend({ findingId: z.string(), rowHashes: z.array(hash) });
export const event = z.discriminatedUnion("type", [
  z.strictObject({ type: z.literal("created"), ...header.shape, createdAt: z.iso.datetime() }),
  z.strictObject({ type: z.literal("registered"), evidence }),
  z.strictObject({ type: z.literal("registration_failed"), errorCode: z.string() }),
  z.strictObject({ type: z.literal("compromised"), evidenceId }),
  z.strictObject({ type: z.literal("started"), run: started }),
  z.strictObject({ type: z.literal("finished"), run: completion }),
  z.strictObject({ type: z.literal("tagged"), tag: annotation }),
  z.strictObject({ type: z.literal("finding"), finding }),
  z.strictObject({ type: z.literal("recovered"), pid: z.number().int().positive() }),
]);
export type Event = z.infer<typeof event>;
export type Header = z.infer<typeof header> & { createdAt: string };
export type Evidence = z.infer<typeof evidence> & { compromised?: boolean };
export type Started = z.infer<typeof started>;
export type Completion = z.infer<typeof completion>;
export type Run = Omit<Started, "status"> & (Completion | { status: "running"; runId: string });
export type Reference = z.infer<typeof reference>;
export type Tag = z.infer<typeof annotation>;
export type Finding = z.infer<typeof finding>;
export interface Snapshot {
  caseId: string;
  header: Header;
  evidence: Map<string, Evidence>;
  runs: Map<string, Run>;
  findings: Finding[];
  tags: Tag[];
  tipHash: string;
  records: number;
  registrationFailures: number;
}
export type ReviewRow = Reference & {
  operation: string;
  evidenceId: string;
  target?: z.infer<typeof target>;
  rowHash: string;
  fields: Record<string, unknown>;
  labels: string[];
};
