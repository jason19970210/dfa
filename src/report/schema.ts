import { z } from "zod";

const text = z.string().trim().min(1);

/** Shared by the MCP tool, the CLI and the renderer. */
export const CaseSchema = z.object({
  id: text.describe("Case identifier."),
  examiner: text.describe("Human examiner of record."),
  subject: z.string().optional(),
  opened: z.string().optional(),
  notes: z.string().optional(),
});

export const FindingSchema = z.object({
  id: text.describe("Finding ID, e.g. F-01."),
  observation: text.describe("What was observed."),
  evidence: z.array(z.number().int().positive()).min(1).describe("Supporting custody sequence numbers."),
  limitation: text.describe("What this finding cannot establish."),
  confidence: z.enum(["high", "medium", "low"]).optional(),
});

export const FindingsSchema = z.array(FindingSchema);
export type ReportCase = z.infer<typeof CaseSchema>;
export type ReportFinding = z.infer<typeof FindingSchema>;
