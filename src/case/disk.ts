import { z } from "zod";
import * as tsk from "../disk/adapter.js";
import * as m from "./model.js";
import { execute, type Output } from "./service.js";
import { retained } from "./rows.js";
import { fail } from "./store.js";

const source = m.caseInput.extend({ evidenceId: m.evidenceId });
export const partitionInput = source.extend(tsk.geometry.shape);
export const directoryInput = source.extend(tsk.directory.shape);
export const extractInput = source.extend({
  listingRunId: m.runId,
  fileId: tsk.address,
  maxBytes: z
    .number()
    .int()
    .positive()
    .max(64 * 1024 * 1024)
    .default(64 * 1024 * 1024),
});
type DiskQuery = z.infer<typeof partitionInput> | z.infer<typeof directoryInput> | z.infer<typeof extractInput>;
export function diskRun(query: DiskQuery, version: string, signal: AbortSignal) {
  const operation =
    "listingRunId" in query
      ? "dfa_disk_extract_file"
      : "filesystem" in query
        ? "dfa_disk_list_directory"
        : "dfa_disk_partitions";
  return execute({ ...query, operation }, version, signal, async ({ store, state, evidence, path }) => {
    if (evidence.kind !== "disk_image") fail("evidence_kind_mismatch", "Register a raw disk image for this operation.");
    if ("listingRunId" in query) {
      const run = state.runs.get(query.listingRunId);
      if (
        !run ||
        run.operation !== "dfa_disk_list_directory" ||
        run.evidenceId !== evidence.evidenceId ||
        run.status !== "succeeded"
      )
        fail("disk_entry_unknown", "Select a directory listing from this image in this case.");
      const entries = retained(store, run).filter((entry) => entry.fileId === query.fileId);
      if (entries.length !== 1) fail("disk_entry_unknown", "A unique file ID must exist in the selected listing.");
      return tsk.singleImage<Output>(path, store.dir, (image) =>
        tsk.extract(image, entries[0], query.listingRunId, query.maxBytes, signal),
      );
    }
    if ("startSector" in query && query.startSector * query.sectorSize >= evidence.size)
      fail("disk_offset_invalid", "Sector offset exceeds image size.");
    return tsk.singleImage<Output>(path, store.dir, (image) =>
      "filesystem" in query ? tsk.listDirectory(image, query, signal) : tsk.partitions(image, query, signal),
    );
  });
}
