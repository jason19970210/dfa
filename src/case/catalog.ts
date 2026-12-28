/** Command names and their corresponding allowlisted MCP workflow tools. */
export const commands = {
  create: "dfa_case_create",
  list: "dfa_case_list",
  show: "dfa_case_show",
  register: "dfa_evidence_register",
  analyze: "dfa_case_analyze",
  view: "dfa_result_view",
  search: "dfa_case_search",
  hashes: "dfa_case_hash_lookup",
  timeline: "dfa_timeline",
  correlate: "dfa_case_correlate",
  tag: "dfa_case_tag",
  finding: "dfa_case_finding",
  verify: "dfa_case_verify",
  export: "dfa_case_export",
  partitions: "dfa_disk_partitions",
  "disk-list": "dfa_disk_list_directory",
  "disk-extract": "dfa_disk_extract_file",
} as const;
export type WorkflowTool = (typeof commands)[keyof typeof commands];
export const caseTools = Object.values(commands).filter((name) => !name.startsWith("dfa_disk_"));
export const diskTools = Object.values(commands).filter((name) => name.startsWith("dfa_disk_"));
