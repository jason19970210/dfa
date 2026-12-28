/** Volatility's shared banners scanner can return several families in one file. */
export function summarizeBanners(rows: Record<string, unknown>[], target: "linux" | "macos") {
  const counts = { linux: 0, darwin: 0, windowsPdb: 0, other: 0 };
  for (const { Banner } of rows) {
    if (typeof Banner !== "string") counts.other++;
    else if (Banner.startsWith("Linux version ")) counts.linux++;
    else if (Banner.startsWith("Darwin Kernel Version ")) counts.darwin++;
    else if (/^[^|]+\.pdb\|[^|]+\|\d+$/i.test(Banner)) counts.windowsPdb++;
    else counts.other++;
  }
  const expected = target === "macos" ? "darwin" : "linux";
  const mixed = [counts.linux, counts.darwin, counts.windowsPdb].filter((n) => n > 0).length > 1;
  const warnings = [];
  if (!counts[expected])
    warnings.push(`No ${target === "macos" ? "Darwin" : "Linux"} kernel banner observed for the selected target.`);
  if (mixed) warnings.push("Multiple OS signature types observed. Verify the operating system independently.");
  return { counts, expected, warnings };
}
