"use strict";
// The snapshot is inert JSON. Never interpret evidence as markup, a URL or code.
const $ = (id) => document.getElementById(id);
const data = JSON.parse($("packet").textContent);
const platforms = { ios: "iOS", android: "Android", macos: "macOS", windows: "Windows", linux: "Linux" };
const val = (x) => (typeof x === "object" ? JSON.stringify(x) : String(x ?? ""));
const el = (tag, content, cls) => {
  const node = document.createElement(tag);
  if (content !== undefined) node.textContent = val(content);
  if (cls) node.className = cls;
  return node;
};
const append = (root, tag, content, cls) => root.appendChild(el(tag, content, cls));
const button = (root, text, handler, cls = "link") => {
  const b = append(root, "button", text, cls);
  b.onclick = handler;
  return b;
};
const key = (x) => x.runId + "/" + x.rowPath.join(".");
const rowIndex = new Map(data.rows.map((row) => [key(row), row]));
const runIndex = new Map(data.runs.map((r) => [r.runId, r]));
const evidenceIndex = new Map(data.evidence.map((r) => [r.evidenceId, r]));
const source = (item) => evidenceIndex.get(item?.evidenceId);
const operation = (name) =>
  name
    ?.replace(/^dfa_(volatility_)?(ios_|macos_|windows_|android_|linux_)?/, "")
    .replaceAll("_", " ")
    .replace(/^./, (s) => s.toUpperCase());
const shortId = (x) => x?.slice(0, 10);
const fmt = (n) => n.toLocaleString("en-US");
const displayDate = (iso) => (iso ? iso.slice(0, 19).replace("T", " ") + " UTC" : "Unresolved");
const tabs = [
  ["timeline", "Timeline", data.events, "M12 7v5l3 2M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0"],
  ["records", "All records", data.rows, "M3 4h18v16H3z M3 9h18 M3 14h18 M9 4v16"],
  ["evidence", "Evidence", data.evidence, "M3 7l4-4h10l4 4v13H3z M3 8h18 M9 12h6"],
  ["runs", "Run history", data.runs, "M4 5h16v14H4z M8 9l3 3-3 3 M13 15h3"],
  ["findings", "Findings", data.findings, "M6 3h12v18l-6-4-6 4z M9 8h6 M9 11h5"],
];
const byTab = new Map(tabs.map((t) => [t[0], t]));
const nav = new Map(),
  tagNav = new Map();
let tab = data.events.length ? "timeline" : "records",
  label = "",
  exact,
  range,
  selected,
  page = 0,
  visible = [];
const perPage = 40;
const noData = "No matching records. Change the filters or choose a different section.";
const narrow = () => window.matchMedia("(max-width:820px)").matches;
const isRows = () => tab === "timeline" || tab === "records";
const search = $("search"),
  platform = $("platform"),
  file = $("source"),
  details = $("details");
const icon = (path) => {
  const ns = "http://www.w3.org/2000/svg",
    s = document.createElementNS(ns, "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("stroke", "currentColor");
  s.setAttribute("fill", "none");
  s.setAttribute("stroke-width", "1.7");
  s.setAttribute("stroke-linejoin", "round");
  s.setAttribute("stroke-linecap", "round");
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(ns, "path");
  p.setAttribute("d", path);
  s.append(p);
  return s;
};
function setup() {
  document.title = data.title + " · DFA";
  $("title").textContent = data.title;
  $("caseMeta").textContent = data.examiner + "  ·  " + data.caseId;
  $("generated").textContent = displayDate(data.generatedAt);
  const notice = [
    data.scope && "Selected label · " + data.scope,
    data.failedRuns && fmt(data.failedRuns) + " unsuccessful runs",
    data.registrationFailures && fmt(data.registrationFailures) + " failed registrations",
    data.compromisedSources && "Source integrity warning · " + fmt(data.compromisedSources) + " affected in case",
  ].filter(Boolean);
  $("notice").hidden = !notice.length;
  $("notice").textContent = notice.join("   /   ");
  for (const [id, title, items, path] of tabs) {
    const b = button($("views"), "", () => go(id), "navitem");
    b.append(icon(path));
    append(b, "span", title);
    append(b, "small", fmt(items.length));
    nav.set(id, b);
  }
  const labels = new Map();
  for (const row of data.rows) for (const k of row.labels) labels.set(k, 1 + (labels.get(k) || 0));
  $("tagSection").hidden = !labels.size;
  for (const [k, count] of labels) {
    const b = button(
      $("labels"),
      "",
      () => {
        go("records");
        label = k;
        render();
      },
      "navitem",
    );
    b.append(icon("M3 4h9l9 9-8 8-10-10z M7 8h.1"));
    append(b, "span", k);
    append(b, "small", fmt(count));
    tagNav.set(k, b);
  }
  const option = (target, text, value) => {
    const o = append(target, "option", text);
    o.value = value;
  };
  option(platform, "All platforms", "");
  option(file, "All sources", "");
  for (const [id, name] of Object.entries(platforms))
    if (data.evidence.some((e) => e.target === id) || data.runs.some((r) => r.target === id))
      option(platform, name, id);
  for (const e of data.evidence) option(file, e.name + " · " + shortId(e.evidenceId), e.evidenceId);
  $("menu").onclick = () => $("nav").classList.toggle("open");
  $("work").addEventListener("click", (ev) => {
    if (!ev.target.closest("#menu")) $("nav").classList.remove("open");
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      $("nav").classList.remove("open");
      details.classList.remove("open");
    }
    if (ev.key === "/" && document.activeElement !== search) {
      ev.preventDefault();
      search.focus();
    }
  });
  $("back").onclick = () => {
    if (page > 0) {
      page--;
      drawTable();
    }
  };
  $("next").onclick = () => {
    if ((page + 1) * perPage < visible.length) {
      page++;
      drawTable();
    }
  };
  $("reset").onclick = () => go(tab);
  $("clearBucket").onclick = () => {
    range = null;
    render();
  };
  let delay;
  search.oninput = () => {
    clearTimeout(delay);
    delay = setTimeout(change, 120);
  };
  platform.onchange = () => {
    file.value = "";
    change();
  };
  file.onchange = change;
  function change() {
    range = null;
    render();
  }
  $("print").onclick = () => window.print();
  $("integrity").onclick = () => {
    $("method").showModal();
    $("nav").classList.remove("open");
  };
  const notes = $("methodBody");
  append(
    notes,
    "p",
    `DFA ${data.version} · ${data.records} journal events · ${data.verification.objects} verified objects`,
  );
  pair(notes, "Journal tip at export", data.tipHash, true);
  if (data.verification.unreferencedCount)
    append(notes, "p", "Unreferenced objects: " + data.verification.unreferencedCount);
  for (const text of data.limits) append(notes, "p", text);
  buildReport();
  render();
}
function go(next) {
  tab = next;
  label = "";
  exact = null;
  range = null;
  search.value = "";
  platform.value = "";
  file.value = "";
  $("nav").classList.remove("open");
  details.classList.remove("open");
  render();
}
function selectedRow(item) {
  return item?.rowPath ? rowIndex.get(key(item)) : undefined;
}
function related(value) {
  go("records");
  exact = value;
  render();
}
function jump(ref) {
  go("records");
  const i = visible.findIndex((x) => key(x) === key(ref));
  if (i < 0) return;
  page = Math.floor(i / perPage);
  drawTable(i);
  document.querySelector("tr.selected")?.scrollIntoView({ block: "nearest" });
  if (narrow()) details.classList.add("open");
}
function matches(item, term) {
  const row = selectedRow(item);
  if (label && !row?.labels.includes(label)) return false;
  if (exact !== null && exact !== undefined && (!row || !Object.values(row.fields).includes(exact))) return false;
  if (file.value && item.evidenceId !== file.value) return false;
  if (platform.value && (item.target || source(item)?.target) !== platform.value) return false;
  return !term || [item, row?.fields, source(item)?.name].some((v) => val(v).toLowerCase().includes(term));
}
function render() {
  const [, title, items] = byTab.get(tab);
  for (const [k, b] of nav) {
    b.classList.toggle("active", k === tab && !label);
    b.setAttribute("aria-pressed", String(k === tab && !label));
  }
  for (const [k, b] of tagNav) b.classList.toggle("active", label === k);
  $("sectionName").textContent = label || title;
  platform.hidden = file.hidden = tab === "findings";
  const term = search.value.trim().toLowerCase();
  search.placeholder = "Search " + title.toLowerCase();
  visible = items.filter((i) => matches(i, term));
  $("selection").replaceChildren();
  $("selection").hidden = !label && exact == null;
  if (label)
    button(
      $("selection"),
      "Label · " + label + "  ×",
      () => {
        label = "";
        render();
      },
      "chip",
    );
  if (exact != null)
    button(
      $("selection"),
      "Exact value · " + val(exact).slice(0, 70) + "  ×",
      () => {
        exact = null;
        render();
      },
      "chip",
    );
  $("chart").hidden = true;
  $("context").textContent = "";
  if (tab === "timeline") chart();
  $("reset").hidden = !term && !label && exact == null && !platform.value && !file.value && range == null;
  $("total").textContent = fmt(visible.length);
  page = 0;
  drawTable();
}
function chart() {
  const placed = visible.filter((e) => e.utc),
    n = visible.length - placed.length;
  if (n)
    $("context").textContent = fmt(n) + " timestamps without a known offset or complete date appear after UTC events.";
  if (!placed.length) return;
  const start = Date.parse(placed[0].utc),
    end = Date.parse(placed.at(-1).utc),
    span = Math.max(1, end - start + 1);
  const count = Math.max(1, Math.min(48, Math.ceil(span / 1000), Math.ceil(Math.sqrt(placed.length) * 4)));
  const buckets = Array(count).fill(0);
  const index = (e) => Math.min(count - 1, Math.floor(((Date.parse(e.utc) - start) / span) * count));
  for (const e of placed) buckets[index(e)]++;
  const peak = Math.max(...buckets);
  $("chart").hidden = false;
  $("range").textContent = fmt(placed.length) + " timed events · UTC";
  $("clearBucket").hidden = range == null;
  $("bars").replaceChildren();
  $("axis").replaceChildren();
  for (const [i, size] of buckets.entries()) {
    const b = button(
      $("bars"),
      "",
      () => {
        range = range === i ? null : i;
        render();
      },
      "bar",
    );
    b.style.height = (size / peak) * 100 + "%";
    b.disabled = !size;
    b.classList.toggle("selected", i === range);
    b.title = displayDate(new Date(start + (span * i) / count).toISOString()) + " · " + size + " event(s)";
    b.setAttribute("aria-label", b.title);
  }
  for (const e of [placed[0], placed.at(-1)]) append($("axis"), "span", e.utc.slice(0, 19).replace("T", " "));
  if (range != null) {
    visible = placed.filter((e) => index(e) === range);
    $("context").textContent = "Selected time bucket · " + $("bars").children[range].title;
  }
}
function rowSummary(fields) {
  for (const name of [
    "message",
    "path",
    "name",
    "relativePath",
    "process",
    "program",
    "packageName",
    "bundleId",
    "productType",
    "model",
    "prettyName",
    "provider",
    "ImageFileName",
    "COMM",
    "Banner",
    "url",
    "title",
    "description",
  ]) {
    if (fields[name] != null && fields[name] !== "") return val(fields[name]);
  }
  return Object.entries(fields)
    .slice(0, 2)
    .map(([k, v]) => k + " · " + val(v))
    .join(" / ");
}
const headers = {
  timeline: [
    ["Time · UTC", 22],
    ["Source", 22],
    ["Event", 56],
  ],
  records: [
    ["Source", 24],
    ["Operation", 30],
    ["Record", 46],
  ],
  evidence: [
    ["Platform", 24],
    ["Evidence file", 47],
    ["Hash status", 29],
  ],
  runs: [
    ["Start · UTC", 24],
    ["Operation", 50],
    ["Status", 26],
  ],
  findings: [
    ["Type", 26],
    ["Finding", 54],
    ["Citations", 20],
  ],
};
function drawTable(index = page * perPage) {
  $("columns").parentElement.dataset.view = tab;
  const tr = el("tr");
  for (const [name, pct] of headers[tab]) {
    const th = append(tr, "th", name);
    th.style.width = pct + "%";
  }
  $("columns").replaceChildren(tr);
  const body = $("items");
  body.replaceChildren();
  const start = page * perPage,
    end = Math.min(start + perPage, visible.length);
  for (let i = start; i < end; i++) {
    const item = visible[i],
      row = selectedRow(item),
      src = source(item);
    const tr = append(body, "tr");
    tr.tabIndex = 0;
    const cell = (top, below, cls) => {
      const td = append(tr, "td");
      append(td, "strong", top, cls);
      if (below != null) append(td, "small", below);
      return td;
    };
    const clock = (utc) => {
      const td = cell(utc?.slice(11, 19) || "—", utc?.slice(0, 10) || "Unresolved", "clock");
      if (utc) {
        append(td.firstChild, "span", utc.slice(19, 23), "ms");
        td.title = utc;
      }
    };
    const os = () => {
      const td = append(tr, "td"),
        code = item.target || src?.target,
        flag = append(td, "span", undefined, "platform");
      append(flag, "i", undefined, "dot " + (code || ""));
      append(flag, "span", platforms[code] || "Unknown");
      if (tab !== "evidence") append(td, "small", src?.name);
    };
    if (tab === "timeline") {
      clock(item.utc);
      os();
      cell(item.meaning, rowSummary(row.fields), row.labels.length ? "marked" : "");
    }
    if (tab === "records") {
      os();
      cell(operation(item.operation), "Row " + item.rowPath.join("."));
      cell(rowSummary(item.fields), item.labels.join(", "), item.labels.length ? "marked" : "");
    }
    if (tab === "evidence") {
      os();
      cell(item.name, item.kind.replaceAll("_", " "));
      cell(item.compromised ? "Changed" : item.hashStatus, fmt(item.size) + " B");
    }
    if (tab === "runs") {
      clock(item.startedAt);
      cell(operation(item.operation), src?.name);
      cell(item.status, item.rows == null ? item.errorCode : fmt(item.rows) + " rows");
    }
    if (tab === "findings") {
      cell(item.kind);
      cell(item.text, item.limitation);
      cell(fmt(item.references.length));
    }
    tr.onclick = () => choose(i, true);
    tr.onkeydown = (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        choose(i, true);
      }
      if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
        ev.preventDefault();
        const offset = i + (ev.key === "ArrowDown" ? 1 : -1);
        if (offset >= start && offset < end) {
          choose(offset);
          body.children[offset - start].focus();
        }
      }
    };
  }
  body.parentElement.scrollTop = 0;
  $("pageCount").textContent = visible.length ? `${fmt(start + 1)}–${fmt(end)} of ${fmt(visible.length)}` : "0 records";
  $("back").disabled = page === 0;
  $("next").disabled = end >= visible.length;
  $("empty").textContent = noData;
  $("empty").hidden = visible.length > 0;
  choose(index);
}
function pair(root, k, v, mono = false) {
  if (v === undefined || v === null || v === "") return;
  const dl = append(root, "dl");
  append(dl, "dt", k);
  return append(dl, "dd", v, mono ? "mono" : "");
}
function section(title) {
  const s = append(details, "section");
  append(s, "h3", title);
  return s;
}
function choose(index, open = false) {
  selected = index;
  for (const [i, tr] of [...$("items").children].entries())
    tr.classList.toggle("selected", page * perPage + i === index);
  details.replaceChildren();
  const item = visible[index];
  const close = button(details, "Close", () => details.classList.remove("open"), "outline");
  close.id = "closeDetails";
  if (!item) {
    append(details, "p", "Select a record to inspect its source.");
    return;
  }
  const row = selectedRow(item),
    src = source(item),
    run = runIndex.get(item.runId);
  if (open && narrow()) {
    details.classList.add("open");
    details.focus();
  }
  details.scrollTop = 0;
  append(
    details,
    "h3",
    tab === "findings"
      ? item.kind
      : tab === "evidence"
        ? "Evidence details"
        : tab === "runs"
          ? "Run details"
          : "Record details",
  );
  append(details, "h2", item.meaning || operation(item.operation) || item.name || "Examiner finding");
  if (src) append(details, "div", (platforms[item.target || src.target] || "Unknown") + " · " + src.name, "sub");
  if (src?.compromised) append(details, "p", "This evidence was marked as changed.", "warning");
  if (row) {
    const tags = append(details, "div", undefined, "pillbox");
    for (const name of row.labels)
      button(
        tags,
        name,
        () => {
          go("records");
          label = name;
          render();
        },
        "chip",
      );
    for (const t of data.tags.filter((t) => key(t.reference) === key(row))) if (t.note) append(details, "p", t.note);
    if (item.field) {
      const time = section("Event time");
      pair(time, "UTC", item.utc || "Unresolved", true);
      pair(time, "Original", item.original, true);
      pair(time, "Basis and precision", item.basis + " · " + item.precision);
    }
    const fields = section("Fields");
    for (const [k, v] of Object.entries(row.fields)) {
      const dd = pair(fields, k, v);
      if (dd && ["string", "number"].includes(typeof v) && val(v).length <= 512)
        button(dd, "Find matches", () => related(v), "link match");
    }
    const cite = section("Source reference");
    pair(cite, "Row path", row.rowPath.join("."), true);
    pair(cite, "Row SHA-256", row.rowHash, true);
  }
  if (src) {
    const ev = section("Evidence");
    pair(ev, "Evidence ID", src.evidenceId, true);
    pair(ev, "SHA-256", src.sha256, true);
    pair(ev, "At registration", src.hashStatus);
    pair(ev, "Size", fmt(src.size) + " bytes");
    pair(ev, "Acquisition details", src.acquired);
    pair(ev, "Parent", src.parent?.evidenceId, true);
    pair(ev, "Parent locator", src.parent?.locator, true);
    button(
      ev,
      "Show source records",
      () => {
        go("records");
        file.value = src.evidenceId;
        render();
      },
      "outline",
    );
  }
  if (run) {
    const block = section("Analysis");
    pair(block, "Run ID", run.runId, true);
    pair(block, "Operation", run.operation, true);
    pair(block, "Engine", run.engine?.name);
    pair(block, "Version", run.engine?.version);
    pair(block, "Started", run.startedAt, true);
    if (run.parameters && Object.keys(run.parameters).length) pair(block, "Parameters", run.parameters, true);
    pair(block, "Status", run.status);
    pair(block, "Failure", run.errorCode);
    pair(block, "Manifest SHA-256", run.manifestHash, true);
    pair(block, "Output SHA-256", run.outputHash, true);
    for (const n of run.notes || []) append(block, "p", n);
  }
  if (tab === "findings") {
    append(details, "p", item.text, "description");
    pair(details, "Limitation", item.limitation);
    const refs = section("Cited rows");
    for (const ref of item.references) {
      const r = rowIndex.get(key(ref));
      button(refs, source(r).name + " · Row " + ref.rowPath.join(".") + " ↗", () => jump(ref), "outline");
    }
  }
}
function buildReport() {
  const root = $("paper");
  append(root, "h3", "DFA / Forensic case review");
  append(root, "h1", data.title);
  append(root, "p", data.examiner + " · " + displayDate(data.generatedAt));
  append(root, "p", data.caseId + " · DFA " + data.version, "mono");
  append(
    root,
    "p",
    "Scope · " +
      (data.scope || "Full case") +
      " / " +
      data.rows.length +
      " records / " +
      data.failedRuns +
      " unsuccessful runs",
  );
  append(root, "p", data.notes);
  append(root, "h2", "Evidence");
  for (const e of data.evidence) {
    const part = append(root, "section");
    append(part, "h3", (platforms[e.target] || "Unknown") + " / " + e.name);
    append(part, "p", e.evidenceId + " · " + e.hashStatus + (e.compromised ? " · Changed" : ""));
    append(part, "p", "SHA-256 · " + e.sha256, "mono");
    if (e.parent) append(part, "p", "Derived from " + e.parent.evidenceId + " · " + e.parent.locator);
  }
  append(root, "h2", "Findings and cited records");
  if (!data.findings.length) append(root, "p", "No findings in this selection.");
  for (const f of data.findings) {
    const part = append(root, "section");
    append(part, "h3", f.kind);
    append(part, "p", f.text);
    append(part, "p", "Limitation · " + f.limitation);
    for (const ref of f.references) {
      const row = rowIndex.get(key(ref));
      append(part, "p", row.evidenceId + " / " + row.runId + " / Row " + row.rowPath.join("."), "mono");
      append(part, "p", "Row SHA-256 · " + row.rowHash, "mono");
      append(part, "pre", JSON.stringify(row.fields, null, 2));
    }
  }
  append(root, "h2", "Run history");
  for (const r of data.runs) {
    const part = append(root, "section");
    append(part, "h3", r.operation + " · " + r.status);
    append(part, "p", r.runId + " · " + r.evidenceId, "mono");
    append(part, "p", r.startedAt + " — " + r.endedAt, "mono");
    if (r.engine) append(part, "p", [r.engine.name, r.engine.version, r.engine.method].join(" · "));
    if (r.parameters && Object.keys(r.parameters).length) append(part, "p", val(r.parameters), "mono");
    if (r.manifestHash) append(part, "p", "Manifest SHA-256 · " + r.manifestHash, "mono");
    if (r.errorCode) append(part, "p", r.errorCode);
    for (const note of r.notes || []) append(part, "p", note);
  }
  append(root, "h2", "Verification and limits");
  append(root, "p", "Journal tip · " + data.tipHash, "mono");
  for (const l of data.limits) append(root, "p", l);
}
setup();
