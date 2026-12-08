// Paratz local UI — read-only dashboard.
// Everything shown here comes from scan output files, which can contain text a
// scanned target influenced (URLs, messages). It is therefore only ever placed
// with textContent / DOM nodes, never innerHTML.
"use strict";

const $ = (id) => document.getElementById(id);
const REFRESH_MS = 10000;

function el(tag, opts = {}, children = []) {
  const node = document.createElement(tag);
  if (opts.cls) node.className = opts.cls;
  if (opts.text !== undefined) node.textContent = String(opts.text);
  if (opts.title) node.title = opts.title;
  for (const child of children) node.append(child);
  return node;
}

async function api(path) {
  const resp = await fetch(path, { headers: { Accept: "application/json" }, cache: "no-store" });
  if (!resp.ok) throw new Error(`${resp.status} ${resp.statusText}`);
  return resp.json();
}

// ---- formatting -----------------------------------------------------------
function ago(ts) {
  if (!ts) return "—";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "now";
  if (s < 3600) return `-${Math.floor(s / 60)}m`;
  if (s < 86400) return `-${Math.floor(s / 3600)}h`;
  return `-${Math.floor(s / 86400)}d`;
}
function when(ts) {
  return ts ? new Date(ts * 1000).toLocaleString() : "—";
}
function duration(sec) {
  if (sec === null || sec === undefined) return "—";
  if (sec < 1) return "<1s";
  const m = Math.floor(sec / 60), s = Math.round(sec % 60);
  return m ? `${m}m${String(s).padStart(2, "0")}s` : `${s}s`;
}
function statusPill(status) {
  const known = ["complete", "incomplete", "refused", "interrupted"];
  return el("span", { cls: `pill ${known.includes(status) ? status : ""}`, text: status || "unknown" });
}
function sevBadge(sev) {
  const s = String(sev || "").toLowerCase();
  const dot = el("span", { cls: `dot ${["critical", "high", "medium"].includes(s) ? s : ""}` });
  return el("span", { cls: "sev" }, [dot, document.createTextNode(s || "—")]);
}

// ---- routing --------------------------------------------------------------
function show(screen, marker) {
  for (const s of document.querySelectorAll(".screen")) s.hidden = s.id !== screen;
  $("marker").textContent = marker;
  window.scrollTo(0, 0);
}
function route() {
  const m = location.hash.match(/^#\/run\/([0-9a-f]{12})$/);
  if (m) {
    showRun(m[1]);
  } else {
    show("dash", "DASHBOARD");
  }
}

// ---- dashboard ------------------------------------------------------------
function renderRuns(data) {
  const { summary, runs } = data;
  $("stat-proven").textContent = summary.proven;
  $("stat-scans").textContent = summary.scans;
  const inc = $("stat-incomplete");
  inc.textContent = summary.incomplete;
  inc.classList.toggle("w", summary.incomplete > 0);

  // Rebuild the table only when the runs changed, so the 10s auto-refresh does
  // not steal keyboard focus or reset what the user is pointing at.
  const fingerprint = JSON.stringify(runs.map((r) => [r.id, r.status, r.proven, r.ended]));
  const body = $("runs-body");
  if (fingerprint === body.dataset.fingerprint) {
    for (const cell of body.querySelectorAll("[data-started]")) {
      cell.textContent = ago(Number(cell.dataset.started));
    }
    return;
  }
  body.dataset.fingerprint = fingerprint;
  body.replaceChildren();
  for (const run of runs) {
    const proven = run.proven > 0
      ? el("span", { cls: "seal", text: `● ${run.proven}` })
      : el("span", { cls: "mono faint", text: run.status === "refused" ? "—" : "0" });
    const whenCell = el("td", { cls: "mono muted", text: ago(run.started), title: when(run.started) });
    if (run.started) whenCell.dataset.started = String(run.started);
    const tr = el("tr", { cls: "click" }, [
      el("td", { cls: "mono target", text: run.target, title: run.directory }),
      whenCell,
      el("td", {}, [proven]),
      el("td", { cls: "mono faint", text: run.status === "refused" ? "—" : run.points_tested }),
      el("td", { cls: "mono muted", text: duration(run.duration) }),
      el("td", { cls: "mono muted", text: run.model || "—" }),
      el("td", {}, [statusPill(run.status)]),
    ]);
    tr.tabIndex = 0;
    tr.setAttribute("role", "link");
    tr.setAttribute("aria-label", `Open scan of ${run.target}`);
    const open = () => { location.hash = `#/run/${run.id}`; };
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
    body.append(tr);
  }
  $("runs-table").hidden = runs.length === 0;
  $("runs-empty").hidden = runs.length !== 0;
}

async function loadRuns() {
  const status = $("status");
  try {
    const data = await api("/api/runs");
    renderRuns(data);
    status.classList.remove("err");
    status.textContent = `Updated ${new Date().toLocaleTimeString()} · auto-refresh 10s`;
  } catch (err) {
    status.classList.add("err");
    status.textContent = `Could not load scans (${err.message}). Is paratz serve still running?`;
  }
}

// ---- run detail -----------------------------------------------------------
function kv(pairs) {
  const box = $("run-kv");
  box.replaceChildren();
  for (const [k, v] of pairs) {
    box.append(el("span", { cls: "k", text: k }));
    box.append(v instanceof Node ? v : el("span", { text: v }));
  }
}

async function showRun(id) {
  show("run", "SCAN");
  $("run-target").textContent = "loading…";
  $("run-status").replaceChildren();
  $("run-kv").replaceChildren();
  $("run-findings").replaceChildren();
  let run;
  try {
    run = await api(`/api/runs/${id}`);
  } catch (err) {
    $("run-target").textContent = "scan not found";
    $("run-note").textContent = `(${err.message}) — it may have been moved or deleted.`;
    return;
  }
  $("run-target").textContent = run.target;
  $("run-status").append(statusPill(run.status));
  kv([
    ["Started", when(run.started)],
    ["Duration", duration(run.duration)],
    ["Authorized by", run.authorized_by || "—"],
    ["Impact level", run.impact_level || "—"],
    ["Model", run.model || "—"],
    ["Points tested", run.status === "refused" ? "—" : String(run.points_tested)],
    ["Proven", String(run.proven)],
    ["Output dir", run.directory],
  ]);

  const warn = $("run-warn");
  warn.hidden = true;
  if (run.status === "refused") {
    warn.hidden = false;
    warn.textContent = `REFUSED — ${run.reason || "target outside the authorized scope"}. Nothing was tested.`;
  } else if (run.status === "incomplete") {
    warn.hidden = false;
    warn.textContent = `INCOMPLETE — ${run.errors} point(s) could not be tested (e.g. target unreachable). The absence of findings on those points proves nothing; see report.md in the output dir.`;
  } else if (run.status === "interrupted") {
    warn.hidden = false;
    warn.textContent = "INTERRUPTED — this scan started but never recorded an end (still running, or it crashed).";
  }

  const list = $("run-findings");
  const block = $("run-findings-block");
  block.hidden = run.status === "refused";
  $("run-findings-title").textContent = `Proven findings · ${run.findings.length}`;
  if (run.findings.length) {
    for (const f of run.findings) {
      const meta = el("div", { cls: "meta" }, [
        sevBadge(f.severity),
        el("span", { cls: "seal", text: `PROVEN${f.occurrences > 1 ? ` · ×${f.occurrences}` : ""}` }),
        el("span", { cls: "mono faint", text: f.rule }),
      ]);
      list.append(el("div", { cls: "finding xc" }, [
        el("h3", { text: f.title }),
        meta,
        el("div", { cls: "where", text: f.target }),
        el("p", { text: f.message }),
      ]));
    }
  } else if (!run.is_latest_in_directory && run.proven > 0) {
    list.append(el("p", { cls: "muted", text: "Details are only kept for the latest scan of an output directory (findings.sarif is overwritten). Scan into a separate --out-dir to keep each scan's findings." }));
  } else {
    list.append(el("p", { cls: "muted", text: "No proven findings. Paratz only reports what it demonstrated with a reproducible proof." }));
  }
  const sep = run.directory.includes("\\") ? "\\" : "/";
  $("run-note").textContent = `FULL EVIDENCE → ${run.directory}${sep}report.md · audit.jsonl (append-only)`;
}

// ---- boot -----------------------------------------------------------------
document.addEventListener("DOMContentLoaded", async () => {
  $("refresh").addEventListener("click", loadRuns);
  $("back").addEventListener("click", () => { location.hash = "#/"; });
  for (const b of document.querySelectorAll(".nav button[data-screen]")) {
    b.addEventListener("click", () => { location.hash = "#/"; });
  }
  window.addEventListener("hashchange", route);
  try {
    const meta = await api("/api/meta");
    $("version").textContent = `PARATZ ${meta.version}`;
    $("runs-root").textContent = meta.runs_root;
  } catch (_) { /* status line reports the failure below */ }
  await loadRuns();
  route();
  setInterval(() => { if (!document.hidden && !$("dash").hidden) loadRuns(); }, REFRESH_MS);
});
