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
    if (onbData) renderOnboarding(onbData);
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
  store.set("reviewed", "1"); // checklist step "Review the results"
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


// ---- onboarding -----------------------------------------------------------
// Progress is derived by the server from files on disk; only per-viewer
// conveniences (tour seen, checklist hidden, tips dismissed) live in the
// browser, and the UI works the same if storage is unavailable.
const store = {
  get(key) { try { return localStorage.getItem(`paratz.${key}`); } catch (_) { return null; } },
  set(key, value) { try { localStorage.setItem(`paratz.${key}`, value); } catch (_) { /* private mode */ } },
};
function dismissed() {
  try { return new Set(JSON.parse(store.get("tipsDismissed") || "[]")); } catch (_) { return new Set(); }
}
let onbData = null;

function copyButton(text) {
  const btn = el("button", { cls: "copy", text: "Copy" });
  btn.type = "button";
  btn.setAttribute("aria-label", `Copy command: ${text}`);
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = "Copied";
    } catch (_) {
      btn.textContent = "Select it";
    }
    setTimeout(() => { btn.textContent = "Copy"; }, 1500);
  });
  return btn;
}
function commandRow(text) {
  return el("div", { cls: "cmd" }, [el("code", { text }), copyButton(text)]);
}
function gb(v) { return v === null || v === undefined ? "unknown" : `${Number(v).toFixed(1)} GB`; }

function machineRows(d) {
  const h = d.host, r = d.recommendation, gpu = (h.gpus || []).slice().sort((a, b) => b.vram_gb - a.vram_gb)[0];
  const rows = [
    ["System", `${h.os} ${h.arch} · ${h.cpu_count} threads`],
    ["Memory", `${gb(h.ram_gb)} RAM${h.ram_available_gb ? ` · ${gb(h.ram_available_gb)} free` : ""}`],
    ["Accelerator", gpu ? `${gpu.name} · ${gb(gpu.vram_gb)}` : "none found — CPU inference"],
    ["Model budget", gb(r.budget_gb)],
    ["Suggested", r.model ? `${r.model.replace("ollama/", "")} · ${r.label}` : "offline engine (no model)"],
  ];
  rows.push(["Ollama", d.ollama.reachable ? `running · ${Object.keys(d.ollama.models).length} model(s)` : "not running"]);
  return rows;
}
function fillKv(box, rows) {
  box.replaceChildren();
  for (const [k, v] of rows) {
    box.append(el("span", { cls: "k", text: k }));
    box.append(el("span", { text: v }));
  }
}
function fitText(d) {
  const r = d.recommendation;
  const parts = [r.reason];
  if (r.model && !r.installed) parts.push(d.ollama.reachable ? `Download it once: ${r.pull_command}.` : `Install Ollama (ollama.com), then: ${r.pull_command}.`);
  if (r.installed) parts.push("Already downloaded.");
  return parts.join(" ");
}

function renderOnboarding(d) {
  onbData = d;
  const reviewed = store.get("reviewed") === "1";
  // You are already in the dashboard, so the last step is a click, not a command.
  const steps = d.steps.map((s) => (s.id === "review"
    ? { ...s, done: reviewed, command: null, detail: "Click any scan in the list below to see what was proven and how." }
    : s));
  const required = steps.filter((s) => !s.optional);
  const doneCount = steps.filter((s) => s.done).length;
  const allRequiredDone = required.every((s) => s.done);

  const block = $("onb");
  block.hidden = allRequiredDone || store.get("onbHidden") === "1";
  $("onb-count").textContent = `${doneCount}/${steps.length}`;
  $("onb-progress").max = steps.length;
  $("onb-progress").value = doneCount;
  const list = $("onb-steps");
  const fingerprint = JSON.stringify(steps.map((s) => [s.id, s.done, s.detail]));
  if (list.dataset.fingerprint !== fingerprint) {
    list.dataset.fingerprint = fingerprint;
    list.replaceChildren();
    const current = steps.find((s) => !s.done && !s.optional) || steps.find((s) => !s.done);
    for (const s of steps) {
      const title = el("span", { cls: "t", text: s.title });
      if (s.optional) title.append(el("span", { cls: "opt", text: "optional" }));
      const li = el("li", { cls: `${s.done ? "done" : ""} ${s === current ? "current" : ""}` }, [
        el("span", { cls: "box", text: s.done ? "✓" : "" }),
        title,
        el("span", { cls: "d", text: s.detail }),
      ]);
      li.setAttribute("aria-label", `${s.title}: ${s.done ? "done" : "to do"}`);
      if (s.command) li.append(commandRow(s.command));
      list.append(li);
    }
  }

  // Tips: contextual, most important first, each dismissable.
  const gone = dismissed();
  const tipsBox = $("tips");
  const tipFingerprint = JSON.stringify(d.tips.filter((t) => !gone.has(t.id)).map((t) => t.id));
  if (tipsBox.dataset.fingerprint !== tipFingerprint) {
    tipsBox.dataset.fingerprint = tipFingerprint;
    tipsBox.replaceChildren();
    for (const t of d.tips.filter((x) => !gone.has(x.id)).slice(0, 3)) {
      const close = el("button", { cls: "link", text: "Dismiss" });
      close.type = "button";
      close.addEventListener("click", () => {
        const set = dismissed(); set.add(t.id);
        store.set("tipsDismissed", JSON.stringify([...set]));
        renderOnboarding(onbData);
      });
      const body = el("div", {}, [el("span", { cls: "k", text: t.level === "warn" ? "Warning" : "Tip" }), document.createTextNode(t.text)]);
      const box = el("div", { cls: `tip ${t.level === "warn" ? "warn" : ""}` }, [body, close]);
      if (t.command) box.append(commandRow(t.command));
      tipsBox.append(box);
    }
  }

  // This machine.
  $("machine").hidden = false;
  $("machine-tag").textContent = d.recommendation.accelerator.toUpperCase();
  fillKv($("machine-kv"), machineRows(d));
  const configured = d.models.configured;
  $("machine-fit").textContent = configured.length
    ? `Configured: ${configured.join(", ")}. ${fitText(d)}`
    : `${fitText(d)} Paratz runs offline until you choose a model (paratz init-models).`;
  fillKv($("tour-machine"), machineRows(d));
  $("tour-fit").textContent = fitText(d);
}

async function loadOnboarding() {
  try {
    renderOnboarding(await api("/api/onboarding"));
  } catch (_) { /* the dashboard still works without it */ }
}

// ---- guided tour ----------------------------------------------------------
let slide = 0;
function showSlide(n) {
  const slides = document.querySelectorAll(".tour-slide");
  slide = Math.max(0, Math.min(n, slides.length - 1));
  slides.forEach((s, i) => { s.hidden = i !== slide; });
  $("tour-step").textContent = `Guide · ${slide + 1} / ${slides.length}`;
  $("tour-back").disabled = slide === 0;
  $("tour-back").hidden = slide === 0;
  $("tour-next").textContent = slide === slides.length - 1 ? "Get started" : "Next";
  const dots = $("tour-dots");
  dots.replaceChildren(...[...slides].map((_, i) => el("span", { cls: i === slide ? "on" : "" })));
}
function openTour() {
  const dialog = $("tour");
  showSlide(0);
  if (typeof dialog.showModal === "function") dialog.showModal(); else dialog.setAttribute("open", "");
  $("tour-next").focus();
}
function closeTour() {
  store.set("welcomed", "1");
  const dialog = $("tour");
  if (dialog.open) dialog.close();
}
function initTour() {
  const dialog = $("tour");
  $("tour-next").addEventListener("click", () => {
    if (slide === document.querySelectorAll(".tour-slide").length - 1) closeTour(); else showSlide(slide + 1);
  });
  $("tour-back").addEventListener("click", () => showSlide(slide - 1));
  $("tour-skip").addEventListener("click", closeTour);
  dialog.addEventListener("close", () => store.set("welcomed", "1"));
  dialog.addEventListener("keydown", (e) => {
    if (e.key === "ArrowRight") showSlide(slide + 1);
    if (e.key === "ArrowLeft") showSlide(slide - 1);
  });
  $("open-guide").addEventListener("click", () => {
    store.set("onbHidden", "0");
    location.hash = "#/";
    if (onbData) renderOnboarding(onbData);
    openTour();
  });
  $("onb-hide").addEventListener("click", () => { store.set("onbHidden", "1"); $("onb").hidden = true; });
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
  initTour();
  await Promise.all([loadRuns(), loadOnboarding()]);
  route();
  if (store.get("welcomed") !== "1") openTour();
  setInterval(() => {
    if (!document.hidden && !$("dash").hidden) { loadRuns(); loadOnboarding(); }
  }, REFRESH_MS);
});
