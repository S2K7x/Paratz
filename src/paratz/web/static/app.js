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
  const total = Math.round(sec);
  const h = Math.floor(total / 3600), m = Math.floor((total % 3600) / 60), s = total % 60;
  if (h) return `${h}h${String(m).padStart(2, "0")}m`;
  return m ? `${m}m${String(s).padStart(2, "0")}s` : `${s}s`;
}
function statusPill(status) {
  const known = ["complete", "partial", "map-only", "incomplete", "stopped", "refused", "interrupted", "running"];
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
  const navScreen = screen === "run" ? "dash" : screen;
  for (const b of document.querySelectorAll(".nav button[data-screen]")) {
    const on = b.dataset.screen === navScreen;
    b.classList.toggle("on", on);
    if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  }
  window.scrollTo(0, 0);
  // Move focus to the new screen's title, so keyboard and screen-reader users
  // land on what changed (not on the page start). Skipped on the first load.
  if (booted) {
    const h1 = document.querySelector(`#${screen} h1`);
    if (h1) { h1.tabIndex = -1; h1.focus({ preventScroll: true }); }
  }
}
let booted = false;
function route() {
  const m = location.hash.match(/^#\/run\/([0-9a-f]{12})$/);
  if (m) {
    showRun(m[1]);
  } else if (location.hash === "#/new") {
    showNewScan();
  } else if (location.hash === "#/live") {
    showLive();
  } else if (location.hash === "#/plan") {
    showPlan();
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
  } else if (run.status === "map-only") {
    warn.hidden = false;
    warn.textContent = "MAP ONLY — the impact level was off: points were listed, no attack was sent. 0 findings here proves nothing; scan again with impact level moderate (if authorized).";
  } else if (run.status === "partial") {
    warn.hidden = false;
    warn.textContent = `PARTIAL — ${run.not_selected} test(s) were left out of the approved plan and did not run (listed in report.md). No finding there proves nothing.`;
  } else if (run.status === "stopped") {
    warn.hidden = false;
    warn.textContent = `STOPPED — the scan was stopped before the end. What it proved is real; the points it did not reach were not tested (see report.md).`;
  } else if (run.status === "running") {
    warn.hidden = false;
    warn.textContent = "RUNNING — this scan is still in progress. Follow it on the Live run screen.";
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
      if (s.id === "scan" && meta.launch.enabled && !s.done) {
        const go = el("a", { cls: "btn sm", text: "Open New scan →" });
        go.href = "#/new";
        li.append(el("div", { cls: "cmd" }, [go]));
      } else if (s.command) {
        li.append(commandRow(s.command));
      }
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


// ---- new scan -------------------------------------------------------------
// Launching goes through POST /api/scans with the per-server token from
// /api/meta. The server re-checks everything (RoE, scope, impact ceiling,
// one scan at a time); the checks here only make the form honest and quick.
let meta = { launch: { enabled: false, reason: "" } };
let preview = null;
let job = null;
let jobTimer = null;
let nameTouched = false;
let previewSeq = 0;
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

async function postJson(path, body) {
  const resp = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json", "X-Paratz-Token": meta.token || "" },
    body: JSON.stringify(body),
    cache: "no-store",
  });
  let data = {};
  try { data = await resp.json(); } catch (_) { /* empty body */ }
  if (!resp.ok) throw new Error(data.error || `${resp.status} ${resp.statusText}`);
  return data;
}

function cliCommand() {
  const target = $("scan-target").value.trim() || "URL";
  const name = $("scan-name").value.trim() || "my-scan";
  const runs = meta.runs_root ? meta.runs_root.replace(/\\/g, "/") : "paratz-out";
  let cmd = `paratz scan --target "${target}" --roe paratz.roe.json --out-dir "${runs}/${name}"`;
  if (!$("scan-browser").checked) cmd += " --no-browser";
  return cmd;
}

function roeLines(r) {
  const list = (xs) => (xs && xs.length ? `[${xs.join(", ")}]` : "[]");
  return [
    `authorized_by: ${r.authorized_by}`,
    `scope.allow:   ${list(r.allowed_hosts)}${r.allowed_cidrs && r.allowed_cidrs.length ? `  cidrs ${list(r.allowed_cidrs)}` : ""}`,
    `scope.deny:    ${list(r.denied_hosts)}`,
    `paths.deny:    ${list(r.denied_paths)}`,
    `impact_level:  ${r.impact_level}${r.allow_destructive ? "  (destructive ALLOWED)" : "  (non-destructive)"}`,
    `rate_limit:    ${r.max_requests_per_second} req/s · consensus ${r.consensus_runs}`,
    `accounts:      ${r.accounts.length ? r.accounts.join(", ") + "   # for cross-account IDOR" : "none (IDOR tests skipped)"}`,
  ].join("\n");
}

function renderPreview(p) {
  preview = p;
  const r = p.roe;
  $("roe-file").textContent = r.file;
  const fix = $("roe-fix");
  fix.replaceChildren();
  if (r.state === "ok") {
    $("roe-preview").textContent = roeLines(r);
    fix.hidden = true;
  } else {
    $("roe-preview").textContent = r.state === "missing" ? "No rules of engagement yet." : r.message;
    const command = r.state === "missing" ? "paratz setup" : "edit paratz.roe.json";
    fix.append(
      el("p", { text: r.state === "missing"
        ? "A scan needs rules of engagement: who authorized the test and what is in scope. Create them in the terminal (they are not edited from this page):"
        : "Fix the rules of engagement in the file, then come back — this page reloads them:" }),
      commandRow(command),
    );
    fix.hidden = false;
  }

  // Impact: default to the RoE's level; anything above it is not allowed.
  const order = p.impact_levels;
  const ceiling = r.state === "ok" ? order.indexOf(r.impact_level) : -1;
  const current = document.querySelector('input[name="impact"]:checked');
  for (const input of document.querySelectorAll('input[name="impact"]')) {
    const idx = order.indexOf(input.value);
    input.disabled = idx > ceiling;
    if (input.disabled && input.checked) input.checked = false;
  }
  if (!current || current.disabled) {
    const def = document.querySelector(`input[name="impact"][value="${r.impact_level}"]`);
    if (def && !def.disabled) def.checked = true;
  }
  $("impact-tag").textContent = r.state === "ok" ? `ROE ALLOWS UP TO ${r.impact_level.toUpperCase()}` : "";
  $("impact-note").textContent = r.state === "ok"
    ? "You can lower the level for this scan. Raising it means changing paratz.roe.json, which records who authorized it."
    : "";

  const browser = $("scan-browser");
  if (!browser.dataset.init) {
    browser.checked = p.browser_available;
    browser.dataset.init = "1";
  }
  browser.disabled = !p.browser_available;
  if (!p.browser_available) browser.checked = false;
  $("browser-note").textContent = p.browser_available ? "" : "(not installed: pip install 'paratz[browser]' — XSS is skipped)";
  $("model-note").textContent = p.models.source === "offline"
    ? "AI: offline engine (no model). Choose one with paratz init-models — it is sized to this machine."
    : `AI: ${p.models.configured.join(", ")} (from ${p.models.source === "file" ? "paratz.models.json" : "PARATZ_* variables"}).`;

  const check = $("scan-check");
  check.classList.remove("ok", "bad");
  if (!p.target) {
    check.textContent = "Enter the URL of an application you are authorized to test.";
  } else if (p.target.allowed) {
    check.classList.add("ok");
    check.textContent = `✓ In scope — ${p.target.reason}`;
  } else {
    check.classList.add("bad");
    check.textContent = `✗ Refused — ${p.target.reason}. Nothing will be sent.`;
  }
  if (p.suggested_name && !nameTouched) $("scan-name").value = p.suggested_name;
  updateLaunch();
}

async function loadPreview() {
  const seq = ++previewSeq;
  const target = $("scan-target").value.trim();
  try {
    const p = await api(`/api/scan/preview${target ? `?target=${encodeURIComponent(target)}` : ""}`);
    if (seq === previewSeq) renderPreview(p);
  } catch (err) {
    $("scan-check").textContent = `Could not check the target (${err.message}).`;
  }
}

function updateLaunch() {
  const running = job && job.state === "running";
  const nameOk = NAME_RE.test($("scan-name").value.trim());
  // Reviewing the plan is allowed even when launching is off (read-only):
  // the Threat model screen then offers the terminal command instead.
  const ready = Boolean(
    preview && preview.roe.state === "ok" && preview.target && preview.target.allowed
    && $("scan-ack").checked && nameOk && !running,
  );
  $("launch").disabled = !ready;
  const status = $("launch-status");
  status.classList.remove("err");
  if (running) status.textContent = "A scan is running — wait for it to finish.";
  else if (!nameOk) status.textContent = "Output folder: letters, digits, '.', '_' or '-' only.";
  else if (preview && preview.target && preview.target.allowed && !$("scan-ack").checked) status.textContent = "Tick the authorization box to review the plan.";
  else status.textContent = "";

  const off = $("launch-off");
  off.hidden = meta.launch.enabled;
  if (!meta.launch.enabled) {
    off.replaceChildren(
      el("p", { text: `Launching from this page is off: ${meta.launch.reason || "unavailable"}. Run the same scan in a terminal:` }),
      commandRow(cliCommand()),
    );
  }
}

// The form does not launch by itself: it hands a draft to the Threat model
// screen, where the user reviews the plan and approves it.
let draft = null;

function review(event) {
  event.preventDefault();
  if ($("launch").disabled) return;
  const impact = document.querySelector('input[name="impact"]:checked');
  draft = {
    target: $("scan-target").value.trim(),
    name: $("scan-name").value.trim(),
    impact_level: impact ? impact.value : null,
    browser: $("scan-browser").checked,
    acknowledged: $("scan-ack").checked,
  };
  location.hash = "#/plan";
}

function describeEvent(e) {
  const where = [e.url, e.param ? `[${e.param}]` : ""].filter(Boolean).join(" ");
  const what = e.objective || e.vuln_class || e.stage || "";
  const li = el("li", {}, [el("b", { text: e.event }), document.createTextNode([what, where].filter(Boolean).join(" · "))]);
  if (e.confirmed === true) li.append(el("span", { cls: "g", text: "  ✓ confirmed" }));
  return li;
}

function renderJob(j) {
  // When a scan this page was watching ends, ask for consent again before the
  // next launch, and suggest a fresh folder name.
  if (job && job.state === "running" && j && j.state !== "running") {
    $("scan-ack").checked = false;
    nameTouched = false;
    loadPreview();
  }
  job = j;
  const box = $("job");
  if (!j || j.state === "idle") { box.hidden = true; updateLaunch(); return; }
  box.hidden = false;
  const running = j.state === "running";
  const status = jobStatus(j);
  $("job-title").textContent = running ? "Scan running" : j.state === "failed" ? "Scan failed" : "Scan finished";
  $("job-pill").replaceChildren(el("span", { cls: `pill ${status}`, text: status }));
  const elapsed = ((j.ended || Date.now() / 1000) - j.started);
  const rows = [
    ["Target", j.target],
    ["Output", j.out_dir],
    ["Impact", j.impact_level],
    ["Elapsed", duration(elapsed)],
    ["Audit events", String(j.events ?? 0)],
  ];
  if (!running && j.state === "done") rows.push(["Proven", String(j.proven)]);
  if (j.error) rows.push(["Error", j.error]);
  fillKv($("job-kv"), rows);
  $("job-events").replaceChildren(...(j.recent || []).map(describeEvent));
  const actions = $("job-actions");
  actions.replaceChildren();
  if (running) {
    const watch = el("a", { cls: "btn sm", text: "Watch live →" });
    watch.href = "#/live";
    actions.append(watch);
  } else {
    if (j.run_id) {
      const open = el("a", { cls: "btn sm", text: "Open results →" });
      open.href = `#/run/${j.run_id}`;
      actions.append(open);
    }
    const again = el("button", { cls: "btn ghost sm", text: "New scan" });
    again.type = "button";
    again.addEventListener("click", () => {
      $("job").hidden = true; job = null; nameTouched = false;
      $("scan-ack").checked = false; $("scan-name").value = ""; loadPreview();
    });
    actions.append(again);
  }
  updateLaunch();
}

function jobStatus(j) {
  if (j.state === "running") return "running";
  if (j.state === "failed") return "failed";
  if (j.state === "stopped") return "stopped";
  if (!j.authorized) return "refused";
  if (j.errors) return "incomplete";
  if (j.exploitation === false) return "map-only";
  return j.not_selected ? "partial" : "complete";
}

async function pollJob() {
  clearTimeout(jobTimer);
  const before = job && job.state;
  try {
    const j = await api("/api/scans/active");
    renderLive(j);
    renderJob(j);
  } catch (_) { /* keep the last state; retry below */ }
  const running = job && job.state === "running";
  if (before === "running" && !running) {
    loadRuns();
    loadOnboarding();
  }
  if (running) {
    jobTimer = setTimeout(pollJob, 1500);
  } else if (!document.hidden && (!$("live").hidden || !$("new").hidden || !$("plan").hidden)) {
    // Idle: keep watching slowly, so a scan started elsewhere (another tab,
    // the API) shows up here without a reload.
    jobTimer = setTimeout(pollJob, 5000);
  }
}

function initNewScan() {
  // Set here, not in the HTML: the page itself carries no external URL.
  $("scan-target").placeholder = "https://staging.example.com/search?q=test";
  let debounce = null;
  $("scan-target").addEventListener("input", () => {
    clearTimeout(debounce);
    debounce = setTimeout(loadPreview, 300);
  });
  $("scan-name").addEventListener("input", () => { nameTouched = true; updateLaunch(); });
  $("scan-ack").addEventListener("change", updateLaunch);
  $("scan-browser").addEventListener("change", updateLaunch);
  $("scan-form").addEventListener("submit", review);
}

function showNewScan() {
  show("new", "NEW SCAN");
  loadPreview();
  pollJob();
  $("scan-target").focus();
}

// ---- threat model (plan review) -------------------------------------------
let planData = null;

function planEmpty(message) {
  $("plan-body").hidden = true;
  $("plan-empty").hidden = false;
  $("plan-empty-msg").textContent = message;
}

function planChecks() {
  return [...document.querySelectorAll('#plan-items input[type="checkbox"]:not(:disabled)')];
}

function updatePlan() {
  const boxes = planChecks();
  const chosen = boxes.filter((b) => b.checked).length;
  $("plan-count").textContent = `${chosen} of ${boxes.length} selected · ≤ ${planData.max_requests_per_second} req/s`
    + (planData.consensus_runs > 1 ? ` · ${planData.consensus_runs} runs per test` : "");
  const running = job && job.state === "running";
  const ok = meta.launch.enabled && !running && (chosen > 0 || boxes.length === 0);
  $("plan-approve").disabled = !ok;
  const st = $("plan-status");
  st.classList.remove("err");
  if (!meta.launch.enabled) st.textContent = `Launching from this page is off: ${meta.launch.reason || "read-only viewer"}. Run it in a terminal: ${cliCommand()}`;
  else if (running) st.textContent = "A scan is running — wait for it to finish (see Live run).";
  else if (!boxes.length) st.textContent = "No test applies yet: the target URL has no query parameters (e.g. /search?q=test). Use Discover inputs to find forms, API calls and path ids, or approve to only map the target.";
  else if (!chosen) st.textContent = "Select at least one test, or go back.";
  else st.textContent = "";
}

function renderPlan(p) {
  planData = p;
  $("plan-empty").hidden = true;
  $("plan-body").hidden = false;
  const parts = [p.target, `impact ${p.impact_level}`];
  if (draft.name) parts.push(`→ ${draft.name}`);
  $("plan-target").textContent = parts.join(" · ");
  const source = p.discovered
    ? `from the target URL, your RoE and discovery (${p.discovery.pages} page${p.discovery.pages === 1 ? "" : "s"}, ${p.discovery.forms} form${p.discovery.forms === 1 ? "" : "s"}${p.discovery.spec_points ? `, ${p.discovery.spec_points} from the API specification` : ""}${p.discovery.source_points ? `, ${p.discovery.source_points} from the source code` : ""})`
    : "from the target URL + your RoE";
  $("plan-tag").textContent = `${p.items.length} item${p.items.length === 1 ? "" : "s"} · ${source}`;
  const disc = $("plan-discover");
  disc.hidden = !p.can_discover;
  disc.disabled = !meta.launch.enabled;
  disc.textContent = p.discovered ? "Discover again" : "Discover inputs";
  $("plan-items").replaceChildren(...p.items.map((t, i) => {
    const input = el("input");
    input.type = "checkbox";
    input.id = `plan-${i}`;
    input.disabled = !t.available || !t.id;
    input.checked = !input.disabled;
    if (t.id) input.dataset.id = t.id;
    input.addEventListener("change", updatePlan);
    const where = t.param ? pointText(t) : shortUrl(t.url);
    const imp = el("div", { cls: "imp", text: `validator: ${t.validator} · impact: ${t.impact}` });
    if (t.note) imp.append(el("div", { cls: t.available ? "" : "off", text: t.note }));
    const label = el("label", { cls: `check ${input.disabled ? "unavailable" : ""}` }, [
      input,
      el("div", {}, [
        el("b", {}, [document.createTextNode(`${t.label} — `), el("span", { cls: "mono", text: where })]),
        el("div", { cls: "why", text: t.why }),
        imp,
      ]),
    ]);
    label.htmlFor = input.id;
    return label;
  }));
  updatePlan();
}

async function showPlan() {
  show("plan", "THREAT MODEL");
  $("plan-status").textContent = "";
  if (!draft) {
    planEmpty("Start on the New scan screen: choose a target, then review its plan here.");
    return;
  }
  const q = new URLSearchParams({ target: draft.target, impact: draft.impact_level || "", browser: draft.browser ? "1" : "0" });
  try {
    const p = await api(`/api/scan/plan?${q}`);
    if (!p.ready) { planEmpty(`This plan cannot run: ${p.message}.`); return; }
    renderPlan(p);
  } catch (err) {
    planEmpty(`Could not build the plan (${err.message}).`);
    return;
  }
  // Refresh the running state so Approve is only offered when it can start.
  try { job = await api("/api/scans/active"); updatePlan(); } catch (_) { /* keep */ }
}

async function approvePlan() {
  if ($("plan-approve").disabled || !draft) return;
  $("plan-approve").disabled = true;
  $("plan-status").textContent = "Starting…";
  try {
    job = await postJson("/api/scans", { ...draft, plan: planChecks().filter((b) => b.checked).map((b) => b.dataset.id) });
    draft = null;
    renderJob(job);
    location.hash = "#/live";
    pollJob();
  } catch (err) {
    $("plan-status").classList.add("err");
    $("plan-status").textContent = `Not launched: ${err.message}`;
    $("plan-approve").disabled = false;
  }
}

async function discoverInputs() {
  if (!draft) return;
  const btn = $("plan-discover");
  btn.disabled = true;
  $("plan-status").classList.remove("err");
  $("plan-status").textContent = "Discovering inputs (read-only crawl of in-scope pages)…";
  try {
    const p = await postJson("/api/scan/discover", {
      target: draft.target, impact_level: draft.impact_level, browser: draft.browser, acknowledged: draft.acknowledged,
    });
    if (!p.ready) { planEmpty(`This plan cannot run: ${p.message}.`); return; }
    renderPlan(p);
  } catch (err) {
    $("plan-status").classList.add("err");
    $("plan-status").textContent = `Discovery failed: ${err.message}`;
    btn.disabled = false;
  }
}

function initPlan() {
  $("plan-approve").addEventListener("click", approvePlan);
  $("plan-discover").addEventListener("click", discoverInputs);
  $("plan-all").addEventListener("click", () => { for (const b of planChecks()) b.checked = true; updatePlan(); });
  $("plan-none").addEventListener("click", () => { for (const b of planChecks()) b.checked = false; updatePlan(); });
}

// ---- live run -------------------------------------------------------------
// Everything shown here comes from the scan's audit log (see web/live.py).
const STAGE_LABEL = { sqli: "SQLi", idor: "IDOR", access: "Roles", graphql: "GraphQL", xss: "XSS", mass: "Mass assignment" };

function shortUrl(u) {
  try { const x = new URL(u); return `${x.pathname}${x.search}`; } catch (_) { return u || ""; }
}
function pointText(v) {
  // The point's URL without the tested parameter, shown as "/path?param=";
  // a discovered body field as "POST /path · field", a path id as "/path [path[2]]".
  let path = shortUrl(v.url);
  try { path = new URL(v.url).pathname; } catch (_) { /* keep the raw value */ }
  let s = v.param ? `${path}?${v.param}=` : path;
  if (v.location === "form") s = `POST ${path} · ${v.param}`;
  else if (v.location === "json") s = `POST ${path} (JSON) · ${v.param}`;
  else if (v.location === "path") s = `${path} [${v.param}]`;
  else if (v.location === "graphql") s = `${path} · ${v.param}`;
  else if (v.location === "login") s = `${v.attacker} @ ${path}`;
  if (v.attacker && v.victim) s += ` · ${v.attacker} → ${v.victim}`;
  return s;
}
function workerRow(dotCls, id, stage, text, result, resultCls) {
  return el("div", { cls: "worker" }, [
    el("span", { cls: dotCls }),
    el("span", { cls: "id", text: id }),
    el("span", { cls: "k", text: STAGE_LABEL[stage] || stage || "—" }),
    el("span", { cls: "obj", text }),
    el("span", { cls: `res ${resultCls || ""}`, text: result }),
  ]);
}

function renderCoverage(live, running) {
  const majority = Math.floor(live.consensus_runs / 2) + 1;
  $("cov-tag").textContent = live.consensus_runs > 1
    ? `PROVEN WHEN ${majority} OF ${live.consensus_runs} RUNS AGREE`
    : "EVERY POINT · ONE RUN EACH";
  $("live-cov").replaceChildren(...live.stages.map((s) => {
    const planned = s.planned;
    const filled = planned ? Math.round((s.tested / planned) * 10) : 0;
    const seg = el("div", { cls: "seg" }, Array.from({ length: 10 }, (_, i) => el("i", { cls: i < filled ? "f" : "" })));
    let pc;
    if (planned === null) pc = running ? "waiting" : "not run";
    else if (planned === 0) pc = live.plan_approved ? "not in plan" : s.name === "idor" ? "needs 2 accounts" : s.name === "access" ? "needs access rules" : s.name === "graphql" ? "needs a GraphQL endpoint" : s.name === "mass" ? "needs opt-in" : "nothing to test";
    else pc = `${s.tested}/${planned}`;
    if (s.skipped && s.skipped === s.tested && planned) pc = "skipped";
    const row = el("div", { cls: `cov ${planned ? "" : "idle"}` }, [
      el("span", { cls: "name", text: s.label }), seg, el("span", { cls: "pc", text: pc }),
    ]);
    row.title = planned
      ? `${s.tested} of ${planned} point(s) tested${s.skipped ? `, ${s.skipped} skipped (impact level off)` : ""}${s.errors ? `, ${s.errors} unreachable` : ""}`
      : "";
    return row;
  }));
}

function renderWorkers(live, running) {
  const box = $("live-workers");
  if (!live.workers.length) {
    box.replaceChildren(el("p", { cls: "muted-note", text: running
      ? "No worker yet: mapping the target."
      : "No point to test. Paratz tests the query parameters of the target URL: add some (e.g. /search?q=test)." }));
    return;
  }
  const rows = live.workers.map((w) => {
    let result = "testing…", cls = "";
    if (w.state === "done") { result = w.findings ? "✓ proven" : w.confirmed ? "✓ confirmed" : "not confirmed"; cls = w.findings || w.confirmed ? "g" : ""; }
    else if (w.state === "skipped") result = "skipped · impact off";
    else if (w.state === "error") { result = "unreachable"; cls = "bad"; }
    return workerRow(w.state === "running" ? "live" : "idle-dot", `#w${w.n}`, w.stage, pointText(w), result, cls);
  });
  if (live.workers_total > live.workers.length) {
    rows.push(el("p", { cls: "muted-note", text: `… ${live.workers_total - live.workers.length} earlier worker(s) in the audit log.` }));
  }
  box.replaceChildren(...rows);
}

function renderVerdicts(live, running, j) {
  // Once the scan ends, count findings as the report does: the proofs of one
  // flaw (e.g. both IDOR directions) are merged into a single finding.
  const final = !running && j && (j.state === "done" || j.state === "stopped") ? j.proven : null;
  $("proven-title").textContent = `Proven · ${final ?? live.proven_total}`;
  const rows = [
    ...live.proven.map((v) => workerRow("dot high", "", v.stage, pointText(v), `${v.confirmed}/${v.runs}`, "g")),
    ...live.checking.map((v) => workerRow("live", "", v.stage, pointText(v), `checking ${v.confirmed}/${v.runs}`)),
  ];
  if (!rows.length) {
    rows.push(el("p", { cls: "muted-note", text: running
      ? "Nothing proven yet."
      : "Nothing proven. On a complete scan, that is a real result." }));
  } else if (final !== null && live.proven_total > final) {
    rows.push(el("p", { cls: "muted-note", text: `${live.proven_total} proofs, reported as ${final} finding${final === 1 ? "" : "s"}: proofs of the same flaw are merged.` }));
  }
  $("live-proven").replaceChildren(...rows);

  $("dropped-title").textContent = `Dropped · ${live.dropped_total}`;
  const lines = live.dropped.map((v) => `${(STAGE_LABEL[v.stage] || "?").padEnd(5)} ${pointText(v)} — ${v.reason}`);
  if (live.dropped_total > live.dropped.length) lines.push(`… ${live.dropped_total - live.dropped.length} more in the audit log`);
  if (live.merged) lines.push(`(${live.merged} duplicate finding(s) merged into one)`);
  $("live-dropped").textContent = lines.join("\n");
  $("dropped-details").hidden = !lines.length;
}

function renderLive(j) {
  const idle = !j || j.state === "idle" || !j.live;
  $("live-empty").hidden = !idle;
  $("live-body").hidden = idle;
  $("live-stop").hidden = true;
  $("live-status").textContent = "";
  $("live-status").classList.remove("err");
  if (idle) {
    $("live-name").textContent = "";
    $("live-pill").replaceChildren();
    $("live-line").textContent = meta.launch.enabled ? "" : `Launching is off: ${meta.launch.reason || "read-only viewer"}.`;
    $("live-note").textContent = "";
    $("live-eyebrow").textContent = "04 — Live run";
    return;
  }
  const live = j.live;
  const running = j.state === "running";
  $("live-eyebrow").textContent = running ? "04 — In progress" : "04 — Finished";
  $("live-name").textContent = j.name;
  const status = running && j.stopping ? "stopping" : jobStatus(j);
  $("live-pill").replaceChildren(el("span", { cls: `pill ${status === "stopping" ? "stopped" : status}`, text: status }));

  const stop = $("live-stop");
  stop.hidden = !running || !meta.launch.enabled;
  stop.disabled = Boolean(j.stopping);

  const elapsed = (j.ended || Date.now() / 1000) - j.started;
  const parts = [j.target];
  if (live.map) parts.push(`map ✓ ${live.map.in_scope} endpoint${live.map.in_scope === 1 ? "" : "s"}`);
  parts.push(`impact ${j.impact_level}`);
  if (live.consensus_runs > 1) parts.push(`consensus ${live.consensus_runs}`);
  parts.push(`${live.workers_total} worker${live.workers_total === 1 ? "" : "s"}`);
  parts.push(duration(elapsed));
  $("live-line").textContent = parts.join(" · ");

  const st = $("live-status");
  if (running && j.stopping) st.textContent = "Stopping after the current worker… nothing new is sent.";
  else if (j.state === "failed") { st.classList.add("err"); st.textContent = `The scan failed: ${j.error}`; }
  else if (j.state === "stopped") st.textContent = "Stopped by you. What was proven is real; the points not reached are listed as not tested in report.md.";
  else if (status === "incomplete") st.textContent = `${j.errors} point(s) could not be tested (e.g. target unreachable): no finding there proves nothing.`;
  else if (status === "map-only") st.textContent = "Impact level off: the points were listed, no attack was sent. 0 findings proves nothing.";
  else if (status === "partial") st.textContent = `${j.not_selected} test(s) were left out of the plan and did not run.`;
  else if (live.refused) { st.classList.add("err"); st.textContent = `Refused: ${live.refused}. Nothing was sent.`; }

  renderCoverage(live, running);
  renderWorkers(live, running);
  renderVerdicts(live, running, j);

  const actions = $("live-actions");
  actions.replaceChildren();
  if (!running) {
    if (j.run_id) {
      const open = el("a", { cls: "btn sm", text: "Open results →" });
      open.href = `#/run/${j.run_id}`;
      actions.append(open);
    }
    const again = el("a", { cls: "btn ghost sm", text: "New scan" });
    again.href = "#/new";
    actions.append(again);
  }
  $("live-note").textContent = `AUDIT → ${j.out_dir}${j.out_dir.includes("\\") ? "\\" : "/"}audit.jsonl (APPEND-ONLY)`;
}

async function stopScan() {
  const btn = $("live-stop");
  btn.disabled = true;
  try {
    await postJson("/api/scans/active/stop", {});
    $("live-status").textContent = "Stopping after the current worker… nothing new is sent.";
  } catch (err) {
    $("live-status").classList.add("err");
    $("live-status").textContent = `Could not stop: ${err.message}`;
    btn.disabled = false;
  }
  pollJob();
}

function showLive() {
  show("live", "LIVE RUN");
  pollJob();
}

// ---- boot -----------------------------------------------------------------
document.addEventListener("DOMContentLoaded", async () => {
  $("refresh").addEventListener("click", loadRuns);
  $("back").addEventListener("click", () => { location.hash = "#/"; });
  for (const b of document.querySelectorAll(".nav button[data-screen]")) {
    b.addEventListener("click", () => {
      location.hash = { new: "#/new", plan: "#/plan", live: "#/live" }[b.dataset.screen] || "#/";
    });
  }
  initNewScan();
  $("live-stop").addEventListener("click", stopScan);
  initPlan();
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && (!$("live").hidden || !$("new").hidden || !$("plan").hidden)) pollJob();
  });
  window.addEventListener("hashchange", route);
  try {
    meta = await api("/api/meta");
    $("version").textContent = `PARATZ ${meta.version}`;
    $("mode").textContent = meta.launch.enabled ? "LOCAL LAUNCH ENABLED" : "READ-ONLY VIEWER";
    $("empty-launch").hidden = !meta.launch.enabled;
    $("runs-root").textContent = meta.runs_root;
  } catch (_) { /* status line reports the failure below */ }
  initTour();
  await Promise.all([loadRuns(), loadOnboarding()]);
  route();
  booted = true;
  if (store.get("welcomed") !== "1") openTour();
  setInterval(() => {
    if (!document.hidden && !$("dash").hidden) { loadRuns(); loadOnboarding(); }
  }, REFRESH_MS);
});
