// Kavach SOC dashboard: vanilla JS, no external dependencies (the broker container has no internet access).
"use strict";
const TOKEN = new URLSearchParams(location.search).get("token") || "";
const q = (p) => p + (TOKEN ? (p.includes("?") ? "&" : "?") + "token=" + encodeURIComponent(TOKEN) : "");
const $ = (id) => document.getElementById(id);
const DECISIONS = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"];
const LABEL = { ALLOW: "ALLOW", MONITOR: "ALLOW WITH MONITORING", STEP_UP: "STEP-UP VALIDATION", BLOCK: "BLOCK" };
const COLOR = { ALLOW: "var(--st-good)", MONITOR: "var(--st-warning)", STEP_UP: "var(--st-serious)", BLOCK: "var(--st-critical)" };
let events = [];
const MAX = 2000;

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}
const chip = (d) => `<span class="chip ${esc(d)}">${esc(LABEL[d] || d)}</span>`;
const short = (s, n = 8) => (s ? String(s).slice(0, n) : "–");
const time = (ts) => String(ts || "").slice(11, 19);

async function getJSON(path) {
  const r = await fetch(q(path));
  if (!r.ok) throw new Error(path + " " + r.status);
  return r.json();
}

// ------------------------------------------------------------------ summary (tiles, trust, policy, audit)
async function refreshSummary() {
  try {
    const s = await getJSON("/soc/api/summary");
    for (const d of DECISIONS) $("n-" + d).textContent = s.counts[d] ?? 0;
    const up = $("st-upstream");
    up.textContent = "tool server: " + (s.upstream_connected ? "connected" : "unreachable");
    up.className = "pill " + (s.upstream_connected ? "ok" : "bad");
    $("st-policy").textContent = "policy " + s.policy.sha256.slice(0, 10) + (s.policy.last_error ? " (last change rejected)" : "");
    $("st-latency").textContent = `broker p50/p99: ${s.latency_ms.p50 ?? "–"} / ${s.latency_ms.p99 ?? "–"} ms`;
    renderTrust(s.trust);
    renderPolicy(s.policy);
    $("audit").innerHTML =
      `<div><b>file</b> ${esc(s.audit.path)}</div><div><b>signing key id</b> ${esc(s.audit.key_id)}</div>` +
      `<div><b>head</b> seq ${esc(s.audit.head?.seq)} · ${esc(String(s.audit.head?.hash || "").slice(0, 24))}…</div>` +
      `<div><b>uptime</b> ${Math.round(s.uptime_s / 60)} min · runs tracked ${esc(s.runs_tracked)}</div>`;
    const agents = Object.keys(s.trust);
    const sel = $("f-agent");
    for (const a of agents) if (![...sel.options].some((o) => o.value === a)) sel.add(new Option(a, a));
  } catch (e) {
    $("st-upstream").textContent = "broker unreachable";
    $("st-upstream").className = "pill bad";
  }
}

function renderTrust(trust) {
  const rows = Object.entries(trust).sort();
  $("trust").innerHTML = rows
    .map(([a, t]) => {
      const w = Math.max(0, Math.min(100, t.trust));
      return `<div class="trow" title="baseline ${t.baseline}, cross-run penalty ${t.cross_run_penalty}, blocks ${t.blocks}">
        <div>${esc(a)}</div>
        <div class="tbar"><div class="fill" style="width:${w}%"></div><div class="base" style="left:${t.baseline}%"></div></div>
        <div class="r">${t.trust.toFixed(0)}</div></div>`;
    })
    .join("");
}

function renderPolicy(p) {
  const hist = (p.history || []).slice(-6).reverse()
    .map((h) => `<div>${new Date(h.at * 1000).toLocaleTimeString()} · <b>${esc(h.event)}</b> ${esc((h.new_sha256 || h.sha256 || h.kept_sha256 || "").slice(0, 10))}${h.apply_ms != null ? " · applied in " + h.apply_ms + " ms" : ""}${h.error ? " · " + esc(h.error).slice(0, 80) : ""}</div>`)
    .join("");
  $("policy").innerHTML = `<div><b>sha256</b> ${esc(p.sha256)}</div><div><b>active overrides</b> ${esc((p.overrides || []).join(", ") || "none")}</div><div style="margin-top:6px">${hist}</div>`;
}

// ------------------------------------------------------------------ feed + filters
function filtered() {
  const d = $("f-decision").value, a = $("f-agent").value, r = $("f-run").value.trim(), fl = $("f-flagged").checked;
  return events.filter((e) =>
    (!d || e.decision === d) && (!a || e.agent === a) && (!r || String(e.run_id || "").startsWith(r)) &&
    (!fl || e.decision !== "ALLOW") && (e.event === "tool_call" || !fl));
}

function renderFeed() {
  const rows = filtered().slice(-400).reverse();
  $("feed").innerHTML = rows
    .map((e) => `<tr data-seq="${e.seq}" class="${e.event === "tool_call" ? "" : "sys"}">
      <td class="r">${e.seq}</td><td>${time(e.ts)}</td><td class="mono">${esc(short(e.run_id))}</td><td>${esc(e.agent)}</td>
      <td class="mono">${esc(e.tool)}</td><td>${chip(e.decision)}</td><td class="r">${e.risk_score != null ? Math.round(e.risk_score) : "–"}</td>
      <td class="r">${e.trust_score != null ? Math.round(e.trust_score) : "–"}</td><td class="reason">${esc(String(e.reason || "").slice(0, 220))}</td></tr>`)
    .join("");
}

// ------------------------------------------------------------------ risk timeline (SVG scatter, hover tooltip)
function renderTimeline() {
  const pts = events.filter((e) => e.event === "tool_call").slice(-200);
  const el = $("timeline");
  const W = el.clientWidth || 800, H = el.clientHeight || 220, L = 34, R = 10, T = 10, B = 22;
  const x = (i) => L + (pts.length <= 1 ? 0 : (i / (pts.length - 1)) * (W - L - R));
  const y = (v) => T + (1 - Math.max(0, Math.min(100, v)) / 100) * (H - T - B);
  let s = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none"><g class="axis">`;
  for (const v of [0, 25, 50, 75, 100]) {
    s += `<line class="gridline" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end">${v}</text>`;
  }
  s += `</g>`;
  pts.forEach((e, i) => {
    const cx = x(i), cy = y(e.risk_score ?? 0);
    s += `<circle cx="${cx}" cy="${cy}" r="4.5" fill="${COLOR[e.decision] || "gray"}" stroke="var(--surface-1)" stroke-width="2"/>`;
    s += `<circle class="hit" data-seq="${e.seq}" cx="${cx}" cy="${cy}" r="10" fill="transparent"/>`;
  });
  s += `<text x="${L}" y="${H - 4}" fill="var(--text-secondary)" font-size="11">older</text><text x="${W - R}" y="${H - 4}" text-anchor="end" fill="var(--text-secondary)" font-size="11">newest</text></svg>`;
  el.innerHTML = s;
  $("tl-legend").innerHTML = DECISIONS.map((d) => `<span><span class="sw" style="background:${COLOR[d]}"></span>${LABEL[d]}</span>`).join("") +
    `<span>y = risk score (0-100)</span>`;
}

const tip = $("tip");
$("timeline").addEventListener("mousemove", (ev) => {
  const t = ev.target.closest(".hit");
  if (!t) { tip.style.display = "none"; return; }
  const e = events.find((x) => String(x.seq) === t.dataset.seq);
  if (!e) return;
  tip.innerHTML = `${chip(e.decision)} <b>${esc(e.agent)}</b> → <span class="mono">${esc(e.tool)}</span><br>risk ${Math.round(e.risk_score ?? 0)} · trust ${Math.round(e.trust_score ?? 0)}<br><span style="color:var(--text-secondary)">${esc(String(e.reason || "").slice(0, 200))}</span>`;
  tip.style.display = "block";
  tip.style.left = Math.min(window.innerWidth - 400, ev.clientX + 14) + "px";
  tip.style.top = ev.clientY + 14 + "px";
});
$("timeline").addEventListener("mouseleave", () => (tip.style.display = "none"));
$("timeline").addEventListener("click", (ev) => {
  const t = ev.target.closest(".hit");
  if (t) openDrawer(t.dataset.seq);
});

// ------------------------------------------------------------------ explanation drawer
function openDrawer(seq) {
  const e = events.find((x) => String(x.seq) === String(seq));
  if (!e) return;
  $("d-title").innerHTML = `${chip(e.decision)} <span class="mono">${esc(e.tool)}</span>`;
  const sigs = (e.signals || []).filter((s) => s.score > 0)
    .map((s) => `<div class="sig"><div><b class="mono">${esc(s.id)}</b>${s.policy ? ` <span class="hint">[${esc(s.policy)}]</span>` : ""}<div class="detail">${esc(s.detail)}</div></div><div class="bar" title="score ${s.score}"><span style="width:${Math.min(100, s.score)}%"></span></div></div>`)
    .join("") || `<div class="hint">no risk signals fired</div>`;
  const inj = e.inspection?.injection
    ? e.inspection.injection.map((i) => `<div class="explain" style="margin-bottom:6px"><b>${esc(i.level)}</b> in <span class="mono">${esc(i.field)}</span> (${esc(i.cues)}) → <b>${esc(i.action)}ed</b><pre>${esc(i.span_preview)}</pre></div>`).join("")
    : "";
  $("d-body").innerHTML = `
    <div class="explain">${esc(e.explanation || e.reason)}</div>
    <h3>Decision</h3>
    <div class="kv">
      <div>agent</div><div>${esc(e.agent)}${e.claimed_agent ? " (claimed " + esc(e.claimed_agent) + ")" : ""}</div>
      <div>run</div><div class="mono">${esc(e.run_id || "–")} <button class="pill btn" onclick="document.getElementById('f-run').value='${esc(e.run_id || "")}';renderFeed();closeDrawer()">show run</button></div>
      <div>resource</div><div class="mono">${esc(e.resource || "–")} (${esc(e.classification || "–")}, ${esc(e.action || "–")}, impact ${esc(e.impact || "–")})</div>
      <div>trust / risk</div><div>${Math.round(e.trust_score ?? 0)} / ${Math.round(e.risk_score ?? 0)}</div>
      <div>executed</div><div>${esc(e.executed)}${e.approved != null ? " · approver: " + (e.approved ? "approved" : "denied") : ""}</div>
      <div>latency</div><div>${esc(e.latency_ms)} ms</div>
      <div>policies</div><div class="mono">${esc((e.policy_ids || []).join(", ") || "–")}</div>
      <div>remediation</div><div>${esc(e.remediation || "–")}</div>
      <div>audit</div><div class="mono">seq ${esc(e.seq)} · ${esc(String(e.hash || "").slice(0, 32))}…</div>
    </div>
    <h3>Signals</h3>${sigs}
    ${inj ? "<h3>Untrusted content sanitised</h3>" + inj : ""}
    ${e.arg_changes ? "<h3>Arguments sanitised</h3><pre>" + esc(JSON.stringify(e.arg_changes, null, 2)) + "</pre>" : ""}
    <h3>Arguments</h3><pre>${esc(JSON.stringify(e.args ?? {}, null, 2))}</pre>`;
  $("drawer").classList.add("open");
  $("drawer").setAttribute("aria-hidden", "false");
}
function closeDrawer() { $("drawer").classList.remove("open"); $("drawer").setAttribute("aria-hidden", "true"); }
$("d-close").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => e.key === "Escape" && closeDrawer());
$("feed").addEventListener("click", (ev) => { const tr = ev.target.closest("tr[data-seq]"); if (tr) openDrawer(tr.dataset.seq); });
for (const id of ["f-decision", "f-agent", "f-run", "f-flagged"]) $(id).addEventListener("input", renderFeed);
document.querySelectorAll(".tile").forEach((t) => t.addEventListener("click", () => {
  const sel = $("f-decision");
  sel.value = sel.value === t.dataset.d ? "" : t.dataset.d;
  document.querySelectorAll(".tile").forEach((x) => x.classList.toggle("active", x.dataset.d === sel.value));
  renderFeed();
}));

$("btn-verify").addEventListener("click", async () => {
  const b = $("btn-verify");
  b.textContent = "audit: verifying…";
  try {
    const r = await getJSON("/soc/api/verify");
    b.textContent = r.ok ? `audit: intact (${r.records} records)` : "audit: TAMPERED";
    b.className = "pill btn " + (r.ok ? "ok" : "bad");
    b.title = r.message;
  } catch { b.textContent = "audit: verify failed"; }
});

// ------------------------------------------------------------------ live stream
let pending = false;
function schedule() {
  if (pending) return;
  pending = true;
  requestAnimationFrame(() => { pending = false; renderFeed(); renderTimeline(); });
}
function connect() {
  const es = new EventSource(q("/soc/api/stream"));
  es.onmessage = (m) => {
    const e = JSON.parse(m.data);
    events.push(e);
    if (events.length > MAX) events = events.slice(-MAX);
    schedule();
  };
  es.onopen = () => $("st-live").classList.remove("off");
  es.onerror = () => $("st-live").classList.add("off");
}

(async function init() {
  try { events = await getJSON("/soc/api/events?limit=" + MAX); } catch {}
  renderFeed(); renderTimeline();
  await refreshSummary();
  if (new URLSearchParams(location.search).has("nostream")) return; // static snapshot (screenshots)
  setInterval(refreshSummary, 3000);
  connect();
  window.addEventListener("resize", renderTimeline);
})();
