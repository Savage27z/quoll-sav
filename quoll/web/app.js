"use strict";
// Captured traffic is hostile input. This file never builds HTML from strings:
// everything goes through h(), which only creates text nodes and elements.
const $ = id => document.getElementById(id);
function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k in e && k !== "list") e[k] = v; else e.setAttribute(k, v);
  }
  e.append(...kids.flat().filter(k => k !== null && k !== undefined && k !== false).map(k => k instanceof Node ? k : String(k)));
  return e;
}
const fill = (el, ...kids) => el.replaceChildren(...kids.flat().filter(Boolean));

const TOKEN = document.querySelector("meta[name=quoll-token]").content;
async function api(path, body, method) {
  const r = await fetch("/api/" + path, {
    method: method || (body === undefined ? "GET" : "POST"),
    headers: {"X-Quoll-Token": TOKEN, ...(body === undefined ? {} : {"Content-Type": "application/json"})},
    body: body === undefined ? undefined : JSON.stringify(body)});
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    const d = data.detail;
    throw new Error(data.error || (Array.isArray(d) ? d.map(x => x.msg).join(". ") : d) || `Quoll answered ${r.status}`);
  }
  return data;
}
let toastTimer;
function toast(msg) {
  $("toast").textContent = msg; $("toast").hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => $("toast").hidden = true, 6000);
}
const guard = fn => async ev => { ev?.preventDefault?.(); try { await fn(ev); } catch (e) { toast(e.message); } };

// ---------- state ----------
let S = null, flows = new Map(), selected = null, view = "browse";
function show(v) {
  view = v;
  document.querySelectorAll(".view").forEach(s => s.hidden = s.id !== "v-" + v);
  document.querySelectorAll(".nav").forEach(b => b.dataset.view === v ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (v === "traffic") drawRows();
  if (v === "held") loadHeld();
  if (v === "findings") loadFindings().catch(e => toast(e.message));
  if (v === "contracts") loadContracts().catch(e => toast(e.message));
  if (v === "runs") loadRuns().catch(e => toast(e.message));
  for (const box of [$("logExplore"), $("logOperate")]) box.scrollTop = box.scrollHeight;   // a hidden log can't keep up
}
const rail = $("rail"), navToggle = $("navToggle"), railScrim = $("railScrim");
function setNav(open) {
  rail.classList.toggle("open", open);
  railScrim.hidden = !open;
  navToggle.setAttribute("aria-expanded", open ? "true" : "false");
}
navToggle.onclick = () => setNav(!rail.classList.contains("open"));
railScrim.onclick = () => setNav(false);
addEventListener("keydown", e => { if (e.key === "Escape" && rail.classList.contains("open")) setNav(false); });
document.querySelectorAll(".nav").forEach(b => b.onclick = () => { show(b.dataset.view); setNav(false); });

const inScope = host => (S?.scope || []).some(g => g.startsWith("*.") ? (host || "").toLowerCase().endsWith(g.slice(1)) : g === (host || "").toLowerCase());
const setIf = (el, v) => { if (document.activeElement !== el) el.value = v; };

function applyStatus(s) {
  const first = !S; S = s;
  $("holdReq").checked = s.intercept.requests; $("holdRes").checked = s.intercept.responses;
  $("nHeld").textContent = s.held || ""; $("away").checked = s.away.on;
  $("listener").textContent = `Proxy on ${s.proxy.host}:${s.proxy.port}`;
  $("addrText").textContent = `${s.proxy.host}:${s.proxy.port}`;
  $("model").textContent = s.provider.model || "No model chosen";
  document.querySelectorAll("[data-set]").forEach(c => c.checked = s.settings[c.dataset.set]);
  setIf($("delay"), s.settings.ai_delay); setIf($("budget"), s.settings.budget || "");
  const x = s.spent, day = new Date(x.since * 1000).toLocaleDateString(undefined, {day: "numeric", month: "long", year: "numeric"});
  $("spent").textContent = !x.tokens ? "Nothing yet." : `${x.cost || !x.unpriced ? `About ${money(x.cost)}, for ${short(x.tokens - x.unpriced)} tokens` : ""}${x.unpriced ? `${x.cost ? ", plus " : ""}${short(x.unpriced)} tokens at a price Quoll doesn't know` : ""}. Counted since ${day}. Your provider's own bill is what counts.`;
  if (s.save_problem && s.save_problem !== $("saveProblem").textContent) toast(s.save_problem);
  $("saveProblem").textContent = s.save_problem; $("saveProblem").hidden = !s.save_problem;
  if (s.disk) {
    const d = s.disk;
    $("diskLine").textContent = `Traffic store ${d.flows_mb} MB of ${d.cap_mb} MB cap · browser profile ${d.browser_mb} MB · findings + intents ${d.findings_intents_mb} MB · ${d.free_mb} MB free`;
    setIf($("flowsCap"), d.cap_mb);
    $("diskBanner").textContent = d.pressure ? (d.message || s.save_problem || "Disk is almost full") : "";
    $("diskBanner").hidden = !d.pressure;
  }
  fill($("scopeList"), s.scope.map(g => h("li", {}, g, h("button", {class: "x", "aria-label": `Remove ${g}`,
    onclick: guard(async () => applyStatus(await api("scope", {globs: S.scope.filter(x => x !== g)})))}, "×"))));
  fill($("rules"), s.rules.map(r => h("li", {}, h("span", {class: "grow"}, r.part.replace("-", " "), ": ",
    h("code", {}, r.pattern), " becomes ", h("code", {}, r.replacement || "(nothing)"), ` on ${r.host_glob === "*" ? "all hosts" : r.host_glob}`, r.by_ai ? " (added by the AI)" : ""),
    h("button", {class: "x", "aria-label": "Remove rule", onclick: guard(async () => applyStatus(await api("rules/" + r.id, undefined, "DELETE")))}, "×"))));
  if (first) { $("pUrl").value = s.provider.base_url; $("pModel").value = s.provider.model; fillPrice(); }
  if ($("nRuns")) $("nRuns").textContent = s.task && s.task.status === "running" ? "●" : "";
  keyHint(); presets(); applyBrowser(s.browser); applyRun(s.run); dock(s.approvals);
}
function applyBrowser(b) {
  setIf($("liveUrl"), b.running && b.url !== "about:blank" ? b.url : "");
  document.querySelectorAll(".icon").forEach(x => x.disabled = !b.running);
  $("closeTab").hidden = !(b.tabs > 1);
  $("liveDot").className = "dot" + (b.ai_driving ? " ai" : b.running ? " on" : "");
  $("browserBtn").textContent = b.running ? "Close browser" : "Open browser";
  $("browserBtn").dataset.running = b.running ? "1" : "";
  if (!b.running) { $("page").hidden = true; $("blank").hidden = false; }
  drawWho();
}
let formOpen = null;   // the start form, or the card of the current run
function applyRun(r) {
  const ex = r.active, op = r.asking;
  if (ex) formOpen = false;
  formOpen ??= !r.can_continue;      // just opened: show the run from last time
  $("browseForm").hidden = !formOpen; $("runCard").hidden = formOpen;
  $("bStop").hidden = !ex; $("bNew").hidden = ex;
  $("runTitle").textContent = r.paused ? "Paused" : ex ? "Working" : {reached: "Goal reached", blocked: "Needs your help", stopped: "Stopped", error: "Interrupted", interrupted: "Interrupted", budget: "Spending limit reached"}[r.ended] || "Finished";
  $("bMore").hidden = ex || !["blocked", "stopped", "error", "limit", "interrupted", "budget"].includes(r.ended);
  $("runGoal").textContent = r.goal || "Exploring the whole app";
  drawMeta(r); drawPlan(r.plan); $("plan").classList.toggle("over", !ex);
  $("sayForm").hidden = !(ex || r.can_continue);
  $("sayText").placeholder = ex ? "Change course at any time: “Skip billing, look at the team page”" : "Carry on with another instruction";
  $("askGo").textContent = op ? "Send" : "Ask"; $("askStop").hidden = !op;
  $("askText").placeholder = ex ? "Auto-browse is working and has the browser. Ask how it's going, or have a request compared or replayed" : "Compare how flow 12 and flow 15 respond when the id changes";
  drawWho();
}
const short = n => n < 1000 ? n : n < 1e6 ? (n / 1000).toFixed(n < 1e4 ? 1 : 0) + "k" : (n / 1e6).toFixed(1) + "M";
const money = n => n && n < .01 ? "$0.01" : "$" + n.toFixed(2);
const span = s => s < 60 ? s + " s" : s < 3600 ? Math.floor(s / 60) + " min" : s < 86400 ? `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min` : `${Math.floor(s / 86400)} d ${Math.floor(s % 86400 / 3600)} h`;
const drawMeta = r => $("runMeta").textContent = [`${r.steps} step${r.steps === 1 ? "" : "s"}`, span(r.seconds || 0), r.tokens && `${short(r.tokens)} tokens`, r.cost && `about ${money(r.cost)}`].filter(Boolean).join(", ");
const drawPlan = steps => fill($("plan"), steps.map(s => h("li", {class: s.status, title: s.status}, s.text)));
$("bMore").onclick = guard(async () => applyStatus(await api("ai/say", {mode: "explore", message: S.run.goal ? "Carry on with the goal." : "Carry on where you stopped."})));
$("bNew").onclick = () => { formOpen = true; applyRun(S.run); $("bUrl").focus(); };

// ---------- the trail: one spot per request ----------
const trail = $("trail"), css = getComputedStyle(document.documentElement);
const color = f => css.getPropertyValue(f.state === "error" || f.state === "blocked" ? "--ember" : !f.status ? "--straw" :
  f.status < 300 ? "--spot" : f.status < 400 ? "--sky" : f.status < 500 ? "--straw" : "--ember").trim();
let spots = [];
function drawTrail() {
  const w = trail.clientWidth, H = trail.clientHeight, d = devicePixelRatio || 1;
  if (trail.width !== w * d || trail.height !== H * d) { trail.width = w * d; trail.height = H * d; }
  const c = trail.getContext("2d"); c.setTransform(d, 0, 0, d, 0, 0); c.clearRect(0, 0, w, H);
  spots = []; let x = w - 16;
  for (const f of [...flows.values()].reverse()) {
    const r = 2.5 + Math.min(8, Math.log2(1 + (f.length || 0) / 220));
    x -= r; if (x < 8) break;
    const y = H / 2 + (((f.id * 7919) % 23) / 22 - .5) * (H - 2 * r - 12);
    c.beginPath(); c.arc(x, y, r, 0, 7);
    if (f.state === "intercepted" || f.state === "pending" || f.state === "forwarded") { c.strokeStyle = color(f); c.lineWidth = 2; c.stroke(); }
    else { c.fillStyle = color(f); c.fill(); }
    if (f.id === selected) { c.beginPath(); c.arc(x, y, r + 3.5, 0, 7); c.strokeStyle = css.getPropertyValue("--nose"); c.lineWidth = 2; c.stroke(); }
    spots.push({x, y, r, f}); x -= r * .55 + 2;
  }
  if (!spots.length) { c.fillStyle = css.getPropertyValue("--dim"); c.font = "14px Bricolage"; c.textBaseline = "middle"; c.fillText("Requests appear here as spots", 16, H / 2); }
}
const spotAt = e => spots.find(s => Math.hypot(s.x - e.offsetX, s.y - e.offsetY) < s.r + 4);
trail.onmousemove = e => { const s = spotAt(e); trail.title = s ? `#${s.f.id} ${s.f.method} ${s.f.url} ${s.f.status || s.f.state}` : ""; };
trail.onclick = e => { const s = spotAt(e); if (s) { show("traffic"); open_(s.f.id); } };
addEventListener("resize", drawTrail);

// ---------- traffic ----------
const STATIC = /\.(css|js|mjs|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|mp4|webm)(\?|$)/i;
const STATIC_MIME = /^(image|font|video|audio)\/|css/i;
const pathOf = u => { try { const x = new URL(u); return x.pathname + x.search; } catch { return u || ""; } };
const size = n => n == null ? "" : n < 1000 ? n + " B" : n < 1e6 ? (n / 1000).toFixed(1) + " kB" : (n / 1e6).toFixed(1) + " MB";
const statusText = f => f.status || {error: "Failed", blocked: "Blocked", dropped: "Dropped", intercepted: "Held"}[f.state] || "…";
const stClass = f => "st s" + (f.status ? String(f.status)[0] : f.state === "error" || f.state === "blocked" ? "x" : "0");
let dirty = false;
function touch() { if (!dirty) { dirty = true; requestAnimationFrame(() => { dirty = false; $("nFlows").textContent = flows.size || ""; drawTrail(); if (view === "traffic") drawRows(); }); } }
function drawRows() {
  const q = $("fText").value.toLowerCase().trim(), only = $("fScope").checked, skip = $("fStatic").checked;
  const list = [];
  for (const f of [...flows.values()].reverse()) {
    if (only && !inScope(f.host)) continue;
    if (skip && (STATIC.test(pathOf(f.url)) || STATIC_MIME.test(f.mime || "")) && !/\.m?js/.test(f.url)) continue;
    if (q && !`${f.id} ${f.method} ${f.url} ${f.status} ${f.mime} ${f.notes} ${f.tags.join(" ")}`.toLowerCase().includes(q)) continue;
    list.push(f); if (list.length >= 600) break;
  }
  fill($("rows"), list.map(f => h("tr", {"aria-selected": f.id === selected, onclick: () => open_(f.id)},
    h("td", {}, f.id), h("td", {}, f.method), h("td", {title: f.host}, f.host), h("td", {title: f.url}, pathOf(f.url)),
    h("td", {class: stClass(f)}, statusText(f)), h("td", {class: "num"}, size(f.length)),
    h("td", {}, {browser: "Browser", proxy: "Proxy", repeater: "Replay", ai: "AI"}[f.source]))));
  $("noRows").hidden = list.length > 0;
  if (!list.length) fill($("noRows"), flows.size
    ? [h("h2", {}, "Nothing matches this filter"), h("p", {}, "Clear the filter box or untick an option above.")]
    : [h("h2", {}, "No requests yet"), h("p", {}, "Start an auto-browse, open Quoll's browser yourself, or point another browser at the proxy.")]);
}
["fText", "fScope", "fStatic"].forEach(i => $(i).addEventListener("input", drawRows));
$("clearFlows").onclick = guard(async () => { await api("flows/clear", {}); flows.clear(); selected = null; $("v-traffic").classList.remove("detail-open"); fill($("detail")); touch(); });

const headText = l => l.map(([k, v]) => `${k}: ${v}`).join("\n");
const heads = l => l.flatMap(([k, v]) => [h("span", {class: "hn"}, k), `: ${v}\n`]);
function bodyText(b, mime) {
  if (!b || !b.size) return "";
  if (b.encoding !== "utf-8") return `(binary, ${size(b.size)})`;
  let t = b.text;
  if (/json/i.test(mime || "") && !b.truncated) try { t = JSON.stringify(JSON.parse(t), null, 2); } catch {}
  return t.length > 200000 ? t.slice(0, 200000) + `\n(cut, ${size(b.size)} in total)` : t;
}
const headerOf = (m, n) => (m.headers.find(x => x[0].toLowerCase() === n) || [])[1];
const respView = f => !f.response ? [h("h3", {}, "No response"), h("p", {class: f.error ? "bad" : ""}, f.error || (f.state === "dropped" ? "This request was dropped." : "Still waiting."))]
  : [h("h3", {}, h("span", {class: stClass(f)}, f.response.status_code), ` ${f.response.reason}, ${size(f.response.body.size)} in ${Math.round(f.duration_ms || 0)} ms`),
     h("pre", {class: "mono"}, heads(f.response.headers), "\n", bodyText(f.response.body, headerOf(f.response, "content-type")))];
async function open_(id) {
  selected = id; touch();
  let f; try { f = await api("flows/" + id); } catch (e) { return toast(e.message); }
  if (selected !== id) return;
  const r = f.request;
  fill($("detail"),
    h("div", {class: "line wrap"},
      h("button", {type: "button", class: "quiet back-btn", onclick: () => { selected = null; $("v-traffic").classList.remove("detail-open"); fill($("detail")); touch(); }}, "← Back"),
      h("button", {class: "main", onclick: () => toReplay(f)}, "Replay"),
      h("button", {class: "quiet", onclick: () => { show("ask"); $("askText").value = `Look at flow ${id} and `; $("askText").focus(); }}, "Ask AI about this")),
    (f.notes || f.tags.length) ? h("div", {class: "finding"}, f.tags.length ? h("b", {}, f.tags.join(", "), "\n") : null, f.notes) : null,
    h("h3", {}, `${r.method} ${r.url}`), h("pre", {class: "mono"}, heads(r.headers), r.body.size ? ["\n", bodyText(r.body, headerOf(r, "content-type"))] : null),
    respView(f));
  $("v-traffic").classList.add("detail-open");
  $("detail").scrollTop = 0;
}

// ---------- replay ----------
fill($("rMethod"), ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map(m => h("option", {}, m)));
const parseHead = t => t.split("\n").map(l => l.trim()).filter(Boolean).map(l => { const i = l.indexOf(":", 1); if (i < 0) throw new Error(`Header line needs a colon: ${l}`); return [l.slice(0, i).trim(), l.slice(i + 1).trim()]; });
function toReplay(f) {
  const r = f.request;
  if (![...$("rMethod").options].some(o => o.value === r.method)) $("rMethod").append(h("option", {}, r.method));
  $("rMethod").value = r.method; $("rUrl").value = r.url; $("rHead").value = headText(r.headers);
  $("rBody").value = r.body.encoding === "utf-8" ? r.body.text : "";
  if (r.body.encoding !== "utf-8" && r.body.size) toast("This body is binary, so it was left out.");
  fill($("rOut")); show("replay");
}
$("replayForm").onsubmit = guard(async () => {
  fill($("rOut"), h("p", {}, "Sending…"));
  try { fill($("rOut"), respView(await api("repeat", {method: $("rMethod").value, url: $("rUrl").value.trim(), headers: parseHead($("rHead").value), body: $("rBody").value}))); }
  catch (e) { fill($("rOut"), h("p", {class: "bad"}, e.message)); }
});

// ---------- held ----------
const cards = new Map();   // keep what the user is typing when the list changes
async function loadHeld() {
  let held; try { held = (await api("held")).held; } catch (e) { return toast(e.message); }
  const ids = new Set(held.map(p => p.id + p.intercept_phase));
  for (const k of [...cards.keys()]) if (!ids.has(k)) cards.delete(k);
  for (const p of held) if (!cards.has(p.id + p.intercept_phase)) cards.set(p.id + p.intercept_phase, heldCard(p));
  fill($("held"), held.length ? [...cards.values()] : h("div", {class: "blank"}, h("h2", {}, "Nothing is being held"),
    h("p", {}, "Turn on Hold requests or Hold responses at the top. Matching traffic then stops here so you can edit, forward or drop it.")));
}
function heldCard(p) {
  const isReq = p.intercept_phase === "request", m = isReq ? p.request : p.response, text = m.body.encoding === "utf-8";
  const first = h("input", {class: "mono", value: isReq ? m.path : String(m.status_code), "aria-label": isReq ? "Path" : "Status"});
  const hd = h("textarea", {class: "mono", value: headText(m.headers), "aria-label": "Headers", spellcheck: false});
  const bd = h("textarea", {class: "mono", value: text ? m.body.text : `(binary, ${size(m.body.size)}, forwarded as it is)`, disabled: !text || m.body.truncated, "aria-label": "Body", spellcheck: false});
  const h0 = hd.value, b0 = bd.value, f0 = first.value;
  const send = action => guard(async () => {
    const edits = {};   // only what changed, so untouched binary bodies survive
    if (first.value !== f0) edits[isReq ? "path" : "status_code"] = first.value;
    if (hd.value !== h0) edits.headers = parseHead(hd.value);
    if (bd.value !== b0) edits.body = bd.value;
    await api("held/" + p.id, {action, edits: action === "forward" ? edits : null}); loadHeld();
  });
  return h("div", {class: "hold"}, h("h2", {}, isReq ? `${p.request.method} ${p.request.host}` : `Response to ${p.request.method} ${p.request.url}`),
    first, hd, bd, h("div", {class: "line"}, h("button", {class: "main", onclick: send("forward")}, "Forward"), h("button", {class: "quiet", onclick: send("drop")}, "Drop")));
}
$("holdReq").onchange = guard(async e => applyStatus(await api("intercept", {requests: e.target.checked})));
$("holdRes").onchange = guard(async e => applyStatus(await api("intercept", {responses: e.target.checked})));

// ---------- AI log ----------
const VERBS = {open_page: a => ["Open ", a.url], read_page: () => ["Read the page"], click: (a, l) => ["Click ", l || "control " + a.ref], type_text: (a, l) => ["Type ", `“${a.text}”`, l ? ` in ${l}` : ""],
  select_option: a => ["Choose ", a.option], scroll: a => ["Scroll ", a.direction || "down"], go_back: () => ["Go back"], ask_user_to_log_in: () => ["Ask you to log in"],
  finish_goal: () => ["Check whether the goal is reached"], report_blocker: () => ["Report a problem"], auto_browse_status: () => ["Look at what Auto-browse is doing"], list_flows: () => ["Look through the traffic"], get_flow: a => ["Read request ", "#" + a.id], annotate_flow: a => ["Save a note on ", "#" + a.id],
  send_request: a => [`Send ${a.method} `, a.url], resend_flow: a => ["Resend ", `#${a.id}`, a.changes && Object.keys(a.changes).length ? " with " + JSON.stringify(a.changes).slice(0, 160) : ""],
  set_intercept: a => ["Change holding ", JSON.stringify(a)], list_held: () => ["Check what is held"], decide_held: a => [a.action === "drop" ? "Drop " : "Forward ", "#" + a.id], add_rule: a => ["Add a rule for ", a.host]};
const OUTCOME = {reached: "Goal reached", blocked: "Needs your help", limit: "Step limit reached"};
function inline(t) {   // **bold** and `code`
  return t.split(/(\*\*[^*]+\*\*|`[^`]+`)/).map(p => p.startsWith("**") && p.length > 4 ? h("b", {}, p.slice(2, -2)) : p.startsWith("`") && p.length > 2 ? h("code", {}, p.slice(1, -1)) : p);
}
function md(text) {
  const out = []; let ul = null, pre = null;
  for (const line of text.split("\n")) {
    if (line.startsWith("```")) { if (pre) { out.push(h("pre", {}, pre.join("\n"))); pre = null; } else pre = []; ul = null; continue; }
    if (pre) { pre.push(line); continue; }
    const li = line.match(/^\s*(?:[-*•]|\d+\.)\s+(.*)/), hd = line.match(/^#{1,6}\s+(.*)/);
    if (li) { if (!ul) out.push(ul = h("ul")); ul.append(h("li", {}, inline(li[1]))); continue; }
    ul = null;
    if (hd) out.push(h("h3", {}, inline(hd[1]))); else if (line.trim()) out.push(h("p", {}, inline(line)));
  }
  if (pre) out.push(h("pre", {}, pre.join("\n")));
  return out;
}
function logEvent(ev) {
  const box = ev.mode === "explore" ? $("logExplore") : $("logOperate");
  const stick = ev.type === "user" || box.scrollHeight - box.scrollTop - box.clientHeight < 80;
  if (ev.type === "step" && ev.steps) drawMeta(ev);
  if (ev.type === "step" || ev.name === "update_plan") return;   // shown as the plan
  if (ev.type === "start") fill(box);
  else if (ev.type === "user") { box.querySelector(".blank")?.remove(); box.append(h("div", {class: "user"}, ev.text)); }
  else if (ev.type === "note") box.append(h("div", {class: "note"}, ev.text));
  else if (ev.type === "call") { const v = (VERBS[ev.name] || (() => [ev.name]))(ev.args, ev.label); box.append(h("div", {class: "act busy"}, h("div", {}, v[0], v[1] != null ? h("b", {}, v[1]) : null, v[2] || ""))); }
  else if (ev.type === "result") { const a = [...box.querySelectorAll(".act.busy")].pop(); if (a) { a.className = "act " + (ev.ok ? "ok" : "no"); a.firstChild.append(h("span", {}, ev.text)); } }
  else if (ev.type === "say") box.append(h("div", {}, inline(ev.text)));
  else if (ev.type === "final") box.append(h("div", {class: "final"}, ev.outcome ? h("h2", {class: "outcome " + ev.outcome}, OUTCOME[ev.outcome]) : null, md(ev.text),
    ev.evidence?.length ? h("div", {class: "line wrap"}, "Evidence", ev.evidence.map(id => h("button", {type: "button", class: "quiet small", onclick: () => { show("traffic"); open_(id); }}, "#" + id))) : null));
  else { box.querySelectorAll(".act.busy").forEach(a => a.className = "act"); box.append(h("div", {class: ev.type === "error" ? "err" : ""}, ev.text)); }
  while (box.childElementCount > 1000) box.firstElementChild.remove();   // runs can last for days
  if (stick) box.scrollTop = box.scrollHeight;
}
function askBlank() { fill($("logOperate"), h("div", {class: "blank"}, h("h2", {}, "Ask about the traffic you captured"), h("p", {}, "The AI can read in-scope requests, replay them with changes, hold traffic and use the browser. Mention a request by its number."))); }

// ---------- auto-browse ----------
const needKey = () => !S.provider.api_key_set && S.provider.base_url.startsWith("https:");
const note = (el, ...k) => fill(el, h("p", {class: "note"}, ...k));
async function startBrowse() {
  const url = $("bUrl").value.trim(), full = url.includes("://") ? url : "https://" + url, host = new URL(full).hostname, goal = $("bGoal").value.trim();
  if (needKey()) return note($("bNote"), "Add your AI key first. ", h("button", {type: "button", class: "quiet", onclick: () => { show("setup"); $("pKey").focus(); }}, "Open setup"));
  if (!inScope(host)) return note($("bNote"), h("b", {}, host), " isn't in your scope yet. Only add it if you have permission to test it. ",
    h("button", {type: "button", class: "quiet", onclick: guard(async () => { applyStatus(await api("scope", {globs: [...S.scope, host]})); await startBrowse(); })}, "I have permission, add it and start"));
  fill($("bNote"));
  applyStatus(await api("ai/start", {mode: "explore", goal,
    message: goal ? `Goal: ${goal}\nStart address: ${full}` : `Browse this app: ${full}\nCover the whole app.`}));
}
$("browseForm").onsubmit = guard(async () => { try { await startBrowse(); } catch (e) { throw e instanceof TypeError ? new Error("That address doesn't look right.") : e; } });
const stop = mode => guard(async () => applyStatus(await api("ai/stop", {mode})));
$("bStop").onclick = stop("explore"); $("askStop").onclick = stop("operate");
// An instruction cuts into the current run, or carries on after it.
$("sayForm").onsubmit = guard(async () => {
  const t = $("sayText").value.trim(); if (!t) return;
  formOpen = false; $("sayText").value = "";
  try { applyStatus(await api("ai/say", {mode: "explore", message: t})); } catch (e) { $("sayText").value ||= t; throw e; }
});
const enterSends = (box, form) => box.addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); form.requestSubmit(); } });
enterSends($("sayText"), $("sayForm"));

// ---------- using the live page by hand ----------
const page = $("page"), keys = $("keys"), pick = $("pick");
function drawWho() {
  if (!S) return;
  const b = S.browser, r = S.run, busy = (r.active || r.asking) && (b.ai_driving || r.paused || !r.your_turn), mine = r.your_turn;
  $("who").hidden = !b.running || !busy;
  $("who").className = "who" + (mine ? " mine" : "");
  $("whoText").textContent = taking ? "Finishing the current action…" : mine ? "You're using the page. The AI is waiting." : "The AI is using the page. Click it to take over.";
  $("whoBtn").textContent = r.paused ? "Hand back to the AI" : "Take over"; $("whoBtn").disabled = taking;
  $("whoBtn").hidden = mine && !r.paused;      // during a login the question below has its own button
  page.classList.toggle("mine", mine);
}
let taking = false;
async function takeOver() {
  if (taking) return;
  taking = true; drawWho();
  try { applyStatus(await api("browser/control", {take: true})); } finally { taking = false; drawWho(); }
}
$("whoBtn").onclick = guard(async () => { if (S.run.paused) { keys.blur(); applyStatus(await api("browser/control", {take: false})); } else await takeOver(); });

// Events go out in order, one batch at a time.
let queue = [], sending = false;
async function flush() {
  if (sending) return; sending = true;
  try {
    while (queue.length) {
      const events = queue.splice(0, 100), {select} = await api("browser/input", {events});
      if (select) openPick(select);
    }
  } catch (e) { queue = []; toast(e.message); } finally { sending = false; }
}
function send(ev) {
  const last = queue[queue.length - 1];
  if (last && last.type === ev.type && ev.type === "move") queue.pop();
  if (last && last.type === ev.type && ev.type === "text") last.text += ev.text;
  else if (last && last.type === ev.type && ev.type === "wheel") { last.dx += ev.dx; last.dy += ev.dy; }
  else queue.push(ev);
  flush();
}
const at = e => { const b = $("shot").getBoundingClientRect(); return {x: (e.clientX - b.left) / b.width, y: (e.clientY - b.top) / b.height}; };
const BUTTONS = ["left", "middle", "right"];
let pressed = null, lastMove = 0;
$("shot").addEventListener("pointerdown", guard(async e => {
  pick.hidden = true;
  if (!S.run.your_turn) return takeOver();   // the first click only takes over: the page may have moved on
  keys.focus({preventScroll: true});
  e.target.setPointerCapture(e.pointerId); pressed = {button: BUTTONS[e.button] || "left", count: clicks(e)};
  send({type: "down", ...at(e), ...pressed});
}));
let tap = {t: 0, x: 0, y: 0, n: 0};
function clicks(e) {   // pointer events don't count double clicks
  const near = e.timeStamp - tap.t < 400 && Math.hypot(e.clientX - tap.x, e.clientY - tap.y) < 6;
  tap = {t: e.timeStamp, x: e.clientX, y: e.clientY, n: near ? tap.n % 3 + 1 : 1}; return tap.n;
}
$("shot").addEventListener("pointermove", e => { if (S?.run.your_turn && S.browser.running && e.timeStamp - lastMove > 80) { lastMove = e.timeStamp; send({type: "move", ...at(e)}); } });
for (const t of ["pointerup", "pointercancel"]) $("shot").addEventListener(t, e => { if (pressed) { send({type: "up", ...at(e), ...pressed}); pressed = null; } });
$("shot").addEventListener("mousedown", e => e.preventDefault());   // keep focus in the typing box
$("shot").addEventListener("contextmenu", e => e.preventDefault());
$("shot").addEventListener("wheel", e => { if (S?.run.your_turn) { e.preventDefault(); pick.hidden = true; const k = e.deltaMode ? 30 : 1; send({type: "wheel", ...at(e), dx: e.deltaX * k, dy: e.deltaY * k}); } }, {passive: false});
// Text arrives through a hidden box, so paste and non-Latin input work too.
const typed = () => { if (keys.value) { send({type: "text", text: keys.value}); keys.value = ""; } };
keys.addEventListener("input", e => { if (!e.isComposing) typed(); });
keys.addEventListener("compositionend", typed);
keys.addEventListener("keydown", e => {
  if (e.isComposing || ["Control", "Shift", "Alt", "Meta", "AltGraph"].includes(e.key)) return;
  const cmd = (e.ctrlKey || e.metaKey) && !e.getModifierState("AltGraph");
  if (cmd && e.key.toLowerCase() === "v") return;                       // becomes an input event
  if (e.key.length === 1 && !cmd) return;                               // so does ordinary text
  e.preventDefault();
  if (e.key.length > 1 && !/^(F\d+|Enter|Tab|Escape|Backspace|Delete|Insert|Home|End|PageUp|PageDown|Arrow\w+)$/.test(e.key) || e.key === " ") return;
  send({type: "key", key: e.key, mods: [e.ctrlKey && "Control", e.altKey && "Alt", e.shiftKey && "Shift", e.metaKey && "Meta"].filter(Boolean)});
});
keys.addEventListener("focus", () => page.classList.add("typing"));
keys.addEventListener("blur", () => page.classList.remove("typing"));
function openPick(s) {
  fill(pick, s.options.map((o, i) => h("option", {value: i, disabled: o.disabled, selected: i === s.chosen}, o.text || "(blank)")));
  pick.size = Math.min(10, Math.max(2, s.options.length));
  pick.style.left = Math.min(tap.x - page.getBoundingClientRect().left, page.clientWidth - 180) + "px";
  pick.style.top = Math.max(0, Math.min(tap.y - page.getBoundingClientRect().top, page.clientHeight - pick.size * 24 - 10)) + "px";
  pick.hidden = false; pick.focus();
}
const choose = () => { if (pick.value !== "") send({type: "choose", index: +pick.value}); pick.hidden = true; keys.focus({preventScroll: true}); };
pick.onclick = e => { if (e.target.tagName === "OPTION" && !e.target.disabled) choose(); };
pick.onkeydown = e => { if (e.key === "Enter") { e.preventDefault(); choose(); } else if (e.key === "Escape") { pick.hidden = true; keys.focus({preventScroll: true}); } };
pick.onblur = () => pick.hidden = true;

// Where the AI clicks, and the requests it makes without the page.
let pointTimer;
function showPoint(p) {
  const el = $("point"), img = $("shot").getBoundingClientRect(), box = page.getBoundingClientRect();
  el.hidden = true; void el.offsetWidth;      // restart the animation
  el.style.left = img.left - box.left + img.width * p.x + "px"; el.style.top = img.top - box.top + img.height * p.y + "px";
  el.dataset.what = p.what; el.hidden = false;
  clearTimeout(pointTimer); pointTimer = setTimeout(() => el.hidden = true, 1400);
}
const OFF_PAGE = {send_request: "The AI is sending a request directly, without the page", resend_flow: "The AI is sending a captured request again", get_flow: "The AI is reading a captured request"};
const ON_PAGE = ["open_page", "read_page", "click", "type_text", "select_option", "scroll", "go_back", "ask_user_to_log_in"];
let direct = 0;
async function showDirect(ev) {
  const el = $("direct"), title = OFF_PAGE[ev.name];
  if (ev.mode !== "explore") return;
  if (["final", "stopped", "error", "start"].includes(ev.type) || ev.type === "call" && ON_PAGE.includes(ev.name)) { direct++; el.hidden = true; return; }
  if (!title || ev.type !== "call" && ev.type !== "result") return;
  const turn = ++direct, close = h("button", {type: "button", class: "x", "aria-label": "Close", onclick: () => { direct++; el.hidden = true; }}, "×");
  const top = h("div", {class: "line"}, h("p", {class: "grow"}, title), close);
  if (ev.type === "call") {
    const v = VERBS[ev.name](ev.args);
    fill(el, top, h("b", {}, v.filter(Boolean).join(""))); el.hidden = false; return;
  }
  if (!ev.ok) { fill(el, top, h("b", {class: "bad"}, ev.text)); el.hidden = false; return; }
  const f = ev.flow && await api("flows/" + ev.flow).catch(() => null);
  if (!f || turn !== direct) return;
  const body = f.response ? bodyText(f.response.body, headerOf(f.response, "content-type")) : "";
  fill(el, top, h("b", {}, `${f.request.method} ${f.request.url} `, h("span", {class: stClass({status: f.response?.status_code, state: f.state})}, f.response ? f.response.status_code : f.error || "No response")),
    body ? h("pre", {class: "mono"}, body.slice(0, 3000)) : null,
    h("div", {class: "line"}, h("button", {type: "button", class: "quiet small", style: "margin-top:8px", onclick: () => { show("traffic"); open_(f.id); }}, `Open #${f.id} in Traffic`)));
  el.hidden = false;
}

const nav = async (action, url) => { if (!S.run.your_turn) await takeOver(); applyStatus(await api("browser/nav", {action, url})); };
document.querySelectorAll("[data-nav]").forEach(b => b.onclick = guard(() => nav(b.dataset.nav)));
$("navForm").onsubmit = guard(async () => { const url = $("liveUrl").value.trim(); if (url) { $("liveUrl").blur(); await nav("goto", url); } });

$("browserBtn").onclick = guard(async e => { const b = e.target; b.disabled = true; try { applyStatus(await api(b.dataset.running ? "browser/close" : "browser/open", {})); } finally { b.disabled = false; } });

// ---------- ask ----------
$("askForm").onsubmit = guard(async () => {
  const t = $("askText").value.trim(); if (!t) return;
  if (needKey()) { show("setup"); $("pKey").focus(); throw new Error("Add your AI key first."); }
  applyStatus(await api("ai/say", {mode: "operate", message: t})); $("askText").value = "";
});
enterSends($("askText"), $("askForm"));
$("askNew").onclick = guard(async () => { await api("ai/reset", {}); askBlank(); });

// ---------- approvals ----------
let docked = 0;
function dock(list) {
  const a = list[0], d = $("dock");
  if (!a) { d.hidden = true; docked = 0; return; }
  if (docked === a.id) return; docked = a.id;
  const login = a.kind === "login", scope = a.kind === "scope", ans = ok => guard(() => api("approvals/" + a.id, {ok}));
  fill(d, h("h2", {}, login || scope ? a.title : `${a.mode === "operate" ? "Ask AI" : "The AI"} wants to: ${a.title}`), a.detail ? h("p", {}, a.detail) : null,
    scope ? h("p", {class: "note"}, "Say yes only if you may test this host. It is then added to your scope, and the AI can use it from now on.") : null,
    h("div", {class: "line"}, h("button", {class: "main", onclick: ans(true)}, login ? "Continue" : scope ? "Yes, add it to my scope" : "Allow once"), h("button", {class: "quiet", onclick: ans(false)}, login ? "Skip login" : scope ? "No, leave it alone" : "Don't allow")));
  d.hidden = false;
}

// ---------- away: nothing is asked ----------
$("away").onchange = guard(async e => {
  const on = e.target.checked;
  e.target.checked = S.away.on;      // it changes once the user has seen what they allow
  if (!on) return applyStatus(await api("away", {on: false}));
  $("awayBox").hidden = false; $("awayYes").focus();
});
$("awayNo").onclick = () => $("awayBox").hidden = true;
$("awayYes").onclick = guard(async () => { applyStatus(await api("away", {on: true, hosts: $("awayHosts").checked})); $("awayBox").hidden = true; });
$("awayBox").addEventListener("keydown", e => { if (e.key === "Escape") { $("awayBox").hidden = true; $("away").focus(); } });

// ---------- setup ----------
const PRESETS = [["Muken", "https://api.muken.ai/v1", "deepseek-v4-flash-abliterated"], ["DeepSeek", "https://api.deepseek.com", "deepseek-flash"], ["OpenAI", "https://api.openai.com/v1", ""], ["Claude", "https://api.anthropic.com/v1", ""],
  ["Gemini", "https://generativelanguage.googleapis.com/v1beta/openai", ""], ["OpenRouter", "https://openrouter.ai/api/v1", ""], ["Groq", "https://api.groq.com/openai/v1", ""],
  ["MartLLM", "https://api.martllm.com/v1", "deepseek/deepseek-v4.1-flash"],
  ["Ollama", "http://localhost:11434/v1", ""], ["LM Studio", "http://localhost:1234/v1", ""]];
const presets = () => fill($("presets"), PRESETS.map(([n, u, m]) => h("button", {type: "button", class: "quiet", "aria-pressed": $("pUrl").value === u,
  onclick: () => { $("pUrl").value = u; $("pModel").value = m; $("pKey").value = ""; fillPrice(); fill($("models")); keyHint(); presets(); note($("pNote"), m ? "" : "Paste your key, then load models."); }}, n)));
// Prices: empty boxes mean "use what Quoll knows", shown as the grey text in them.
const sameModel = () => S.provider.base_url === $("pUrl").value.trim() && S.provider.model === $("pModel").value.trim();
const priceBoxes = ["prIn", "prHit", "prOut"];
function fillPrice() {
  const own = sameModel() && S.provider.own_price, known = sameModel() && S.provider.list_price;
  priceBoxes.forEach((b, i) => { $(b).value = own ? own[i] : ""; $(b).placeholder = known ? known[i] : ""; });
  const mart = $("pUrl").value.includes("//api.martllm.com");
  $("martNote").hidden = !mart;
  $("prNote").textContent = mart ? "Leave empty. MartLLM says what each step cost." : !known ? "Only needed to show what the AI costs. Your provider lists it." : known[0] ? "Leave empty to use DeepSeek's list price, which is half of this outside peak hours." : "Leave empty for a model on this computer, which is free.";
}
function readPrice() {
  const v = priceBoxes.map(b => $(b).value.trim());
  if (v.every(x => !x)) return null;
  if (v.some(x => !x)) throw new Error("Fill in all three prices, or none.");
  return v.map(Number);
}
const keyHint = () => {
  const u = $("pUrl").value.trim();
  $("pKey").placeholder = S.provider.api_key_set && S.provider.base_url === u ? "Saved. Type to replace it"
    : u.includes("api.muken.ai") ? "Paste your key (or leave empty to use MUKEN_API_KEY)" : "Paste your key";
};
$("pUrl").oninput = () => { keyHint(); presets(); fillPrice(); };
$("pModel").oninput = fillPrice;
async function saveProvider() {
  applyStatus(await api("provider", {base_url: $("pUrl").value.trim(), model: $("pModel").value.trim(), api_key: $("pKey").value || null, price: readPrice()}));
  fillPrice();
  $("pKey").value = ""; keyHint();
}
async function tryProvider(busy, fn) { fill($("pNote"), busy); try { fill($("pNote"), h("span", {class: "good"}, await fn())); } catch (e) { fill($("pNote"), h("span", {class: "bad"}, e.message)); } }
$("provForm").onsubmit = e => { e.preventDefault(); tryProvider("Testing…", async () => { await saveProvider(); await api("provider/test", {}); return "It works. The model answered."; }); };
$("pList").onclick = () => tryProvider("Loading…", async () => { await saveProvider(); const m = (await api("provider/models")).models; fill($("models"), m.map(x => h("option", {value: x}))); $("pModel").focus(); return `${m.length} models. Pick one in the Model box.`; });
document.querySelectorAll("[data-set]").forEach(c => c.onchange = guard(async () => applyStatus(await api("settings", {[c.dataset.set]: c.checked}))));
$("delay").onchange = guard(async e => applyStatus(await api("settings", {ai_delay: +e.target.value})));
$("budget").onchange = guard(async e => applyStatus(await api("settings", {budget: +e.target.value || 0})));
$("flowsCap").onchange = guard(async e => applyStatus(await api("settings", {flows_max_mb: Math.max(1, Math.round(+e.target.value || 150))})));
$("scopeForm").onsubmit = guard(async () => { applyStatus(await api("scope", {globs: [...S.scope, $("scopeIn").value]})); $("scopeIn").value = ""; });
$("ruleForm").onsubmit = guard(async () => { applyStatus(await api("rules", {part: $("ruPart").value, pattern: $("ruPat").value, replacement: $("ruRep").value, host_glob: $("ruHost").value.trim() || "*"})); $("ruPat").value = $("ruRep").value = ""; });


// ---------- findings ----------
const SEVS = ["low", "medium", "high", "critical"], FSTATUSES = ["open", "confirmed", "reported", "fixed", "false-positive"];
let findings = [], artifacts = [], selectedFinding = null, selectedArtifact = null, chainTargets = [];
const sevChip = s => h("span", {class: "sev sev-" + s}, s);
const fmtWhen = t => { if (!t) return ""; const d = new Date(t); return isNaN(d) ? t : d.toLocaleString(undefined, {day: "numeric", month: "short", hour: "2-digit", minute: "2-digit"}); };
const parseSteps = text => {
  const lines = (text || "").split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  if (!lines.length) return [];
  const numbered = lines.every(l => /^\d+[.)]\s+/.test(l));
  return numbered ? lines.map(l => l.replace(/^\d+[.)]\s+/, "")) : lines.map(l => l.replace(/^[-*•]\s*/, ""));
};
async function downloadApi(path, name) {
  const r = await fetch("/api/" + path, {headers: {"X-Quoll-Token": TOKEN}});
  if (!r.ok) throw new Error("Export failed");
  const blob = await r.blob(), a = h("a", {href: URL.createObjectURL(blob), download: name});
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 4000);
}
async function loadFindings() {
  const q = new URLSearchParams();
  if ($("fSev").value) q.set("severity", $("fSev").value);
  if ($("fStat").value) q.set("status", $("fStat").value);
  q.set("sort", $("fSort").value);
  const [ls, ar] = await Promise.all([api("findings?" + q.toString()), api("artifacts?limit=500")]);
  findings = ls.findings; artifacts = ar.artifacts;
  if (selectedFinding && !findings.some(f => f.id === selectedFinding)) selectedFinding = null;
  drawFindings();
  if (selectedFinding) renderFinding(findings.find(f => f.id === selectedFinding));
  else {
    if (!findEditId) { $("v-findings").classList.remove("detail-open"); if ($("findDetail").querySelector(".fdetail")) fill($("findDetail")); }
  }
}
function drawFindings() {
  fill($("findRows"), findings.map(f => h("tr", {"aria-selected": f.id === selectedFinding,
    onclick: () => { selectedFinding = f.id; findEditId = null; drawFindings(); renderFinding(f); }},
    h("td", {}, sevChip(f.severity)), h("td", {title: f.target}, f.target || "—"), h("td", {title: f.title}, f.title),
    h("td", {}, h("span", {class: "stat-chip"}, f.status)), h("td", {}, fmtWhen(f.updated_at)))));
  $("noFindings").hidden = findings.length > 0;
  if (!findings.length) fill($("noFindings"), h("h2", {}, "No findings yet"), h("p", {}, "File one from the AI with report_finding, or click New finding."));
  $("nFindings").textContent = findings.length || "";
}
function evidenceLabel(ref) {
  if (ref.startsWith("flow:")) return "Captured flow #" + ref.slice(5);
  if (ref.startsWith("evidence:")) return "Archived flow #" + ref.slice(9);
  if (ref.startsWith("artifact:") || ref.startsWith("chain:")) {
    const id = ref.split(":")[1], a = artifacts.find(x => x.id === Number(id));
    return a ? `Chain artifact #${a.id} — ${a.kind} ${a.summary}` : `Chain artifact #${id}`;
  }
  if (ref.startsWith("transcript")) return "Run transcript";
  return ref;
}
function openEvidence(ref) {
  if (ref.startsWith("flow:")) { show("traffic"); open_(Number(ref.slice(5))); }
  else if (ref.startsWith("evidence:")) { api("evidence/" + ref.slice(9)).then(e => toast(`${e.method} ${e.url} → ${e.status} · ${(e.response_body || "").slice(0, 240)}`)).catch(e => toast(e.message)); }
  else if (ref.startsWith("artifact:") || ref.startsWith("chain:")) { show("contracts"); loadContracts().then(() => showArtifact(Number(ref.split(":")[1]))).catch(e => toast(e.message)); }
}
function renderFinding(f) {
  if (!f) return fill($("findDetail"));
  const steps = parseSteps(f.reproduction_steps), ev = f.evidence_refs || [];
  const sel = h("select", {class: "small"}, FSTATUSES.map(s => h("option", {value: s, selected: s === f.status}, s)));
  sel.onchange = guard(async () => { await api("findings/" + f.id, {status: sel.value}, "PATCH"); await loadFindings(); });
  fill($("findDetail"), h("div", {class: "fdetail"},
    h("button", {type: "button", class: "quiet back-btn", onclick: () => { selectedFinding = null; findEditId = null; $("v-findings").classList.remove("detail-open"); drawFindings(); fill($("findDetail")); }}, "← Back"),
    h("div", {class: "fmeta"}, sevChip(f.severity), f.target ? h("span", {}, f.target) : null, f.category ? h("span", {class: "pill"}, f.category) : null, h("span", {}, "Updated " + fmtWhen(f.updated_at))),
    h("h2", {}, f.title),
    h("div", {class: "factions"},
      h("button", {class: "main", onclick: guard(() => downloadApi(`findings/${f.id}/export?format=markdown`, `finding-${f.id}.md`))}, "Export Markdown"),
      h("button", {class: "quiet", onclick: guard(() => downloadApi(`findings/${f.id}/export?format=json`, `finding-${f.id}.json`))}, "Export JSON"),
      h("label", {class: "inline"}, "Status", sel),
      h("button", {class: "quiet", onclick: () => openFindingForm(f)}, "Edit"),
      h("button", {class: "quiet", onclick: guard(async () => { if (!confirm("Delete this finding?")) return; await api("findings/" + f.id, undefined, "DELETE"); selectedFinding = null; $("v-findings").classList.remove("detail-open"); fill($("findDetail")); await loadFindings(); })}, "Delete")),
    f.summary ? h("div", {class: "fsection"}, h("h3", {}, "Summary"), h("div", {class: "ftext"}, f.summary)) : null,
    h("div", {class: "fsection"}, h("h3", {}, "Reproduction steps"), steps.length ? h("ol", {class: "steps"}, steps.map(x => h("li", {}, inline(x)))) : h("p", {}, "No steps recorded.")),
    h("div", {class: "fsection"}, h("h3", {}, "Impact"), h("div", {class: "ftext"}, f.impact || "Not written yet.")),
    h("div", {class: "fsection"}, h("h3", {}, "Evidence"),
      ev.length ? h("ul", {class: "evidence-list"}, ev.map(r => h("li", {}, h("span", {}, evidenceLabel(r)), h("button", {class: "quiet small", onclick: () => openEvidence(r)}, "Open")))) : h("p", {}, "No evidence attached."))));
  $("v-findings").classList.add("detail-open");
  $("findDetail").scrollTop = 0;
}
let findEditId = null;
function openFindingForm(f) {
  const d = f || {title: "", severity: "medium", target: "", category: "", status: "open", summary: "", reproduction_steps: "", impact: "", evidence_refs: []};
  findEditId = f ? f.id : "new";
  const title = h("input", {value: d.title, placeholder: "Short, specific title", required: true});
  const sev = h("select", {}, SEVS.map(x => h("option", {value: x, selected: x === d.severity}, x)));
  const status = h("select", {}, FSTATUSES.map(x => h("option", {value: x, selected: x === d.status}, x)));
  const target = h("input", {value: d.target, placeholder: "https://app.example.com or chain:address"});
  const category = h("input", {value: d.category, placeholder: "idor, auth, access-control…"});
  const summary = h("textarea", {value: d.summary, placeholder: "What is wrong, in one or two paragraphs"});
  const steps = h("textarea", {value: d.reproduction_steps, placeholder: "1. Sign in as your own user\n2. Request /api/orders/1234\n3. Notice another user's order is returned"});
  const impact = h("textarea", {value: d.impact, placeholder: "Who is affected and what they lose"});
  const evid = h("input", {value: (d.evidence_refs || []).join(", "), placeholder: "flow:12, artifact:3"});
  const form = h("form", {class: "fedit"},
    h("label", {}, "Title", title),
    h("div", {class: "line"}, h("label", {}, "Severity", sev), h("label", {}, "Status", status), h("label", {class: "grow"}, "Target", target), h("label", {}, "Category", category)),
    h("label", {}, "Summary", summary),
    h("label", {}, "Reproduction steps (numbered markdown)", steps),
    h("label", {}, "Impact", impact),
    h("label", {}, "Evidence references", evid),
    h("div", {class: "line"}, h("button", {class: "main"}, f ? "Save changes" : "File finding"), h("button", {type: "button", class: "quiet", onclick: () => { findEditId = null; if (f) renderFinding(f); else { $("v-findings").classList.remove("detail-open"); fill($("findDetail")); } }}, "Cancel")));
  form.onsubmit = guard(async () => {
    const body = {title: title.value.trim(), severity: sev.value, status: status.value, target: target.value.trim(), category: category.value.trim(),
      summary: summary.value.trim(), reproduction_steps: steps.value.trim(), impact: impact.value.trim(),
      evidence_refs: evid.value.split(/[,\n]+/).map(x => x.trim()).filter(Boolean)};
    if (!body.title) throw new Error("Add a title first.");
    const saved = f ? await api("findings/" + f.id, body, "PATCH") : await api("findings", body);
    findEditId = null; selectedFinding = saved.id; await loadFindings(); renderFinding(saved);
  });
  fill($("findDetail"), h("div", {class: "fdetail"}, h("h2", {}, f ? "Edit finding" : "New finding"), form));
  $("v-findings").classList.add("detail-open");
  $("findDetail").scrollTop = 0; title.focus();
}
$("findNew").onclick = () => { selectedFinding = null; drawFindings(); openFindingForm(null); };
["fSev", "fStat", "fSort"].forEach(id => $(id).onchange = guard(() => loadFindings()));
$("findExportAll").onclick = guard(() => downloadApi("findings/export?format=markdown", "quoll-findings.md"));
$("findExportAllJson").onclick = guard(() => downloadApi("findings/export?format=json", "quoll-findings.json"));

// ---------- contracts ----------
async function loadContracts() {
  const [ch, ar, fs] = await Promise.all([api("chains"), api("artifacts?limit=500"), api("findings")]);
  chainTargets = ch.chains; artifacts = ar.artifacts; findings = fs.findings;
  $("nFindings").textContent = findings.length || "";
  if (selectedFinding) { const f = findings.find(x => x.id === selectedFinding); if (f) renderFinding(f); }
  drawChains(); drawArtifacts();
  if (selectedArtifact) { const a = await api("artifacts/" + selectedArtifact).catch(() => null); if (a) renderArtifact(a); }
}
function drawChains() {
  fill($("chainList"), chainTargets.map(c => h("li", {class: "chain-item"},
    h("div", {class: "grow"}, h("div", {}, c.label ? h("b", {}, c.label + " ") : null, h("code", {}, c.address)),
      h("div", {class: "meta"}, `chain ${c.chain_id} · ${c.kind || "evm"} · ${c.rpc_url}`)),
    h("button", {type: "button", class: "quiet small", onclick: guard(async () => { const r = await api(`chains/${encodeURIComponent(c.chain_id)}/${encodeURIComponent(c.address)}`, undefined, "DELETE"); chainTargets = r.chains; drawChains(); })}, "Remove"),
    h("button", {type: "button", class: "quiet small", onclick: () => { $("iAddr").value = c.address; inspectContract(); }}, "Inspect"))));
}
function drawArtifacts() {
  fill($("artifactList"), artifacts.length ? artifacts.map(a => h("button", {type: "button", class: "artifact-item", "aria-selected": a.id === selectedArtifact,
    onclick: () => showArtifact(a.id)}, h("span", {class: "kind"}, a.kind), h("span", {}, a.summary || a.address || ("#" + a.id)), h("span", {class: "grow"}), h("span", {class: "meta"}, "#" + a.id))) : h("p", {}, "No chain calls yet."));
}
async function showArtifact(id) {
  const a = await api("artifacts/" + id).catch(() => null);
  if (!a) return toast("That artifact no longer exists.");
  selectedArtifact = id; drawArtifacts(); renderArtifact(a);
}
function renderArtifact(a) {
  const linked = findings.filter(f => (f.evidence_refs || []).includes("artifact:" + a.id));
  fill($("artifactDetail"), h("div", {class: "artdetail"},
    h("button", {type: "button", class: "quiet back-btn", onclick: () => { selectedArtifact = null; drawArtifacts(); fill($("artifactDetail")); $("v-contracts").classList.remove("detail-open"); }}, "← Back"),
    h("h3", {}, `${a.kind} #${a.id}`),
    h("p", {class: "note"}, `${a.summary || ""} · chain ${a.chain_id} · ${a.address}`),
    h("div", {class: "fsection"}, h("h3", {}, "Evidence reference"), h("p", {}, h("code", {}, `artifact:${a.id}`), " — use this in a finding's evidence_refs.")),
    h("h3", {}, "Parameters"), h("pre", {class: "mono"}, JSON.stringify(a.params, null, 2)),
    h("h3", {}, "Response"), h("pre", {class: "mono"}, JSON.stringify(a.result, null, 2)),
    h("div", {class: "fsection"}, h("h3", {}, "Findings using this artifact"),
      linked.length ? h("ul", {class: "evidence-list"}, linked.map(f => h("li", {}, h("button", {type: "button", class: "quiet small", onclick: () => { show("findings"); selectedFinding = f.id; loadFindings().then(() => renderFinding(f)); }}, f.title)))) : h("p", {}, "None yet."))));
  $("v-contracts").classList.add("detail-open");
  $("artifactDetail").scrollTop = 0;
}
let inspecting = false;
async function inspectContract() {
  if (inspecting) return;
  const addr = $("iAddr").value.trim() || (chainTargets[0] && chainTargets[0].address);
  if (!addr) return toast("Add a contract target first.");
  const t = chainTargets.find(c => c.address.toLowerCase() === addr.toLowerCase());
  if (!t) return toast("That address isn't in scope. Add it to the contract targets first.");
  inspecting = true; fill($("inspectOut"), h("p", {}, "Inspecting " + addr + "…"));
  try {
    const res = await api("contracts/inspect", {chain_id: t.chain_id, address: t.address});
    const c = res.code, sr = res.source;
    fill($("inspectOut"), h("div", {class: "inspect-card"},
      h("h3", {}, t.label || t.address),
      h("p", {}, h("span", {class: c.is_contract ? "good" : "bad"}, c.is_contract ? "Contract" : "No bytecode"), ` · bytecode ${c.size} bytes · hash `, h("code", {}, (c.hash || "").slice(0, 18) + "…")),
      h("p", {}, h("span", {class: sr.verified ? "good" : "warn"}, sr.verified ? `Source verified on ${sr.explorer}` : "Source not verified"), sr.contract_name ? ` · ${sr.contract_name}` : "", sr.compiler ? ` · ${sr.compiler}` : ""),
      h("p", {class: "note"}, `Function list (${sr.function_count || 0})`),
      sr.functions && sr.functions.length ? h("ul", {class: "fnlist"}, sr.functions.map(sig => h("li", {}, sig))) : h("p", {class: "note"}, "No ABI functions available."),
      h("div", {class: "line wrap"}, h("button", {type: "button", class: "quiet small", onclick: () => showArtifact(c.artifact_id)}, `Open bytecode artifact #${c.artifact_id}`),
        h("button", {type: "button", class: "quiet small", onclick: () => showArtifact(sr.artifact_id)}, `Open source artifact #${sr.artifact_id}`))));
    await loadContracts();
  } finally { inspecting = false; }
}
$("chainForm").onsubmit = guard(async () => {
  const r = await api("chains", {chain_id: $("cId").value.trim(), rpc_url: $("cRpc").value.trim(), address: $("cAddr").value.trim(), label: $("cLabel").value.trim()});
  chainTargets = r.chains; drawChains();
  $("iAddr").value = $("cAddr").value.trim(); $("cAddr").value = ""; $("cLabel").value = "";
  toast("Contract target added to scope.");
});
$("inspectBtn").onclick = guard(inspectContract);


// ---------- runs: planner + worker intents ----------
let tasks = [], taskDetail = null, selectedIntent = null, selectedTaskId = null, taskTimer = null;
const INTENT_STATES = ["pending", "claimed", "running", "done", "failed", "blocked"];
const TASK_OK = ["open", "confirmed"];
function scheduleRunRefresh() {
  clearTimeout(taskTimer);
  taskTimer = setTimeout(() => { if (view === "runs") loadRuns().catch(() => {}); }, 1500);
}
async function loadRuns(pickId) {
  const ls = await api("tasks");
  tasks = ls.tasks || [];
  const want = pickId || selectedTaskId || (ls.active && ls.active.task_id) || (tasks[0] && tasks[0].id);
  if (!want) { taskDetail = null; drawTask(); return; }
  selectedTaskId = want;
  taskDetail = await api("tasks/" + encodeURIComponent(want));
  drawTask();
  if (taskDetail.task.status === "running") scheduleRunRefresh();
  if (selectedIntent) renderIntent(selectedIntent).catch(() => {});
}
function budgetRow(label, used, max, unit, moneyMode) {
  const fmt = n => moneyMode ? "$" + (+n || 0).toFixed(4) : short(Math.round(+n || 0));
  const pct = max > 0 ? Math.min(100, Math.round((+used || 0) / max * 100)) : 0;
  return h("div", {class: "budgetrow"}, h("span", {class: "bl"}, label),
    h("div", {class: "budgetbar"}, h("i", {style: `width:${pct}%`})),
    h("span", {class: "bv"}, max > 0 ? `${fmt(used)} / ${fmt(max)}${unit || ""}` : `${fmt(used)}${unit || ""}`));
}
function drawTask() {
  const d = taskDetail, t = d && d.task;
  const running = t && t.status === "running";
  $("taskForm").hidden = !!running;
  $("taskCard").hidden = !t;
  $("workerList").hidden = !d;
  if (!t) { fill($("workerList")); fill($("intentList")); fill($("intentDetail")); return; }
  $("taskTitle").textContent = running ? `Task ${t.id} — running` : `Task ${t.id} — ${t.status}`;
  $("taskStop").hidden = !running;
  $("taskNew").hidden = !!running;
  $("taskGoal").textContent = "Goal: " + t.goal;
  $("taskMeta").textContent = [
    `planner: ${t.planner_status} (${t.planner_turns} turns, ${t.planner_noops} no-op)`,
    `${t.workers} worker${t.workers === 1 ? "" : "s"}`,
    `${spread(t.elapsed_seconds || 0)}`,
    t.stop_reason ? `reason: ${t.stop_reason}` : ""
  ].filter(Boolean).join(" · ");
  fill($("taskBudgets"),
    budgetRow("Cost", t.cost_used, t.max_cost, "", true),
    budgetRow("Tokens", t.tokens_used, t.max_tokens, "", false),
    budgetRow("Steps", t.steps_used, 0, "", false),
    budgetRow("Intents", d.intents.length, t.max_intents, "", false));
  fill($("workerList"), (d.workers || []).map(w => h("span", {class: "worker-chip"},
    `${w.id} (${w.kind})`, w.busy ? ` → intent #${w.busy}` : " idle")));
  if (!(d.workers || []).length) fill($("workerList"), h("span", {class: "note"}, "No worker pool running for this task."));
  drawIntents(d);
}
const spread = s => s < 60 ? s + " s" : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
function intentRow(i) {
  const ev = (i.evidence_refs || []);
  return h("div", {class: "intent-row", "aria-selected": i.id === selectedIntent,
    onclick: () => { selectedIntent = i.id; drawIntents(taskDetail); renderIntent(i.id).catch(e => toast(e.message)); }},
    h("div", {class: "iline"}, h("b", {}, "#" + i.id), h("span", {class: "stat-chip st-" + i.status}, i.status),
      i.worker_id ? h("span", {class: "pill"}, i.worker_id) : null, h("span", {class: "grow"}, i.title),
      h("span", {class: "meta"}, `$${(+i.cost_used || 0).toFixed(4)} · ${i.steps_used || 0} step${i.steps_used === 1 ? "" : "s"}`)),
    i.objective ? h("div", {class: "iobj"}, i.objective) : null,
    ev.length ? h("div", {class: "iev"}, ev.map(r => h("button", {class: "quiet small", type: "button",
      onclick: e => { e.stopPropagation(); openEvidence(r); }}, evidenceLabel(r)))) : null);
}
function drawIntents(d) {
  if (!d) return;
  const intro = d.frontier || [];
  const closed = d.intents.filter(i => !["pending", "claimed", "running"].includes(i.status));
  const parts = [];
  parts.push(h("h3", {}, `Frontier (${intro.length})`));
  parts.push(intro.length ? h("div", {class: "intent-list"}, intro.map(intentRow))
    : h("p", {class: "note"}, "Nothing waiting. The planner decides the next intent, or stops when the goal is covered."));
  parts.push(h("h3", {}, `Finished intents (${closed.length})`));
  parts.push(closed.length ? h("div", {class: "intent-list"}, closed.map(intentRow))
    : h("p", {class: "note"}, "No finished intents yet."));
  fill($("intentList"), parts);
  $("nRuns").textContent = d.task.status === "running" ? "●" : "";
}
async function renderIntent(id) {
  const d = await api("intents/" + id);
  const i = d.intent, evs = d.events || [], tr = d.traces || [];
  const ev = i.evidence_refs || [];
  const findingsMade = evs.filter(e => e.event === "finding" && e.detail && e.detail.finding_id);
  fill($("intentDetail"), h("div", {class: "fdetail"},
    h("button", {type: "button", class: "quiet back-btn", onclick: () => { selectedIntent = null; fill($("intentDetail")); $("v-runs").classList.remove("detail-open"); drawIntents(taskDetail); }}, "← Back"),
    h("div", {class: "fmeta"}, h("span", {class: "stat-chip st-" + i.status}, i.status),
      h("span", {}, "Intent #" + i.id), i.worker_id ? h("span", {class: "pill"}, i.worker_id) : null),
    h("h2", {}, i.title),
    h("div", {class: "fsection"}, h("h3", {}, "Objective"), h("div", {class: "ftext"}, i.objective || "—")),
    h("div", {class: "fsection"}, h("h3", {}, "Targets"), h("ul", {class: "evidence-list"},
      (i.targets || []).map(t => h("li", {}, h("code", {}, t))))),
    h("div", {class: "fsection"}, h("h3", {}, "Budget spent"),
      budgetRow("Steps", i.steps_used, i.max_steps, "", false),
      budgetRow("Tokens", i.tokens_used, i.max_tokens, "", false),
      budgetRow("Cost", i.cost_used, 0, "", true)),
    i.tool_allowlist && i.tool_allowlist.length ? h("p", {class: "note"}, "Tools: " + i.tool_allowlist.join(", ")) : null,
    i.result_summary ? h("div", {class: "fsection"}, h("h3", {}, "Result"), h("div", {class: "ftext"}, i.result_summary)) : null,
    h("div", {class: "fsection"}, h("h3", {}, "Evidence produced"),
      ev.length ? h("ul", {class: "evidence-list"}, ev.map(r => h("li", {},
        h("span", {}, evidenceLabel(r)), h("button", {class: "quiet small", onclick: () => openEvidence(r)}, "Open"))))
        : h("p", {}, "No evidence links recorded.")),
    findingsMade.length ? h("div", {class: "fsection"}, h("h3", {}, "Findings filed"),
      h("ul", {class: "evidence-list"}, findingsMade.map(e => h("li", {},
        h("button", {type: "button", class: "quiet small", onclick: () => { show("findings"); selectedFinding = e.detail.finding_id;
          loadFindings().then(() => { const f = findings.find(x => x.id === e.detail.finding_id); if (f) renderFinding(f); }); }},
          e.detail.title || ("Finding #" + e.detail.finding_id)))))) : null,
    h("div", {class: "fsection"}, h("h3", {}, `Events (${evs.length})`),
      h("ul", {class: "event-list"}, evs.slice(-40).map(e => h("li", {},
        h("span", {class: "kind"}, e.event), e.worker_id ? " " + e.worker_id : "", " ",
        h("span", {class: "meta"}, fmtWhen(e.created_at))))))) );
  $("v-runs").classList.add("detail-open");
  $("intentDetail").scrollTop = 0;
}
$("taskForm").onsubmit = guard(async () => {
  $("tNote").textContent = "Starting…";
  const body = {goal: $("tGoal").value.trim(), workers: +$("tWorkers").value || 2,
    max_intents: +$("tMaxIntents").value || 12, max_frontier: +$("tMaxFrontier").value || 24};
  if (+$("tMaxCost").value > 0) body.max_cost = +$("tMaxCost").value;
  if (+$("tMaxTokens").value > 0) body.max_tokens = +$("tMaxTokens").value;
  if (+$("tMaxSeconds").value > 0) body.max_seconds = +$("tMaxSeconds").value;
  const d = await api("tasks", body);
  selectedTaskId = d.task.id; taskDetail = d; selectedIntent = null; $("tNote").textContent = "";
  drawTask(); scheduleRunRefresh();
});
$("taskStop").onclick = guard(async () => {
  if (!selectedTaskId) return;
  taskDetail = await api(`tasks/${encodeURIComponent(selectedTaskId)}/stop`, {});
  drawTask();
});
$("taskNew").onclick = () => { selectedTaskId = null; taskDetail = null; selectedIntent = null; fill($("intentDetail")); $("v-runs").classList.remove("detail-open"); drawTask(); $("tGoal").focus(); };

// ---------- live events ----------
function connect() {
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws?token=${encodeURIComponent(TOKEN)}`);
  ws.onmessage = e => {
    const {event, data} = JSON.parse(e.data);
    if (event === "flow") { flows.set(data.flow.id, data.flow); if (flows.size > 50000) flows.delete(flows.keys().next().value); touch(); }
    else if (event === "status") applyStatus(data);
    else if (event === "browser") { if (S) { S.browser = data; applyBrowser(data); } }
    else if (event === "shot") { $("shot").src = "data:image/jpeg;base64," + data.image; page.hidden = false; $("blank").hidden = true; setIf($("liveUrl"), data.url === "about:blank" ? "" : data.url); }
    else if (event === "plan") { S.run.plan = data.plan; drawPlan(data.plan); }
    else if (event === "intercept") { $("nHeld").textContent = data.count || ""; if (view === "held") loadHeld(); }
    else if (event === "point") showPoint(data);
    else if (event === "ai") { logEvent(data); showDirect(data); if (data.type === "call" && data.mode === "explore") $("liveDot").className = "dot ai"; }
    else if (event === "approvals") { dock(data.pending); api("status").then(applyStatus).catch(() => {}); }
    else if (event === "findings") { if (view === "findings" || view === "contracts") loadFindings().catch(() => {}); }
    else if (event === "artifact") { if (view === "contracts") loadContracts().catch(() => {}); }
    else if (event === "task") {
      if (S) S.task = {active: data.task && data.task.status === "running", task_id: data.task && data.task.id, status: data.task && data.task.status};
      if ($("nRuns")) $("nRuns").textContent = data.task && data.task.status === "running" ? "●" : "";
      if (view === "runs" && (!selectedTaskId || selectedTaskId === (data.task && data.task.id))) loadRuns(data.task && data.task.id).catch(() => {});
    }
  };
  ws.onclose = () => setTimeout(connect, 1500);
}
(async () => {
  askBlank(); show("browse");
  applyStatus(await api("status"));
  for (const f of (await api("flows?limit=5000")).flows.reverse()) flows.set(f.id, f);
  const logs = await api("ai/log"); [...logs.explore, ...logs.operate].forEach(logEvent);
  await document.fonts.ready; touch(); connect();
  loadFindings().catch(() => {});
})().catch(e => toast(e.message));
