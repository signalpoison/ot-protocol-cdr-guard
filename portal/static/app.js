"use strict";
// All data from the guard is written with textContent. Nothing is ever inserted as HTML.
const $ = (id) => document.getElementById(id);
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const VERDICT = { BLOCKED: "bad", RELEASED: "ok", RELEASED_WITH_REMOVALS: "warn" };
const nice = (text) => String(text).replace(/_/g, " ");
let state = null;
let rules = null;
let busy = false;

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}

async function api(path, options) {
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || response.statusText);
  return data;
}
const post = (path, body, headers) =>
  api(path, { method: "POST", body, headers: Object.assign({ "X-Demo-Portal": "1" }, headers || {}) });

/* Animation */
function centre(id) {
  const box = $(id).getBoundingClientRect();
  return { x: box.left + box.width / 2, y: box.top + box.height / 2 };
}

async function travel(dot, from, to, ms) {
  const a = centre(from), b = centre(to);
  const place = (t) => {
    const x = a.x + (b.x - a.x) * t - dot.offsetWidth / 2;
    const y = a.y + (b.y - a.y) * t - dot.offsetHeight / 2;
    dot.style.transform = `translate(${x}px, ${y}px)`;
  };
  const start = performance.now();
  let t = 0;
  place(0);
  while (t < 1) {
    await wait(16);  // timers keep running in a hidden tab, so the demo never stalls
    t = Math.min(1, (performance.now() - start) / ms);
    place(t);
  }
}

function packet(text, cls) {
  const dot = el("div", text, "dot " + (cls || ""));
  document.body.appendChild(dot);
  return dot;
}

async function flash(id, kind, ms) {
  const node = $(id);
  node.classList.add("hit-" + kind);
  await wait(ms || 900);
  node.classList.remove("hit-" + kind);
}

function banner(text, kind) {
  $("banner").textContent = text;
  $("banner").className = kind || "";
}

function result(title, kind, label, lines, fileId) {
  const out = $("result");
  out.replaceChildren();
  const head = el("p");
  head.append(el("span", label, "tag " + kind), " ", el("b", title));
  out.append(head);
  const list = el("ul");
  lines.forEach((line) => list.append(el("li", line)));
  out.append(list);
  if (fileId) {
    const button = el("button", "Compare before and after", "link");
    button.addEventListener("click", () => openFile(fileId));
    out.append(button);
  }
}

/* Actions */
async function runModbus(name) {
  banner("Sending the Modbus request to the OT side proxy", "");
  const reply = await post("/api/modbus/" + name);
  await refresh();  // show the new count while the animation plays
  const dot = packet(reply.label, reply.blocked ? "bad" : "ok");
  await travel(dot, "n-plc", "n-ot", 700);
  const rpm = reply.rpm === null ? "unknown" : reply.rpm;
  if (reply.blocked) {
    banner("Blocked at the OT side proxy: " + reply.reason, "bad");
    await flash("n-ot", "bad", 900);
    await travel(dot, "n-ot", "n-otlog", 500);
    flash("n-otlog", "bad");
    result(reply.label, "bad", "BLOCKED", [
      "Refused by the read only gate: " + reply.reason,
      "Recorded in the OT audit log",
      "PLC turbine rpm now reads " + rpm,
    ]);
  } else {
    banner("Allowed. A new request was built and sent to the PLC", "ok");
    flash("n-ot", "ok");
    for (const hop of [["n-ot", "n-diode"], ["n-diode", "n-cdr"], ["n-cdr", "n-it"]]) {
      await travel(dot, hop[0], hop[1], 500);
    }
    flash("n-it", "ok");
    result(reply.label, "ok", "ALLOWED", ["PLC turbine rpm reads " + rpm, "Values are checked again on the guard before delivery"]);
  }
  dot.remove();
}

async function runAbnormal() {
  const before = state ? state.counts.values_rejected : 0;
  banner("Something inside OT writes 9999 straight to the PLC, bypassing the gate", "warn");
  await post("/api/abnormal");
  await flash("n-plc", "bad", 800);
  const dot = packet("rpm = 9999", "warn");
  await travel(dot, "n-plc", "n-ot", 600);
  await travel(dot, "n-ot", "n-diode", 500);
  await travel(dot, "n-diode", "n-cdr", 500);
  for (let i = 0; i < 30; i++) {
    await refresh();
    if (state.counts.values_rejected > before) {
      const event = state.alerts.idmz.find((e) => e.event_type === "TELEMETRY_REJECTED");
      dot.className = "dot bad";
      banner("Rejected by the guard. The value never reaches IT", "bad");
      flash("n-cdr", "bad");
      await travel(dot, "n-cdr", "n-guardlog", 500);
      flash("n-guardlog", "bad");
      result("Abnormal value", "bad", "REJECTED", [event ? event.details.reason : "Outside the engineering range", "Recorded in the guard audit log"]);
      dot.remove();
      return;
    }
    await wait(500);
  }
  dot.remove();
  throw new Error("No rejection seen yet. Check data/services.log");
}

async function runFile(send) {
  await refresh();
  const known = new Set(state.files.map((f) => f.id));
  const sent = await send();
  const dot = packet(sent.file, "");
  banner("File placed in the OT drop folder", "");
  await flash("n-files", "ok", 600);
  await travel(dot, "n-files", "n-ot", 700);
  await travel(dot, "n-ot", "n-diode", 600);
  await travel(dot, "n-diode", "n-cdr", 600);
  banner("The CDR proxy is checking the file", "");
  let receipt = null;
  for (let i = 0; i < 180 && !receipt; i++) {
    $("s" + (1 + (i % 3))).classList.add("on");
    await wait(450);
    ["s1", "s2", "s3"].forEach((id) => $(id).classList.remove("on"));
    await refresh();
    receipt = state.files.find((f) => f.file === sent.file && !known.has(f.id));
  }
  if (!receipt) {
    dot.remove();
    throw new Error("No result yet. Check data/services.log");
  }
  const kind = VERDICT[receipt.verdict];
  dot.className = "dot " + kind;
  dot.textContent = nice(receipt.verdict);
  if (receipt.verdict === "BLOCKED") {
    banner("Blocked by the CDR proxy. Nothing is released", "bad");
    flash("n-cdr", "bad");
    await travel(dot, "n-cdr", "n-quarantine", 700);
    await flash("n-quarantine", "bad", 700);
  } else {
    if (receipt.verdict === "RELEASED_WITH_REMOVALS") {
      const removed = packet("removed items", "bad");
      travel(removed, "n-cdr", "n-quarantine", 700).then(() => { removed.remove(); flash("n-quarantine", "bad"); });
      banner("Released with removals. Risky items stay behind", "warn");
    } else {
      banner("Rebuilt and released to the guard outbox", "ok");
    }
    flash("n-cdr", "ok");
    await travel(dot, "n-cdr", "n-outbox", 700);
    await flash("n-outbox", kind, 700);
  }
  flash("n-guardlog", "ok");
  dot.remove();
  result(receipt.file, kind, nice(receipt.verdict), receipt.reasons, receipt.id);
}

async function guarded(task) {
  if (busy) return;
  busy = true;
  document.querySelectorAll("[data-act]").forEach((b) => (b.disabled = true));
  try {
    await task();
  } catch (error) {
    banner(error.message, "bad");
    result("Action did not finish", "bad", "ERROR", [error.message]);
  } finally {
    document.querySelectorAll(".dot:not(.tiny)").forEach((d) => d.remove());
    document.querySelectorAll("[data-act]").forEach((b) => (b.disabled = false));
    busy = false;
  }
}

function upload(file) {
  if (!file) return;
  guarded(async () => {
    if (!rules) rules = await api("/api/rules");
    const limit = rules.files.max_input_bytes;
    if (file.size > limit) throw new Error(`Too large. The limit is ${limit.toLocaleString()} bytes`);
    await runFile(() => post("/api/upload", file, { "X-Filename": encodeURIComponent(file.name) }));
  });
}

/* Panels */
function openPanel(title) {
  $("panel-title").textContent = title;
  $("panel-body").replaceChildren();
  $("panel").hidden = false;
  $("close").focus();
  return $("panel-body");
}

function table(heads, rows) {
  const node = el("table");
  const top = el("tr");
  heads.forEach((h) => top.append(el("th", h)));
  node.append(top);
  rows.forEach((row) => {
    const tr = el("tr");
    row.forEach((cell) => tr.append(el("td", cell)));
    node.append(tr);
  });
  return rows.length ? node : el("p", "No records yet.", "muted");
}

const eventTable = (events) => table(["UTC", "Event", "Action", "Details"],
  events.map((e) => [e.timestamp.slice(11, 19), nice(e.event_type), nice(e.action), JSON.stringify(e.details).slice(0, 220)]));

function fileList(files) {
  if (!files.length) return el("p", "No files yet.", "muted");
  const list = el("ul");
  files.forEach((f) => {
    const item = el("li");
    const button = el("button", f.file + ": " + nice(f.verdict), "link");
    button.addEventListener("click", () => openFile(f.id));
    item.append(button);
    list.append(item);
  });
  return list;
}

function boxInfo(key) {
  const m = rules.modbus, f = rules.files;
  const otAlerts = () => eventTable(state.alerts.ot);
  const guardAlerts = () => eventTable(state.alerts.idmz);
  return {
    plc: ["PLC (simulated)", ["Serves holding registers", "It accepts writes, so a blocked write shows as an unchanged value", "Mapped tags: " + m.registers.map((r) => `${r.tag} (${r.min} to ${r.max})`).join(", ")], () => table(["Tag", "Latest value in IT"], Object.entries(state.latest))],
    opcua: ["OPC UA (simulated)", ["The collector only subscribes. It has no write or method calls", ...rules.opcua.nodes.map((n) => `${n.tag}: ${n.min} to ${n.max}`)], null],
    files: ["OT drop folder", ["Files placed here are sent across the one way link", `Size limit: ${f.max_input_bytes.toLocaleString()} bytes`], () => fileList(state.files)],
    otproxy: ["OT side proxy", ["Allowed function codes: " + m.allowed_function_codes.join(", "), "Allowed unit IDs: " + m.allowed_unit_ids.join(", "), "Allowed wire addresses: " + JSON.stringify(m.allowed_ranges), "Client bytes are never forwarded. A new request is built"], otAlerts],
    otlog: ["OT audit log", ["Written under the OT folder. Nothing copies it to IT"], () => eventTable(state.logs.ot)],
    diode: ["Data diode (simulated)", ["UDP with no acknowledgement. The sender never reads and the receiver never writes", "This is software, not hardware. One computer does not enforce one way traffic", "A SHA-256 detects loss or corruption. It does not prove who sent the data"], null],
    cdr: ["CDR proxy", ["Rebuilt types: " + f.full_cdr_extensions.join(" "), "Pass only if hash is approved: " + f.hash_allow_extensions.join(" "), "Anything else is dropped. Parser errors and timeouts block the file", "No antivirus scanning in this demo"], guardAlerts],
    outbox: ["Released files", ["Rebuilt files wait in the guard outbox", "Delivery of files to IT users is not built in this demo"], () => fileList(state.files.filter((x) => x.verdict !== "BLOCKED"))],
    quarantine: ["Quarantine", ["Originals with anything blocked or removed. Held on the guard"], () => fileList(state.files.filter((x) => x.verdict !== "RELEASED"))],
    guardlog: ["Guard audit log", ["Written on the guard. This demo has no SIEM"], () => eventTable(state.logs.idmz)],
    it: ["IT receiver", ["Receives checked and rebuilt telemetry only", `Values buffered if it is down, up to ${rules.delivery.max_buffer_rows.toLocaleString()} rows`, "Delivered so far: " + state.counts.delivered], () => table(["Tag", "Latest value"], Object.entries(state.latest))],
  }[key];
}

async function openBox(key) {
  if (!rules) rules = await api("/api/rules");
  await refresh();
  const [title, notes, records] = boxInfo(key);
  const body = openPanel(title);
  const list = el("ul");
  notes.forEach((n) => list.append(el("li", n)));
  body.append(list);
  if (records) body.append(el("h4", "Records"), records());
}

function column(title, parts, image) {
  const node = el("div");
  node.append(el("h4", title));
  if (!parts) node.append(el("p", "Nothing released", "tag bad"));
  if (image) {
    const img = el("img");
    img.src = image;
    img.alt = "First page of the rebuilt PDF";
    node.append(img);
  }
  (parts || []).forEach((p) => {
    node.append(el("div", p.title));
    if (p.text !== null) node.append(el("pre", p.text));
  });
  return node;
}

async function openFile(id) {
  try {
    const data = await api("/api/file?id=" + encodeURIComponent(id));
    const body = openPanel(data.file);
    body.append(el("span", nice(data.verdict), "tag " + VERDICT[data.verdict]));
    const list = el("ul");
    data.reasons.forEach((r) => list.append(el("li", r)));
    const columns = el("div", null, "columns");
    columns.append(column("Original (stays on guard)", data.before), column("Released copy", data.after, data.image));
    body.append(list, columns, el("pre", "Original SHA-256: " + data.original_sha256 + "\nReleased SHA-256: " + (data.released_sha256 || "none")));
  } catch (error) {
    banner(error.message, "bad");
  }
}

/* Live state */
async function refresh() {
  const next = await api("/api/state");
  const grew = state && next.counts.delivered > state.counts.delivered;
  state = next;
  for (const [key, value] of Object.entries(state.counts)) $("c-" + key).textContent = value;
  const tags = state.latest;
  $("latest").textContent = Object.entries(tags).map(([k, v]) => k + " " + v).join("  |  ") || "waiting";
  $("rpm").textContent = tags.turbine_rpm === undefined ? "waiting" : "last good rpm " + tags.turbine_rpm;
  const recent = $("recent");
  const signature = state.files.map((f) => f.id).join();
  if (recent.dataset.signature !== signature) {
    recent.dataset.signature = signature;
    recent.replaceChildren(...state.files.slice(0, 12).map((f) => {
      const item = el("li");
      const button = el("button");
      button.append(el("span", f.file), el("span", nice(f.verdict), "tag " + VERDICT[f.verdict]));
      button.addEventListener("click", () => openFile(f.id));
      item.append(button);
      return item;
    }));
    if (!state.files.length) recent.append(el("li", "No files yet.", "muted"));
  }
  return grew;
}

async function heartbeat() {
  // Small dots show clean telemetry flowing while nothing else is happening.
  for (;;) {
    try {
      if (await refresh() && !busy && !document.hidden) {
        const dot = packet("", "tiny ok");
        travel(dot, "n-plc", "n-ot", 400)
          .then(() => travel(dot, "n-ot", "n-diode", 350))
          .then(() => travel(dot, "n-diode", "n-cdr", 350))
          .then(() => travel(dot, "n-cdr", "n-it", 600))
          .then(() => dot.remove());
      }
    } catch (error) {
      banner("Cannot reach the demo services. Is run_local.py still running?", "bad");
    }
    await wait(2000);
  }
}

document.querySelectorAll("[data-act]").forEach((button) => button.addEventListener("click", () => {
  const [kind, name] = button.dataset.act.split("/");
  if (kind === "modbus") guarded(() => runModbus(name));
  else if (kind === "abnormal") guarded(runAbnormal);
  else guarded(() => runFile(() => post("/api/sample/" + name)));
}));
document.querySelectorAll("[data-box]").forEach((b) => b.addEventListener("click", () => openBox(b.dataset.box)));
$("file").addEventListener("change", (e) => { upload(e.target.files[0]); e.target.value = ""; });
["dragover", "dragleave", "drop"].forEach((name) => $("drop").addEventListener(name, (e) => {
  e.preventDefault();
  $("drop").classList.toggle("over", name === "dragover");
  if (name === "drop") upload(e.dataTransfer.files[0]);
}));
// A file dropped anywhere else must not make the browser open it.
["dragover", "drop"].forEach((name) => window.addEventListener(name, (e) => e.preventDefault()));
$("close").addEventListener("click", () => ($("panel").hidden = true));
$("panel").addEventListener("click", (e) => { if (e.target === $("panel")) $("panel").hidden = true; });
window.addEventListener("keydown", (e) => { if (e.key === "Escape") $("panel").hidden = true; });
heartbeat();
