// RESQNET PoC front end. Plain JavaScript, no build step, strict-CSP safe.
// NO hardcoded role tokens or secrets live in browser-side code.
const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const tm = (ts) => (ts ? new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "—");
const newIdemKey = () => (window.crypto && crypto.randomUUID) ? crypto.randomUUID() : `idem-${Date.now()}-${Math.random().toString(16).slice(2)}`;

const LABEL = {
  RECEIVED: "Received", UNDER_REVIEW: "Under review", COORDINATING: "Coordinating", ASSIGNED: "Assigned",
  EN_ROUTE: "En route", ARRIVED: "Arrived", ACKNOWLEDGED: "Acknowledged", CLOSED: "Closed", DECLINED: "Declined",
  STALLED: "Stalled", UNREACHABLE: "Unreachable", CANCELLED: "Cancelled"
};
const FLOW = ["RECEIVED", "UNDER_REVIEW", "COORDINATING", "ASSIGNED", "EN_ROUTE", "ARRIVED", "ACKNOWLEDGED", "CLOSED"];
const TYPE = { road_crash: "Road crash", pedestrian_hit: "Pedestrian hit", two_wheeler_crash: "Two-wheeler crash", vehicle_fire: "Vehicle fire", other: "Other" };
const EXC = ["DECLINED", "STALLED", "UNREACHABLE"];

let CFG = { operators: [], responders: [], facilities: [] };
let SESSION = null; // { role, actor, csrf_token, expires_at } in memory only
let selected = null, selectedVersion = null, witness = null;
let pickedResponder = "", pickedFacility = "";
let caseOffset = 0, auditOffset = 0, taskOffset = 0, handoffOffset = 0;
let respReqSeq = 0, facReqSeq = 0;
const PAGE_SIZE = 50;
let lastAuditEvents = [];
const lastSig = { operator: "", responder: "", facility: "", audit: "", witness: "" };

// ---------------- scroll progress & header elevation
let scrollTicking = false;
function updateScrollUI() {
  const header = $("#appHeader");
  const bar = $("#scrollBar");
  const y = window.scrollY || document.documentElement.scrollTop || 0;
  const max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
  if (header) header.classList.toggle("scrolled", y > 8);
  if (bar) bar.style.width = `${Math.min(100, Math.max(0, (y / max) * 100))}%`;
  scrollTicking = false;
}
window.addEventListener("scroll", () => {
  if (!scrollTicking) {
    scrollTicking = true;
    requestAnimationFrame(updateScrollUI);
  }
}, { passive: true });
window.addEventListener("resize", () => requestAnimationFrame(updateScrollUI), { passive: true });

// ---------------- scroll reveal observer
const reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const revealObserver = (!reduceMotion && "IntersectionObserver" in window)
  ? new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          revealObserver.unobserve(entry.target);
        }
      });
    }, { threshold: 0.08, rootMargin: "0px 0px -24px 0px" })
  : null;

function observeReveals(root = document, reset = false) {
  const els = root.querySelectorAll(".reveal");
  els.forEach((el) => {
    if (reset) el.classList.remove("is-visible");
    if (!revealObserver) {
      el.classList.add("is-visible");
      return;
    }
    const rect = el.getBoundingClientRect();
    if (rect.top < window.innerHeight * 0.96 && rect.bottom > 0) {
      requestAnimationFrame(() => el.classList.add("is-visible"));
      revealObserver.unobserve(el);
    } else {
      revealObserver.observe(el);
    }
  });
}

// ---------------- api & feedback
async function api(path, { body, idempotencyKey } = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (SESSION && SESSION.csrf_token && body !== undefined) {
    headers["X-CSRF-Token"] = SESSION.csrf_token;
  }
  if (idempotencyKey) {
    headers["Idempotency-Key"] = idempotencyKey;
  }
  const r = await fetch(path, {
    method: body !== undefined ? "POST" : "GET",
    credentials: "same-origin",
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let j;
  try {
    j = await r.json();
  } catch {
    throw Object.assign(new Error(`Unexpected server response (HTTP ${r.status})`), { status: r.status });
  }
  if (!r.ok) {
    const err = new Error(j.error || `Request failed (HTTP ${r.status})`);
    err.status = r.status;
    err.code = j.code || null;
    err.must_change_password = !!j.must_change_password;
    throw err;
  }
  return j;
}

function toast(msg, err) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = `show${err ? " err" : ""}`;
  clearTimeout(t._h);
  t._h = setTimeout(() => t.classList.remove("show"), 3500);
}
$("#toast").addEventListener("click", () => $("#toast").classList.remove("show"));

// ---------------- server-side auth UI
function actorsForRole(role) {
  if (role === "operator") return CFG.operators || [];
  if (role === "responder") return CFG.responders || [];
  if (role === "facility") return CFG.facilities || [];
  return [];
}

function formatOwner(c) {
  const o = c && c.owner;
  if (!o || o === "unassigned") return "Unassigned";
  if (o === "legacy_unknown" || o === "operator") return "Legacy (unknown operator)";
  return c.owner_account_id ? `${o} (${c.owner_account_id})` : o;
}

function renderAuthPanels() {
  document.querySelectorAll("[data-auth-panel]").forEach((panel) => {
    const needRole = panel.dataset.authPanel;
    const isAuthed = SESSION && SESSION.role === needRole;
    if (isAuthed && SESSION.must_change_password) {
      panel.innerHTML = `
        <form class="auth-card" data-pw-change-form="1">
          <div style="grid-column:1/-1">
            <b>Password change required</b> for <b>${esc(SESSION.actor)}</b>
            <span class="bar-meta">(${esc(SESSION.role)} · ${esc(SESSION.account_id || "")})</span>
            <p class="auth-hint" style="margin:4px 0 0">Access to protected views and APIs is blocked server-side until you set a new strong password (10+ characters, not all digits).</p>
          </div>
          <div class="auth-field">
            <label>Current passcode</label>
            <input name="current_password" type="password" autocomplete="current-password" required>
          </div>
          <div class="auth-field">
            <label>New passcode</label>
            <input name="new_password" type="password" autocomplete="new-password" minlength="10" required>
          </div>
          <div class="row2" style="width:auto">
            <button type="submit" class="green">Change password</button>
            <button type="button" class="small" data-auth-logout="1">Sign out</button>
          </div>
        </form>`;
    } else if (isAuthed) {
      panel.innerHTML = `
        <div class="auth-card signed-in">
          <div>Signed in as <b>${esc(SESSION.actor)}</b> <span class="bar-meta">(${esc(SESSION.role)} · ${esc(SESSION.account_id || "")})</span></div>
          <div class="row2" style="width:auto">
            <button type="button" class="small" data-auth-logout="1">Sign out</button>
            <button type="button" class="small" data-auth-logout-all="1">Sign out all</button>
          </div>
        </div>`;
    } else {
      const opts = actorsForRole(needRole).map((a) => `<option value="${esc(a)}">${esc(a)}</option>`).join("");
      panel.innerHTML = `
        <form class="auth-card" data-auth-form="${esc(needRole)}">
          <div class="auth-field">
            <label>Account (${esc(needRole)})</label>
            <select name="actor">${opts}</select>
          </div>
          <div class="auth-field">
            <label>Account passcode</label>
            <input name="passcode" type="password" autocomplete="current-password" placeholder="Enter unique passcode" required>
          </div>
          <button type="submit" class="green">Sign in</button>
          <p class="auth-hint">Each account has its own unique passcode printed at server startup (or configured via <code>RESQNET_PASS_*</code>). Shared role passcodes are disabled.</p>
        </form>`;
    }
  });

  document.querySelectorAll("[data-auth-content]").forEach((el) => {
    const needRole = el.dataset.authContent;
    el.hidden = !(SESSION && SESSION.role === needRole && !SESSION.must_change_password);
  });
}

document.addEventListener("submit", async (e) => {
  const form = e.target.closest("form[data-auth-form]");
  if (!form) return;
  e.preventDefault();
  const role = form.dataset.authForm;
  const actor = form.actor.value;
  const passcode = form.passcode.value;
  const btn = form.querySelector("button[type='submit']");
  btn.disabled = true;
  try {
    SESSION = await api("/api/auth/login", { body: { actor, passcode } });
    toast(SESSION.must_change_password
      ? `Password change required for ${SESSION.actor}`
      : `Signed in as ${SESSION.actor}`, !!SESSION.must_change_password);
    caseOffset = 0;
    auditOffset = 0;
    taskOffset = 0;
    handoffOffset = 0;
    Object.keys(lastSig).forEach((k) => { lastSig[k] = ""; });
    renderAuthPanels();
    refresh(true);
  } catch (err) {
    toast(err.message, true);
  } finally {
    btn.disabled = false;
  }
});

document.addEventListener("submit", async (e) => {
  const form = e.target.closest("form[data-pw-change-form]");
  if (!form) return;
  e.preventDefault();
  const btn = form.querySelector("button[type='submit']");
  btn.disabled = true;
  try {
    SESSION = await api("/api/auth/change-password", {
      body: {
        current_password: form.current_password.value,
        new_password: form.new_password.value,
      },
    });
    toast("Password updated. Access unlocked.");
    caseOffset = 0;
    auditOffset = 0;
    taskOffset = 0;
    handoffOffset = 0;
    Object.keys(lastSig).forEach((k) => { lastSig[k] = ""; });
    renderAuthPanels();
    refresh(true);
  } catch (err) {
    toast(err.message, true);
  } finally {
    btn.disabled = false;
  }
});

document.addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-auth-logout], button[data-auth-logout-all]");
  if (!btn) return;
  const logoutAll = btn.hasAttribute("data-auth-logout-all");
  btn.disabled = true;
  try {
    await api(logoutAll ? "/api/auth/logout-all" : "/api/auth/logout", { body: {} });
  } catch {
    // Clear local view state even if session already expired
  }
  SESSION = null;
  selected = null;
  selectedVersion = null;
  caseOffset = 0;
  auditOffset = 0;
  taskOffset = 0;
  handoffOffset = 0;
  respReqSeq += 1;
  facReqSeq += 1;
  Object.keys(lastSig).forEach((k) => { lastSig[k] = ""; });
  renderAuthPanels();
  toast(logoutAll ? "Signed out from all sessions" : "Signed out");
});

// ---------------- modal helper (replaces native prompt)
function openModal({ title, message, placeholder = "Enter reason…", targets = null }) {
  return new Promise((resolve) => {
    const modal = $("#modal");
    const targetWrap = $("#modalTargetWrap");
    const targetSel = $("#modalTarget");
    const input = $("#modalInput");
    const cancelBtn = $("#modalCancel");
    const confirmBtn = $("#modalConfirm");

    $("#modalTitle").textContent = title || "Action required";
    $("#modalPrompt").textContent = message || "";
    input.value = "";
    input.placeholder = placeholder;

    if (targets && targets.length) {
      targetWrap.hidden = false;
      targetSel.innerHTML = targets.map((id) => `<option value="${esc(id)}">${esc(id)}</option>`).join("");
    } else {
      targetWrap.hidden = true;
      targetSel.innerHTML = "";
    }

    modal.hidden = false;
    setTimeout(() => input.focus(), 20);

    const cleanup = (result) => {
      modal.hidden = true;
      cancelBtn.onclick = null;
      confirmBtn.onclick = null;
      modal.onclick = null;
      input.onkeydown = null;
      window.removeEventListener("keydown", onEsc);
      resolve(result);
    };
    const onEsc = (e) => { if (e.key === "Escape") cleanup(null); };
    const submit = () => {
      const reason = input.value.trim();
      if (!reason) {
        input.focus();
        toast("Please enter a reason to continue.", true);
        return;
      }
      cleanup({ reason, target: targets && targets.length ? targetSel.value : undefined });
    };

    cancelBtn.onclick = () => cleanup(null);
    confirmBtn.onclick = submit;
    modal.onclick = (e) => { if (e.target === modal) cleanup(null); };
    input.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); submit(); } };
    window.addEventListener("keydown", onEsc);
  });
}

const pill = (s) => `<span class="pill ${esc(s)}">${esc(LABEL[s] || s)}</span>`;
const kv = (k, v) => `<div class="kv"><span>${esc(k)}</span><span>${v}</span></div>`;

function buildStepper(state) {
  const idx = FLOW.indexOf(state);
  const isExc = EXC.includes(state);
  return `<div class="stepper" aria-label="Case progress">` +
    FLOW.map((st, i) => {
      let cls = "step-node";
      if (!isExc && idx >= 0) {
        if (i < idx) cls += " done";
        else if (i === idx) cls += " current";
      }
      return `<div class="${cls}">${esc(LABEL[st])}</div>`;
    }).join("") +
    (isExc ? `<div class="step-node exc">${esc(LABEL[state])}</div>` : "") +
    `</div>`;
}

// ---------------- tabs
document.querySelectorAll("#tabs button").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll("#tabs button").forEach((x) => {
    const active = x === b;
    x.classList.toggle("on", active);
    x.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".tab").forEach((x) => {
    const active = x.id === b.dataset.tab;
    x.classList.toggle("on", active);
    if (active) observeReveals(x, true);
  });
  window.scrollTo({ top: 0, behavior: "smooth" });
  requestAnimationFrame(updateScrollUI);
  renderAuthPanels();
  refresh(true);
}));

// ---------------- witness
const f = $("#report");
const submitBtn = $("#submitBtn");
$("#demoLoc").addEventListener("click", () => {
  f.lat.value = "12.9165";
  f.lon.value = "80.1006";
  f.accuracy_m.value = "8";
  f.landmark.value = "ORR near Vandalur interchange";
  toast("Demo location filled");
});
$("#gps").addEventListener("click", () => {
  if (!navigator.geolocation) return toast("GPS not available. Enter the location or a landmark.", true);
  navigator.geolocation.getCurrentPosition(
    (p) => {
      f.lat.value = p.coords.latitude.toFixed(5);
      f.lon.value = p.coords.longitude.toFixed(5);
      f.accuracy_m.value = Math.round(p.coords.accuracy);
      toast("GPS coordinates captured");
    },
    () => toast("Could not get GPS. Use a landmark or the demo location.", true)
  );
});
f.addEventListener("submit", async (e) => {
  e.preventDefault();
  const d = Object.fromEntries(new FormData(f));
  d.lat = Number(d.lat);
  d.lon = Number(d.lon);
  if (d.accuracy_m === "" || d.accuracy_m === undefined) {
    delete d.accuracy_m;
  } else {
    d.accuracy_m = Number(d.accuracy_m);
  }
  d.media_consent = f.media_consent.checked;
  submitBtn.disabled = true;
  submitBtn.textContent = "SUBMITTING…";
  try {
    witness = await api("/api/reports", { body: d, idempotencyKey: newIdemKey() });
    toast("Report " + witness.id + " received");
    lastSig.witness = "";
    await refreshWitness();
  } catch (err) {
    $("#receipt").innerHTML = `<div class="alert">${esc(err.message)}<br>If you cannot submit, call 112 now.</div>`;
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = "SUBMIT REPORT";
  }
});
async function refreshWitness(silent = false) {
  if (!witness) return;
  try {
    const r = await fetch(`/api/reports/${encodeURIComponent(witness.id)}/status`, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Witness-Token": witness.token,
      },
      body: "{}",
    });
    const v = await r.json();
    if (!r.ok) throw new Error(v.error || `Request failed (HTTP ${r.status})`);
    const sig = JSON.stringify(v);
    if (sig === lastSig.witness) return;
    lastSig.witness = sig;
    const idx = Math.max(0, FLOW.indexOf(v.state));
    const segs = FLOW.map((_, i) => `<span class="receipt-seg${i <= idx ? " done" : ""}"></span>`).join("");
    $("#receipt").innerHTML = `
      <div class="ok">
        <div class="receipt-head">
          <b>Report received: ${esc(v.id)}</b>
          ${pill(v.state)}
        </div>
        <div class="receipt-track" aria-hidden="true">${segs}</div>
        <small>${esc(v.message)}</small>
      </div>`;
  } catch (e) {
    if (!silent) toast(e.message, true);
  }
}

// ---------------- shared actions & delegated handlers (CSP-safe)
async function act(id, action, extra = {}, version = null) {
  try {
    const body = { action, ...extra };
    if (version !== null && version !== undefined) body.expected_version = Number(version);
    await api(`/api/cases/${encodeURIComponent(id)}/actions`, { body, idempotencyKey: newIdemKey() });
    refresh(true);
  } catch (e) {
    if (e.status === 409) {
      toast("Case changed elsewhere. Refreshed latest state.", true);
      refresh(true);
    } else if (e.status === 401) {
      SESSION = null;
      renderAuthPanels();
      toast("Session expired. Please sign in again.", true);
    } else {
      toast(e.message, true);
    }
  }
}

async function ask(id, action, q, extra = {}, version = null, title = null) {
  const res = await openModal({ title: title || action.replace(/_/g, " "), message: q });
  if (res) act(id, action, { reason: res.reason, ...extra }, version);
}

async function askMerge(id, targets, version = null) {
  const res = await openModal({
    title: "Merge duplicate case",
    message: `Select which active case ${id} should be merged into and provide a reason.`,
    targets,
  });
  if (res) act(id, "merge_into", { reason: res.reason, target: res.target }, version);
}

// Operator case list selection
$("#caseList").addEventListener("click", (e) => {
  const item = e.target.closest(".item[data-case-id]");
  if (!item) return;
  selected = item.dataset.caseId;
  refresh(true);
});

// Operator detail selects & buttons
$("#caseDetail").addEventListener("change", (e) => {
  if (e.target.id === "resPick") pickedResponder = e.target.value;
  if (e.target.id === "facPick") pickedFacility = e.target.value;
});
$("#caseDetail").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn || btn.disabled) return;
  const id = btn.dataset.caseId;
  const action = btn.dataset.action;
  const ver = btn.dataset.version || selectedVersion;
  if (action === "send_task") {
    const responder = $("#resPick")?.value || pickedResponder;
    if (btn.dataset.state === "STALLED" || btn.dataset.state === "DECLINED" || btn.dataset.hasResponder === "1") {
      return ask(id, "send_task", "Reason for reassigning / re-sending task?", { responder }, ver, "Reassign responder task");
    }
    return act(id, "send_task", { responder }, ver);
  }
  if (action === "send_summary") {
    const facility = $("#facPick")?.value || pickedFacility;
    return act(id, "send_summary", { facility }, ver);
  }
  if (action === "merge_into") {
    const targets = (btn.dataset.targets || "").split(",").filter(Boolean);
    return askMerge(id, targets, ver);
  }
  if (btn.dataset.prompt) {
    return ask(id, action, btn.dataset.prompt, {}, ver, btn.dataset.title || null);
  }
  return act(id, action, {}, ver);
});

// Responder buttons
$("#tasks").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn || btn.disabled) return;
  const id = btn.dataset.caseId;
  const action = btn.dataset.action;
  const ver = btn.dataset.version;
  if (action === "position_update") {
    return act(id, action, { reason: "still en route" }, ver);
  }
  if (btn.dataset.prompt) {
    return ask(id, action, btn.dataset.prompt, {}, ver, btn.dataset.title || null);
  }
  return act(id, action, {}, ver);
});

// Facility buttons
$("#handoffs").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn || btn.disabled) return;
  return act(btn.dataset.caseId, btn.dataset.action, {}, btn.dataset.version);
});

// ---------------- operator
$("#seed").addEventListener("click", async () => {
  const btn = $("#seed");
  btn.disabled = true;
  try {
    await api("/api/demo/seed", { body: {} });
    toast("Two demo reports loaded");
    caseOffset = 0;
    refresh(true);
  } catch (e) {
    toast(e.message, true);
  } finally {
    btn.disabled = false;
  }
});

function renderPager(el, total, offset, limit, hasMore, onMove) {
  if (!el) return;
  if (total <= limit && offset === 0) {
    el.innerHTML = "";
    return;
  }
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(total, offset + limit);
  const pageNum = total === 0 ? 1 : Math.floor(offset / limit) + 1;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  el.innerHTML = `
    <span>Page ${pageNum} of ${totalPages} · ${from}–${to} of ${total}${hasMore ? " (more available)" : ""}</span>
    <div class="row2" style="width:auto">
      <button type="button" class="small" data-page="prev" aria-label="Previous page" ${offset === 0 ? "disabled" : ""}>Prev</button>
      <button type="button" class="small" data-page="next" aria-label="Next page" ${!hasMore ? "disabled" : ""}>Next</button>
    </div>`;
  el.onclick = (e) => {
    const b = e.target.closest("button[data-page]");
    if (!b || b.disabled) return;
    el.querySelectorAll("button[data-page]").forEach((btn) => { btn.disabled = true; });
    if (b.dataset.page === "prev") onMove(Math.max(0, offset - limit));
    if (b.dataset.page === "next") onMove(offset + limit);
  };
}

async function refreshOperator(force = false) {
  if (!SESSION || SESSION.role !== "operator") return;
  const page = await api(`/api/cases?limit=${PAGE_SIZE}&offset=${caseOffset}&sort=created_desc`);
  const cases = page.items || [];
  if (!selected && cases.length) selected = cases[0].id;
  const c = cases.find((x) => x.id === selected);
  const evPage = c ? await api(`/api/cases/${encodeURIComponent(c.id)}/events?limit=100&offset=0&sort=seq_asc`) : { items: [] };
  const ev = evPage.items || [];
  const sig = JSON.stringify({ page, selected, ev, pr: pickedResponder, pf: pickedFacility });
  if (!force && sig === lastSig.operator) return;
  lastSig.operator = sig;

  const countEl = $("#caseCount");
  if (countEl) countEl.textContent = `${page.total} ${page.total === 1 ? "case" : "cases"}`;

  $("#caseList").innerHTML = cases.map((x) =>
    `<div class="item ${x.id === selected ? "sel" : ""}" data-case-id="${esc(x.id)}"><b>${esc(x.id)}</b>${pill(x.state)}</div>`
  ).join("") || `<p class="muted">No reports yet. Submit one in the Witness tab, or load demo reports.</p>`;

  renderPager($("#casePager"), page.total, page.offset, page.limit, page.has_more, (nextOff) => {
    caseOffset = nextOff;
    refresh(true);
  });

  if (!c) return;
  selectedVersion = c.version;
  const s = c.state, done = (b) => (b ? "✔ " : "");
  const resOpts = (CFG.responders || []).map((r) => `<option ${r === pickedResponder ? "selected" : ""}>${esc(r)}</option>`).join("");
  const facOpts = (CFG.facilities || []).map((r) => `<option ${r === pickedFacility ? "selected" : ""}>${esc(r)}</option>`).join("");
  const others = cases.filter((x) => x.id !== c.id && !["ACKNOWLEDGED", "CLOSED", "CANCELLED"].includes(x.state));

  $("#caseDetail").innerHTML = `
    <div class="detail-head"><h2>${esc(c.id)}</h2>${pill(s)}</div>
    ${buildStepper(s)}
    <div class="ownr">Owner: <b>${esc(formatOwner(c))}</b>${c.escalated ? " · escalated to approved fallback" : ""} <span class="bar-meta">· v${esc(c.version)}</span></div>
    ${EXC.includes(s) ? `<div class="alert">Exception: ${esc(LABEL[s])}. Escalate with a reason before re-sending a STALLED or DECLINED task, or cancel with a reason.</div>` : ""}
    ${c.possible_duplicates.length && ["RECEIVED", "UNDER_REVIEW"].includes(s) ? `<div class="alert">Possible duplicate of ${esc(c.possible_duplicates.join(", "))}. A human decides before merging.</div>` : ""}
    ${kv("Location", `${c.lat.toFixed(4)}, ${c.lon.toFixed(4)} (±${esc(c.accuracy_m)} m)`)}
    ${kv("Landmark", esc(c.landmark || "—"))}
    ${kv("Callback", esc(c.callback))}
    ${kv("Incident", esc(TYPE[c.incident_type] || c.incident_type))}
    ${kv("Context", esc(c.context || "—"))}
    ${kv("Responder", esc(c.responder || "—"))}
    ${kv("Facility", esc(c.facility || "—"))}
    <div class="group"><h4>Review</h4><div class="steps">
      <button type="button" data-case-id="${esc(c.id)}" data-version="${esc(c.version)}" data-action="start_review" ${s !== "RECEIVED" ? "disabled" : ""}>Start review</button>
      <button type="button" data-case-id="${esc(c.id)}" data-version="${esc(c.version)}" data-action="verify_callback" class="${c.callback_verified ? "checked" : ""}" ${s !== "UNDER_REVIEW" ? "disabled" : ""}>${done(c.callback_verified)}Callback verified</button>
      <button type="button" data-case-id="${esc(c.id)}" data-version="${esc(c.version)}" data-action="confirm_location" class="${c.location_confirmed ? "checked" : ""}" ${s !== "UNDER_REVIEW" ? "disabled" : ""}>${done(c.location_confirmed)}Location confirmed</button>
      <button type="button" data-case-id="${esc(c.id)}" data-version="${esc(c.version)}" data-action="check_duplicates" class="${c.duplicates_checked ? "checked" : ""}" ${s !== "UNDER_REVIEW" ? "disabled" : ""}>${done(c.duplicates_checked)}Duplicate check</button>
      <button type="button" data-case-id="${esc(c.id)}" data-version="${esc(c.version)}" data-action="approve" class="green" ${s !== "UNDER_REVIEW" ? "disabled" : ""}>Approve</button>
    </div></div>
    <div class="group"><h4>Coordinate</h4><div class="steps">
      <select id="resPick" style="width:auto">${resOpts}</select>
      <button type="button" data-case-id="${esc(c.id)}" data-version="${esc(c.version)}" data-state="${esc(s)}" data-has-responder="${c.responder ? "1" : "0"}" data-action="send_task" class="green" ${!["COORDINATING", "DECLINED", "STALLED", "UNREACHABLE"].includes(s) ? "disabled" : ""}>Send responder task</button>
      <select id="facPick" style="width:auto">${facOpts}</select>
      <button type="button" data-case-id="${esc(c.id)}" data-version="${esc(c.version)}" data-action="send_summary" ${!["EN_ROUTE", "ARRIVED"].includes(s) ? "disabled" : ""}>Send facility summary</button>
    </div></div>
    <div class="group"><h4>Exceptions</h4><div class="steps">
      <button type="button" data-case-id="${esc(c.id)}" data-version="${esc(c.version)}" data-action="escalate" data-title="Escalate case" data-prompt="Escalate: reason and fallback contacted?" class="red" ${!["COORDINATING", "ASSIGNED", "EN_ROUTE", "ARRIVED", "DECLINED", "UNREACHABLE", "STALLED"].includes(s) ? "disabled" : ""}>Escalate</button>
      <button type="button" data-case-id="${esc(c.id)}" data-version="${esc(c.version)}" data-action="mark_unreachable" data-title="Caller unreachable" data-prompt="Why is the caller unreachable?" ${!["RECEIVED", "UNDER_REVIEW"].includes(s) ? "disabled" : ""}>Caller unreachable</button>
      ${others.length ? `<button type="button" data-case-id="${esc(c.id)}" data-version="${esc(c.version)}" data-action="merge_into" data-targets="${esc(others.map((o) => o.id).join(","))}" ${!["RECEIVED", "UNDER_REVIEW"].includes(s) ? "disabled" : ""}>Merge duplicate</button>` : ""}
      <button type="button" data-case-id="${esc(c.id)}" data-version="${esc(c.version)}" data-action="cancel" data-title="Cancel case" data-prompt="Reason for cancelling?" ${["CLOSED", "CANCELLED", "ACKNOWLEDGED"].includes(s) ? "disabled" : ""}>Cancel</button>
      <button type="button" data-case-id="${esc(c.id)}" data-version="${esc(c.version)}" data-action="close" data-title="Close case" data-prompt="Closure reason (required):" ${s !== "ACKNOWLEDGED" ? "disabled" : ""}>Close case</button>
    </div></div>`;

  $("#caseTimeline").innerHTML = `<h3>Case timeline</h3>` + ev.map((e, i) =>
    `<div class="ev" style="animation-delay:${Math.min(i * 40, 360)}ms">
      <b>${tm(e.ts)} · ${esc(e.action.replace(/_/g, " "))}${e.from_state !== e.to_state ? ` → ${esc(LABEL[e.to_state] || e.to_state)}` : ""}</b>
      <small>${esc(e.actor)} (${esc(e.role)})${e.reason ? " · " + esc(e.reason) : ""}</small>
    </div>`
  ).join("");
}

// ---------------- responder
async function refreshResponder(force = false) {
  if (!SESSION || SESSION.role !== "responder") return;
  const mySeq = ++respReqSeq;
  const myActor = SESSION.actor;
  const page = await api(`/api/tasks?limit=${PAGE_SIZE}&offset=${taskOffset}&sort=created_desc`);
  // Discard stale responses arriving after account switch or newer page request.
  if (mySeq !== respReqSeq || !SESSION || SESSION.role !== "responder" || SESSION.actor !== myActor) return;
  if (page.total > 0 && taskOffset >= page.total) {
    taskOffset = Math.max(0, Math.floor((page.total - 1) / PAGE_SIZE) * PAGE_SIZE);
    return refreshResponder(true);
  }
  const tasks = page.items || [];
  const sig = JSON.stringify({ actor: SESSION.actor, offset: taskOffset, page });
  if (!force && sig === lastSig.responder) return;
  lastSig.responder = sig;

  $("#tasks").innerHTML = tasks.map((t, i) => `
    <div class="card" style="animation-delay:${Math.min(i * 60, 300)}ms">
      <div class="card-head"><h3>New task ${esc(t.id)}</h3>${pill(t.state)}</div>
      ${kv("Incident location", `${esc(t.landmark || "")} (${t.lat.toFixed(4)}, ${t.lon.toFixed(4)})`)}
      ${kv("Incident", esc(TYPE[t.incident_type] || t.incident_type))}
      ${kv("Callback", esc(t.callback))}
      ${kv("Last update", tm(t.last_update))}
      <div class="steps">
        ${t.state === "COORDINATING" ? `<button type="button" data-case-id="${esc(t.id)}" data-version="${esc(t.version)}" data-action="accept" class="green">Accept</button>
          <button type="button" data-case-id="${esc(t.id)}" data-version="${esc(t.version)}" data-action="decline" data-title="Decline task" data-prompt="Reason for declining?">Decline</button>` : ""}
        ${t.state === "ASSIGNED" ? `<button type="button" data-case-id="${esc(t.id)}" data-version="${esc(t.version)}" data-action="en_route" class="green">En route</button>` : ""}
        ${t.state === "EN_ROUTE" ? `<button type="button" data-case-id="${esc(t.id)}" data-version="${esc(t.version)}" data-action="arrived" class="green">Arrived</button>
          <button type="button" data-case-id="${esc(t.id)}" data-version="${esc(t.version)}" data-action="position_update">Send position update</button>` : ""}
        ${["ASSIGNED", "EN_ROUTE"].includes(t.state) ? `<button type="button" data-case-id="${esc(t.id)}" data-version="${esc(t.version)}" data-action="unable" data-title="Unable to respond" data-prompt="Why unable to respond?">Unable to respond</button>` : ""}
      </div>
      <p class="note">Every update is tied to your role, the incident ID and a timestamp. If you go quiet, the case returns to the operator.</p>
    </div>`
  ).join("") || `<div class="empty-state"><p class="muted">No tasks for this responder.</p></div>`;
  renderPager($("#taskPager"), page.total, page.offset, page.limit, page.has_more, (nextOff) => {
    taskOffset = nextOff;
    refresh(true);
  });
}

// ---------------- facility
async function refreshFacility(force = false) {
  if (!SESSION || SESSION.role !== "facility") return;
  const mySeq = ++facReqSeq;
  const myActor = SESSION.actor;
  const page = await api(`/api/handoffs?limit=${PAGE_SIZE}&offset=${handoffOffset}&sort=created_desc`);
  // Discard stale responses arriving after account switch or newer page request.
  if (mySeq !== facReqSeq || !SESSION || SESSION.role !== "facility" || SESSION.actor !== myActor) return;
  if (page.total > 0 && handoffOffset >= page.total) {
    handoffOffset = Math.max(0, Math.floor((page.total - 1) / PAGE_SIZE) * PAGE_SIZE);
    return refreshFacility(true);
  }
  const hs = page.items || [];
  const sig = JSON.stringify({ actor: SESSION.actor, offset: handoffOffset, page });
  if (!force && sig === lastSig.facility) return;
  lastSig.facility = sig;

  $("#handoffs").innerHTML = hs.map((h, i) => `
    <div class="card" style="animation-delay:${Math.min(i * 60, 300)}ms">
      <div class="card-head"><h3>Incoming summary</h3>${pill(h.state)}</div>
      ${kv("Incident ID", esc(h.id))}
      ${kv("Location", esc(h.landmark || `${h.lat.toFixed(4)}, ${h.lon.toFixed(4)}`))}
      ${kv("Type", esc((TYPE[h.incident_type] || h.incident_type) + ", caller reported"))}
      ${kv("Responder", esc(h.responder || "—"))}
      ${kv("Summary sent", tm(h.summary_sent))}
      ${h.context ? kv("Sanitised context", esc(h.context)) : ""}
      <div class="steps">${h.state === "ARRIVED"
        ? `<button type="button" data-case-id="${esc(h.id)}" data-version="${esc(h.version)}" data-action="acknowledge" class="green" style="width:100%">ACKNOWLEDGE RECEIPT</button>`
        : h.state === "EN_ROUTE" ? `<span class="muted">You can acknowledge once the responder reports arrival.</span>` : ""}</div>
      <p class="note">Acknowledgement means the summary was received. Not that a patient has arrived, been assessed or accepted for treatment. The caller's phone number is not shared and free-text contact details are redacted server-side.</p>
    </div>`
  ).join("") || `<div class="empty-state"><p class="muted">No summaries sent to this facility yet.</p></div>`;
  renderPager($("#handoffPager"), page.total, page.offset, page.limit, page.has_more, (nextOff) => {
    handoffOffset = nextOff;
    refresh(true);
  });
}

// ---------------- audit
$("#export").addEventListener("click", async () => {
  const btn = $("#export");
  btn.disabled = true;
  try {
    const r = await fetch("/api/export?limit=200", { credentials: "same-origin" });
    if (!r.ok) {
      const err = await r.json().catch(() => ({}));
      throw new Error(err.error || `Export failed (HTTP ${r.status})`);
    }
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "resqnet-export.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast("Redacted export downloaded");
  } catch (e) {
    toast(e.message, true);
  } finally {
    btn.disabled = false;
  }
});

function renderAuditTable(events) {
  const q = ($("#auditSearch")?.value || "").trim().toLowerCase();
  const filtered = q
    ? events.filter((e) => [e.case_id, e.role, e.actor, e.action, e.from_state, e.to_state, e.reason]
        .some((v) => String(v || "").toLowerCase().includes(q)))
    : events;
  $("#auditTable").innerHTML =
    `<thead><tr><th>#</th><th>Time</th><th>Case</th><th>Role</th><th>Actor</th><th>Action</th><th>From → To</th><th>Reason</th></tr></thead><tbody>` +
    (filtered.map((e) =>
      `<tr><td>${esc(e.seq)}</td><td>${tm(e.ts)}</td><td><b>${esc(e.case_id)}</b></td><td>${esc(e.role)}</td><td>${esc(e.actor)}</td><td>${esc(e.action)}</td><td>${esc(e.from_state || "—")} → ${esc(e.to_state)}</td><td>${esc(e.reason)}</td></tr>`
    ).join("") || `<tr><td colspan="8" class="muted" style="text-align:center;padding:24px">No matching audit events.</td></tr>`) +
    `</tbody>`;
}

$("#auditSearch").addEventListener("input", () => renderAuditTable(lastAuditEvents));

async function refreshAudit(force = false) {
  if (!SESSION || SESSION.role !== "operator") return;
  const [m, evPage] = await Promise.all([
    api("/api/metrics"),
    api(`/api/audit?limit=${PAGE_SIZE}&offset=${auditOffset}&sort=seq_desc`),
  ]);
  const ev = evPage.items || [];
  const sig = JSON.stringify({ m, evPage });
  if (!force && sig === lastSig.audit) return;
  lastSig.audit = sig;
  lastAuditEvents = ev;

  const tiles = [
    ["Report completeness", m.report_completeness],
    ["Avg review latency", m.avg_review_latency_s == null ? "—" : m.avg_review_latency_s + " s"],
    ["Avg acknowledgement latency", m.avg_ack_latency_s == null ? "—" : m.avg_ack_latency_s + " s"],
    ["Attributed events", m.attributed_events],
    ["Exceptions followed up", m.exceptions_followed_up],
    ["Silently closed cases", m.silently_closed_cases]
  ];
  $("#metrics").innerHTML = tiles.map(([k, v], i) =>
    `<div class="metric" style="animation-delay:${i * 55}ms"><b>${esc(v)}</b><span>${esc(k)}</span></div>`
  ).join("");
  renderAuditTable(ev);
  renderPager($("#auditPager"), evPage.total, evPage.offset, evPage.limit, evPage.has_more, (nextOff) => {
    auditOffset = nextOff;
    refresh(true);
  });
}

// ---------------- loop & init
async function refresh(force = false) {
  const tab = document.querySelector(".tab.on").id;
  if (SESSION && SESSION.must_change_password && tab !== "witness") {
    return;
  }
  try {
    if (tab === "witness") await refreshWitness(!force);
    if (tab === "operator") await refreshOperator(force);
    if (tab === "responder") await refreshResponder(force);
    if (tab === "facility") await refreshFacility(force);
    if (tab === "audit") await refreshAudit(force);
  } catch (e) {
    if (e.status === 401) {
      SESSION = null;
      renderAuthPanels();
    } else if (e.status === 403 && e.code === "password_change_required") {
      if (SESSION) SESSION.must_change_password = true;
      renderAuthPanels();
      if (force) toast(e.message, true);
    } else if (force) {
      toast(e.message, true);
    }
  }
}

(async () => {
  observeReveals(document, false);
  updateScrollUI();
  try {
    CFG = await api("/api/config");
    pickedResponder = (CFG.responders || [])[0] || "";
    pickedFacility = (CFG.facilities || [])[0] || "";
  } catch (e) {
    toast(e.message, true);
  }
  try {
    SESSION = await api("/api/auth/session");
  } catch {
    SESSION = null;
  }
  renderAuthPanels();
  refresh(true);
  setInterval(() => {
    if (!document.querySelector("#caseDetail select:focus") && $("#modal").hidden) {
      refresh(false);
    }
  }, 3000);
})();
