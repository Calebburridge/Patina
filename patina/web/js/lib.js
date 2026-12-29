import { h, render, Fragment } from "../vendor/preact.mjs";
import { useState, useEffect, useLayoutEffect, useRef, useCallback, useMemo } from "../vendor/hooks.mjs";
import htm from "../vendor/htm.mjs";

export const html = htm.bind(h);
export { h, render, Fragment, useState, useEffect, useLayoutEffect, useRef, useCallback, useMemo };

export const app = { state: null, listeners: new Set(), plan: null };
export const can = (role) => ({ viewer: 0, operator: 1, admin: 2 })[app.state?.user?.role] >= { viewer: 0, operator: 1, admin: 2 }[role];
export const platform = (name) => app.state?.platforms?.find((p) => p.name === name) || { label: name, name, safety: {} };
/** A label without its bracketed note, for tables. */
export const plat = (name) => platform(name).label.replace(/ \(.*\)$/, "");
export const go = (path) => { location.hash = "#" + path; };

/** The company's logo and name, or Patina's when none is set. */
export function Brand({ href }) {
  const b = app.state?.brand || {}, own = b.logo || b.name;
  const inner = own ? html`${b.logo && html`<span class=${"mark" + (b.plate ? " plate" : "")}><img src=${b.logo} alt=${b.name ? "" : "Company logo"} /></span>`}${b.name && html`<span>${b.name}</span>`}` : html`<img src="icon.svg" alt="" />Patina`;
  const cls = "brand" + (own ? " own" : "");
  return href ? html`<a class=${cls} href=${href}>${inner}</a>` : html`<div class=${cls}>${inner}</div>`;
}
export const refreshState = async () => { app.state = await api("/state"); app.listeners.forEach((f) => f()); };

export class ApiError extends Error { constructor(m, status) { super(m); this.status = status; } }

export async function api(path, body, method) {
  let r;
  try {
    r = await fetch("/api" + path, {
      method: method || (body === undefined ? "GET" : "POST"),
      headers: { "X-Patina": "1", ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError("Patina is not answering. It may have been stopped.", 0);
  }
  if (r.status === 401 && app.state?.user) { app.state = { ...app.state, user: null }; app.listeners.forEach((f) => f()); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new ApiError(typeof data.detail === "string" ? data.detail : `The server answered with error ${r.status}. See the server log.`, r.status);
  return data;
}

/** Load data, keep it fresh, and never let a slow old answer replace a newer one. */
export function useApi(path, { every = 0, when = true } = {}) {
  const [s, set] = useState({ data: null, error: null, loading: true });
  const seq = useRef(0);
  const load = useCallback(async () => {
    if (!path || !when) return;
    const n = ++seq.current;
    try { const data = await api(path); if (n === seq.current) set({ data, error: null, loading: false }); }
    catch (e) { if (n === seq.current) set((o) => ({ data: o.data, error: e, loading: false })); }
  }, [path, when]);
  useEffect(() => { set((o) => ({ ...o, loading: true })); load(); return () => { seq.current++; }; }, [load]);
  useEffect(() => {
    if (!every) return;
    const t = setInterval(() => { if (!document.hidden) load(); }, every);
    return () => clearInterval(t);
  }, [load, every]);
  return { ...s, reload: load };
}

export function useDebounced(value, ms = 220) {
  const [v, set] = useState(value);
  useEffect(() => { const t = setTimeout(() => set(value), ms); return () => clearTimeout(t); }, [value, ms]);
  return v;
}

export function useKeys(handler, deps) {
  useEffect(() => {
    const f = (e) => {
      if (e.ctrlKey || e.metaKey || e.altKey || document.querySelector(".veil")) return;
      if (e.target.closest?.("input, textarea, select, [contenteditable], .xterm")) return;
      handler(e);
    };
    addEventListener("keydown", f);
    return () => removeEventListener("keydown", f);
  }, deps);
}

// -- time and text -------------------------------------------------------------------------

export function ago(ts) {
  if (!ts) return "never";
  const s = Date.now() / 1000 - ts, a = Math.abs(s);
  const n = a < 50 ? "just now" : a < 3300 ? `${Math.max(1, Math.round(a / 60))} min` : a < 86400 ? `${Math.round(a / 3600)} h` : `${Math.round(a / 86400)} d`;
  return a < 50 ? n : s > 0 ? `${n} ago` : `in ${n}`;
}
export const stamp = (ts) => ts ? new Date(ts * 1000).toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "";
export const Time = ({ ts, full }) => html`<time title=${stamp(ts)} class="nowrap">${full ? stamp(ts) : ago(ts)}</time>`;
export const plural = (n, one, many) => `${n.toLocaleString()} ${n === 1 ? one : many || one + "s"}`;
export const qs = (o) => { const p = new URLSearchParams(); for (const [k, v] of Object.entries(o)) if (v !== "" && v != null && v !== false) p.set(k, v); return p.toString(); };

// -- toasts ---------------------------------------------------------------------------------

let toasts = [], redraw = () => {}, tid = 0;
export function toast(text, bad = false) {
  const t = { id: ++tid, text, bad };
  toasts = [...toasts.slice(-3), t]; redraw();
  if (!bad) setTimeout(() => dismiss(t.id), 4500);
}
const dismiss = (id) => { toasts = toasts.filter((t) => t.id !== id); redraw(); };
export function Toasts() {
  const [, set] = useState(0);
  redraw = () => set((n) => n + 1);
  return html`<div class="toasts" aria-live="polite">${toasts.map((t) => html`<div key=${t.id} class=${"toast" + (t.bad ? " bad" : "")} role=${t.bad ? "alert" : "status"}><span>${t.text}</span><button class="link" onClick=${() => dismiss(t.id)}>Close</button></div>`)}</div>`;
}
/** Run an action, show its error, and report success. */
export async function act(fn, done) {
  try { const r = await fn(); if (done) toast(done); return r ?? true; } catch (e) { toast(e.message, true); return null; }
}

// -- small parts ------------------------------------------------------------------------------

export function Btn({ onClick, kind = "", children, disabled, ...rest }) {
  const [busy, set] = useState(false);
  const live = useRef(true);
  useEffect(() => () => { live.current = false; }, []);
  const run = async (e) => { set(true); try { await onClick?.(e); } finally { if (live.current) set(false); } };
  return html`<button type="button" class=${kind} disabled=${disabled || busy} aria-busy=${busy} onClick=${run} ...${rest}>${children}</button>`;
}
const ST = {
  ok: ["ok", "OK"], partial: ["warn", "Some failed"], failed: ["bad", "Failed"], running: ["run", "Running"], queued: ["off", "Queued"], paused: ["warn", "Waiting for you"],
  stopped: ["bad", "Stopped"], cancelled: ["off", "Not run"], interrupted: ["bad", "Interrupted"], pending: ["off", "Waiting"], skipped: ["warn", "Skipped"],
  reverted: ["bad", "Rolled back"], unknown: ["bad", "Unknown state"], never: ["off", "Never backed up"], pass: ["ok", "Pass"], fail: ["bad", "Fail"], error: ["warn", "Rule error"], na: ["off", "Not applicable"],
  stale: ["warn", "Overdue"], disabled: ["off", "Disabled"], sent: ["ok", "Sent"],
};
export const Status = ({ s, text, job }) => { const [c, t] = ST[s] || ["off", s]; return html`<span class=${"st " + c}><i></i>${text || (job && s === "cancelled" ? "Cancelled" : t)}</span>`; };
export function deviceStatus(d, staleHours = 26) {
  if (!d.enabled) return "disabled";
  if (d.status === "ok" && d.last_success < Date.now() / 1000 - staleHours * 3600) return "stale";
  return d.status;
}
export const Loading = ({ what = "Loading" }) => html`<div class="loading" role="status"><i></i>${what}</div>`;
export const Empty = ({ title, children }) => html`<div class="empty"><b>${title}</b>${children}</div>`;
export const Fail = ({ error, retry }) => html`<div class="note bad row" role="alert"><span class="grow">${error.message}</span>${retry && html`<${Btn} kind="sm" onClick=${retry}>Try again<//>`}</div>`;
/** Shows loading, error or content. Keeps old content on screen when a refresh fails. */
export function Load({ q, children, what }) {
  if (q.data == null) return q.error ? html`<${Fail} error=${q.error} retry=${q.reload} />` : html`<${Loading} what=${what} />`;
  return html`${q.error && html`<${Fail} error=${q.error} retry=${q.reload} />`}${children(q.data)}`;
}
export const Field = ({ label, hint, wide, children }) => html`<label class=${"f" + (wide ? " wide" : "")}><span>${label}</span>${children}${hint && html`<small>${hint}</small>`}</label>`;
export const Check = ({ label, hint, checked, onChange, ...rest }) => html`<label class="c"><input type="checkbox" checked=${checked} onChange=${(e) => onChange(e.target.checked)} ...${rest} /><span>${label}${hint && html`<small>${hint}</small>`}</span></label>`;
export const Input = ({ value, onInput, ...r }) => html`<input value=${value ?? ""} onInput=${(e) => onInput(e.target.value)} ...${r} />`;
export const Select = ({ value, onChange, options, ...r }) => html`<select value=${value ?? ""} onChange=${(e) => onChange(e.target.value)} ...${r}>${options.map(([v, t]) => html`<option key=${v} value=${v} selected=${String(v) === String(value ?? "")}>${t}</option>`)}</select>`;
export const Seg = ({ value, onChange, options, label }) => html`<div class="seg" role="group" aria-label=${label}>${options.map(([v, t]) => html`<button type="button" key=${v} class=${v === value ? "on" : ""} aria-pressed=${v === value} onClick=${() => onChange(v)}>${t}</button>`)}</div>`;

const open = [];  // Only the dialog on top listens to the keyboard.
export function Modal({ title, onClose, size = "", children }) {
  const box = useRef(), last = useRef(document.activeElement);
  // A layout effect, so that Escape works from the moment the dialog is on screen.
  useLayoutEffect(() => {
    (box.current.querySelector("[autofocus]") || box.current.querySelector(".body input, .body select, .body textarea, .body button, footer button") || box.current).focus();
    const me = {}; open.push(me);
    const f = (e) => {
      if (open.at(-1) !== me) return;
      if (e.key === "Escape") { e.stopPropagation(); onClose(); }
      if (e.key === "Tab") {
        const all = [...box.current.querySelectorAll("a[href], button:not(:disabled), input:not(:disabled), select, textarea")].filter((x) => x.offsetParent);
        if (!all.length) return;
        if (e.shiftKey && document.activeElement === all[0]) { e.preventDefault(); all.at(-1).focus(); }
        else if (!e.shiftKey && document.activeElement === all.at(-1)) { e.preventDefault(); all[0].focus(); }
      }
    };
    addEventListener("keydown", f);
    return () => { open.splice(open.indexOf(me), 1); removeEventListener("keydown", f); last.current?.focus?.(); };
  }, []);
  return html`<div class="veil" onMouseDown=${(e) => e.target === e.currentTarget && onClose()}><div class=${"modal " + size} role="dialog" aria-modal="true" aria-label=${title} ref=${box} tabindex="-1"><header><h2>${title}</h2><button class="link" type="button" onClick=${onClose}>Close</button></header>${children}</div></div>`;
}
/** A dialog with a form. `save` may throw, and its message is shown in place. */
export function FormModal({ title, onClose, save, ok = "Save", size, danger, children }) {
  const [err, setErr] = useState(null), [busy, setBusy] = useState(false);
  const submit = async (e) => { e.preventDefault(); setErr(null); setBusy(true); try { await save(); } catch (x) { setErr(x); setBusy(false); } };
  return html`<${Modal} title=${title} onClose=${onClose} size=${size}><form onSubmit=${submit}><div class="body stack">${err && html`<${Fail} error=${err} />`}${children}</div><footer><button type="button" onClick=${onClose}>Cancel</button><button class=${danger ? "danger" : "pri"} disabled=${busy}>${ok}</button></footer></form><//>`;
}
export function Confirm({ title, text, ok, onOk, onClose }) {
  return html`<${FormModal} title=${title} size="sm" ok=${ok} danger onClose=${onClose} save=${async () => { await onOk(); onClose(); }}><p>${text}</p><//>`;
}
export function useConfirm() {
  const [c, set] = useState(null);
  return [c && html`<${Confirm} ...${c} onClose=${() => set(null)} />`, set];
}

// -- config text ------------------------------------------------------------------------------

export function Code({ text, line }) {
  const lines = useMemo(() => text.replace(/\n$/, "").split("\n"), [text]);
  const box = useRef();
  useEffect(() => { if (line && box.current) box.current.scrollTop = Math.max(0, (line - 8) * 19); }, [line, text]);
  return html`<div class="code" ref=${box} tabindex="0">${line > 0 && html`<div class="mark" style=${`top:${8 + (line - 1) * 19}px`}></div>`}<pre class="no" aria-hidden="true">${lines.map((_, i) => i + 1).join("\n")}</pre><pre>${lines.join("\n")}</pre></div>`;
}
export async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("Copied"); } catch { toast("The browser did not allow copying.", true); }
}

function Marked({ text, spans }) {
  if (!spans?.length) return text;
  const out = []; let p = 0;
  for (const [a, b] of spans) { out.push(text.slice(p, a), html`<mark>${text.slice(a, b)}</mark>`); p = b; }
  return [...out, text.slice(p)];
}

const FOLD = 3;
export function DiffView({ data, inline, all, height }) {
  const [open, setOpen] = useState(new Set()), [cur, setCur] = useState(-1);
  const box = useRef();
  useEffect(() => { setOpen(new Set()); setCur(-1); }, [data]);
  const blocks = useMemo(() => {
    const out = []; let i = 0, change = -1; const R = data.rows;
    while (i < R.length) {
      let j = i; const eq = R[i][0] === "eq";
      while (j < R.length && (R[j][0] === "eq") === eq) j++;
      if (!eq) out.push({ k: i, rows: R.slice(i, j), change: ++change });
      else {
        const head = i === 0 ? 0 : FOLD, tail = j === R.length ? 0 : FOLD;
        if (j - i > head + tail + 2) {
          if (head) out.push({ k: i, rows: R.slice(i, i + head) });
          out.push({ k: i + head, fold: R.slice(i + head, j - tail) });
          if (tail) out.push({ k: j - tail, rows: R.slice(j - tail, j) });
        } else out.push({ k: i, rows: R.slice(i, j) });
      }
      i = j;
    }
    return { out, n: change + 1 };
  }, [data]);
  const jump = (d) => {
    if (!blocks.n) return;
    const n = (cur + d + blocks.n) % blocks.n; setCur(n);
    box.current.querySelector(`[data-c="${n}"]`)?.scrollIntoView({ block: "center" });
  };
  useKeys((e) => { if (e.key === "n") jump(1); if (e.key === "p") jump(cur < 0 ? 0 : -1); }, [cur, blocks]);
  const side = (r) => {
    const [t, ln, l, rn, rt, ls, rs] = r;
    if (inline) {
      if (t === "eq") return html`<div class="r"><span class="n">${ln}</span><span class="n">${rn}</span><span class="t e">${l}</span></div>`;
      return html`${l != null && html`<div class="r"><span class="n">${ln}</span><span class="n"></span><span class="t d"><${Marked} text=${l} spans=${ls} /></span></div>`}${rt != null && html`<div class="r"><span class="n"></span><span class="n">${rn}</span><span class="t a"><${Marked} text=${rt} spans=${rs} /></span></div>`}`;
    }
    if (t === "eq") return html`<div class="r"><span class="n">${ln}</span><span class="t e">${l}</span><span class="n">${rn}</span><span class="t e">${l}</span></div>`;
    return html`<div class="r"><span class="n">${ln}</span>${l != null ? html`<span class="t d"><${Marked} text=${l} spans=${ls} /></span>` : html`<span class="t x"></span>`}<span class="n">${rn}</span>${rt != null ? html`<span class="t a"><${Marked} text=${rt} spans=${rs} /></span>` : html`<span class="t x"></span>`}</div>`;
  };
  return html`<div>
    <div class="bar"><span><span class="plus">+${data.added}</span> <span class="minus">-${data.removed}</span></span><span class="sub">${plural(data.changes, "change")}</span>
      ${blocks.n > 0 && html`<span class="right row"><button class="sm" onClick=${() => jump(cur < 0 ? 0 : -1)}>Previous <kbd>p</kbd></button><button class="sm" onClick=${() => jump(1)}>Next <kbd>n</kbd></button><span class="sub small">${cur >= 0 ? `${cur + 1} of ${blocks.n}` : ""}</span></span>`}</div>
    ${!data.changes ? html`<${Empty} title="No differences"><p>These two configs match${data.noise ? "" : " once noise such as timestamps is filtered out"}.</p><//>` :
    html`<div class=${"diff" + (inline ? " inline" : "")} style=${height ? `max-height:${height}` : ""} ref=${box}>${blocks.out.map((b) => b.fold && !all && !open.has(b.k)
      ? html`<button key=${b.k} type="button" class="fold" onClick=${() => setOpen(new Set([...open, b.k]))}>Show ${plural(b.fold.length, "unchanged line")}</button>`
      : html`<div key=${b.k} data-c=${b.change} class=${b.change === cur && cur >= 0 ? "now" : ""}>${(b.rows || b.fold).map(side)}</div>`)}</div>`}
  </div>`;
}

/** Loads and shows a diff between two references such as "12", "running:5" or "baseline:5". */
export function Diff({ left, right, height }) {
  const [inline, setInline] = useState(localStorage.getItem("patina.inline") === "1"), [noise, setNoise] = useState(false), [all, setAll] = useState(false), [reveal, setReveal] = useState(false);
  const q = useApi(`/diff?${qs({ left, right, noise, reveal })}`);
  return html`<div class="panel"><div class="bar"><${Seg} label="Layout" value=${inline} onChange=${(v) => { setInline(v); localStorage.setItem("patina.inline", v ? "1" : "0"); }} options=${[[false, "Side by side"], [true, "Inline"]]} />
    <${Check} label="Show unchanged lines" checked=${all} onChange=${setAll} /><${Check} label="Include noise" checked=${noise} onChange=${setNoise} />${can("operator") && html`<${Check} label="Show secrets" checked=${reveal} onChange=${setReveal} />`}
    ${q.data && html`<span class="right sub small">${q.data.left.device_name}, <${Time} ts=${q.data.left.created_at} full /> → ${q.data.right.device_name}, <${Time} ts=${q.data.right.created_at} full /></span>`}</div>
    <${Load} q=${q} what="Comparing">${(d) => html`<${DiffView} data=${d} inline=${inline} all=${all} height=${height} />`}<//></div>`;
}

// -- choosing devices --------------------------------------------------------------------------

export function TargetPicker({ value, onChange, onCount }) {
  const f = useApi("/facets"), [found, setFound] = useState(null), [q, setQ] = useState(""), dq = useDebounced(q);
  const mode = value.all ? "all" : value.device_ids?.length || value._devices ? "devices" : "groups";
  const list = useApi(mode === "devices" ? `/devices?${qs({ q: dq, limit: 200 })}` : null);
  const key = JSON.stringify(value);
  useEffect(() => { let on = true; const { _devices, ...t } = value; api("/target/count", t).then((r) => { if (on) { setFound(r); onCount?.(r); } }).catch(() => {}); return () => { on = false; }; }, [key]);
  const flip = (k, v) => { const s = new Set(value[k] || []); s.has(v) ? s.delete(v) : s.add(v); onChange({ ...value, all: false, [k]: [...s] }); };
  const box = (k, title, items, id = "name", text = (x) => x.name) => items?.length > 0 && html`<div class="stack tight"><h3>${title}</h3>${items.map((x) => html`<${Check} key=${x[id]} label=${html`${text(x)} <span class="dim">${x.n}</span>`} checked=${(value[k] || []).includes(x[id])} onChange=${() => flip(k, x[id])} />`)}</div>`;
  return html`<div class="stack"><div class="row"><${Seg} label="Which devices" value=${mode} onChange=${(m) => onChange(m === "all" ? { all: true } : m === "devices" ? { device_ids: [], _devices: true } : {})} options=${[["devices", "Pick devices"], ["groups", "By group, site or tag"], ["all", "Every device"]]} /><b class="right">${found ? plural(found.count, "device") : ""}</b></div>
    ${mode === "groups" && html`<${Load} q=${f}>${(d) => html`<div class="facts">${box("group_ids", "Groups", d.groups, "id")}${box("sites", "Sites", d.sites)}${box("platforms", "Platforms", d.platforms, "name", (x) => platform(x.name).label)}${box("tags", "Tags", d.tags)}</div>`}<//><p class="hint">A device is included if it matches anything you tick.</p>`}
    ${mode === "devices" && html`<${Input} type="search" value=${q} onInput=${setQ} placeholder="Filter by name, address, site or model" aria-label="Filter devices" /><${Load} q=${list}>${(d) => html`<div class="panel" style="max-height:290px;overflow:auto"><table><tbody>${d.items.map((x) => { const on = (value.device_ids || []).includes(x.id); return html`<tr key=${x.id} class=${"hit" + (on ? " sel" : "")}><td class="chk"><input type="checkbox" id=${"tp" + x.id} checked=${on} disabled=${!x.enabled} onChange=${() => { const s = new Set(value.device_ids || []); on ? s.delete(x.id) : s.add(x.id); onChange({ device_ids: [...s], _devices: true }); }} /></td><td><label for=${"tp" + x.id}>${x.name}</label></td><td class="mono sub">${x.host}</td><td class="sub">${platform(x.platform).label}</td></tr>`; })}</tbody></table>${!d.items.length && html`<${Empty} title="No device matches" />`}</div>${d.total > d.items.length && html`<p class="hint">Showing ${d.items.length} of ${d.total}. Type to narrow the list.</p>`}`}<//>`}
  </div>`;
}
