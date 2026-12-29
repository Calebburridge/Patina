import { html, Diff, Modal, Seg, useApi, useState, Load, Status, Time, Empty, Btn, plural, platform, can, api, act, go, app } from "./lib.js";

function Fleet({ q }) {
  const [tip, setTip] = useState(null);
  const NAMES = { ok: "Current", stale: "Overdue", failed: "Failing", never: "Never backed up" };
  const n = { ok: 0, stale: 0, failed: 0, never: 0 };
  q.fleet.forEach((d) => n[d[2]]++);
  const show = (e, d) => { const b = e.currentTarget.getBoundingClientRect(); setTip({ d, x: Math.min(b.left, innerWidth - 270), y: b.bottom + 8 }); };
  return html`<section class="panel"><header><h2>Every device</h2><div class="legend right">${Object.entries(NAMES).map(([k, t]) => html`<span key=${k}><span class="fleet"><a class=${k}></a></span>${t} ${n[k]}</span>`)}</div></header>
    <div class="body fleet">${q.fleet.map((d) => html`<a key=${d[0]} class=${d[2]} href=${`#/devices/${d[0]}`} aria-label=${`${d[1]}: ${NAMES[d[2]]}`} onMouseEnter=${(e) => show(e, d)} onFocus=${(e) => show(e, d)} onMouseLeave=${() => setTip(null)} onBlur=${() => setTip(null)}></a>`)}</div>
    ${tip && html`<div class="tip" style=${`left:${tip.x}px;top:${tip.y}px`}><b>${tip.d[1]}</b><br />${NAMES[tip.d[2]]}, last good backup <${Time} ts=${tip.d[3]} /></div>`}</section>`;
}

const days = (h) => h % 24 ? `${h} h` : plural(h / 24, "day");

/** How old is the last good backup of each device? */
function BackupPie({ q, live }) {
  const a = q.ages, parts = [
    ["fresh", "ok", "Current", `${days(q.stale_hours)} old at most`, a.fresh], ["aging", "warn", "Getting old", `Older than ${days(q.stale_hours)}`, a.aging],
    ["old", "bad", "Too old", `Older than ${days(q.old_days * 24)}`, a.old], ["none", "none", "Never", "No good backup yet", a.none]];
  const at = (f) => { const r = 2 * Math.PI * f - Math.PI / 2; return `${(50 + 48 * Math.cos(r)).toFixed(3)} ${(50 + 48 * Math.sin(r)).toFixed(3)}`; };
  let from = 0;
  const slices = parts.filter((p) => p[4]).map(([k, c, t, , n]) => { const f0 = from, f1 = from += n / live; return html`<a key=${k} href=${"#/devices?status=" + k} tabindex="-1"><title>${t}: ${plural(n, "device")}</title>${n === live ? html`<circle class=${"c-" + c} cx="50" cy="50" r="48" />` : html`<path class=${"c-" + c} d=${`M50 50 L${at(f0)} A48 48 0 ${f1 - f0 > .5 ? 1 : 0} 1 ${at(f1)} Z`} />`}</a>`; });
  return html`<div class="pie"><svg viewBox="0 0 100 100" aria-hidden="true">${slices}</svg>
    <div class="keys">${parts.filter((p) => p[4] || p[1] !== "none").map(([k, c, t, hint, n]) => html`<a key=${k} href=${"#/devices?status=" + k} title=${hint}><i class=${"c-" + c}></i><span>${t}</span><b>${n}</b></a>`)}</div></div>`;
}

/** One bar: green is sound, red needs work, gray is not known yet. */
function Bar({ label, good, bad, unknown, words, href }) {
  return html`<div><div class="lab">${label}</div><div class="track" aria-hidden="true">${good > 0 && html`<span class="c-ok" style=${`flex:${good}`} title=${`${good} ${words[0]}`}></span>`}${bad > 0 && html`<a class="c-bad" style=${`flex:${bad}`} href=${href} title=${`${bad} ${words[1]}`} tabindex="-1"></a>`}${unknown > 0 && html`<span class="c-none" style=${`flex:${unknown}`} title=${`${unknown} ${words[2]}`}></span>`}</div>
    <div class="nums"><span>${good} ${words[0]}</span>${unknown > 0 && html`<span class="sub">${unknown} ${words[2]}</span>`}${bad ? html`<a href=${href}>${bad} ${words[1]}</a>` : html`<span class="sub">0 ${words[1]}</span>`}</div></div>`;
}

const Cause = ({ x }) => html`<span class=${"tag" + (x.cause === "external" ? " hot" : "")}>${x.cause === "external" ? "outside Patina" : x.origin === "restore" ? "restored" : "pushed"}</span>`;

function Changes({ onClose }) {
  const [hours, setHours] = useState(24), [off, setOff] = useState(0), q = useApi(`/changes?hours=${hours}&offset=${off}`), [open, setOpen] = useState(0);
  return html`<${Modal} title="Changes in your organization" size="lg" onClose=${onClose}><div class="body stack"><${Seg} label="Period" value=${hours} onChange=${(v) => { setHours(v); setOff(0); setOpen(0); }} options=${[[24, "Last 24 hours"], [168, "Last 7 days"], [720, "Last 30 days"]]} />
    <${Load} q=${q}>${(d) => html`<div class="panel">${d.items.length ? html`<ul class="list changes">${d.items.map((x) => html`<li key=${x.id}><button class="line" aria-expanded=${open === x.id} onClick=${() => setOpen(open === x.id ? 0 : x.id)}><b>${x.name}</b><${Cause} x=${x} /><span class="plus">+${x.added}</span><span class="minus">-${x.removed}</span>${x.cause !== "external" && x.created_by && html`<span class="sub small">by ${x.created_by}</span>`}<span class="right sub small">seen <${Time} ts=${x.created_at} /></span></button>
      ${open === x.id && html`<div class="body stack tight">${x.previous_id ? html`<${Diff} left=${x.previous_id} right=${x.id} height="45vh" />` : html`<p class="sub">The version before this one was deleted by the history limits.</p>`}<div><a href=${`#/devices/${x.device_id}/config?v=${x.id}${x.previous_id ? `&diff=${x.previous_id}` : ""}`} onClick=${onClose}>Open on the device's page</a></div></div>`}</li>`)}</ul>` : html`<${Empty} title="No changes in this period"><p>Patina compares each new backup with the one before it.</p><//>`}</div>
      ${d.total > 100 && html`<div class="row"><button disabled=${!off} onClick=${() => setOff(off - 100)}>Newer</button><button disabled=${off + 100 >= d.total} onClick=${() => setOff(off + 100)}>Older</button><span class="sub">${off + 1} to ${Math.min(off + 100, d.total)} of ${d.total}</span></div>`}`}<//></div><//>`;
}

export function Overview() {
  const q = useApi("/overview", { every: 6000 });
  const backup = async () => { const r = await act(() => api("/backup", { all: true })); if (r) go(`/jobs/${r.job_id}`); };
  const [seen, setSeen] = useState(false);
  return html`<div class="page"><div class="page-head"><h1>Overview</h1><div class="right">${can("operator") && html`<${Btn} kind="pri" disabled=${!q.data?.counts.total} onClick=${backup}>Back up everything now<//>`}</div></div>
  <${Load} q=${q}>${(d) => {
    const c = d.counts, live = c.total - c.disabled, t = d.today;
    if (!c.total) return html`<div class="panel"><${Empty} title="No devices yet"><p>Add a credential first, then add, import or discover devices.</p>${can("admin") ? html`<div class="row"><a class="btn" href="#/settings/credentials">Add a credential</a><a class="btn" href="#/devices?add=1">Add a device</a><a class="btn" href="#/devices?import=1">Import a CSV file</a></div>` : html`<p>Ask an admin to add them.</p>`}<//></div>`;
    return html`${d.host_key_alerts > 0 && html`<div class="note bad"><b>${plural(d.host_key_alerts, "SSH host key")} changed.</b> Patina has stopped logging in to ${d.host_key_alerts === 1 ? "that device" : "those devices"}. <a href="#/settings/hostkeys">Review the keys</a></div>`}
    <div class="answers">
      <section class="answer"><h2>Are my backups current?</h2>${live ? html`<${BackupPie} q=${d} live=${live} />` : html`<p class="sub">Every device is disabled.</p>`}<div class="foot sub">${d.next_schedule ? html`<span>Next: ${d.next_schedule.name}, <${Time} ts=${d.next_schedule.next_run} /></span>` : html`<a href="#/schedules">No schedule yet</a>`}${can("admin") && html`<a href="#/settings/general">Change the limits</a>`}</div></section>
      <section class="answer"><h2>Changes in your organization</h2><div><div class="big">${t.changes ? plural(t.changes, "change") : "None today"}</div><p>${t.changes ? `On ${plural(t.devices, "device")} in the last 24 hours. ${t.outside ? `${plural(t.outside, "device")} changed outside Patina.` : "All of them were made through Patina."}` : html`<span class="sub">No config changed in the last 24 hours.</span>`}</p><button class=${t.changes ? "pri" : ""} onClick=${() => setSeen(true)}>${t.changes ? "See the changes" : "See earlier changes"}</button></div><div class="foot">${c.unsaved ? html`<a href="#/devices?status=unsaved">${plural(c.unsaved, "device")} with unsaved changes</a>` : html`<span class="sub">No device has unsaved changes.</span>`}</div></section>
      <section class="answer"><h2>What is failing?</h2><div class="bars"><${Bar} label="Backups" good=${live - c.failing - c.never} bad=${c.failing} unknown=${c.never} words=${["OK", "failing", "not tried"]} href="#/devices?status=failed" /><${Bar} label="Compliance rules" good=${d.checks.checked - d.checks.failing} bad=${d.checks.failing} unknown=${live - d.checks.checked} words=${["pass", "break a rule", "not checked"]} href="#/devices?status=noncompliant" /></div><div class="foot">${d.trouble ? html`<a href="#/devices?status=trouble">${d.trouble} of ${plural(live, "device")} ${d.trouble === 1 ? "needs" : "need"} attention</a>` : html`<span class="sub">No device needs attention.</span>`}</div></section>
    </div>
    ${d.active_jobs.map((j) => html`<div class="note row" key=${j.id}><${Status} s=${j.status} /><a href=${`#/jobs/${j.id}`}>${j.title}</a></div>`)}
    <${Fleet} q=${d} />
    <div class="cols">
      <section class="panel"><header><h2>Failing backups</h2>${c.failing > 0 && html`<a class="right" href="#/devices?status=failed">All ${c.failing}</a>`}</header>${d.failing.length ? html`<ul class="list">${d.failing.slice(0, 12).map((x) => html`<li key=${x.id}><div class="row"><a href=${`#/devices/${x.id}`}><b>${x.name}</b></a><span class="sub small right">last good <${Time} ts=${x.last_success} /></span></div><div class="small">${x.last_error}</div></li>`)}</ul>` : html`<${Empty} title="No failures"><p>Every device answered its last backup.</p><//>`}</section>
      <section class="panel"><header><h2>Changes in the last 7 days</h2></header>${d.changes.length ? html`<ul class="list">${d.changes.slice(0, 14).map((x) => html`<li key=${x.id} class="row"><a href=${`#/devices/${x.device_id}/config?v=${x.id}&diff=${x.previous_id}`}><b>${x.name}</b></a><${Cause} x=${x} /><span class="plus">+${x.added}</span><span class="minus">-${x.removed}</span><span class="right sub small"><${Time} ts=${x.created_at} /></span></li>`)}</ul>` : html`<${Empty} title="No changes"><p>Patina compares each new backup with the one before it.</p><//>`}</section>
    </div>
    ${d.overdue.length > 0 && html`<section class="panel"><header><h2>Overdue backups</h2></header><ul class="list">${d.overdue.slice(0, 12).map((x) => html`<li key=${x.id} class="row"><a href=${`#/devices/${x.id}`}><b>${x.name}</b></a><span class="sub">${platform(x.platform).label}</span><span class="right sub small">last good <${Time} ts=${x.last_success} /></span></li>`)}</ul></section>`}`;
  }}<//>${seen && html`<${Changes} onClose=${() => setSeen(false)} />`}</div>`;
}
