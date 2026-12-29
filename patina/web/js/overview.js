import { html, useApi, useState, Load, Status, Time, Empty, Btn, plural, platform, can, api, act, go, app } from "./lib.js";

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

export function Overview() {
  const q = useApi("/overview", { every: 6000 });
  const backup = async () => { const r = await act(() => api("/backup", { all: true })); if (r) go(`/jobs/${r.job_id}`); };
  return html`<div class="page"><div class="page-head"><h1>Overview</h1><div class="right">${can("operator") && html`<${Btn} kind="pri" disabled=${!q.data?.counts.total} onClick=${backup}>Back up everything now<//>`}</div></div>
  <${Load} q=${q}>${(d) => {
    const c = d.counts, live = c.total - c.disabled, missing = c.stale + c.never;
    if (!c.total) return html`<div class="panel"><${Empty} title="No devices yet"><p>Add a credential first, then add, import or discover devices.</p>${can("admin") ? html`<div class="row"><a class="btn" href="#/settings/credentials">Add a credential</a><a class="btn" href="#/devices?add=1">Add a device</a><a class="btn" href="#/devices?import=1">Import a CSV file</a></div>` : html`<p>Ask an admin to add them.</p>`}<//></div>`;
    const ext = d.changes.filter((x) => x.cause === "external" && x.created_at > Date.now() / 1000 - 86400);
    return html`${d.host_key_alerts > 0 && html`<div class="note bad"><b>${plural(d.host_key_alerts, "SSH host key")} changed.</b> Patina has stopped logging in to ${d.host_key_alerts === 1 ? "that device" : "those devices"}. <a href="#/settings/hostkeys">Review the keys</a></div>`}
    <div class="answers">
      <section class="answer"><h2>Are my backups current?</h2><div class="big">${c.current === live ? "Yes, all " + live : `${c.current} of ${live}`}</div><div>${missing ? html`<a href=${c.never ? "#/devices?status=never" : "#/devices?status=stale"}>${missing} overdue or never backed up</a>` : html`<span class="sub">${c.failing ? `The last backup of the other ${c.failing} failed.` : `Each was backed up in the last ${d.stale_hours} h.`}</span>`}</div>${d.next_schedule && html`<div class="sub small">Next: ${d.next_schedule.name}, <${Time} ts=${d.next_schedule.next_run} /></div>`}</section>
      <section class="answer"><h2>What changed outside Patina today?</h2><div class="big">${ext.length ? plural(new Set(ext.map((x) => x.device_id)).size, "device") : "Nothing"}</div><div>${c.unsaved ? html`<a href="#/devices?status=unsaved">${plural(c.unsaved, "device")} with unsaved changes</a>` : html`<span class="sub">No device has unsaved changes.</span>`}</div></section>
      <section class="answer"><h2>What is failing?</h2><div class="big">${c.failing ? plural(c.failing, "device") : "Nothing"}</div><div>${d.compliance.devices_failing ? html`<a href="#/compliance">${plural(d.compliance.devices_failing, "device")} ${d.compliance.devices_failing === 1 ? "breaks" : "break"} a compliance rule</a>` : html`<span class="sub">No compliance failures.</span>`}</div></section>
    </div>
    ${d.active_jobs.map((j) => html`<div class="note row" key=${j.id}><${Status} s=${j.status} /><a href=${`#/jobs/${j.id}`}>${j.title}</a></div>`)}
    <${Fleet} q=${d} />
    <div class="cols">
      <section class="panel"><header><h2>Failing backups</h2>${c.failing > 0 && html`<a class="right" href="#/devices?status=failed">All ${c.failing}</a>`}</header>${d.failing.length ? html`<ul class="list">${d.failing.slice(0, 12).map((x) => html`<li key=${x.id}><div class="row"><a href=${`#/devices/${x.id}`}><b>${x.name}</b></a><span class="sub small right">last good <${Time} ts=${x.last_success} /></span></div><div class="small">${x.last_error}</div></li>`)}</ul>` : html`<${Empty} title="No failures"><p>Every device answered its last backup.</p><//>`}</section>
      <section class="panel"><header><h2>Changes in the last 7 days</h2></header>${d.changes.length ? html`<ul class="list">${d.changes.slice(0, 14).map((x) => html`<li key=${x.id} class="row"><a href=${`#/devices/${x.device_id}/config?v=${x.id}&diff=${x.previous_id}`}><b>${x.name}</b></a><span class=${"tag" + (x.cause === "external" ? " hot" : "")}>${x.cause === "external" ? "outside Patina" : x.origin === "restore" ? "restored" : "pushed"}</span><span class="plus">+${x.added}</span><span class="minus">-${x.removed}</span><span class="right sub small"><${Time} ts=${x.created_at} /></span></li>`)}</ul>` : html`<${Empty} title="No changes"><p>Patina compares each new backup with the one before it.</p><//>`}</section>
    </div>
    ${d.overdue.length > 0 && html`<section class="panel"><header><h2>Overdue backups</h2></header><ul class="list">${d.overdue.slice(0, 12).map((x) => html`<li key=${x.id} class="row"><a href=${`#/devices/${x.id}`}><b>${x.name}</b></a><span class="sub">${platform(x.platform).label}</span><span class="right sub small">last good <${Time} ts=${x.last_success} /></span></li>`)}</ul></section>`}`;
  }}<//></div>`;
}
