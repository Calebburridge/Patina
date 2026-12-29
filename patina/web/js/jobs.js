import { html, app, FormModal, Field, Input, TargetPicker, toast, api, act, go, can, useApi, useState, useEffect, Load, Status, Time, Empty, Btn, Select, Diff, Seg, plural, Loading } from "./lib.js";
import { PRESET } from "./settings.js";

const TYPE = { backup: "Backup", push: "Push", restore: "Restore" };
const took = (a, b) => { const s = (b || Date.now() / 1000) - a; return !a ? "" : s < 90 ? `${s.toFixed(s < 10 ? 1 : 0)} s` : `${Math.round(s / 60)} min`; };

function NewJob({ onClose }) {
  const [kind, setKind] = useState("backup"), [target, setTarget] = useState({ device_ids: [], _devices: true }), [n, setN] = useState(0), [f, set] = useState({ name: "", cron: PRESET[0][0] });
  const start = async () => {
    const { _devices, ...t } = target;
    if (!n) throw new Error("Choose at least one device.");
    if (kind === "backup") go(`/jobs/${(await api("/backup", t)).job_id}`);
    else if (kind === "schedule") { await api("/schedules", { ...f, target: t, enabled: true }); toast("Schedule saved"); go("/schedules"); }
    else { app.target = target; go("/push"); }
    onClose();
  };
  return html`<${FormModal} title="New job" size="lg" onClose=${onClose} save=${start} ok=${{ backup: n ? `Back up ${plural(n, "device")}` : "Back up", schedule: "Save schedule", push: "Continue to Push" }[kind]}>
    <${Seg} label="What to do" value=${kind} onChange=${setKind} options=${[["backup", "Back up now"], ["schedule", "Back up on a schedule"], ["push", "Push commands or config"]]} />
    ${kind === "schedule" && html`<div class="form"><${Field} label="Name"><${Input} value=${f.name} onInput=${(v) => set({ ...f, name: v })} required /><//><${Field} label="When" hint="Schedules has custom times."><${Select} value=${f.cron} onChange=${(v) => set({ ...f, cron: v })} options=${PRESET} /><//></div>`}
    ${kind === "push" && html`<p class="sub">Next you write the commands, then see exactly what each device gets. Nothing is sent before you confirm.</p>`}
    <h3>Devices</h3><${TargetPicker} value=${target} onChange=${setTarget} onCount=${(r) => setN(r.count)} />
    <p class="hint">To restore an older config, open the device, choose the version and select Restore.</p><//>`;
}

export function Jobs() {
  const [add, setAdd] = useState(false), [type, setType] = useState(""), [off, setOff] = useState(0), q = useApi(`/jobs?type=${type}&offset=${off}`, { every: 3000 });
  return html`<div class="page"><div class="page-head"><h1>Jobs</h1><${Seg} label="Type" value=${type} onChange=${(v) => { setType(v); setOff(0); }} options=${[["", "All"], ["backup", "Backups"], ["push", "Pushes"], ["restore", "Restores"]]} /><div class="right">${can("operator") && html`<button class="pri" onClick=${() => setAdd(true)}>New job</button>`}</div></div>${add && html`<${NewJob} onClose=${() => setAdd(false)} />`}<${Load} q=${q}>${(d) => html`<div class="panel scroll">${d.items.length ? html`<table><thead><tr><th>Result</th><th>Job</th><th>Type</th><th>Devices</th><th>Started by</th><th>When</th><th>Took</th></tr></thead><tbody>${d.items.map((j) => html`<tr key=${j.id} class="hit"><td><${Status} s=${j.status} job /></td><td><a href=${`#/jobs/${j.id}`}><b>${j.title}</b></a>${j.message && html`<div class="small sub">${j.message}</div>`}</td><td>${TYPE[j.type]}</td><td>${j.ok} of ${j.total} OK${j.bad > 0 && html`, <b>${j.bad} not</b>`}</td><td>${j.created_by}</td><td><${Time} ts=${j.created_at} /></td><td>${took(j.started_at, j.finished_at)}</td></tr>`)}</tbody></table>` : html`<${Empty} title="No jobs yet"><p>Backups, pushes and restores show up here.</p><//>`}</div>${d.total > 50 && html`<div class="row"><button disabled=${!off} onClick=${() => setOff(off - 50)}>Newer</button><button disabled=${off + 50 >= d.total} onClick=${() => setOff(off + 50)}>Older</button><span class="sub">${off + 1} to ${Math.min(off + 50, d.total)} of ${d.total}</span></div>`}`}<//></div>`;
}

function Result({ jid, r, type }) {
  const q = useApi(`/jobs/${jid}/devices/${r.id}`), [tab, setTab] = useState(r.pre_id && r.post_id && r.pre_id !== r.post_id ? "diff" : "steps");
  return html`<${Load} q=${q}>${(d) => { const steps = d.result?.steps || [], diff = r.pre_id && r.post_id && r.pre_id !== r.post_id; const tabs = [diff && ["diff", "What changed"], (steps.length > 0 || d.units) && ["steps", steps.length ? "Session" : "Lines to send"], d.result?.device_diff && ["dev", "Device's own diff"]].filter(Boolean); if (!tabs.length) return html`<p class="sub">Nothing more to show.</p>`; const t = tabs.some((x) => x[0] === tab) ? tab : tabs[0][0];
    const undo = async () => { const p = await act(() => api("/plans/restore", { config_id: r.pre_id })); if (p) { app.plan = { ...p, kind: "restore" }; go("/push/preview"); } };
    return html`<div class="stack tight">${diff && type !== "backup" && r.device_id && can("operator") && html`<div class="row"><${Btn} onClick=${undo}>Undo this change…<//><span class="sub">Reads the device, then previews the way back to its config from before this job. Nothing is sent yet.</span></div>`}${tabs.length > 1 && html`<${Seg} label="View" value=${t} onChange=${setTab} options=${tabs} />`}${t === "diff" && html`<${Diff} left=${r.pre_id} right=${r.post_id} height="60vh" />`}${t === "dev" && html`<pre class="send panel">${d.result.device_diff}</pre>`}${t === "steps" && html`<div class="panel">${steps.length ? steps.map(([c, out, st, msgs], i) => html`<div key=${i} class=${"step " + st}><div class="cmd">${c}</div>${out && html`<pre>${out}</pre>`}${msgs.filter((m) => !out.includes(m)).map((m) => html`<div class="sub">${m}</div>`)}</div>`) : html`<pre class="send">${d.units?.join("\n")}</pre>`}</div>`}</div>`; }}<//>`;
}

export function Job({ id }) {
  const [filter, setFilter] = useState(""), [off, setOff] = useState(0), [open, setOpen] = useState(null), [live, setLive] = useState(true);
  const q = useApi(`/jobs/${id}?status=${filter}&offset=${off}`, { every: live ? 1000 : 0 });
  const st = q.data?.status, active = ["running", "queued", "paused"].includes(st);
  useEffect(() => { if (st) setLive(active); }, [st]);
  useEffect(() => { if (q.data && q.data.total === 1 && !active && q.data.devices[0]?.has_result) setOpen(q.data.devices[0].id); }, [st]);
  const send = (what) => act(() => api(`/jobs/${id}/${what}`, {})).then(() => { setLive(true); q.reload(); });
  return html`<div class="page"><${Load} q=${q}>${(j) => { const c = j.counts, bad = ["failed", "reverted", "unknown", "skipped", "interrupted"].reduce((a, k) => a + (c[k] || 0), 0), ok = c.ok || 0, left = (c.pending || 0) + (c.cancelled || 0), done = ok + bad;
    return html`<div class="page-head"><h1>${j.title}</h1><${Status} s=${j.status} job /><div class="right">${can("operator") && html`${j.status === "paused" && html`<${Btn} kind="hot" onClick=${() => send("resume")}>Continue to the other ${plural(c.pending || 0, "device")}<//>`}${active && html`<${Btn} kind="danger" onClick=${() => send("cancel")}>Cancel the rest<//>`}${!active && j.type === "backup" && bad + left > 0 && html`<${Btn} onClick=${async () => { const r = await act(() => api(`/jobs/${id}/retry`, {})); if (r) go(`/jobs/${r.job_id}`); }}>Retry ${bad + left} not backed up<//>`}`}</div></div>
      <p class="sub">${TYPE[j.type]} started by ${j.created_by}, <${Time} ts=${j.created_at} full />. Took ${took(j.started_at, j.finished_at)}.</p>${j.message && html`<div class=${"note " + (j.status === "paused" ? "warn" : "bad")}>${j.message}</div>`}
      <div class="stack tight"><div class="meter" role="progressbar" aria-valuenow=${done} aria-valuemax=${j.total}>${ok > 0 && html`<i style=${`width:${(ok / j.total) * 100}%`}></i>`}${bad > 0 && html`<i class="bad" style=${`width:${(bad / j.total) * 100}%`}></i>`}</div><div class="row"><${Seg} label="Show" value=${filter} onChange=${(v) => { setFilter(v); setOff(0); }} options=${[["", `All ${j.total}`], ["bad", `Not OK ${bad}`], ["ok", `OK ${ok}`], ...(c.running ? [["running", `Running ${c.running}`]] : []), ...(left ? [["waiting", `${active ? "Waiting" : "Not run"} ${left}`]] : [])]} /></div></div>
      <div class="panel scroll">${j.devices.length ? html`<table><thead><tr><th>Device</th><th>Result</th><th>Detail</th>${j.type === "push" && html`<th>Batch</th>`}<th>Took</th><th></th></tr></thead><tbody>${j.devices.map((r) => html`<tr key=${r.id} class="hit"><td class="nowrap">${r.device_id ? html`<a href=${`#/devices/${r.device_id}`}><b>${r.device_name}</b></a>` : r.device_name}</td><td><${Status} s=${r.status} /></td><td style="overflow-wrap:anywhere">${r.stage || r.message}${r.status === "running" && r.total > 0 && html` <span class="sub">${r.sent}/${r.total}</span>`}</td>${j.type === "push" && html`<td>${r.batch === 0 ? "Canary" : r.batch}</td>`}<td class="nowrap">${took(r.started_at, r.finished_at)}</td><td>${(r.has_result || (r.pre_id && r.post_id && r.pre_id !== r.post_id) || j.type !== "backup") && !["running", "pending"].includes(r.status) && html`<button class="sm" aria-expanded=${open === r.id} onClick=${() => setOpen(open === r.id ? null : r.id)}>${open === r.id ? "Hide" : "Details"}</button>`}</td></tr>${open === r.id && html`<tr key=${r.id + "d"}><td colspan="6"><${Result} jid=${id} r=${r} type=${j.type} /></td></tr>`}`)}</tbody></table>` : html`<${Empty} title="No device in this list" />`}</div>
      ${j.total > 200 && html`<div class="row"><button disabled=${!off} onClick=${() => setOff(off - 200)}>Previous</button><button disabled=${j.devices.length < 200} onClick=${() => setOff(off + 200)}>Next</button></div>`}`; }}<//></div>`;
}
