import { html, render, app, api, can, go, useState, useEffect, useLayoutEffect, useRef, useApi, useDebounced, useKeys, Toasts, Modal, Btn, Brand, plural, Fail, Field, Input, Loading, act, platform } from "./lib.js";
import { Overview } from "./overview.js";
import { Devices, Device, Compare } from "./devices.js";
import { Push, Preview } from "./push.js";
import { Jobs, Job } from "./jobs.js";
import { Search } from "./search.js";
import { Compliance } from "./compliance.js";
import { Schedules, Audit, Settings } from "./settings.js";
import { Terminals } from "./terminal.js";

const NAV = [
  ["/", "Overview", "o"], ["/devices", "Devices", "d"], ["/search", "Config search", "s"], ["/compare", "Compare", "c"], null,
  ["/push", "Push", "p", "operator"], ["/terminal", "Terminal", "t", "operator"], ["/jobs", "Jobs", "j"], null,
  ["/compliance", "Compliance", "r"], ["/schedules", "Schedules", "h"], ["/audit", "Audit log", "a", "operator"], ["/settings", "Settings", "e"],
];

function useRoute() {
  const read = () => { const [path, query] = (location.hash.slice(1) || "/").split("?"); return { path, parts: path.split("/").filter(Boolean), query: Object.fromEntries(new URLSearchParams(query)) }; };
  const [r, set] = useState(read);
  // A layout effect, so that a click right after the page appears is not missed.
  useLayoutEffect(() => { const f = () => set(read()); addEventListener("hashchange", f); return () => removeEventListener("hashchange", f); }, []);
  return r;
}

function Gate({ setup, needsCode, demo, done }) {
  const [u, setU] = useState(""), [p, setP] = useState(""), [p2, setP2] = useState(""), [code, setCode] = useState(""), [err, setErr] = useState(null), [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault(); setErr(null);
    if (setup && p !== p2) return setErr(new Error("The two passwords differ."));
    setBusy(true);
    try { await api(setup ? "/setup" : "/login", { username: u, password: p, ...(setup ? { setup_code: code } : {}) }); await done(); } catch (x) { setErr(x); setBusy(false); }
  };
  return html`<div class="gate"><form onSubmit=${submit}><${Brand} />
    ${setup ? html`<div><h1>Create your admin account</h1><p class="sub">This is the first start${demo ? " of the demo" : ""}. There is no default password, so choose your own.</p></div>` : html`<h1>Sign in</h1>${app.state.brand.message && html`<p class="sub" style="white-space:pre-line">${app.state.brand.message}</p>`}`}
    ${err && html`<${Fail} error=${err} />`}
    ${needsCode && html`<${Field} label="Setup code" hint="Printed in the window where Patina was started."><${Input} value=${code} onInput=${setCode} required autocomplete="off" /><//>`}
    <${Field} label="Username"><${Input} value=${u} onInput=${setU} required autofocus autocomplete="username" /><//>
    <${Field} label="Password" hint=${setup ? "At least 12 characters." : ""}><${Input} type="password" value=${p} onInput=${setP} required minlength=${setup ? 12 : undefined} autocomplete=${setup ? "new-password" : "current-password"} /><//>
    ${setup && html`<${Field} label="Password again"><${Input} type="password" value=${p2} onInput=${setP2} required autocomplete="new-password" /><//>`}
    <button class="pri" disabled=${busy}>${setup ? "Create account" : "Sign in"}</button>${(app.state.brand.name || app.state.brand.logo) && html`<div class="hint foot">Patina ${app.state.version}</div>`}</form></div>`;
}

function Palette({ onClose }) {
  const [q, setQ] = useState(""), dq = useDebounced(q, 120), [i, setI] = useState(0);
  const found = useApi(`/devices?limit=8&q=${encodeURIComponent(dq)}`);
  const pages = NAV.filter((n) => n && (!n[3] || can(n[3])) && n[1].toLowerCase().includes(q.toLowerCase())).map((n) => ({ t: n[1], s: "Page", go: n[0] }));
  const items = [...(q ? found.data?.items || [] : []).map((d) => ({ t: d.name, s: `${d.host}, ${platform(d.platform).label}`, go: `/devices/${d.id}` })), ...pages];
  const pick = (x) => { if (x) { go(x.go); onClose(); } };
  return html`<${Modal} title="Go to" onClose=${onClose}><div class="palette body" style="padding:0"><${Input} autofocus value=${q} onInput=${(v) => { setQ(v); setI(0); }} placeholder="Device name, address or page" aria-label="Go to" onKeyDown=${(e) => { if (e.key === "ArrowDown") { e.preventDefault(); setI(Math.min(i + 1, items.length - 1)); } if (e.key === "ArrowUp") { e.preventDefault(); setI(Math.max(0, i - 1)); } if (e.key === "Enter") pick(items[i]); }} />
    ${items.map((x, n) => html`<button key=${x.go} class=${"pick" + (n === i ? " on" : "")} onClick=${() => pick(x)}><span>${x.t}</span><small>${x.s}</small></button>`)}${!items.length && html`<p class="hint" style="padding:14px 18px;margin:0">Nothing matches.</p>`}</div><//>`;
}

function Help({ onClose }) {
  const rows = [["Ctrl K  or  /", "Go to a device or page"], ["?", "This list"], ...NAV.filter((n) => n && (!n[3] || can(n[3]))).map((n) => [`g then ${n[2]}`, n[1]]), ["n / p", "Next and previous change in a diff"], ["Ctrl R", "Reconnect a closed terminal session"], ["Esc", "Close a dialog"]];
  return html`<${Modal} title="Keyboard shortcuts" size="sm" onClose=${onClose}><div class="body"><table><tbody>${rows.map(([k, t]) => html`<tr key=${k}><td><kbd>${k}</kbd></td><td>${t}</td></tr>`)}</tbody></table></div><//>`;
}

function Password({ onClose }) {
  const [a, setA] = useState(""), [b, setB] = useState(""), [err, setErr] = useState(null);
  const save = async (e) => { e.preventDefault(); try { await api("/password", { current: a, new: b }); onClose(); } catch (x) { setErr(x); } };
  return html`<${Modal} title="Change your password" size="sm" onClose=${onClose}><form onSubmit=${save}><div class="body stack">${err && html`<${Fail} error=${err} />`}<${Field} label="Current password"><${Input} type="password" value=${a} onInput=${setA} required autocomplete="current-password" /><//><${Field} label="New password" hint="At least 12 characters. Your other sessions are signed out."><${Input} type="password" value=${b} onInput=${setB} required minlength="12" autocomplete="new-password" /><//></div><footer><button type="button" onClick=${onClose}>Cancel</button><button class="pri">Change password</button></footer></form><//>`;
}

function Shell({ refresh }) {
  const r = useRoute(), [over, setOver] = useState(null), g = useRef(0);
  const [theme, setTheme] = useState(document.documentElement.dataset.theme);
  const active = useApi("/jobs?active=true&limit=1", { every: 4000 });
  const main = useRef();
  const top = r.parts[0] || "";
  useEffect(() => { document.title = (NAV.find((n) => n && n[0] === "/" + top)?.[1] || "Patina") + " · " + (app.state.brand.name || "Patina"); if (top !== "terminal") main.current.scrollTop = 0; }, [r.path, app.state.brand.name]);
  useEffect(() => { const f = (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && !e.target.closest?.(".xterm")) { e.preventDefault(); setOver("palette"); } }; addEventListener("keydown", f); return () => removeEventListener("keydown", f); }, []);
  useKeys((e) => {
    if (e.key === "/") { e.preventDefault(); setOver("palette"); }
    else if (e.key === "?") setOver("help");
    else if (e.key === "g") g.current = Date.now();
    else if (Date.now() - g.current < 1200) { const n = NAV.find((x) => x && x[2] === e.key && (!x[3] || can(x[3]))); g.current = 0; if (n) go(n[0]); }
  }, []);
  useEffect(() => { const t = setInterval(() => refreshState().catch(() => {}), 3600000); return () => clearInterval(t); }, []);  // An update may have been found.
  const flip = () => { const t = theme === "dark" ? "light" : "dark"; document.documentElement.dataset.theme = t; localStorage.setItem("patina.theme", t); setTheme(t); };
  const id = Number(r.parts[1]);
  const denied = html`<div class="page"><${Fail} error=${new Error("Your role does not allow this page.")} /></div>`;
  const page = () => {
    switch (top) {
      case "": return html`<${Overview} />`;
      case "devices": return id ? html`<${Device} key=${id} id=${id} tab=${r.parts[2] || "config"} query=${r.query} />` : html`<${Devices} query=${r.query} />`;
      case "compare": return html`<${Compare} query=${r.query} />`;
      case "search": return html`<${Search} query=${r.query} />`;
      case "push": return can("operator") ? (r.parts[1] === "preview" ? html`<${Preview} />` : html`<${Push} key=${r.query.safety || ""} query=${r.query} />`) : denied;
      case "jobs": return id ? html`<${Job} key=${id} id=${id} />` : html`<${Jobs} />`;
      case "compliance": return html`<${Compliance} query=${r.query} />`;
      case "schedules": return html`<${Schedules} />`;
      case "audit": return can("operator") ? html`<${Audit} query=${r.query} />` : denied;
      case "settings": return html`<${Settings} tab=${r.parts[1]} />`;
      case "terminal": return can("operator") ? null : denied;
      default: return html`<div class="page"><h1>Page not found</h1><p><a href="#/">Go to the overview</a></p></div>`;
    }
  };
  return html`<div class="shell"><aside class="rail"><${Brand} href="#/" />
      <nav aria-label="Main">${NAV.map((n, i) => !n ? html`<hr key=${i} />` : (!n[3] || can(n[3])) && html`<a key=${n[0]} href=${"#" + n[0]} class=${"/" + top === n[0] ? "on" : ""} aria-current=${"/" + top === n[0] ? "page" : undefined}>${n[1]}${n[0] === "/jobs" && active.data?.total > 0 && html`<b title="Active jobs">${active.data.total}</b>`}${n[0] === "/settings" && app.state.update && html`<b title=${`Patina ${app.state.update} is available`}>1</b>`}</a>`)}</nav>
      <div class="foot"><button class="link" onClick=${() => setOver("palette")}>Go to… <kbd>/</kbd></button><button class="link" onClick=${flip}>${theme === "dark" ? "Light" : "Dark"} theme</button><button class="link" onClick=${() => setOver("help")}>Shortcuts</button><span class="sub clip" title=${app.state.user.username}>${app.state.user.username} (${app.state.user.role})</span><button class="link" onClick=${() => setOver("password")}>Change password</button><button class="link" onClick=${async () => { await act(() => api("/logout", {})); refresh(); }}>Sign out</button></div></aside>
    <main class="main" ref=${main}>${app.state.demo && html`<div class="demo">Demo mode. ${app.state.real_devices ? `Patina connects to the ${plural(app.state.real_devices, "real device")} you added.` : "These devices are simulated, and nothing on your network is contacted."} Everything here is deleted when the demo stops.</div>`}${page()}${can("operator") && html`<${Terminals} shown=${top === "terminal"} open=${top === "terminal" ? id : 0} />`}</main>
    ${over === "palette" && html`<${Palette} onClose=${() => setOver(null)} />`}${over === "help" && html`<${Help} onClose=${() => setOver(null)} />`}${over === "password" && html`<${Password} onClose=${() => setOver(null)} />`}</div>`;
}

function App() {
  const [, tick] = useState(0), [err, setErr] = useState(null);
  const load = async () => { try { app.state = await api("/state"); setErr(null); } catch (e) { setErr(e); } tick((n) => n + 1); };
  useEffect(() => { const f = () => tick((n) => n + 1); app.listeners.add(f); load(); return () => app.listeners.delete(f); }, []);
  if (!app.state) return err ? html`<div class="gate"><${Fail} error=${err} retry=${load} /></div>` : html`<${Loading} what="Starting Patina" />`;
  return html`${app.state.user ? html`<${Shell} refresh=${load} />` : html`<${Gate} setup=${app.state.setup} needsCode=${app.state.needs_code} demo=${app.state.demo} done=${load} />`}<${Toasts} />`;
}
const root = document.getElementById("app");
root.textContent = "";
render(html`<${App} />`, root);
