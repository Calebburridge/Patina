import { html, useState, useEffect, useLayoutEffect, useRef, useApi, useDebounced, qs, platform, Input, Modal, Empty, go, api, act, Load, can, Time } from "./lib.js";
import { Terminal } from "../vendor/xterm.mjs";
import { FitAddon } from "../vendor/addon-fit.mjs";
import { SearchAddon } from "../vendor/addon-search.mjs";

let seq = 0;
const THEME = { background: "#0b1326", foreground: "#e3e9f5", cursor: "#e0854f", selectionBackground: "#2f4a80", red: "#ff8a7d", green: "#7fd6b3", yellow: "#e8b65a", blue: "#83b4e8", magenta: "#d3a0dc", cyan: "#6fd0ba" };

function Session({ s, shown, update }) {
  const box = useRef(), t = useRef({});
  useEffect(() => {
    const term = new Terminal({ fontFamily: '"JetBrains Mono", Consolas, monospace', fontSize: 13, theme: THEME, cursorBlink: true, scrollback: 20000, screenReaderMode: false });
    const fit = new FitAddon(), find = new SearchAddon();
    term.loadAddon(fit); term.loadAddon(find); term.open(box.current);
    const send = (o) => t.current.ws?.readyState === 1 && t.current.ws.send(JSON.stringify(o));
    const refit = () => { if (box.current?.offsetParent) { fit.fit(); send({ t: "resize", cols: term.cols, rows: term.rows }); } };
    // Also used to reconnect. The earlier output stays above.
    const connect = () => {
      if (t.current.ws && t.current.ws.readyState < 2) return;
      const ws = t.current.ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/terminal/${s.device.id}`);
      update({ state: "opening", info: undefined, error: "", logging: undefined });
      ws.onmessage = (e) => {
        const m = JSON.parse(e.data);
        if (m.t === "out") term.write(m.d);
        else if (m.t === "ready") { update({ state: "open", info: m }); refit(); if (box.current?.offsetParent) term.focus(); }
        else { term.write(`\r\n\x1b[31m${m.message}\x1b[0m\r\n`); update({ error: m.message }); }
      };
      ws.onclose = () => { update({ state: "closed" }); term.write("\x1b[!p\r\n\x1b[33m[Session closed. Press Ctrl+R to reconnect.]\x1b[0m\r\n"); };
      term.focus();
    };
    term.onData((d) => send({ t: "in", d }));
    term.attachCustomKeyEventHandler((e) => {
      if (e.type === "keydown" && e.ctrlKey && e.shiftKey && e.code === "KeyC") { navigator.clipboard?.writeText(term.getSelection()); e.preventDefault(); return false; }
      if (e.type === "keydown" && e.ctrlKey && e.shiftKey && e.code === "KeyV") return false;
      return true;
    });
    const ro = new ResizeObserver(refit); ro.observe(box.current);
    document.fonts?.load('13px "JetBrains Mono"').then(refit);
    Object.assign(t.current, { term, refit, send, find, connect }); s.api = t.current; connect();
    return () => { ro.disconnect(); const { ws } = t.current; ws.onclose = null; ws.close(); term.dispose(); };
  }, []);
  useLayoutEffect(() => { if (shown) { t.current.refit?.(); t.current.term?.focus(); } }, [shown]);
  return html`<div class="tbox" style=${shown ? "" : "display:none"} ref=${box}></div>`;
}

function Opener({ onPick, onClose }) {
  const [q, setQ] = useState(""), dq = useDebounced(q, 150), list = useApi(`/devices?${qs({ q: dq, limit: 30 })}`);
  return html`<${Modal} title="Open a session" onClose=${onClose}><div class="body stack tight"><${Input} type="search" value=${q} onInput=${setQ} autofocus placeholder="Device name or address" aria-label="Find a device" onKeyDown=${(e) => e.key === "Enter" && list.data?.items[0] && onPick(list.data.items[0])} /><${Load} q=${list}>${(d) => html`<div style="max-height:50vh;overflow:auto">${d.items.map((x) => html`<button key=${x.id} class="pick" onClick=${() => onPick(x)}><span><b>${x.name}</b> <span class="sub">${x.host}, ${platform(x.platform).label}${x.protocol === "telnet" ? ", Telnet" : ""}</span></span></button>`)}</div>`}<//></div><//>`;
}

function Logs({ onClose }) {
  const q = useApi("/terminals"), [one, setOne] = useState(null);
  return html`<${Modal} title="Past sessions" size="lg" onClose=${onClose}><div class="body stack">${one ? html`<button class="sm" onClick=${() => setOne(null)}>Back to the list</button><pre class="send panel">${one.text}</pre>` : html`<${Load} q=${q}>${(d) => d.length ? html`<table><thead><tr><th>Started</th><th>Who</th><th>Device</th><th>Log</th></tr></thead><tbody>${d.map((x) => html`<tr key=${x.id}><td><${Time} ts=${x.started_at} full /></td><td>${x.username}</td><td>${x.device_name}</td><td>${x.has_log ? html`<button class="sm" onClick=${async () => { const r = await act(() => api(`/terminals/${x.id}/log`)); if (r) setOne(r); }}>Open</button>` : html`<span class="dim">Not recorded</span>`}</td></tr>`)}</tbody></table>` : html`<${Empty} title="No sessions yet" />`}<//>`}</div><//>`;
}

/** Stays mounted while you use other pages, so sessions keep running. */
export function Terminals({ shown, open }) {
  const [list, setList] = useState([]), [cur, setCur] = useState(0), [dlg, setDlg] = useState(null), [find, setFind] = useState(""), [last, setLast] = useState(null);
  const add = (device) => { const s = { key: ++seq, device, state: "opening" }; setList((l) => [...l, s]); setCur(s.key); setDlg(null); setLast(null); };
  const upd = (key) => (o) => setList((l) => l.map((s) => s.key === key ? Object.assign(s, o) && { ...s } : s));
  const close = (key) => { setLast(list.find((x) => x.key === key)?.device); setList((l) => { const n = l.filter((s) => s.key !== key); if (cur === key) setCur(n.at(-1)?.key || 0); return n; }); };
  useEffect(() => { if (open) { api(`/devices/${open}`).then(add).catch(() => {}); go("/terminal"); } }, [open]);
  const live = list.filter((s) => s.state === "open").length;
  useEffect(() => { const f = (e) => { if (live) e.preventDefault(); }; addEventListener("beforeunload", f); return () => removeEventListener("beforeunload", f); }, [live]);
  const s = list.find((x) => x.key === cur), i = s?.info;
  // Ctrl+R reconnects. In an open session it goes to the device, where it redraws the line or searches the history.
  // A layout effect, so that it knows about a tab closed a moment ago as soon as the screen does.
  useLayoutEffect(() => {
    const f = (e) => {
      if (!shown || !e.ctrlKey || e.shiftKey || e.altKey || e.code !== "KeyR" || document.querySelector(".veil")) return;
      if (s ? s.state === "open" : !last) return;
      e.preventDefault(); e.stopPropagation();
      if (!s) add(last); else if (s.state === "closed") s.api.connect();
    };
    addEventListener("keydown", f, true);
    return () => removeEventListener("keydown", f, true);
  });
  return html`<div class="term" style=${shown ? "" : "display:none"}><div class="ttabs" role="tablist">${list.map((x) => html`<div key=${x.key} class=${x.key === cur ? "on" : ""}><button role="tab" aria-selected=${x.key === cur} onClick=${() => setCur(x.key)}><span class=${"st " + (x.state === "open" ? "ok" : x.state === "closed" ? "off" : "run")}><i></i>${x.device.name}</span></button><button aria-label=${"Close " + x.device.name} onClick=${() => close(x.key)}>×</button></div>`)}<button onClick=${() => setDlg("open")}>New session</button>${last && html`<button title=${s ? "" : "Ctrl+R"} onClick=${() => add(last)}>Reopen ${last.name}</button>`}<button onClick=${() => setDlg("logs")}>Past sessions</button></div>
    ${s ? html`<div class="bar"><b>${s.device.name}</b><span class="sub mono">${i ? `${i.protocol} ${i.address}` : s.state === "closed" ? "" : "Connecting…"}</span>${i?.legacy.length > 0 && html`<span class="tag bad">${i.protocol === "telnet" ? "Telnet: not encrypted" : "Legacy SSH"}</span>`}<span class="right row">${i && html`<label class="c"><input type="checkbox" checked=${s.logging ?? i.logging} onChange=${(e) => { s.api.send({ t: "log", on: e.target.checked }); upd(s.key)({ logging: e.target.checked }); }} />Record session</label>`}${i?.enable && html`<button class="sm" title="Types the saved enable password. It is not shown." onClick=${() => { s.api.send({ t: "enable" }); s.api.term.focus(); }}>Send enable password</button>`}<input type="search" style="width:150px" placeholder="Find in output" aria-label="Find in output" value=${find} onInput=${(e) => { setFind(e.target.value); s.api?.find.findPrevious(e.target.value); }} onKeyDown=${(e) => e.key === "Enter" && s.api?.find.findPrevious(find)} />${s.state === "closed" && html`<button class="sm" title="Ctrl+R" onClick=${() => s.api.connect()}>Reconnect</button>`}</span></div>` : html`<span></span>`}
    <div style="min-height:0;position:relative">${list.map((x) => html`<${Session} key=${x.key} s=${x} shown=${shown && x.key === cur} update=${upd(x.key)} />`)}${!list.length && html`<${Empty} title="No open sessions"><p>Patina logs in with the device's saved credential. Commands you run are written to the audit log.</p><div class="row" style="justify-content:center">${last && html`<button class="pri" onClick=${() => add(last)}>Reopen ${last.name} <kbd>Ctrl R</kbd></button>`}<button class=${last ? "" : "pri"} onClick=${() => setDlg("open")}>Open a session</button></div><//>`}</div>
    ${dlg === "open" && html`<${Opener} onPick=${add} onClose=${() => setDlg(null)} />`}${dlg === "logs" && html`<${Logs} onClose=${() => setDlg(null)} />`}</div>`;
}
