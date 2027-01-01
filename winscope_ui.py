# -*- coding: utf-8 -*-
"""The whole dashboard as one string, as NetScope does it. Colours, fonts,
header, filter bar, side panel, footer and inline favicon are NetScope's own rules."""

PAGE_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WinScope</title>
<!-- The tray icon, as a tab icon: the window-and-pulse glyph on a rounded tile,
     in the tray's running colours. Inline, so the page needs no other file. -->
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Crect x='1' y='1' width='22' height='22' rx='5' fill='%23161b22'/%3E%3Cg fill='none' stroke='%234da3ff' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Crect x='4' y='5' width='16' height='14' rx='1.6'/%3E%3Cpath d='M4 8.6h16'/%3E%3Cpath d='M6 14h3l2-3.2 2 6.2 2-3h3'/%3E%3C/g%3E%3C/svg%3E">
<style>
:root{
  --bg:#0e1116; --panel:#151a21; --panel2:#1b222b; --line:#242c37;
  --fg:#dbe3ee; --dim:#8b97a8; --faint:#5d6878;
  --accent:#4da3ff; --out:#f0883e; --in:#3fb950;
  --tcp:#4da3ff; --udp:#a371f7; --dns:#39c5cf; --tls:#3fb950;
  --http:#e3b341; --icmp:#f0883e; --arp:#8b97a8; --other:#6e7681; --smb:#db61a2;
  --quic:#56d4dd; --high:#f85149;
  --band:rgba(219,227,238,.055);
  --mono:"Cascadia Mono","JetBrains Mono",Consolas,"SF Mono",Menlo,monospace;
  --sans:"Segoe UI Variable Text","Segoe UI",Inter,system-ui,sans-serif;
}
html[data-theme="light"]{
  --bg:#f6f8fa; --panel:#ffffff; --panel2:#f0f3f6; --line:#d8dee4;
  --fg:#1f2328; --dim:#59636e; --faint:#8c959f;
  --accent:#0969da; --out:#bc4c00; --in:#1a7f37;
  --tcp:#0969da; --udp:#8250df; --dns:#1b7c83; --tls:#1a7f37;
  --http:#9a6700; --icmp:#bc4c00; --arp:#6e7781; --other:#8c959f; --smb:#bf3989;
  --quic:#1b7c83; --high:#cf222e;
  --band:rgba(31,35,40,.045);
}
/* Each kind borrows one of NetScope's protocol inks. */
:root{
  --k-install:var(--http); --k-update:var(--dns); --k-process:var(--tcp);
  --k-service:var(--udp); --k-startup:var(--out); --k-task:var(--other);
  --k-device:var(--tls); --k-power:var(--arp); --k-security:var(--smb);
  --k-privacy:var(--out); --k-network:var(--in);
  --k-crash:var(--high); --k-files:var(--quic); --k-system:var(--other);
}
*{box-sizing:border-box}
html,body{height:100%;overflow:hidden;max-width:100%}
body{margin:0;background:var(--bg);color:var(--fg);font:13px/1.45 var(--sans);
  display:flex;flex-direction:column;overflow:hidden}

/* ---------- top bar ---------- */
header{display:flex;align-items:center;gap:12px;padding:9px 14px;
  background:var(--panel);border-bottom:1px solid var(--line);flex:0 0 auto;flex-wrap:wrap;
  min-height:49px}
/* NetScope's header and filter bar take their height from a 30px <select>
   (adapter list, saved filters). WinScope has none, so its rows shrank to the
   buttons and sat 1px and 4px short. The min-heights are that 30px row plus
   padding and border, so both bars, and everything centred in them, line up. */
.brand{display:flex;align-items:center;gap:8px;font-weight:650;letter-spacing:.2px}
.brand svg{display:block}
.badge{font:600 10px/1 var(--sans);padding:3px 6px;border-radius:4px;
  background:var(--panel2);color:var(--dim);border:1px solid var(--line);letter-spacing:.4px}
.badge.demo{background:#f0883e22;color:var(--out);border-color:#f0883e55}
.badge.admin{background:#3fb95018;color:var(--in);border-color:#3fb95044}
.dot{width:8px;height:8px;border-radius:50%;background:var(--faint);flex:0 0 auto}
.dot.live{background:var(--in);box-shadow:0 0 0 3px #3fb95033;animation:pulse 2s infinite}
.dot.err{background:#f85149;box-shadow:0 0 0 3px #f8514933}
@keyframes pulse{50%{box-shadow:0 0 0 6px #3fb95000}}
.status{color:var(--dim);font-size:12px;display:flex;align-items:center;gap:7px;min-width:0}
.status b{color:var(--fg);font-weight:600}
.spacer{flex:1 1 auto}
select,input[type=text]{background:var(--panel2);color:var(--fg);border:1px solid var(--line);
  border-radius:6px;padding:5px 8px;font:12px var(--sans);outline:none;min-width:0}
input[type=text]{font-family:var(--mono)}
select:focus,input:focus{border-color:var(--accent)}
button{background:var(--panel2);color:var(--fg);border:1px solid var(--line);
  border-radius:6px;padding:5px 11px;font:600 12px var(--sans);cursor:pointer}
button:hover{border-color:var(--accent);color:var(--accent)}
button.on{background:var(--accent);color:#fff;border-color:var(--accent)}
button.danger:hover{border-color:#f85149;color:#f85149}
label.chk{display:flex;align-items:center;gap:5px;color:var(--dim);font-size:12px;cursor:pointer;user-select:none}
@media(max-width:1150px){header .status{display:none}}

/* ---------- filter bar ---------- */
#filterbar{display:flex;align-items:center;gap:8px;padding:6px 14px;flex:0 0 auto;
  flex-wrap:wrap;min-width:0;background:var(--panel2);border-bottom:1px solid var(--line);
  min-height:43px}
#filterbar .flabel{color:var(--faint);font:600 10px var(--sans);letter-spacing:.6px;text-transform:uppercase}
.findwrap{position:relative;display:flex;flex:1 1 360px;min-width:200px;max-width:640px}
#find{flex:1 1 auto;min-width:0;font-family:var(--mono);font-size:12px;
  background:var(--bg);border:1px solid var(--line);color:var(--fg);
  border-radius:6px;padding:5px 30px 5px 9px;outline:none}
#find:focus{border-color:var(--accent)}
.findwrap.active #find{border-color:var(--accent);background:color-mix(in srgb, var(--accent) 9%, var(--bg))}
#findClear{position:absolute;right:4px;top:50%;transform:translateY(-50%);
  width:22px;height:20px;padding:0;border:0;border-radius:4px;cursor:pointer;
  background:var(--accent);color:#fff;font:700 11px var(--sans);line-height:20px}
.fcount{color:var(--dim);font:11px var(--mono);white-space:nowrap;min-width:96px;text-align:right}
#fhelpbox{padding:9px 14px;background:var(--panel);border-bottom:1px solid var(--line);
  color:var(--dim);font-size:11.5px;line-height:1.8;flex:0 0 auto}
#fhelpbox b{color:var(--fg);font-size:10.5px;text-transform:uppercase;letter-spacing:.4px;margin-right:3px}
#fhelpbox code.k{background:var(--panel2);padding:1px 5px;border-radius:3px;border:1px solid var(--line);font-family:var(--mono)}
.btn-sm{padding:3px 9px;font:600 11px var(--sans);border-radius:5px;
  background:var(--panel);border:1px solid var(--line);color:var(--fg);cursor:pointer}
.btn-sm:not(.on):hover{border-color:var(--accent);color:var(--accent)}
.viewsw{display:inline-flex;flex:0 0 auto}
.viewsw .btn-sm{border-radius:0}
.viewsw .btn-sm:first-child{border-radius:5px 0 0 5px}
.viewsw .btn-sm+.btn-sm{margin-left:-1px}
.viewsw .btn-sm:hover,.viewsw .btn-sm:focus-visible{position:relative;z-index:2}
.viewsw .btn-sm:last-child{border-radius:0 5px 5px 0}

/* ---------- layout ---------- */
main{flex:1 1 auto;display:grid;grid-template-columns:1fr 430px;min-height:0}
@media(min-width:1750px){main{grid-template-columns:1fr 600px}}
@media(max-width:1400px){main{grid-template-columns:1fr 360px}}
@media(max-width:1100px){main{grid-template-columns:1fr}#side{display:none}}
#left{display:flex;flex-direction:column;min-width:0;min-height:0}
#side{border-left:1px solid var(--line);background:var(--panel);
  display:flex;flex-direction:column;min-height:0;min-width:0}

/* ---------- event table ---------- */
.tablewrap{flex:1 1 auto;overflow-y:auto;overflow-x:hidden;min-height:0;
  overflow-anchor:none;scrollbar-gutter:stable;position:relative}
table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:12px;table-layout:fixed}
thead th{position:sticky;top:0;z-index:2;background:var(--panel);color:var(--dim);
  text-align:left;font:600 11px var(--sans);letter-spacing:.3px;text-transform:uppercase;
  padding:7px 8px;border-bottom:1px solid var(--line);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
tbody td{padding:3px 8px;border-bottom:1px solid var(--line);white-space:nowrap;
  overflow:hidden;text-overflow:ellipsis;height:25px}
/* ---------- column resizing (as NetScope) ---------- */
thead th .rz{position:absolute;top:0;right:0;width:10px;height:100%;cursor:col-resize;
  z-index:3;user-select:none;touch-action:none}
thead th .rz::after{content:"";position:absolute;top:5px;bottom:5px;right:0;width:1px;
  background:var(--line)}
thead th .rz:hover::after,thead th .rz.on::after{background:var(--accent);width:2px;
  right:0;top:0;bottom:0}
body.rzing{cursor:col-resize;user-select:none}
body.rzing *{cursor:col-resize !important}
body.tlmode #resetCols{display:none !important}
/* Off-screen ruler for double-click auto-fit: sampled cells are rendered into
   a shrink-to-fit table and the browser reports how wide they really are. */
#fitwrap{position:fixed;left:0;top:0;width:100vw;height:0;overflow:hidden;
  visibility:hidden;pointer-events:none;z-index:-1}
#fitmeter{position:absolute;left:0;top:0;table-layout:auto;width:max-content;max-width:none}
#fitmeter th,#fitmeter td{position:static;overflow:visible;text-overflow:clip;
  max-width:none;border-bottom:0}
tbody tr{cursor:pointer}
tbody tr:hover{background:var(--panel2)}
tbody tr.sel{background:#4da3ff22;outline:1px solid var(--accent);outline-offset:-1px}
tr.pad td{padding:0;border:0;height:auto}
tr.pad:hover{background:none}
td.num{text-align:right;color:var(--dim)}
td.info{color:var(--dim)}
td.tm.bf{color:var(--faint)}
td.src{color:var(--fg)}
.sv{font-weight:700;text-align:center}
.sv.high{color:var(--high)}
.sv.warn{color:var(--out)}
.pr{display:inline-block;min-width:58px;text-align:center;padding:1px 6px;border-radius:4px;
  font:700 10px var(--sans);letter-spacing:.4px;border:1px solid transparent;text-transform:uppercase}
.pr.install{color:var(--k-install);background:#e3b3411a;border-color:#e3b34133}
.pr.update{color:var(--k-update);background:#39c5cf1a;border-color:#39c5cf33}
.pr.process{color:var(--k-process);background:#4da3ff1a;border-color:#4da3ff33}
.pr.service{color:var(--k-service);background:#a371f71a;border-color:#a371f733}
.pr.startup{color:var(--k-startup);background:#f0883e1a;border-color:#f0883e33}
.pr.task{color:var(--k-task);background:#6e76811a;border-color:#6e768133}
.pr.device{color:var(--k-device);background:#3fb9501a;border-color:#3fb95033}
.pr.power{color:var(--k-power);background:#8b97a81a;border-color:#8b97a833}
.pr.security{color:var(--k-security);background:#db61a21a;border-color:#db61a233}
.pr.privacy{color:var(--k-privacy);background:#f0883e1a;border-color:#f0883e33}
.pr.network{color:var(--k-network);background:#3fb9501a;border-color:#3fb95033}
.pr.crash{color:var(--k-crash);background:#f851491a;border-color:#f8514933}
.pr.files{color:var(--k-files);background:#56d4dd1a;border-color:#56d4dd33}
.pr.system{color:var(--k-system);background:#6e76811a;border-color:#6e768133}
.pr.off{opacity:.35;text-decoration:line-through}
td.what{color:var(--fg)}
.empty{color:var(--faint);text-align:center;padding:40px 12px;font-size:12px}

/* ---------- timeline ---------- */
#tl{flex:1 1 auto;display:none;flex-direction:column;min-height:0;min-width:0;position:relative}
body.tlmode #tl{display:flex}
body.tlmode #tw{display:none}
/* Measured against NetScope's Timeline: its .tlbar (6px padding, notes at
   11.5px), its 22px axis row with a rule under it and 10px tick labels, and
   its 26px lanes with labels 14px in, totals 8px from the edge in the faint
   ink, and every second lane banded with --band. */
#tlbar{display:flex;align-items:center;gap:10px;padding:6px 14px;border-bottom:1px solid var(--line);
  color:var(--dim);font-size:11.5px;flex:0 0 auto;flex-wrap:wrap;min-width:0}
#tlbody{flex:1 1 auto;overflow-y:auto;min-height:0}
#tlSvg{display:block;width:100%}
.tlname{font:12px var(--mono);fill:var(--fg)}
.tlnum{font:10.5px var(--mono);fill:var(--faint)}
.tlax{font:10px var(--mono);fill:var(--faint)}
.tlband{fill:var(--band)}
.tlgrid{stroke:var(--line);stroke-width:1;opacity:.5}
.tltick{fill:var(--line)}
.tlrule{fill:var(--line)}
.tlhit{fill:var(--fg);opacity:0;cursor:pointer}
.tlhit:hover{opacity:.06}
#tip{position:fixed;z-index:50;pointer-events:none;display:none;max-width:420px;
  background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:8px 10px;
  font:11.5px/1.5 var(--mono);color:var(--fg);box-shadow:0 6px 18px #0006}
#tip .h{font-weight:700}
#tip .d{color:var(--dim)}

/* ---------- footer ---------- */
footer{flex:0 0 auto;display:flex;align-items:center;gap:18px;padding:7px 14px;
  background:var(--panel);border-top:1px solid var(--line);font-size:12px;color:var(--dim);flex-wrap:wrap}
footer b{color:var(--fg);font-family:var(--mono);font-weight:600;font-variant-numeric:tabular-nums;display:inline-block}
.kv{display:flex;align-items:center;gap:6px;white-space:nowrap}
#spark{flex:0 0 auto;border:1px solid var(--line);border-radius:4px;background:var(--bg)}
#sTot{min-width:7ch}
#sRate{min-width:4ch}
#kvHigh{cursor:pointer}
#kvHigh b{color:var(--high)}
/* Spaced as NetScope's protocol chips: the .kv gap of 6px plus a 5px left
   margin on each chip, so 11px between chips and the row starts 5px in.
   NetScope sets the margin inline; it is here because these chips wrap. */
#sKinds{flex-wrap:wrap;row-gap:5px}
#sKinds .pr{cursor:pointer;min-width:0;margin-left:5px}

/* ---------- side panel ---------- */
.tabs{display:flex;flex-wrap:wrap;gap:1px;padding:8px 8px 0;border-bottom:1px solid var(--line);min-width:0}
.tab{padding:6px 8px;border-radius:6px 6px 0 0;color:var(--dim);cursor:pointer;
  font:600 12px var(--sans);border:1px solid transparent;border-bottom:none;
  white-space:nowrap;display:flex;align-items:center;gap:4px}
.tab.on{background:var(--panel2);color:var(--fg);border-color:var(--line)}
.tab .n{font:700 10px var(--mono);background:var(--accent);color:#fff;
  border-radius:8px;padding:1px 5px;min-width:16px;text-align:center}
.tab .n.red{background:#f85149}
.tab .n:empty,.tab .n.zero{display:none}
.pane{flex:1 1 auto;overflow:auto;padding:12px;display:none;min-height:0}
.pane.on{display:block}
h4{margin:0 0 8px;font:600 11px var(--sans);letter-spacing:.5px;text-transform:uppercase;color:var(--dim)}
.sec{margin-bottom:16px}
.row{display:flex;justify-content:space-between;gap:10px;padding:3px 0;
  font-family:var(--mono);font-size:11.5px;border-bottom:1px solid var(--line)}
.row span:first-child{color:var(--dim);flex:0 0 auto}
.row span:last-child{text-align:right;word-break:break-all}
.io{font-size:10.5px;color:var(--faint);margin-top:2px}      /* NetScope's */
code.k{color:var(--accent);font-family:var(--mono)}
.srcitem + .sec{margin-top:16px}
.hex{font-family:var(--mono);font-size:11.5px;line-height:1.6;white-space:pre-wrap;word-break:break-word;
  background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:10px;overflow:auto}
.evtitle{font:600 14px/1.4 var(--sans);margin:2px 0 8px;overflow-wrap:anywhere}
.evmeta{display:flex;gap:8px;align-items:center;margin-bottom:12px;color:var(--dim);font:11.5px var(--mono)}
/* Drawn as NetScope's .alert.info card: a 1px border with a 3px accent edge,
   7px 9px padding, 6px corners. */
.callout{color:var(--dim);font-size:12px;margin:0 0 12px;line-height:1.5;
  border:1px solid var(--line);border-left:3px solid var(--accent);border-radius:6px;
  padding:7px 9px;background:#4da3ff10}
details summary{cursor:pointer;color:var(--dim);font:600 11px var(--sans);letter-spacing:.5px;
  text-transform:uppercase;margin-bottom:8px}
.citem{padding:5px 8px;border:1px solid var(--line);border-radius:6px;
  margin-bottom:4px;background:var(--panel2);cursor:pointer}
.citem:hover{border-color:var(--accent)}
.citem .l1{display:flex;align-items:baseline;gap:6px;min-width:0}
.citem .who{font:600 12px/1.35 var(--mono);color:var(--fg);flex:1 1 auto;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
/* NetScope's .l2.lx: a 6px gap, items centred on the line. */
.citem .l2{display:flex;align-items:center;gap:6px;color:var(--dim);font:11px/1.35 var(--mono);margin-top:2px}
.citem .l2 .w{flex:1 1 auto;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.srcitem{border:1px solid var(--line);border-left-width:3px;border-radius:6px;
  padding:7px 9px;margin-bottom:6px;background:var(--panel2)}
.srcitem.ok{border-left-color:var(--in)}
.srcitem.admin,.srcitem.off{border-left-color:var(--http)}
.srcitem.error,.srcitem.missing{border-left-color:#f85149}
.srcitem.stopped{border-left-color:var(--faint)}
.srcitem .t{display:flex;justify-content:space-between;gap:8px;align-items:baseline}
.srcitem .ti{font:600 12px var(--sans)}
.srcitem .st{font:600 10.5px var(--mono);color:var(--dim);flex:0 0 auto}
.srcitem.ok .st{color:var(--in)}
.srcitem.admin .st,.srcitem.off .st{color:var(--http)}
.srcitem.error .st,.srcitem.missing .st{color:#f85149}
.srcitem .d{color:var(--dim);font:11.5px var(--mono);margin-top:3px;line-height:1.5;overflow-wrap:anywhere;
  white-space:pre-line}   /* the "log is off" steps come one to a line */
.srcitem .w{color:var(--faint);font:10px var(--mono);margin-top:3px}   /* NetScope's .alert .rl */
</style>
</head>
<body>

<header>
  <div class="brand">
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#4da3ff" stroke-width="2"
         stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <rect x="3" y="4" width="18" height="16" rx="2"/>
      <path d="M3 8.5h18"/>
      <path d="M5.5 14.5h3l2-3.5 2.5 7 2-3.5h3.5"/>
    </svg>
    WinScope
  </div>
  <span class="badge" id="ver">v-</span>
  <span class="badge demo" id="demoBadge" style="display:none">DEMO</span>
  <span class="badge admin" id="adminBadge" style="display:none" title="Running as administrator: the Security log is included.">ADMIN</span>
  <div class="status"><span class="dot" id="dot"></span><span id="statusText">starting…</span></div>
  <div class="spacer"></div>
  <button id="toggle" title="Stop or resume collecting events. The tray icon turns grey while stopped.">Stop</button>
  <button id="clear" class="danger" title="Forget every event shown so far">Clear</button>
  <button id="pause" title="Stop adding new rows to the table. WinScope keeps watching; the rows appear when you resume. Shortcut: space.">Pause</button>
  <label class="chk" title="Keep the newest row in view. Turn it off to read back through the table while events keep arriving."><input type="checkbox" id="follow" checked> follow</label>
  <button id="export" title="Save the rows the filter shows as CSV">Export ↓</button>
  <button id="theme" title="Toggle theme">◐</button>
</header>

<div id="filterbar">
  <span class="viewsw" role="group" aria-label="View">
    <button id="vTable" class="btn-sm on" aria-pressed="true">Table</button>
    <button id="vTime" class="btn-sm" aria-pressed="false"
            title="One lane per kind of event against time: what happened when">Timeline</button>
  </span>
  <span class="flabel">filter</span>
  <span class="findwrap" id="findwrap">
    <input type="text" id="find" spellcheck="false"
           placeholder="kind:install  -kind:process  sev:warn   —   or just type text to search">
    <button id="findClear" title="Clear filter (Esc)" aria-label="Clear filter" style="display:none">✕</button>
  </span>
  <span id="fcount" class="fcount"></span>
  <div class="spacer"></div>
  <button id="resetCols" class="btn-sm" style="display:none"
          title="Put the table columns back to their default widths">Reset columns</button>
  <button class="btn-sm" id="fhelp" title="Filter syntax">?</button>
</div>
<div id="fhelpbox" style="display:none">
  <b>Words</b> match the title, source, details and kind: <code class="k">msiexec</code> <code class="k">"Visual Studio"</code>
  &nbsp; <b>Leave out</b> with a minus: <code class="k">-svchost</code>
  &nbsp; <b>Kind</b> <code class="k">kind:install</code> <code class="k">-kind:process</code> (several kind: show any of them)
  &nbsp; <b>Severity</b> <code class="k">sev:warn</code> (warn and high) <code class="k">sev:high</code>
  &nbsp; <b>Source</b> <code class="k">src:defender</code>
  &nbsp; <b>Keys</b> <code class="k">/</code> filter <code class="k">Esc</code> clear <code class="k">space</code> pause <code class="k">↑ ↓</code> move
  <br><b>Kinds</b> install · update · process · service · startup · task · device · power · security · privacy · network · crash · files · system
  — click a kind in the footer to hide or show it.
</div>

<main>
  <div id="left">
    <div class="tablewrap" id="tw">
      <table id="etable">
        <colgroup id="cg"><col><col><col><col><col><col><col></colgroup>
        <thead><tr id="hrow"><th>#<i class="rz" data-c="0"></i></th><th title="Severity">!<i class="rz" data-c="1"></i></th><th>Time<i class="rz" data-c="2"></i></th><th>Kind<i class="rz" data-c="3"></i></th><th>Source<i class="rz" data-c="4"></i></th><th>What happened<i class="rz" data-c="5"></i></th><th>Details</th></tr></thead>
        <tbody id="rows"></tbody>
      </table>
      <div class="empty" id="emptyMsg" style="display:none"></div>
    </div>
    <div id="tl">
      <div id="tlbar">
        <span class="viewsw" role="group" aria-label="Window">
          <button class="btn-sm" data-win="900">15 min</button>
          <button class="btn-sm on" data-win="3600">1 hour</button>
          <button class="btn-sm" data-win="10800">3 hours</button>
          <button class="btn-sm" data-win="21600">6 hours</button>
        </span>
        <span id="tlNote"></span>
        <div class="spacer"></div>
        <span style="color:var(--faint)">bars are log-scaled · click one to see its events</span>
      </div>
      <div id="tlbody"><svg id="tlSvg"></svg></div>
    </div>
    <footer>
      <canvas id="spark" width="240" height="26" title="Events per minute, last hour"></canvas>
      <div class="kv"><span>events</span><b id="sTot">0</b></div>
      <div class="kv" title="Events in the last minute"><span>last min</span><b id="sRate">0</b></div>
      <div class="kv" id="kvHigh" title="Events marked red: worth a look now. Click to show only those."><span>to look at</span><b id="sHigh">0</b></div>
      <div class="spacer"></div>
      <div class="kv" id="sKinds"></div>
    </footer>
  </div>

  <aside id="side">
    <div class="tabs">
      <div class="tab on" data-pane="pEvent">Event <span class="n zero" id="nEvent"></span></div>
      <div class="tab" data-pane="pInst">Installs <span class="n zero" id="nInst"></span></div>
      <div class="tab" data-pane="pSrc">Sources <span class="n zero red" id="nSrc"></span></div>
    </div>
    <div class="pane on" id="pEvent"><div class="empty">Click a row to see everything about it.</div></div>
    <div class="pane" id="pInst"></div>
    <div class="pane" id="pSrc"></div>
  </aside>
</main>
<div id="tip"></div>

<div id="fitwrap" aria-hidden="true">
  <table id="fitmeter"><thead><tr id="fithead"></tr></thead><tbody id="fitbody"></tbody></table>
</div>
<script>
'use strict';
const $ = id => document.getElementById(id);
const TOKEN = new URLSearchParams(location.search).get('t') || '';
const KINDS = ['install','update','process','service','startup','task','device','power','security','privacy','network','crash','files','system'];
const ROW_H = 25, OVERSCAN = 30;

let all = [];          // every event the page has, sorted by time
let shown = [];        // after the filter
let last = 0, gen = null, sel = null, viewPaused = false, pending = 0;
let flt = () => true, fltText = '';
let tlWin = 3600, lastState = null;

function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g,
  c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function api(path, opt){
  opt = opt || {};
  opt.headers = Object.assign({'X-WinScope-Token': TOKEN}, opt.headers || {});
  return fetch(path, opt).then(r => r.ok ? r.json() : Promise.reject(r.status));
}
function pad(n, w){ return String(n).padStart(w || 2, '0'); }
function fmtTime(t, full){
  const d = new Date(t * 1000), now = new Date();
  const hms = pad(d.getHours())+':'+pad(d.getMinutes())+':'+pad(d.getSeconds());
  const ms = '.'+pad(d.getMilliseconds(), 3);
  const sameDay = d.toDateString() === now.toDateString();
  if (full) return d.getFullYear()+'-'+pad(d.getMonth()+1)+'-'+pad(d.getDate())+' '+hms+ms;
  return sameDay ? hms+ms : pad(d.getMonth()+1)+'-'+pad(d.getDate())+' '+hms;
}
function ago(t){
  const s = Math.max(0, Date.now()/1000 - t);
  if (s < 60) return Math.round(s)+' s ago';
  if (s < 3600) return Math.round(s/60)+' min ago';
  if (s < 86400) return (s/3600).toFixed(1)+' h ago';
  return Math.round(s/86400)+' d ago';
}
function sevGlyph(s){ return s === 'high' ? '◆' : s === 'warn' ? '▲' : ''; }
function kindPill(k, extra){ return '<span class="pr '+esc(k)+'"'+(extra||'')+'>'+esc(k)+'</span>'; }

/* ---------------- filter ---------------- */

function tokens(s){
  const out = []; const re = /(-?)(\w+:)?("([^"]*)"|(\S+))/g; let m;
  while ((m = re.exec(s))) out.push({neg: m[1] === '-', key: (m[2]||'').slice(0,-1).toLowerCase(),
                                     val: (m[4] != null ? m[4] : m[5]).toLowerCase()});
  return out;
}
function compile(s){
  const ts = tokens(s.trim());
  if (!ts.length) return () => true;
  const kindsIn = ts.filter(t => t.key === 'kind' && !t.neg).map(t => t.val);
  const rest = ts.filter(t => !(t.key === 'kind' && !t.neg));
  return e => {
    if (kindsIn.length && !kindsIn.includes(e.kind)) return false;
    for (const t of rest){
      let hit;
      if (t.key === 'kind') hit = e.kind === t.val;
      else if (t.key === 'sev') hit = t.val === 'high' ? e.sev === 'high'
                                  : t.val === 'warn' ? (e.sev === 'warn' || e.sev === 'high')
                                  : e.sev === t.val;
      else if (t.key === 'src') hit = (e.src||'').toLowerCase().includes(t.val);
      else hit = ((e.title||'')+' '+(e.src||'')+' '+(e.detail||'')+' '+e.kind+' '+(e.origin||''))
                   .toLowerCase().includes((t.key ? t.key+':' : '')+t.val);
      if (t.neg ? hit : !hit) return false;
    }
    return true;
  };
}
function setFilter(s){
  $('find').value = s;
  applyFilter();
}
function applyFilter(){
  fltText = $('find').value;
  flt = compile(fltText);
  $('findwrap').classList.toggle('active', !!fltText.trim());
  $('findClear').style.display = fltText ? '' : 'none';
  shown = all.filter(flt);
  renderTable(true);
  if ($('follow').checked) followBottom();
  else if (sel != null) select(sel, true);
  renderTable(true);
  renderKinds();
  if (document.body.classList.contains('tlmode')) drawTimeline();
}
function toggleKind(k){
  const s = $('find').value;
  const re = new RegExp('(^|\\s)-kind:'+k+'(?=\\s|$)');
  setFilter(re.test(s) ? s.replace(re, ' ').replace(/\s+/g,' ').trim()
                       : (s.trim() + ' -kind:' + k).trim());
}

/* ---------------- table (virtual: only the rows in view exist) ---------------- */

function rowHTML(e){
  return '<tr data-id="'+e.id+'"'+(e.id === sel ? ' class="sel"' : '')+'>'+
    '<td class="num">'+e.id+'</td>'+
    '<td class="sv '+e.sev+'">'+sevGlyph(e.sev)+'</td>'+
    '<td class="tm'+(e.backfill ? ' bf' : '')+'" title="'+esc(fmtTime(e.t, true))+(e.backfill ? ' — from the log, before WinScope started' : '')+'">'+esc(fmtTime(e.t))+'</td>'+
    '<td>'+kindPill(e.kind)+'</td>'+
    '<td class="src" title="'+esc(e.src)+'">'+esc(e.src)+'</td>'+
    '<td class="what" title="'+esc(e.title)+'">'+esc(e.title)+'</td>'+
    '<td class="info" title="'+esc((e.detail||'').slice(0,600))+'">'+esc((e.detail||'').split('\n')[0])+'</td></tr>';
}
let lastRange = '';
function renderTable(force){
  const tw = $('tw');
  const n = shown.length;
  const vh = tw.clientHeight - 30;
  // After a filter shrinks the list, scrollTop can point past the end.
  const top = Math.max(0, Math.min(tw.scrollTop, n * ROW_H - vh));
  const a = Math.max(0, Math.floor(top / ROW_H) - OVERSCAN);
  const b = Math.min(n, Math.ceil((top + vh) / ROW_H) + OVERSCAN);
  const key = a+':'+b+':'+n+':'+sel;
  if (!force && key === lastRange) return;
  lastRange = key;
  let h = '<tr class="pad"><td colspan="7" style="height:'+(a*ROW_H)+'px"></td></tr>';
  for (let i = a; i < b; i++) h += rowHTML(shown[i]);
  h += '<tr class="pad"><td colspan="7" style="height:'+((n-b)*ROW_H)+'px"></td></tr>';
  $('rows').innerHTML = h;
  const em = $('emptyMsg');
  if (!n){
    em.style.display = '';
    em.textContent = all.length ? 'Nothing matches the filter.' :
      (lastState && !lastState.running ? 'Stopped. Press Start to watch again.' : 'Waiting for Windows to do something…');
  } else em.style.display = 'none';
  $('fcount').textContent = fltText.trim() ? n.toLocaleString()+' of '+all.length.toLocaleString()
                                           : all.length.toLocaleString()+' events';
}
function followBottom(){
  if ($('follow').checked && !viewPaused){
    const tw = $('tw'); tw.scrollTop = tw.scrollHeight;
  }
}
$('tw').addEventListener('scroll', () => renderTable(false), {passive:true});

/* ================= resizable columns (NetScope's, adapted) =================
   Drag a header border to resize, double-click it to fit the column to its
   content; the widths are remembered. Details is NetScope's Info: it has no
   handle, takes whatever is left, and a drag stops before it runs out, so the
   table never scrolls sideways. */
const NCOLS = 7, LAST = 6, WHAT = 5;
const COL_MIN = [34, 26, 60, 74, 70, 90, 90];
// null for What happened = share the leftover with Details, about 57:43,
// which is what the old fixed layout gave it.
const COL_DEF = [60, 28, 118, 92, 190, null, 0];
let colW = null, colCustom = false;

function loadCols(){
  try {
    const s = JSON.parse(localStorage.getItem('winscope-cols') || 'null');
    if (s && Array.isArray(s.w) && s.w.length === NCOLS){ colW = s.w; colCustom = !!s.custom; }
  } catch (e) {}
  if (!colW) colW = COL_DEF.slice();
}
function saveCols(){
  try { localStorage.setItem('winscope-cols', JSON.stringify({w: colW, custom: colCustom})); } catch (e) {}
}

function applyCols(){
  const cols = $('cg').children, avail = $('tw').clientWidth || 900;
  const w = colW.slice();
  if (w[WHAT] == null){
    let fixed = 0;
    for (let i = 0; i < WHAT; i++) fixed += w[i];
    w[WHAT] = Math.max(COL_MIN[WHAT], Math.round((avail - fixed) * 0.57));
  }
  let others = 0, minOthers = 0;
  for (let i = 0; i < LAST; i++){ others += w[i]; minOthers += COL_MIN[i]; }
  // Too wide for the window: squeeze a copy, so your widths come back when
  // the window widens again.
  const target = avail - COL_MIN[LAST] - 2;
  if (others > target && others > minOthers){
    const scale = Math.max(0, target - minOthers) / (others - minOthers);
    others = 0;
    for (let i = 0; i < LAST; i++){
      w[i] = Math.max(COL_MIN[i], Math.round(COL_MIN[i] + (w[i] - COL_MIN[i]) * scale));
      others += w[i];
    }
  }
  w[LAST] = Math.max(COL_MIN[LAST], avail - others - 2);
  for (let i = 0; i < NCOLS; i++) cols[i].style.width = Math.max(COL_MIN[i], w[i]) + 'px';
  $('resetCols').style.display = colCustom ? '' : 'none';
}

/* The widths on screen, measured from the <th>s, so a drag that starts from
   the defaults does not make every column jump. */
function freezeCols(){
  const ths = $('hrow').children;
  for (let i = 0; i < LAST; i++){
    const px = Math.round(ths[i].getBoundingClientRect().width);
    if (px > 0) colW[i] = px;
  }
}
function maxWidthFor(idx){
  const avail = $('tw').clientWidth || 900;
  let other = 0;
  for (let i = 0; i < LAST; i++) if (i !== idx) other += colW[i];
  return Math.max(COL_MIN[idx], avail - other - COL_MIN[LAST] - 2);
}

/* Double-click: measure by rendering. The table is virtual, so the rows on
   screen are a poor sample; up to 300 of the filtered events are rendered
   into the hidden ruler instead. */
function autoFit(idx){
  freezeCols();
  const head = $('fithead'), body = $('fitbody');
  const th = $('hrow').children[idx].cloneNode(true);
  th.querySelectorAll('.rz').forEach(n => n.remove());
  head.textContent = ''; head.appendChild(th);
  const step = Math.max(1, Math.ceil(shown.length / 300));
  let h = '';
  for (let i = 0; i < shown.length; i += step) h += rowHTML(shown[i]);
  body.innerHTML = h;
  for (const tr of [...body.children]){
    const keep = tr.children[idx];
    tr.textContent = '';
    if (keep && (keep.textContent || '').length <= 200) tr.appendChild(keep);
  }
  const px = Math.ceil($('fitmeter').getBoundingClientRect().width) + 3;
  head.textContent = ''; body.textContent = '';
  colW[idx] = Math.min(maxWidthFor(idx), Math.max(COL_MIN[idx], px));
  colCustom = true;
  applyCols(); saveCols();
}

let rzDrag = null, rzPending = false;
document.addEventListener('pointerdown', e => {
  const h = e.target.closest ? e.target.closest('.rz') : null;
  if (!h) return;
  const idx = Number(h.dataset.c);
  freezeCols();
  rzDrag = {idx, x: e.clientX, start: colW[idx]};
  h.classList.add('on');
  try { h.setPointerCapture(e.pointerId); } catch (err) {}
  document.body.classList.add('rzing');
  e.preventDefault();
});
document.addEventListener('pointermove', e => {
  if (!rzDrag) return;
  rzDrag.px = Math.min(maxWidthFor(rzDrag.idx),
                       Math.max(COL_MIN[rzDrag.idx], rzDrag.start + (e.clientX - rzDrag.x)));
  if (rzPending) return;
  rzPending = true;
  requestAnimationFrame(() => {
    rzPending = false;
    if (!rzDrag) return;
    colW[rzDrag.idx] = Math.round(rzDrag.px);
    colCustom = true;
    applyCols();
  });
});
document.addEventListener('pointerup', () => {
  if (!rzDrag) return;
  document.querySelectorAll('.rz.on').forEach(h => h.classList.remove('on'));
  document.body.classList.remove('rzing');
  rzDrag = null;
  saveCols();
});
document.addEventListener('dblclick', e => {
  const h = e.target.closest ? e.target.closest('.rz') : null;
  if (!h) return;
  autoFit(Number(h.dataset.c));
  e.preventDefault();
});
$('resetCols').onclick = () => { colW = COL_DEF.slice(); colCustom = false; applyCols(); saveCols(); };
let _fitPending = false;
function refit(){
  if (_fitPending) return;
  _fitPending = true;
  requestAnimationFrame(() => { _fitPending = false; applyCols(); });
}
addEventListener('resize', refit);
if (document.fonts && document.fonts.ready) document.fonts.ready.then(refit);
try { new ResizeObserver(refit).observe($('tw')); } catch (e) {}
loadCols(); applyCols();
$('rows').addEventListener('click', ev => {
  const tr = ev.target.closest('tr[data-id]');
  if (tr) select(+tr.dataset.id);
});

/* insert in time order; nearly always at the end */
function insert(e){
  let i = all.length;
  while (i > 0 && all[i-1].t > e.t) i--;
  all.splice(i, 0, e);
  if (flt(e)){
    let j = shown.length;
    while (j > 0 && shown[j-1].t > e.t) j--;
    shown.splice(j, 0, e);
  }
}

/* ---------------- event pane ---------------- */

function select(id, scroll){
  sel = id;
  renderTable(true);
  if (scroll){
    const i = shown.findIndex(e => e.id === id);
    if (i >= 0){
      const tw = $('tw');
      const y = i * ROW_H;
      if (y < tw.scrollTop || y > tw.scrollTop + tw.clientHeight - 60)
        tw.scrollTop = Math.max(0, y - tw.clientHeight/2);
      $('follow').checked = false;
    }
  }
  showTab('pEvent');
  $('nEvent').textContent = '#'+id; $('nEvent').classList.remove('zero');
  api('/api/event?id='+id).then(e => {
    if (sel !== id) return;
    let h = '<div class="evmeta">'+kindPill(e.kind)+
      (e.sev !== 'note' ? '<span class="sv '+e.sev+'">'+sevGlyph(e.sev)+' '+e.sev+'</span>' : '')+
      '<span>'+esc(fmtTime(e.t, true))+'</span><span style="color:var(--faint)">'+esc(ago(e.t))+'</span></div>';
    h += '<div class="evtitle">'+esc(e.title)+'</div>';
    const f = e.fields || {};
    if (f.Note) h += '<p class="callout">'+esc(f.Note)+'</p>';
    if (e.backfill) h += '<p class="callout">From the log\'s history: this happened before WinScope started.</p>';
    h += '<div class="sec"><h4>Details</h4>';
    h += kv('Source', e.src) + kv('Seen by', e.origin);
    for (const [k, v] of Object.entries(f)){
      if (k === 'Note' || v === '' || v == null) continue;
      h += kv(k, v);
    }
    h += '</div>';
    if (e.detail) h += '<div class="sec"><h4>Message</h4><div class="hex">'+esc(e.detail)+'</div></div>';
    if (e.xml) h += '<details class="sec"><summary>Raw event XML</summary><div class="hex">'+esc(prettyXml(e.xml))+'</div></details>';
    $('pEvent').innerHTML = h;
  }).catch(() => { $('pEvent').innerHTML = '<div class="empty">That event is no longer kept.</div>'; });
}
function kv(k, v){ return '<div class="row"><span>'+esc(k)+'</span><span>'+esc(v)+'</span></div>'; }
function prettyXml(x){
  // An element whose content is text stays on one line; others nest.
  const parts = x.replace(/>\s*</g, '><').match(/<[^>]+>|[^<]+/g) || [];
  const out = []; let ind = 0, line = '';
  for (let i = 0; i < parts.length; i++){
    const p = parts[i];
    if (p.startsWith('</')){
      ind = Math.max(0, ind - 1);
      if (line){ out.push(line + p); line = ''; } else out.push('  '.repeat(ind) + p);
    } else if (p.startsWith('<')){
      if (line){ out.push(line); line = ''; }
      const leaf = p.endsWith('/>') || p.startsWith('<?') || p.startsWith('<!');
      if (!leaf && parts[i+1] && !parts[i+1].startsWith('<')){ line = '  '.repeat(ind) + p; ind++; }
      else { out.push('  '.repeat(ind) + p); if (!leaf) ind++; }
    } else line += p;
  }
  if (line) out.push(line);
  return out.join('\n');
}

/* ---------------- installs pane ---------------- */

function renderInstalls(){
  const list = all.filter(e => e.kind === 'install' || e.kind === 'update').slice(-300).reverse();
  $('nInst').textContent = list.length; $('nInst').classList.toggle('zero', !list.length);
  if (!list.length){ $('pInst').innerHTML = '<div class="empty">No installs, removals or updates seen yet.</div>'; return; }
  let h = '<h4>Installs, removals and updates — newest first</h4>';
  let lastDay = '';
  for (const e of list){
    h += '<div class="citem" data-id="'+e.id+'"><div class="l1">'+
      (e.sev !== 'note' ? '<span class="sv '+e.sev+'" style="flex:0 0 auto">'+sevGlyph(e.sev)+'</span>' : '')+
      '<span class="who" title="'+esc(e.title)+'">'+esc(e.title)+'</span></div>'+
      '<div class="l2">'+kindPill(e.kind, ' style="min-width:0"')+'<span class="w">'+esc(e.src)+'</span>'+
      '<span>'+esc(fmtTime(e.t))+'</span></div></div>';
  }
  $('pInst').innerHTML = h;
}
$('pInst').addEventListener('click', ev => {
  const it = ev.target.closest('.citem'); if (it) select(+it.dataset.id, true);
});

/* ---------------- sources pane ---------------- */

const ST = {ok:'watching', admin:'needs admin', off:'log is off', error:'error', missing:'not on this PC', stopped:'stopped', starting:'starting'};
/* NetScope's "Start with Windows" section (its History tab), plus the tray
   item, which is the easy way here. Both need administrator rights. */
function autostartHTML(as, admin){
  const cli = esc(as.cli || 'WinScope.exe');
  const trayItem = '<b>Start with Windows</b> in the tray menu' +
    (admin ? '' : ' (after <b>Restart as administrator</b>)');
  let h = '<div class="sec"><h4>Start with Windows</h4>';
  if (!as.supported){
    h += '<div class="io">Windows only.</div>';
  } else if (as.exists){
    h += '<div class="row"><span>Status</span><span style="color:var(--in)">registered as a scheduled task</span></div>';
    if (as.command) h += '<div class="row"><span>Runs</span><span>'+esc(as.command)+'</span></div>';
    if (as.run_as) h += '<div class="row"><span>As</span><span>'+esc(as.run_as)+
                         (as.elevated ? ' · administrator' : '')+'</span></div>';
    h += '<div class="io" style="margin-top:6px">To stop it, untick '+trayItem+
         ', or from an <b>elevated</b> Command Prompt:<br>'+
         '<code class="k">'+cli+' --remove-task</code></div>';
  } else {
    h += '<div class="row"><span>Status</span><span>not set up</span></div>'+
         '<div class="io" style="margin-top:6px">To start WinScope when you sign in, tick '+trayItem+
         ', or from an <b>elevated</b> Command Prompt:<br>'+
         '<code class="k">'+cli+' --install-task</code><br><br>'+
         'This registers a logon task that runs with administrator rights and no UAC prompt, '+
         'so the Security log is read from the start. The Run key cannot do that for an '+
         'elevated program.</div>';
  }
  return h + '</div>';
}

function loadSources(){
  api('/api/sources').then(r => {
    const bad = r.sources.filter(s => s.state !== 'ok').length;
    $('nSrc').textContent = bad; $('nSrc').classList.toggle('zero', !bad);
    let h = '<p class="callout">Where WinScope gets its events. Logs replay the last '+
      (lastState ? lastState.backfill : 3)+' hours at start, then follow live.'+
      (r.admin ? '' : ' Not running as administrator, so the Security log is skipped: use <b>Restart as administrator</b> in the tray menu.')+'</p>';
    for (const s of r.sources){
      h += '<div class="srcitem '+esc(s.state)+'"><div class="t"><span class="ti">'+esc(s.label)+'</span>'+
           '<span class="st">'+esc(ST[s.state] || s.state)+' · '+s.count.toLocaleString()+'</span></div>'+
           (s.detail ? '<div class="d">'+esc(s.detail)+'</div>' : '')+
           '<div class="w">'+esc(s.what)+'</div></div>';
    }
    h += autostartHTML(r.autostart || {}, r.admin);
    $('pSrc').innerHTML = h;
  }).catch(() => {});
}

/* ---------------- tabs ---------------- */

function showTab(id){
  document.querySelectorAll('.tab').forEach(t => t.classList.toggle('on', t.dataset.pane === id));
  document.querySelectorAll('.pane').forEach(p => p.classList.toggle('on', p.id === id));
  if (id === 'pSrc') loadSources();
}
document.querySelectorAll('.tab').forEach(t => t.addEventListener('click', () => showTab(t.dataset.pane)));

/* ---------------- footer ---------------- */

function renderKinds(){
  const c = {};
  for (const e of all) c[e.kind] = (c[e.kind] || 0) + 1;
  const off = new Set(tokens(fltText).filter(t => t.key === 'kind' && t.neg).map(t => t.val));
  $('sKinds').innerHTML = KINDS.filter(k => c[k]).map(k =>
    '<span class="pr '+k+(off.has(k) ? ' off' : '')+'" data-k="'+k+'" title="'+
    (off.has(k) ? 'Hidden by the filter. Click to show.' : 'Click to hide '+k+' events')+'">'+k+' '+c[k].toLocaleString()+'</span>').join('');
}
$('sKinds').addEventListener('click', ev => { const p = ev.target.closest('[data-k]'); if (p) toggleKind(p.dataset.k); });
$('kvHigh').addEventListener('click', () => setFilter('sev:high'));
function drawSpark(data){
  const c = $('spark'), g = c.getContext('2d'), W = c.width, H = c.height;
  g.clearRect(0,0,W,H);
  if (!data || !data.length) return;
  const max = Math.max(1, ...data), bw = W / 60;
  const cs = getComputedStyle(document.documentElement);
  g.fillStyle = cs.getPropertyValue('--accent').trim();
  data.forEach((v, i) => {
    if (!v) return;
    const h = Math.max(1, Math.log1p(v) / Math.log1p(max) * (H - 3));
    g.fillRect(W - (data.length - i) * bw, H - 1 - h, Math.max(1, bw - 1), h);
  });
}

/* ---------------- timeline ---------------- */

function drawTimeline(){
  const svg = $('tlSvg'), body = $('tlbody');
  const W = Math.max(400, body.clientWidth), LBL = 170, R = 14, LANE = 26, AX = 22;   // 22px axis row, its rule the last pixel, as NetScope
  const now = Date.now() / 1000, t0 = now - tlWin;
  const cols = Math.max(20, Math.floor((W - LBL - R) / 4));
  const bucket = tlWin / cols;
  const lanes = {};
  for (const e of shown){
    if (e.t < t0) continue;
    const L = lanes[e.kind] || (lanes[e.kind] = {n:0, cells:new Map()});
    L.n++;
    const ci = Math.min(cols - 1, Math.floor((e.t - t0) / bucket));
    const cell = L.cells.get(ci) || {n:0, sev:'note', ev:[]};
    cell.n++; if (cell.ev.length < 6) cell.ev.push(e);
    if (e.sev === 'high' || (e.sev === 'warn' && cell.sev === 'note')) cell.sev = e.sev;
    L.cells.set(ci, cell);
  }
  const order = KINDS.filter(k => lanes[k]);
  const H = AX + Math.max(1, order.length) * LANE;
  svg.setAttribute('height', H); svg.setAttribute('viewBox', '0 0 '+W+' '+H);
  let max = 1;
  for (const k of order) for (const c of lanes[k].cells.values()) max = Math.max(max, c.n);
  const cs = getComputedStyle(document.documentElement);
  let h = '';
  // Bands first, then the time lines over them at half strength, as NetScope
  // draws it: every second lane banded, nothing between lanes.
  order.forEach((k, li) => {
    if (li % 2 === 1) h += '<rect class="tlband" x="0" y="'+(AX + li * LANE)+'" width="'+W+'" height="'+LANE+'"/>';
  });
  // Time axis: its own 22px row with a rule under it, a 7px tick at the
  // bottom, and a 10px label centred at y=9, kept inside the plot.
  h += '<rect class="tlrule" x="0" y="'+(AX - 1)+'" width="'+W+'" height="1"/>';
  const step = tlWin <= 900 ? 120 : tlWin <= 3600 ? 600 : tlWin <= 10800 ? 1800 : 3600;
  for (let t = Math.ceil(t0 / step) * step; t < now; t += step){
    const x = Math.round(LBL + (t - t0) / tlWin * (W - LBL - R)) + .5;
    const d = new Date(t * 1000), lab = pad(d.getHours())+':'+pad(d.getMinutes()), hw = lab.length * 3;
    h += '<line class="tlgrid" x1="'+x+'" x2="'+x+'" y1="'+AX+'" y2="'+H+'"/>';
    h += '<rect class="tltick" x="'+(x - .5)+'" y="15" width="1" height="7"/>';
    h += '<text class="tlax" x="'+Math.max(LBL + hw, Math.min(W - R - hw, x))+'" y="9" text-anchor="middle" dominant-baseline="central">'+lab+'</text>';
  }
  const cw = (W - LBL - R) / cols;
  order.forEach((k, li) => {
    const y = AX + li * LANE;
    h += '<text class="tlname" x="14" y="'+(y + LANE / 2)+'" dominant-baseline="central">'+esc(k)+'</text>';
    h += '<text class="tlnum" x="'+(LBL - 8)+'" y="'+(y + LANE / 2)+'" text-anchor="end" dominant-baseline="central">'+lanes[k].n.toLocaleString()+'</text>';
    const ink = cs.getPropertyValue('--k-'+k).trim() || cs.getPropertyValue('--accent').trim();
    for (const [ci, c] of lanes[k].cells){
      const x = LBL + ci * cw;
      const bh = Math.max(2, Math.log1p(c.n) / Math.log1p(max) * (LANE - 8));
      const col = c.sev === 'high' ? cs.getPropertyValue('--high').trim() : ink;
      h += '<rect x="'+x.toFixed(1)+'" y="'+(y + LANE - 4 - bh).toFixed(1)+'" width="'+Math.max(1.5, cw - 1).toFixed(1)+
           '" height="'+bh.toFixed(1)+'" fill="'+col+'"/>';
      h += '<rect class="tlhit" data-k="'+k+'" data-c="'+ci+'" x="'+x.toFixed(1)+'" y="'+y+'" width="'+Math.max(3, cw).toFixed(1)+'" height="'+LANE+'"/>';
    }
  });
  if (!order.length) h += '<text class="tlax" x="'+(W/2)+'" y="'+(AX + LANE / 2)+'" text-anchor="middle" dominant-baseline="central">Nothing in this window'+(fltText.trim() ? ' that matches the filter' : '')+'.</text>';
  svg.innerHTML = h;
  svg._lanes = lanes; svg._t0 = t0; svg._bucket = bucket;
  $('tlNote').textContent = shown.filter(e => e.t >= t0).length.toLocaleString()+' events in the window';
}
$('tlSvg').addEventListener('mousemove', ev => {
  const r = ev.target.closest('.tlhit'), tip = $('tip');
  if (!r){ tip.style.display = 'none'; return; }
  const svg = $('tlSvg'), c = svg._lanes[r.dataset.k].cells.get(+r.dataset.c);
  const a = svg._t0 + (+r.dataset.c) * svg._bucket;
  let h = '<div class="h">'+esc(r.dataset.k)+' · '+c.n+' event'+(c.n === 1 ? '' : 's')+'</div>'+
          '<div class="d">'+esc(fmtTime(a))+' – '+esc(fmtTime(a + svg._bucket))+'</div>';
  for (const e of c.ev) h += '<div>'+esc(sevGlyph(e.sev)+' '+e.title)+'</div>';
  if (c.n > c.ev.length) h += '<div class="d">… and '+(c.n - c.ev.length)+' more</div>';
  tip.innerHTML = h; tip.style.display = 'block';
  const x = Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 8);
  const y = Math.min(ev.clientY + 14, innerHeight - tip.offsetHeight - 8);
  tip.style.left = x+'px'; tip.style.top = y+'px';
});
$('tlSvg').addEventListener('mouseleave', () => { $('tip').style.display = 'none'; });
$('tlSvg').addEventListener('click', ev => {
  const r = ev.target.closest('.tlhit'); if (!r) return;
  const c = $('tlSvg')._lanes[r.dataset.k].cells.get(+r.dataset.c);
  $('tip').style.display = 'none';
  setView('table');
  select(c.ev[0].id, true);
});
document.querySelectorAll('#tlbar [data-win]').forEach(b => b.addEventListener('click', () => {
  tlWin = +b.dataset.win;
  document.querySelectorAll('#tlbar [data-win]').forEach(x => x.classList.toggle('on', x === b));
  drawTimeline();
}));
function setView(v){
  document.body.classList.toggle('tlmode', v === 'time');
  $('vTable').classList.toggle('on', v === 'table'); $('vTime').classList.toggle('on', v === 'time');
  $('vTable').setAttribute('aria-pressed', v === 'table'); $('vTime').setAttribute('aria-pressed', v === 'time');
  if (v === 'time') drawTimeline(); else { renderTable(true); }
}
$('vTable').onclick = () => setView('table');
$('vTime').onclick = () => setView('time');
addEventListener('resize', () => { renderTable(true); if (document.body.classList.contains('tlmode')) drawTimeline(); });

/* ---------------- polling ---------------- */

let tick = 0;
function poll(){
  api('/api/state?after='+last).then(s => {
    lastState = s;
    if (gen !== null && s.gen !== gen){ all = []; shown = []; last = 0; sel = null; gen = s.gen; return poll(); }
    gen = s.gen;
    $('ver').textContent = 'v'+s.version;
    $('demoBadge').style.display = s.demo ? '' : 'none';
    $('adminBadge').style.display = s.admin ? '' : 'none';
    $('dot').className = 'dot' + (s.running ? ' live' : '');
    $('statusText').innerHTML = s.running ? 'watching Windows' + (s.admin ? '' : ' · <b>no admin</b>: sign-ins hidden')
                                          : '<b>stopped</b>';
    $('toggle').textContent = s.running ? 'Stop' : 'Start';
    if (s.events.length){
      if (viewPaused) pending += s.events.length;
      for (const e of s.events) insert(e);
      // keep the page's copy bounded like the server's
      if (all.length > 20000){ all.splice(0, all.length - 20000); shown = all.filter(flt); }
      last = s.last;
      if (!viewPaused){ renderTable(true); followBottom(); renderTable(false); }
      renderInstalls();
      renderKinds();
      if (document.body.classList.contains('tlmode') && !$('tlbody').matches(':hover')) drawTimeline();
    } else if (!all.length) renderTable(true);
    $('pause').textContent = viewPaused ? (pending ? 'Resume ('+pending+')' : 'Resume') : 'Pause';
    $('pause').classList.toggle('on', viewPaused);
    $('sTot').textContent = all.length.toLocaleString();
    $('sRate').textContent = s.rate;
    $('sHigh').textContent = (s.sev.high || 0);
    drawSpark(s.per_minute);
    if (s.last > 0 && s.events.length === 3000) setTimeout(poll, 50);
    if (++tick % 5 === 1 || $('pSrc').classList.contains('on')) loadSources();
  }).catch(() => {
    $('dot').className = 'dot err';
    $('statusText').innerHTML = '<b>lost contact</b> with WinScope — is it still running?';
  });
}

/* ---------------- controls ---------------- */

$('find').addEventListener('input', applyFilter);
$('findClear').onclick = () => setFilter('');
$('fhelp').onclick = () => { const b = $('fhelpbox'); b.style.display = b.style.display === 'none' ? '' : 'none'; };
$('pause').onclick = () => {
  viewPaused = !viewPaused;
  if (!viewPaused){ pending = 0; renderTable(true); followBottom(); renderTable(false); }
  $('pause').textContent = viewPaused ? 'Resume' : 'Pause';
  $('pause').classList.toggle('on', viewPaused);
};
$('follow').onchange = () => { followBottom(); renderTable(false); };
$('toggle').onclick = () => api('/api/toggle', {method:'POST'}).then(poll);
$('clear').onclick = () => api('/api/clear', {method:'POST'}).then(() => {
  all = []; shown = []; sel = null;
  $('pEvent').innerHTML = '<div class="empty">Click a row to see everything about it.</div>';
  $('nEvent').classList.add('zero');
  renderTable(true); renderInstalls(); renderKinds(); poll();
});
$('export').onclick = () => {
  const q = v => '"'+String(v == null ? '' : v).replace(/"/g,'""')+'"';
  const lines = ['id,time,severity,kind,source,what,details'];
  for (const e of shown) lines.push([e.id, fmtTime(e.t, true), e.sev, e.kind, e.src, e.title, e.detail].map(q).join(','));
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([lines.join('\r\n')], {type:'text/csv'}));
  a.download = 'winscope-'+new Date().toISOString().slice(0,19).replace(/[T:]/g,'-')+'.csv';
  a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
};
function applyTheme(t){
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem('winscope-theme', t); } catch (e) {}
}
$('theme').onclick = () => {
  applyTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light');
  renderKinds(); if (document.body.classList.contains('tlmode')) drawTimeline();
  if (lastState) drawSpark(lastState.per_minute);
};
try { applyTheme(localStorage.getItem('winscope-theme') || 'dark'); } catch (e) {}
addEventListener('keydown', ev => {
  const inBox = ev.target === $('find');
  if (ev.key === 'Escape' && inBox){ setFilter(''); $('find').blur(); return; }
  if (inBox || ev.target.tagName === 'INPUT') return;
  if (ev.key === '/'){ ev.preventDefault(); $('find').focus(); }
  else if (ev.key === ' '){ ev.preventDefault(); $('pause').click(); }
  else if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp'){
    ev.preventDefault();
    let i = shown.findIndex(e => e.id === sel);
    i = i < 0 ? shown.length - 1 : i + (ev.key === 'ArrowDown' ? 1 : -1);
    if (shown[i]) select(shown[i].id, true);
  }
});

poll();
setInterval(poll, 1000);
setInterval(() => { if (document.body.classList.contains('tlmode') && !$('tlbody').matches(':hover')) drawTimeline(); }, 5000);
</script>
</body>
</html>
"""
