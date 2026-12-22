"""The dashboard page (single file: HTML, CSS, JS). Every value from the agent is
inserted with textContent, never as HTML: titles, command lines and log lines are
attacker-controlled. No external scripts or fonts (the CSP allows none): the chart is
drawn as inline SVG."""

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mcp-threatintel SOC Console</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--panel2:#1c2129;--ink:#e6edf3;--muted:#8b949e;--line:#30363d;--accent:#58a6ff;
--ok:#3fb950;--okbg:rgba(46,160,67,.15);--pend:#d29922;--pendbg:rgba(187,128,9,.15);--crit:#f85149;--critbg:rgba(248,81,73,.15);
--grey:#8b949e;--greybg:rgba(110,118,129,.18);--blue:#58a6ff;--bluebg:rgba(56,139,253,.15);--mono:ui-monospace,SFMono-Regular,Consolas,monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
a{color:var(--accent)}
code,.mono{font-family:var(--mono);font-size:12.5px}
/* header */
header{position:sticky;top:0;z-index:10;background:var(--bg);padding:14px 28px 0;border-bottom:1px solid var(--line)}
.top{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between}
.brand{font-size:20px;font-weight:700;white-space:nowrap}.brand .hl{color:var(--accent)}
.pills{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.pill{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--line);background:var(--panel);border-radius:999px;padding:4px 12px;font-size:12.5px;white-space:nowrap}
.dot{width:8px;height:8px;border-radius:50%;background:var(--grey)}.dot.up{background:var(--ok)}.dot.down{background:var(--crit)}
.pill.mode{font-weight:700;letter-spacing:.03em}
.pill.mode.dry{color:var(--pend);border-color:var(--pend)}.pill.mode.live{color:#fff;background:var(--crit);border-color:var(--crit)}
nav{display:flex;gap:4px;overflow-x:auto;margin-top:10px}
nav a{color:var(--muted);text-decoration:none;padding:10px 14px;border-bottom:2px solid transparent;white-space:nowrap;font-size:14.5px}
nav a:hover{color:var(--ink)}nav a.on{color:var(--ink);border-bottom-color:var(--accent)}
nav .count{display:inline-block;min-width:18px;text-align:center;font-size:11px;padding:0 5px;border-radius:999px;background:var(--pendbg);color:var(--pend);margin-left:4px}
#err{color:var(--crit);font-size:12px;padding:6px 28px 0}
main{padding:18px 28px 90px;max-width:1700px;margin:0 auto}
.page{display:none}.page.on{display:block}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;margin-bottom:18px}
.grid.k5{grid-template-columns:repeat(5,minmax(0,1fr))}.grid.one{grid-template-columns:1fr}
@media (max-width:1100px){.grid.k5{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:850px){.grid,.grid.k5{grid-template-columns:1fr}main,header{padding-left:14px;padding-right:14px}}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px 20px;min-width:0}
.card h2{font-size:16px;margin:0;font-weight:650}
.card .hd{display:flex;justify-content:space-between;gap:10px;align-items:baseline;margin-bottom:12px;flex-wrap:wrap}
.card .hd .sub{color:var(--muted);font-size:12.5px}
.kpi .lbl{color:var(--muted);font-size:12px;letter-spacing:.08em;text-transform:uppercase}
.kpi .val{font-size:32px;font-weight:700;margin:6px 0 2px;line-height:1.1}
.kpi .val.crit{color:var(--crit)}.kpi .val.pend{color:var(--pend)}.kpi .val.ok{color:var(--ok)}
.kpi .note{color:var(--muted);font-size:13px}
.kpi.click{cursor:pointer}.kpi.click:hover{border-color:var(--accent)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:8px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12.5px}
tr.hit td{background:rgba(248,81,73,.09)}
td.wrap{word-break:break-word}
.row{cursor:pointer}.row:hover td{background:var(--panel2)}
.badge{display:inline-block;font-size:11.5px;font-weight:600;border-radius:6px;padding:1px 8px;white-space:nowrap}
.b-ok{background:var(--okbg);color:var(--ok)}.b-pend{background:var(--pendbg);color:var(--pend)}
.b-crit{background:var(--critbg);color:var(--crit)}.b-grey{background:var(--greybg);color:var(--grey)}.b-blue{background:var(--bluebg);color:var(--blue)}
.sev{font-weight:700;text-transform:uppercase;font-size:11px;letter-spacing:.04em}
.sev.critical{color:var(--crit)}.sev.high{color:#ff7b72}.sev.medium{color:var(--pend)}.sev.low{color:var(--grey)}
.muted{color:var(--muted)}.empty{color:var(--muted);padding:10px 0}
.scroll{max-height:460px;overflow:auto}
button.b{font:inherit;font-size:13px;padding:6px 14px;border-radius:8px;border:1px solid var(--line);background:var(--panel2);color:var(--ink);cursor:pointer}
button.b:hover:not(:disabled){border-color:var(--accent)}button.b:disabled{opacity:.45;cursor:not-allowed}
button.approve{background:#238636;border-color:#2ea043;color:#fff;font-weight:600}
button.reject{color:var(--crit);border-color:rgba(248,81,73,.5);background:transparent;font-weight:600}
button.primary{background:var(--accent);border-color:var(--accent);color:#0d1117;font-weight:600}
button.mini{font:inherit;font-size:11px;padding:1px 8px;margin-left:6px;border-radius:999px;border:1px solid var(--crit);background:transparent;color:var(--crit);cursor:pointer}
input,select,textarea{font:inherit;font-size:13px;padding:7px 10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink)}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--accent)}
.controls{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
pre{white-space:pre-wrap;word-break:break-word;background:var(--bg);border:1px solid var(--line);padding:12px;border-radius:8px;font:12px/1.5 var(--mono);max-height:60vh;overflow:auto;margin:6px 0}
/* approval cards */
.appr{border:1px solid rgba(187,128,9,.65);background:rgba(187,128,9,.06);border-radius:10px;padding:14px 16px;margin-bottom:12px}
.appr .t{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.appr .why{margin:8px 0 4px}.appr .cmd{font:12.5px var(--mono);color:var(--muted);margin:6px 0 10px;word-break:break-all}
.appr .acts{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.appr .acts input{flex:1;min-width:180px}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;font-size:13px;margin:8px 0}
.kv div:nth-child(odd){color:var(--muted)}
/* audit + timeline */
.ev{display:flex;gap:12px;align-items:baseline;padding:8px 0;border-bottom:1px solid var(--line);font-size:13.5px}
.ev .tm{font:12.5px var(--mono);color:var(--muted);white-space:nowrap}
.src{font-family:var(--mono);font-size:12.5px}
.tag{display:inline-block;font-size:11px;border-radius:999px;padding:0 8px;margin-left:6px;background:var(--greybg);color:var(--grey)}
.tag.blocked{background:var(--critbg);color:var(--crit)}
.chart text{fill:var(--muted);font-size:11px;font-family:system-ui,sans-serif}
.chart .grid line{stroke:var(--line)}
.verdict{font-size:15px;font-weight:700;margin:8px 0}
dialog{border:1px solid var(--line);border-radius:12px;background:var(--panel);color:var(--ink);width:min(920px,94vw);padding:20px}
dialog::backdrop{background:rgba(0,0,0,.6)}
dialog h2{font-size:15px;margin:14px 0 8px}
/* AI chat bubble */
#ai-fab{position:fixed;right:24px;bottom:24px;width:60px;height:60px;border-radius:50%;border:0;cursor:pointer;z-index:30;
background:var(--accent);color:#0d1117;box-shadow:0 8px 24px rgba(0,0,0,.45);display:flex;align-items:center;justify-content:center;transition:transform .15s}
#ai-fab:hover{transform:scale(1.07)}#ai-fab svg{width:30px;height:30px}
#ai-dot{position:absolute;top:6px;right:6px;width:12px;height:12px;border-radius:50%;background:var(--crit);border:2px solid var(--bg);display:none}
#ai-panel{position:fixed;right:24px;bottom:96px;width:min(410px,calc(100vw - 32px));height:min(640px,calc(100vh - 120px));z-index:30;
background:var(--panel);border:1px solid var(--line);border-radius:16px;box-shadow:0 16px 48px rgba(0,0,0,.55);display:flex;flex-direction:column;overflow:hidden}
#ai-panel[hidden]{display:none}
.ai-head{background:linear-gradient(135deg,#1f6feb,#0b3d91);color:#fff;padding:16px;display:flex;gap:10px;align-items:center}
.ai-head .who{flex:1}.ai-head b{font-size:15px}.ai-head .sub{font-size:12px;opacity:.85}
.ai-avatar{width:38px;height:38px;border-radius:50%;background:rgba(255,255,255,.18);display:flex;align-items:center;justify-content:center}
.ai-avatar svg{width:22px;height:22px}
.ai-head button{background:rgba(255,255,255,.15);border:0;color:#fff;border-radius:8px;padding:5px 9px;cursor:pointer;font:inherit;font-size:12px}
.ai-head button:hover{background:rgba(255,255,255,.28)}
#ai-log{flex:1;overflow:auto;padding:14px;display:flex;flex-direction:column;gap:10px;background:var(--bg)}
.msg{max-width:88%;padding:9px 12px;border-radius:14px;white-space:pre-wrap;word-break:break-word;font-size:13px}
.msg.user{align-self:flex-end;background:#1f6feb;color:#fff;border-bottom-right-radius:4px}
.msg.assistant{align-self:flex-start;background:var(--panel2);border:1px solid var(--line);border-bottom-left-radius:4px}
.msg.error{align-self:center;color:var(--crit);font-size:12px;text-align:center}
.steps{margin-top:6px;display:flex;flex-wrap:wrap;gap:4px}
.step{font:11px var(--mono);background:var(--bluebg);color:var(--blue);border-radius:6px;padding:1px 6px}
.typing{align-self:flex-start;color:var(--muted);font-size:12px}
.typing span{display:inline-block;width:6px;height:6px;margin-right:3px;border-radius:50%;background:var(--muted);animation:blink 1.2s infinite}
.typing span:nth-child(2){animation-delay:.2s}.typing span:nth-child(3){animation-delay:.4s}
@keyframes blink{0%,80%,100%{opacity:.25}40%{opacity:1}}
.ai-quick{display:flex;gap:6px;flex-wrap:wrap;padding:8px 12px 0;background:var(--panel)}
.ai-quick button{font:inherit;font-size:12px;border:1px solid var(--accent);color:var(--accent);background:transparent;border-radius:999px;padding:3px 10px;cursor:pointer}
#ai-form{display:flex;gap:8px;padding:10px 12px 12px;background:var(--panel);border-top:1px solid var(--line)}
#ai-in{flex:1;resize:none;max-height:120px}
#ai-send{border:0;background:var(--accent);color:#0d1117;font-weight:600;border-radius:8px;padding:0 14px;cursor:pointer;font:inherit}
#ai-send:disabled{opacity:.5;cursor:default}
.ai-foot{font-size:11px;color:var(--muted);text-align:center;padding:0 0 8px;background:var(--panel)}
@media print{header,nav,#ai-fab,#ai-panel,.noprint{display:none!important}.page{display:none!important}#p-reports{display:block!important}
body{background:#fff;color:#000}.card{border:0}pre{border:0;max-height:none;color:#000;background:#fff}}
</style>
</head>
<body>
<header>
  <div class="top">
    <div class="brand">mcp-<span class="hl">threatintel</span> SOC Console</div>
    <div class="pills">
      <span class="pill"><span class="dot" id="h-mcp"></span>MCP server</span>
      <span class="pill"><span class="dot" id="h-agent"></span>Host agent</span>
      <span class="pill"><span class="dot" id="h-llm"></span><span id="h-llm-name">Qwen · llama.cpp</span></span>
      <span class="pill" id="h-feeds">Feeds: -</span>
      <span class="pill" id="h-target">Target: -</span>
      <span class="pill mode" id="h-mode">-</span>
    </div>
  </div>
  <nav id="nav">
    <a href="#overview">Overview</a><a href="#intel">Threat Intel</a><a href="#host">Host Detection</a>
    <a href="#approvals">Approvals<span class="count" id="n-appr">0</span></a><a href="#actions">Actions</a>
    <a href="#audit">Audit log</a><a href="#agent">Agent activity</a><a href="#reports">Reports</a><a href="#settings">Settings</a>
  </nav>
</header>
<div id="err"></div>
<main>
<!-- ============ 1. OVERVIEW ============ -->
<section class="page" id="p-overview">
  <div class="grid k5">
    <div class="card kpi"><div class="lbl">IOCs in cache</div><div class="val" id="k-iocs">-</div><div class="note" id="k-iocs-n">-</div></div>
    <div class="card kpi click" data-go="host"><div class="lbl">Host matches 24 h</div><div class="val crit" id="k-match">-</div><div class="note">connections, DNS, files, processes</div></div>
    <div class="card kpi click" data-go="approvals"><div class="lbl">Pending approvals</div><div class="val pend" id="k-pend">-</div><div class="note">awaiting analyst</div></div>
    <div class="card kpi click" data-go="actions"><div class="lbl">Actions applied</div><div class="val ok" id="k-applied">-</div><div class="note" id="k-rolled">-</div></div>
    <div class="card kpi click" data-go="host"><div class="lbl">SSH failures 24 h</div><div class="val" id="k-ssh">-</div><div class="note" id="k-ssh-n">-</div></div>
  </div>
  <div class="grid">
    <div class="card"><div class="hd"><h2>SSH failed logins</h2><span class="sub">last 12 h, per hour</span></div><div id="ssh-chart" class="chart"></div></div>
    <div class="card"><div class="hd"><h2>Pending approvals</h2><span class="sub">approve or reject outside the agent</span></div><div id="o-appr"></div></div>
  </div>
  <div class="grid one">
    <div class="card"><div class="hd"><h2>Alerts</h2><span class="sub">click one for evidence, source and AI analysis</span></div><div id="o-alerts" class="scroll"></div></div>
  </div>
  <div class="grid">
    <div class="card"><div class="hd"><h2>Top malicious sources</h2><span class="sub">IPs and domains seen on the host</span></div><div id="o-top"></div></div>
    <div class="card"><div class="hd"><h2>Actions and rollback</h2><span class="sub">full lifecycle</span></div><div id="o-actions"></div></div>
  </div>
  <div class="grid">
    <div class="card"><div class="hd"><h2>Timeline</h2><span class="sub">detection → proposal → approval → execution → rollback</span></div><div id="o-audit"></div></div>
    <div class="card"><div class="hd"><h2>Feed health</h2><span class="sub">poller → SQLite cache</span></div><div id="o-feeds"></div></div>
  </div>
</section>

<!-- ============ 2. THREAT INTEL ============ -->
<section class="page" id="p-intel">
  <div class="grid">
    <div class="card"><div class="hd"><h2>IOC lookup</h2><span class="sub">IP, domain, hash, URL or CVE · read-only cache</span></div>
      <form class="controls" id="s-form"><input id="s-q" placeholder="e.g. 9.9.9.9, evil.example, sha256, CVE-2024-3400" style="flex:1;min-width:240px" autocomplete="off">
        <button class="b primary" type="submit">Search</button></form>
      <div id="s-out" class="muted">The verdict, the matching feeds and the lookup time appear here.</div></div>
    <div class="card"><div class="hd"><h2>Password breach check</h2><span class="sub">HIBP k-anonymity</span></div>
      <form class="controls" id="hibp-form"><input id="hibp-pw" type="password" placeholder="password to check" style="flex:1;min-width:200px" autocomplete="off">
        <button class="b primary" type="submit">Check</button></form>
      <div id="hibp-out" class="muted">The password is hashed (SHA-1) in this browser. Only the first 5 characters of the hash are sent; the match is done here.</div></div>
  </div>
  <div class="grid one"><div class="card"><div class="hd"><h2>Feed health</h2><span class="sub" id="i-stats"></span></div><div id="i-feeds"></div></div></div>
  <div class="grid">
    <div class="card"><div class="hd"><h2>Recent threats</h2><span class="sub">added in the last 24 h</span></div><div id="i-recent" class="scroll"></div></div>
    <div class="card"><div class="hd"><h2>Latest CISA KEV</h2><span class="sub">known exploited vulnerabilities</span></div><div id="i-kev" class="scroll"></div></div>
  </div>
</section>

<!-- ============ 3. HOST DETECTION ============ -->
<section class="page" id="p-host">
  <div class="grid one"><div class="card"><div class="hd"><h2>Connections matching an IOC</h2>
      <span class="controls" style="margin:0"><span class="sub" id="c-when"></span><button class="b" id="c-go">Refresh</button></span></div>
    <div id="c-out" class="muted">Live and sampled connections of the last 10 minutes whose remote IP is in a threat feed (red rows).</div></div></div>
  <div class="grid one"><div class="card"><div class="hd"><h2>Global scan</h2>
      <span class="controls" style="margin:0"><span class="sub">connections, DNS, files, process command lines, SSH</span><button class="b primary" id="g-go">Run global scan</button></span></div>
    <div id="g-out" class="muted">Findings appear here, most severe first.</div></div></div>
  <div class="grid">
    <div class="card"><div class="hd"><h2>SSH / auth log</h2><span class="sub" id="ssh-src">last 15 min</span></div><div id="ssh-table"></div></div>
    <div class="card"><div class="hd"><h2>Port scans</h2><span class="sub">last hour</span></div><div id="scans"></div></div>
  </div>
</section>

<!-- ============ 4. APPROVALS ============ -->
<section class="page" id="p-approvals">
  <div class="grid one"><div class="card"><div class="hd"><h2>Approvals queue</h2><span class="sub" id="a-mode"></span></div><div id="a-list"></div></div></div>
</section>

<!-- ============ 5. ACTIONS ============ -->
<section class="page" id="p-actions">
  <div class="grid one"><div class="card"><div class="hd"><h2>All actions</h2>
      <span class="controls" style="margin:0"><select id="act-filter"><option value="">all statuses</option><option>pending</option><option>executed</option><option>rolled_back</option><option>rejected</option><option>failed</option><option>expired</option></select></span></div>
    <div id="act-table" class="scroll"></div></div></div>
  <div class="grid one"><div class="card"><div class="hd"><h2>Blocklist</h2><span class="sub">add an IP (firewall) or a domain (DNS sinkhole) · validated by the agent</span></div>
    <form class="controls" id="bl-form"><input id="bl-target" placeholder="IPv4 address or domain" autocomplete="off" required style="min-width:220px">
      <input id="bl-hours" type="number" min="1" value="24" style="width:80px" title="hours (IP blocks)"><span class="muted">h</span>
      <input id="bl-reason" placeholder="reason (kept in the audit trail)" autocomplete="off" style="flex:1;min-width:220px">
      <button class="b primary" type="submit">Add to blocklist</button></form></div></div>
  <div class="grid">
    <div class="card"><div class="hd"><h2>Firewall blocks</h2><span class="sub">nftables · inet threatintel</span></div><div id="st-fw"></div></div>
    <div class="card"><div class="hd"><h2>DNS sinkholes</h2><span class="sub">/etc/hosts</span></div><div id="st-dns"></div></div>
  </div>
  <div class="grid">
    <div class="card"><div class="hd"><h2>Quarantined files</h2><span class="sub">locked, restorable</span></div><div id="st-q"></div></div>
    <div class="card"><div class="hd"><h2>Locked accounts</h2><span class="sub">password and SSH keys refused</span></div><div id="st-u"></div></div>
  </div>
</section>

<!-- ============ 6. AUDIT ============ -->
<section class="page" id="p-audit">
  <div class="grid one"><div class="card"><div class="hd"><h2>Audit log</h2><span class="sub">append-only, written by the host agent</span></div>
    <div class="controls"><input id="au-q" placeholder="search (target, actor, details...)" style="flex:1;min-width:220px">
      <select id="au-event"><option value="">all events</option></select><select id="au-actor"><option value="">all actors</option></select>
      <button class="b" id="au-csv">Export CSV</button><button class="b" id="au-json">Export JSON</button></div>
    <div id="au-table" class="scroll" style="max-height:70vh"></div></div></div>
</section>

<!-- ============ 7. AGENT ACTIVITY ============ -->
<section class="page" id="p-agent">
  <div class="grid one"><div class="card"><div class="hd"><h2>AI investigations</h2><span class="sub">what the model concluded and decided, per alert</span></div><div id="ag-inv"></div></div></div>
  <div class="grid">
    <div class="card"><div class="hd"><h2>Proposed vs executed</h2><span class="sub">actions requested by the AI (MCP channel)</span></div><div id="ag-acts" class="scroll"></div></div>
    <div class="card"><div class="hd"><h2>Chat transcript</h2><span class="sub">this browser tab · tools called and answers</span></div><div id="ag-chat" class="scroll"></div></div>
  </div>
</section>

<!-- ============ 8. REPORTS ============ -->
<section class="page" id="p-reports">
  <div class="grid one"><div class="card"><div class="hd"><h2>Incident report</h2><span class="sub">facts from the agent's records plus the saved AI analyses, labelled</span></div>
    <div class="controls noprint">Incident # <input id="r-inc" type="number" min="0" placeholder="all" style="width:90px"> or last
      <input id="r-hours" type="number" min="1" value="24" style="width:80px"> hours
      <button class="b primary" id="r-go">Generate</button><button class="b" id="r-dl" disabled>Download .md</button><button class="b" id="r-pdf" disabled>Print / save as PDF</button></div>
    <pre id="report" class="muted">Choose a range and generate.</pre></div></div>
</section>

<!-- ============ 9. SETTINGS ============ -->
<section class="page" id="p-settings">
  <div class="grid">
    <div class="card"><div class="hd"><h2>Response mode</h2></div><div id="set-mode"></div></div>
    <div class="card"><div class="hd"><h2>Governance</h2><span class="sub">read-only view</span></div><div id="set-gov"></div></div>
  </div>
  <div class="grid one"><div class="card"><div class="hd"><h2>Detection components</h2></div><div id="set-comp"></div></div></div>
</section>
</main>

<dialog id="dlg"><div id="dlg-body"></div><div style="text-align:right;margin-top:14px"><button class="b" id="dlg-close">Close</button></div></dialog>

<button id="ai-fab" aria-label="Chat with the AI analyst" title="Chat with the AI analyst">
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12z"/><path d="M8.5 11h.01M12 11h.01M15.5 11h.01"/></svg>
  <span id="ai-dot"></span>
</button>
<div id="ai-panel" hidden>
  <div class="ai-head">
    <div class="ai-avatar"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="7" width="16" height="12" rx="3"/><path d="M12 3v4M9 12h.01M15 12h.01M9 16h6"/></svg></div>
    <div class="who"><b>AI analyst</b><div class="sub">local model · <span id="ai-state">ready</span></div></div>
    <button id="ai-new" title="Start a new conversation">New chat</button>
    <button id="ai-close" aria-label="Close">&#x2715;</button>
  </div>
  <div id="ai-log"></div>
  <div class="ai-quick" id="ai-quick"></div>
  <form id="ai-form"><textarea id="ai-in" rows="2" placeholder="Ask about an alert, an IP, a CVE... (Enter to send)"></textarea><button id="ai-send" type="submit">Send</button></form>
  <div class="ai-foot">Response actions the AI calls are executed after validation (AI mode).</div>
</div>

<script>
"use strict";
const TOKEN = "__TOKEN__";
const REVERSIBLE = new Set(["block_ip", "sinkhole_domain", "quarantine_file", "block_feed_c2", "lock_user"]);
const S = {o: null, actions: [], audit: [], feeds: null, ssh: null, sshAct: null, health: null};
let reportText = "";

// ---------- helpers ----------
async function api(path, opts = {}) {
  const r = await fetch(path, {...opts, headers: {"X-Dashboard-Token": TOKEN, "Content-Type": "application/json"}});
  const ct = r.headers.get("content-type") || "";
  if (ct.startsWith("text/plain") && r.ok) return r.text();
  const j = await r.json().catch(() => ({error: "bad response"}));
  if (!r.ok || (j && j.error && typeof j.error === "string" && !Array.isArray(j))) throw new Error(j.error || r.status);
  return j;
}
function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") e.className = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) { if (k === null || k === undefined || k === false) continue; e.append(k instanceof Node ? k : document.createTextNode(String(k))); }
  return e;
}
function svg(tag, attrs = {}, ...kids) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  for (const k of kids.flat()) if (k !== null && k !== undefined) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
}
const $ = id => document.getElementById(id);
const fmt = n => (typeof n === "number" ? n.toLocaleString("en-US") : n ?? "-");
const t = iso => iso ? String(iso).slice(0, 19).replace("T", " ") : "-";
const hm = iso => iso ? String(iso).slice(11, 19) : "-";
function ago(iso) {
  if (!iso) return "never";
  const str = String(iso).trim().replace(/\s*UTC$/i, "").replace(" ", "T");
  const s = Math.round((Date.now() - new Date(str + (/[zZ]$|[+-]\d\d:?\d\d$/.test(str) || !/T\d/.test(str) ? "" : "Z"))) / 1000);
  if (isNaN(s)) return t(iso);
  if (s < 90) return `${Math.max(s, 0)} s ago`; if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 172800) return `${Math.round(s / 3600)} h ago`; return `${Math.round(s / 86400)} d ago`;
}
function left(iso) {
  if (!iso) return "no expiry";
  const s = Math.round((new Date(iso) - new Date()) / 1000);
  if (s <= 0) return "expiring";
  const h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60);
  return h ? `${h} h ${m} min left` : `${m} min ${s % 60} s left`;
}
function table(headers, rows) {
  if (!rows.length) return el("div", {class: "empty"}, "Nothing here.");
  return el("table", {}, el("thead", {}, el("tr", {}, headers.map(h => el("th", {}, h)))), el("tbody", {}, rows));
}
const sev = s => el("span", {class: "sev " + s}, s);
const STATUS = {executed: "b-ok", approved: "b-ok", ok: "b-ok", pending: "b-pend", proposed: "b-pend", rolled_back: "b-grey",
                expired: "b-grey", rejected: "b-crit", failed: "b-crit", error: "b-crit"};
const badge = (s, cls) => el("span", {class: "badge " + (cls || STATUS[s] || "b-blue")}, String(s).replace("_", " "));
function err(e) { $("err").textContent = e ? String(e.message || e) : ""; }

// ---------- navigation ----------
const PAGES = ["overview", "intel", "host", "approvals", "actions", "audit", "agent", "reports", "settings"];
function go() {
  const p = PAGES.includes(location.hash.slice(1)) ? location.hash.slice(1) : "overview";
  PAGES.forEach(x => $("p-" + x).classList.toggle("on", x === p));
  document.querySelectorAll("#nav a").forEach(a => a.classList.toggle("on", a.getAttribute("href") === "#" + p));
  if (p === "intel") loadIntel();
  if (p === "host") { refreshSsh(); if (!$("c-out").dataset.loaded) loadConnections(); }
  if (p === "actions" || p === "agent") loadActions();
  if (p === "audit") loadAudit();
}
window.addEventListener("hashchange", go);
document.querySelectorAll("[data-go]").forEach(c => c.addEventListener("click", () => { location.hash = c.dataset.go; }));

// ---------- actions (approve / reject / rollback) ----------
async function doAction(id, verb, comment) {
  let body = {};
  if (verb === "reject") {
    const r = comment !== undefined ? comment : prompt(`Reject action #${id}: reason?`, "false positive");
    if (r === null) return; body.reason = r || "rejected on dashboard";
  }
  if (verb === "approve" && !confirm(`Approve action #${id}? The host agent executes it at once.`)) return;
  if (verb === "rollback" && !confirm(`Undo action #${id}?`)) return;
  try { await api(`/api/actions/${id}/${verb}`, {method: "POST", body: JSON.stringify(body)}); err(); refresh(); loadActions(); }
  catch (e) { err(e); }
}
function impact(a) {
  const p = a.params || {};
  switch (a.type) {
    case "block_ip": return `nft add element inet threatintel blocklist { ${p.ip || a.target} }   (in and out, ${p.ttl || "default"} ${p.ttl ? "h" : "TTL"})`;
    case "block_feed_c2": return `nft add element inet threatintel blocklist { ${(p.ips || []).slice(0, 4).join(", ")}${(p.ips || []).length > 4 ? ", ..." : ""} }`;
    case "sinkhole_domain": return `append to /etc/hosts: 0.0.0.0 ${p.domain || a.target}   (tagged threatintel)`;
    case "quarantine_file": return `move ${p.path || a.target} -> /var/lib/threatintel/responder/quarantine/ (locked, restorable)`;
    case "kill_process": return `terminate PID ${p.pid || a.target}${p.name ? " (" + p.name + ")" : ""}   IRREVERSIBLE`;
    case "lock_user": return `lock account ${p.user || a.target}: password locked, SSH keys refused (reversible)`;
    default: return a.target;
  }
}
function approvalCard(a, full) {
  const comment = el("input", {placeholder: "comment (kept in the audit trail)"});
  const age = Math.max(0, Math.round((Date.now() - new Date(a.created_at)) / 60000));
  return el("div", {class: "appr"},
    el("div", {class: "t"}, badge(a.type, "b-pend"), el("span", {class: "mono"}, a.target), a.dry_run ? badge("dry-run", "b-grey") : null),
    el("div", {class: "why"}, a.reason || "-"),
    full ? el("div", {class: "kv"},
      el("div", {}, "Requested by"), el("div", {}, a.requested_by || "-"),
      el("div", {}, "Created"), el("div", {}, `${t(a.created_at)} (${age} min ago)`),
      el("div", {}, "Validation"), el("div", {}, badge("passed", "b-ok"), el("span", {class: "muted"}, " format, allowlist and protected targets were checked when the action was created; checked again before execution")),
      el("div", {}, "Left pending"), el("div", {}, a.left_pending || "the decision is the analyst's")) : null,
    el("div", {class: "cmd"}, "$ " + impact(a)),
    el("div", {class: "acts"},
      el("button", {class: "b approve", onclick: () => doAction(a.id, "approve")}, "Approve"),
      el("button", {class: "b reject", onclick: () => doAction(a.id, "reject", comment.value || undefined)}, "Reject"),
      full ? comment : el("span", {class: "muted"}, `#${a.id} · ${age} min ago`)));
}

// ---------- attack source ----------
const originCache = new Map();
let blockedIps = new Set(), blockedDomains = new Set();
const needsOrigin = a => /^(account_|integrity_)/.test(a.kind || "");
const proc = d => d.process ? `${d.process}${d.pid ? " (PID " + d.pid + ")" : ""}` : (d.pid ? `PID ${d.pid}` : "");
function sourceOf(a) {
  const d = a.detail || {};
  if (d.remote_ip) return {ip: d.remote_ip, text: d.remote_ip + (d.remote_port ? ":" + d.remote_port : ""), note: "outbound" + (proc(d) ? " from " + proc(d) : " connection")};
  if (d.src_ip) return {ip: d.src_ip, text: d.src_ip, note: "inbound scan"};
  if (d.ip) return {ip: d.ip, text: d.ip, note: /^ssh/.test(a.kind || "") ? "SSH logins" : ""};
  if (d.domain) return {domain: d.domain, text: d.domain, note: "DNS lookup on the server"};
  if (needsOrigin(a)) return originCache.get(a.id) || {text: "...", note: "reading the system log"};
  if (proc(d)) return {text: proc(d), note: d.user ? "user " + d.user : ""};
  if (d.path) return {text: d.path, note: "file on the server"};
  return {text: "-", note: ""};
}
function originOf(full) {
  const co = ((full.detail || {}).evidence || {}).change_origin;
  if (!co) return {text: "unknown", note: "no origin recorded"};
  const m = (co.made_by || [])[0];
  if (!m) return {text: "unknown", note: "no log record of who did it (suspicious)"};
  return {ip: m.from_ip || undefined, allowlisted: !!m.from_allowlisted, text: (m.user || "root") + (m.from_ip ? " from " + m.from_ip : " (local console)"),
          note: (m.via || "") + (m.from_allowlisted ? " · analyst PC" : "")};
}
async function fillOrigins(list) {
  const todo = list.filter(a => needsOrigin(a) && !originCache.has(a.id)).slice(0, 5);
  for (const a of todo) {
    try { originCache.set(a.id, originOf(await api(`/api/alerts/${a.id}`))); } catch (e) { originCache.set(a.id, {text: "unknown", note: ""}); }
  }
  if (todo.length && S.o) renderAlerts(S.o.alerts);
}
function sourceCell(a) {
  const s = sourceOf(a);
  const blocked = (s.ip && blockedIps.has(s.ip)) || (s.domain && blockedDomains.has(s.domain));
  const cell = el("td", {class: "wrap"}, el("span", {class: "src"}, s.text));
  if (blocked) cell.append(el("span", {class: "tag blocked"}, "blocked"));
  else if (s.allowlisted) cell.append(el("span", {class: "tag"}, "allowlisted"));
  else if (s.ip || s.domain) cell.append(el("button", {class: "mini", title: "Add to the blocklist",
    onclick: ev => { ev.stopPropagation(); addBlock(s.ip || s.domain, `source of alert #${a.id}: ${a.title}`.slice(0, 200)); }}, "Block"));
  if (s.note) cell.append(el("div", {class: "muted", style: "font-size:12px"}, s.note));
  return cell;
}
function handledBy(a) {
  const route = (a.detail || {}).route;
  if (route === "rules") return badge("rules", "b-blue");
  if (route === "ai") return a.resolution ? badge("AI: " + a.resolution, "b-blue") : badge("AI: queued", "b-pend");
  return a.resolution ? badge(a.resolution, "b-grey") : "-";
}
function renderAlerts(list) {
  $("o-alerts").replaceChildren(table(["#", "Time", "Severity", "Alert", "Source of the attack", "Incident", "Handled by"], list.map(a =>
    el("tr", {class: "row" + ((a.detail || {}).ioc_matches ? " hit" : ""), onclick: () => openAlert(a.id)},
      el("td", {}, a.id), el("td", {class: "muted mono"}, t(a.ts)), el("td", {}, sev(a.severity)),
      el("td", {class: "wrap"}, a.title, a.occurrences > 1 ? el("span", {class: "muted"}, ` (seen ${a.occurrences}x)`) : null),
      sourceCell(a), el("td", {class: "muted"}, a.incident_id ? `#${a.incident_id} ${a.incident_event || ""}` : "-"),
      el("td", {}, handledBy(a))))));
}
function topSources(alerts) {
  const n = new Map();
  for (const a of alerts) {
    const d = a.detail || {};
    if (!d.ioc_matches && !/scan|brute|ssh/.test(a.kind || "")) continue;
    const s = sourceOf(a), key = s.ip || s.domain;
    if (!key) continue;
    const cur = n.get(key) || {key, kind: s.ip ? "IP" : "domain", hits: 0, ioc: (d.ioc || "").slice(0, 60), last: a.ts};
    cur.hits += a.occurrences || 1; n.set(key, cur);
  }
  const top = [...n.values()].sort((x, y) => y.hits - x.hits).slice(0, 5);
  $("o-top").replaceChildren(table(["Source", "Type", "Seen", "Feed match", ""], top.map(x => el("tr", {class: "hit"},
    el("td", {class: "src"}, x.key), el("td", {class: "muted"}, x.kind), el("td", {}, `${x.hits}x`), el("td", {class: "wrap muted"}, x.ioc || "behavior"),
    el("td", {}, (blockedIps.has(x.key) || blockedDomains.has(x.key)) ? el("span", {class: "tag blocked"}, "blocked") : null)))));
}

// ---------- blocklist ----------
const BLOCK = {block_ip: "st-fw", block_feed_c2: "st-fw", sinkhole_domain: "st-dns", quarantine_file: "st-q", lock_user: "st-u"};
function renderState(active) {
  blockedIps = new Set(); blockedDomains = new Set();
  const groups = {"st-fw": [], "st-dns": [], "st-q": [], "st-u": []};
  for (const a of active) {
    const p = a.params || {};
    if (a.type === "block_ip") blockedIps.add(p.ip || a.target);
    if (a.type === "block_feed_c2") (p.ips || []).forEach(ip => blockedIps.add(ip));
    if (a.type === "sinkhole_domain") blockedDomains.add(p.domain || a.target);
    if (BLOCK[a.type]) groups[BLOCK[a.type]].push(a);
  }
  for (const [id, list] of Object.entries(groups)) $(id).replaceChildren(table(["#", "Target", "By", "Expires", ""], list.map(a => el("tr", {},
    el("td", {}, a.id), el("td", {class: "wrap"}, el("span", {class: "src"}, a.target), a.dry_run ? badge("dry-run", "b-grey") : null,
      el("div", {class: "muted", style: "font-size:12px"}, (a.reason || "").slice(0, 120))),
    el("td", {class: "muted"}, a.approved_by || "-"), el("td", {class: "muted"}, a.type === "sinkhole_domain" ? "until removed" : left(a.expires_at)),
    el("td", {}, el("button", {class: "b", onclick: () => doAction(a.id, "rollback")}, a.type === "lock_user" ? "Unlock" : a.type === "quarantine_file" ? "Restore" : "Unblock"))))));
}
async function addBlock(target, reason, hours) {
  target = String(target || "").trim();
  if (!target) return;
  if (!confirm(`Add ${target} to the blocklist?\n\nIt is executed on the server at once (after validation).`)) return;
  try {
    const r = await api("/api/block", {method: "POST", body: JSON.stringify({target, reason, hours: hours || 24})});
    err(); refresh(); loadActions();
    if (r.status === "rejected") alert(`Refused by the agent: ${r.error || r.next_step || "validation / allowlist"}`);
  } catch (e) { err(e); alert(String(e.message || e)); }
}
$("bl-form").addEventListener("submit", ev => {
  ev.preventDefault();
  addBlock($("bl-target").value, $("bl-reason").value, Number($("bl-hours").value) || 24).then(() => { $("bl-target").value = ""; $("bl-reason").value = ""; });
});

// ---------- overview ----------
function renderHeader() {
  const o = S.o, h = S.health || {}, st = o ? o.status : null;
  $("h-mcp").className = "dot " + (h.mcp ? "up" : "down");
  $("h-agent").className = "dot " + (o ? "up" : "down");
  $("h-llm").className = "dot " + (h.llm ? "up" : "down");
  $("h-llm-name").textContent = (h.llm_model ? h.llm_model.split("-").slice(0, 2).join(" ") : "Qwen") + " · llama.cpp";
  $("h-target").textContent = "Target: " + (h.target || "-");
  const intelAt = st && st.intel ? st.intel.received_at : null;
  const lastSync = S.feeds ? S.feeds.feeds.map(f => f.last_sync).sort().pop() : null;
  $("h-feeds").textContent = "Feeds synced " + ago(lastSync || intelAt);
  const m = $("h-mode");
  if (st) { m.textContent = st.dry_run ? "DRY-RUN" : "LIVE"; m.className = "pill mode " + (st.dry_run ? "dry" : "live"); }
}
function renderOverview() {
  const o = S.o; if (!o) return;
  const st = o.status, d = st.decision || {};
  const idx = st.indicators_indexed || {};
  const total = S.feeds ? (S.feeds.stats.iocs + S.feeds.stats.local_iocs) : Object.values(idx).reduce((a, b) => a + (typeof b === "number" ? b : 0), 0);
  $("k-iocs").textContent = fmt(total);
  $("k-iocs-n").textContent = S.feeds ? `${fmt(S.feeds.stats.pulses)} pulses · ${fmt(S.feeds.stats.vulnerabilities)} CVEs` : "indicators on the agent";
  const dayAgo = Date.now() - 86400000;
  $("k-match").textContent = o.alerts.filter(a => (a.detail || {}).ioc_matches && new Date(a.ts) > dayAgo).length;
  $("k-pend").textContent = o.pending.length; $("n-appr").textContent = o.pending.length;
  $("k-applied").textContent = o.active.length;
  const rolled = S.actions.filter(a => a.status === "rolled_back").length;
  $("k-rolled").textContent = S.actions.length ? `${rolled} rolled back` : "currently in force";
  if (S.ssh) { $("k-ssh").textContent = fmt(S.ssh.failures_24h); $("k-ssh-n").textContent = `from ${S.ssh.sources_24h} source IP${S.ssh.sources_24h === 1 ? "" : "s"}`; }
  // pending approvals
  $("o-appr").replaceChildren(...(o.pending.length ? o.pending.slice(0, 3).map(a => approvalCard(a, false))
    : [el("div", {class: "empty"}, d.mode === "ai" || st.decision ? "No action is waiting. Decision mode: " + (d.mode || "ai") + " — clear-cut responses run automatically." : "No action is waiting.")]));
  renderState(o.active);
  renderAlerts(o.alerts); topSources(o.alerts);
  const recent = (S.actions.length ? S.actions : o.active).slice(0, 7);
  $("o-actions").replaceChildren(table(["ID", "Action", "Target", "Status", ""], recent.map(a => el("tr", {},
    el("td", {class: "mono"}, a.id), el("td", {}, a.type), el("td", {class: "wrap src"}, String(a.target).slice(0, 60)), el("td", {}, badge(a.status)),
    el("td", {}, rollbackBtn(a))))));
  $("o-audit").replaceChildren(...(o.audit.length ? o.audit.slice(0, 9).map(auditLine) : [el("div", {class: "empty"}, "Nothing yet.")]));
  renderFeeds("o-feeds", true);
  fillOrigins(o.alerts);
}
function rollbackBtn(a) {
  if (a.status !== "executed" || a.type === "rollback") return null;
  if (!REVERSIBLE.has(a.type)) return el("span", {class: "muted", title: "A killed process cannot be brought back: there is nothing to roll back."}, "no rollback");
  return el("button", {class: "b", onclick: () => doAction(a.id, "rollback")}, "Rollback");
}
const EVENT_CLS = {created: "b-pend", proposed: "b-pend", approved: "b-blue", executed: "b-ok", rolled_back: "b-grey", rollback_executed: "b-grey",
                   rejected: "b-crit", failed: "b-crit", expired: "b-grey"};
function auditLine(e) {
  const det = e.details || {};
  const what = [e.action_id ? `#${e.action_id}` : null, det.type, det.target ? String(det.target).slice(0, 50) : null].filter(Boolean).join(" ");
  return el("div", {class: "ev"}, el("span", {class: "tm"}, hm(e.ts)), badge(e.event, EVENT_CLS[e.event] || "b-blue"),
    el("span", {class: "wrap"}, `${what || ""} by ${e.actor}`));
}
function renderChart() {
  const box = $("ssh-chart"); if (!S.ssh) { box.textContent = "loading..."; return; }
  const vals = S.ssh.failures.slice().reverse();           // oldest -> newest
  const W = 640, H = 250, L = 44, R = 12, T = 16, B = 30, max = Math.max(10, ...vals);
  const nice = Math.pow(10, Math.floor(Math.log10(max))), top = Math.ceil(max / nice) * nice;
  const x = i => L + i * (W - L - R) / (vals.length - 1), y = v => T + (H - T - B) * (1 - v / top);
  const g = svg("g", {class: "grid"});
  for (let k = 0; k <= 4; k++) { const v = top * k / 4; g.append(svg("line", {x1: L, x2: W - R, y1: y(v), y2: y(v)}), svg("text", {x: L - 8, y: y(v) + 4, "text-anchor": "end"}, fmt(Math.round(v)))); }
  const pts = vals.map((v, i) => `${x(i)},${y(v)}`).join(" ");
  const labels = vals.map((_, i) => i % 3 === 0 || i === vals.length - 1 ? svg("text", {x: x(i), y: H - 8, "text-anchor": "middle"}, i === vals.length - 1 ? "now" : `-${vals.length - 1 - i} h`) : null);
  const peak = vals.indexOf(Math.max(...vals));
  const note = S.ssh.brute_force_ips.length && vals[peak] > 0
    ? svg("text", {x: Math.min(x(peak), W - 150), y: Math.max(y(vals[peak]) - 10, T + 10), "text-anchor": "middle", style: "fill:#ff7b72;font-size:12px"}, "brute force from " + S.ssh.brute_force_ips.slice(0, 2).join(", ")) : null;
  box.replaceChildren(svg("svg", {viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img", "aria-label": "SSH failed logins per hour"}, g,
    svg("polygon", {points: `${x(0)},${y(0)} ${pts} ${x(vals.length - 1)},${y(0)}`, fill: "rgba(248,81,73,.18)"}),
    svg("polyline", {points: pts, fill: "none", stroke: "#f85149", "stroke-width": 2.2, "stroke-linejoin": "round"}),
    vals.map((v, i) => svg("circle", {cx: x(i), cy: y(v), r: 2.6, fill: "#f85149"}, svg("title", {}, `${v} failed logins, ${vals.length - 1 - i} h ago`))),
    labels, note));
}
function renderFeeds(target, short) {
  const f = S.feeds;
  if (!f) { $(target).replaceChildren(el("div", {class: "empty"}, "Cache not readable yet.")); return; }
  const rows = f.feeds.map(x => el("tr", {},
    el("td", {}, x.source), el("td", {class: "mono"}, fmt(x.records_total || (x.source === "cisa_kev" ? f.stats.vulnerabilities : x.source === "otx" ? f.stats.pulses : 0))), el("td", {class: "muted"}, ago(x.last_sync)),
    el("td", {}, badge(x.status === "ok" ? "OK" : x.status, x.status === "ok" ? "b-ok" : x.status === "disabled" ? "b-grey" : "b-crit"),
      !short && x.error_message ? el("div", {class: "muted", style: "font-size:12px"}, x.error_message.slice(0, 160)) : null)));
  rows.push(el("tr", {}, el("td", {}, "HIBP (k-anonymity)"), el("td", {class: "mono"}, "n/a"), el("td", {class: "muted"}, "on demand"), el("td", {}, badge("OK", "b-ok"))));
  $(target).replaceChildren(table(["Feed", "Records", "Last update", "Status"], rows));
}

// ---------- threat intel ----------
async function loadIntel() {
  renderFeeds("i-feeds", false);
  if (S.feeds) $("i-stats").textContent = `${fmt(S.feeds.stats.iocs)} IOCs · ${fmt(S.feeds.stats.pulses)} pulses · ${fmt(S.feeds.stats.vulnerabilities)} CVEs · ${fmt(S.feeds.stats.local_iocs)} lab IOCs`;
  try {
    const r = await api("/api/intel/recent?hours=24");
    $("i-recent").replaceChildren(table(["Indicator", "Type", "Source", "Threat", "Seen"], r.map(i => el("tr", {},
      el("td", {class: "wrap src"}, String(i.indicator).slice(0, 70)), el("td", {class: "muted"}, i.type), el("td", {}, i.source),
      el("td", {class: "muted wrap"}, i.malware_family || i.threat_type || "-"), el("td", {class: "muted"}, ago(i.last_seen || i.first_seen))))));
  } catch (e) { $("i-recent").textContent = String(e.message || e); }
  try {
    const k = await api("/api/intel/kev");
    $("i-kev").replaceChildren(table(["CVE", "Product", "Added", ""], k.map(v => el("tr", {},
      el("td", {class: "mono"}, v.cve_id), el("td", {class: "wrap"}, `${v.vendor || ""} ${v.product || ""}`, el("div", {class: "muted", style: "font-size:12px"}, v.vulnerability_name || "")),
      el("td", {class: "muted"}, v.date_added || "-"), el("td", {}, v.known_ransomware === "Known" ? badge("ransomware", "b-crit") : null)))));
  } catch (e) { $("i-kev").textContent = String(e.message || e); }
}
$("s-form").addEventListener("submit", async ev => {
  ev.preventDefault();
  const q = $("s-q").value.trim(); if (!q) return;
  $("s-out").textContent = "Looking up...";
  try {
    const r = await api("/api/intel/search?q=" + encodeURIComponent(q));
    const out = [el("div", {class: "verdict", style: `color:var(${r.malicious ? "--crit" : "--ok"})`}, r.malicious ? "MALICIOUS" : (r.cve ? "CVE in CISA KEV" : "No match in the feeds"),
                   el("span", {class: "muted", style: "font-weight:400;font-size:13px"}, `  · ${r.ms} ms`))];
    if (r.sources.length) out.push(el("div", {}, "Sources: ", r.sources.map(s => badge(s, "b-crit"))));
    if (r.matches.length) out.push(table(["Indicator", "Source", "Threat", "Last seen"], r.matches.map(m => el("tr", {class: "hit"},
      el("td", {class: "src wrap"}, m.indicator || m.value), el("td", {}, m.source), el("td", {class: "muted wrap"}, m.malware_family || m.threat_type || m.comment || "-"), el("td", {class: "muted"}, ago(m.last_seen))))));
    if (r.pulses.length) out.push(el("div", {class: "muted", style: "margin-top:8px"}, "OTX pulses: " + r.pulses.map(p => p.name).join(" · ")));
    if (r.cve) out.push(el("div", {class: "kv"}, el("div", {}, "CVE"), el("div", {}, r.cve.cve_id), el("div", {}, "Product"), el("div", {}, `${r.cve.vendor} ${r.cve.product}`),
      el("div", {}, "Name"), el("div", {}, r.cve.vulnerability_name), el("div", {}, "Added to KEV"), el("div", {}, r.cve.date_added), el("div", {}, "Ransomware"), el("div", {}, r.cve.known_ransomware)));
    $("s-out").replaceChildren(...out); $("s-out").classList.remove("muted");
  } catch (e) { $("s-out").textContent = String(e.message || e); }
});
$("hibp-form").addEventListener("submit", async ev => {
  ev.preventDefault();
  const pw = $("hibp-pw").value; if (!pw) return;
  $("hibp-pw").value = "";
  try {
    const buf = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(pw));
    const hex = [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
    const prefix = hex.slice(0, 5), suffix = hex.slice(5);
    $("hibp-out").textContent = `Sent: ${prefix} (5 of 40 hash characters). Checking...`;
    const text = await api("/api/hibp/" + prefix);
    const line = String(text).split(/\r?\n/).find(l => l.split(":")[0] === suffix);
    const count = line ? Number(line.split(":")[1]) : 0;
    $("hibp-out").replaceChildren(
      el("div", {class: "verdict", style: `color:var(${count ? "--crit" : "--ok"})`}, count ? `Exposed in ${fmt(count)} breaches` : "Not found in known breaches"),
      el("div", {class: "muted"}, `SHA-1 prefix sent: `, el("span", {class: "mono"}, prefix), " · the password and the rest of its hash never left this browser."));
  } catch (e) { $("hibp-out").textContent = String(e.message || e); }
});

// ---------- host detection ----------
async function loadConnections() {
  $("c-out").dataset.loaded = "1"; $("c-out").textContent = "Scanning connections on the server...";
  try {
    const r = await api("/api/host/connections");
    const list = r.matches || r.connections || r.findings || [];
    $("c-when").textContent = "updated " + new Date().toLocaleTimeString();
    $("c-out").replaceChildren(list.length ? table(["Process", "PID", "Remote", "State", "IOC source"], list.map(c => el("tr", {class: "hit"},
      el("td", {class: "mono"}, c.process || "?"), el("td", {class: "mono"}, c.pid ?? "-"), el("td", {class: "mono"}, `${c.remote_ip}:${c.remote_port ?? ""}`),
      el("td", {}, c.status || (c.active ? "ESTABLISHED" : "seen")), el("td", {}, (c.ioc_matches || []).map(m => badge(m.source || "feed", "b-crit"))))))
      : el("div", {}, badge("clean", "b-ok"), el("span", {class: "muted"}, " no connection to a known-malicious IP in the last 10 minutes")));
  } catch (e) { $("c-out").textContent = String(e.message || e); }
}
$("c-go").onclick = loadConnections;
const SEV_RANK = {critical: 0, high: 1, medium: 2, low: 3};
$("g-go").onclick = async () => {
  $("g-go").disabled = true; $("g-out").textContent = "Scanning (connections, DNS, files, processes, SSH)... this can take a minute.";
  try {
    const r = await api("/api/host/scan", {method: "POST", body: "{}"});
    const items = [];
    for (const [section, val] of Object.entries(r)) {
      const arr = Array.isArray(val) ? val : (val && (val.matches || val.findings || val.malicious || val.details)) || [];
      for (const f of (Array.isArray(arr) ? arr : [])) {
        if (section === "auth" || section === "ssh") { if (!f.known_malicious && !f.brute_force) continue; }
        const s = f.severity || (f.ioc_matches || f.known_malicious ? "high" : f.brute_force ? "medium" : "low");
        items.push({section, sev: s, what: f.remote_ip || f.domain || f.path || f.ip || f.cmdline || f.process || JSON.stringify(f).slice(0, 80),
                    why: f.ioc || (f.ioc_matches || []).map(m => m.source).join(", ") || (f.brute_force ? `${f.failures} failed logins` : "")});
      }
    }
    items.sort((a, b) => (SEV_RANK[a.sev] ?? 4) - (SEV_RANK[b.sev] ?? 4));
    $("g-out").replaceChildren(items.length ? table(["Severity", "Area", "Finding", "Why"], items.map(i => el("tr", {class: i.sev === "low" ? "" : "hit"},
      el("td", {}, sev(i.sev)), el("td", {class: "muted"}, i.section), el("td", {class: "src wrap"}, String(i.what).slice(0, 120)), el("td", {class: "muted wrap"}, i.why))))
      : el("div", {}, badge("clean", "b-ok"), el("span", {class: "muted"}, " no finding")));
  } catch (e) { $("g-out").textContent = String(e.message || e); }
  $("g-go").disabled = false;
};
async function refreshSsh() {
  try {
    const s = await api("/api/ssh?minutes=15"); S.sshAct = s;
    $("ssh-src").textContent = `last 15 min · ${s.lines_read} lines (${s.log_source})`;
    const users = {};
    (s.details || []).forEach(d => (d.users_tried || []).forEach(u => users[u] = (users[u] || 0) + 1));
    const top = Object.entries(users).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([u]) => u);
    $("ssh-table").replaceChildren(table(["Source IP", "Failed", "Accepted", "Users tried", ""], (s.details || []).map(d => el("tr", {class: d.known_malicious || d.brute_force ? "hit" : ""},
      el("td", {class: "mono"}, d.ip), el("td", {}, d.failures), el("td", {}, d.accepted), el("td", {class: "wrap muted"}, (d.users_tried || []).join(", ")),
      el("td", {}, d.known_malicious ? badge("IOC", "b-crit") : null, d.brute_force ? badge("brute force", "b-pend") : null,
        d.accepted && d.failures ? badge("success after failures", "b-crit") : null)))),
      ...(top.length ? [el("div", {class: "muted", style: "margin-top:8px;font-size:12.5px"}, "Top usernames tried: " + top.join(", "))] : []));
  } catch (e) { $("ssh-table").textContent = String(e.message || e); }
}
function renderScans(list) {
  $("scans").replaceChildren(table(["Time", "Source", "Ports", ""], list.slice().reverse().map(s => el("tr", {class: s.allowlisted ? "" : "hit"},
    el("td", {class: "muted mono"}, t(new Date(s.observed_at * 1000).toISOString())), el("td", {class: "mono"}, s.src_ip),
    el("td", {}, `${s.distinct_ports} in ${s.window_s}s`, el("div", {class: "muted wrap", style: "font-size:12px"}, (s.sample_ports || []).join(", "))),
    el("td", {}, s.allowlisted ? badge("allowlisted", "b-grey") : badge("scan", "b-crit"))))));
}

// ---------- approvals ----------
function renderApprovals() {
  const o = S.o; if (!o) return;
  const d = o.status.decision || {};
  $("a-mode").textContent = `decision mode: ${d.mode || "ai"} · AI auto-runs reversible actions; irreversible need a human`;
  $("a-list").replaceChildren(...(o.pending.length ? o.pending.map(a => approvalCard(a, true))
    : [el("div", {class: "empty"}, "No action is waiting for approval. Actions the rules or the AI leave pending (irreversible, or the AI is unsure) appear here.")]));
}

// ---------- actions ----------
async function loadActions() {
  try { S.actions = await api("/api/actions?limit=300"); } catch (e) { err(e); return; }
  renderActions(); renderAgent(); renderOverview();
}
function renderActions() {
  const f = $("act-filter").value;
  const list = S.actions.filter(a => !f || a.status === f);
  $("act-table").replaceChildren(table(["ID", "Action", "Target", "Requested by", "Decided by", "Created", "Status", ""], list.map(a => el("tr", {class: "row", onclick: () => openAction(a)},
    el("td", {class: "mono"}, a.id), el("td", {}, a.type), el("td", {class: "wrap src"}, String(a.target).slice(0, 70)),
    el("td", {class: "muted"}, a.requested_by || "-"), el("td", {class: "muted"}, a.approved_by || "-"), el("td", {class: "muted mono"}, t(a.created_at)),
    el("td", {}, badge(a.status), a.dry_run ? badge("dry-run", "b-grey") : null, a.error ? el("div", {class: "muted", style: "font-size:12px"}, a.error.slice(0, 100)) : null),
    el("td", {onclick: ev => ev.stopPropagation()}, a.status === "pending" ? el("button", {class: "b approve", onclick: () => doAction(a.id, "approve")}, "Approve") : rollbackBtn(a))))));
}
$("act-filter").onchange = renderActions;
async function openAction(a) {
  const body = $("dlg-body"); body.replaceChildren(el("h2", {style: "margin-top:0"}, badge(a.status), ` Action #${a.id}: ${a.type}`));
  body.append(el("div", {class: "kv"}, ...[["Target", a.target], ["Reason", a.reason], ["Requested by", a.requested_by], ["Decided by", a.approved_by],
    ["Created", t(a.created_at)], ["Executed", t(a.executed_at)], ["Expires", a.expires_at ? left(a.expires_at) : "-"], ["What runs", impact(a)]]
    .flatMap(([k, v]) => [el("div", {}, k), el("div", {class: "wrap"}, v || "-")])));
  body.append(el("h2", {}, "Parameters"), el("pre", {}, JSON.stringify(a.params || {}, null, 2)));
  try { const au = await api(`/api/audit?limit=500`); body.append(el("h2", {}, "Audit trail"), ...au.filter(e => e.action_id === a.id).map(auditLine)); } catch (e) {}
  $("dlg").showModal();
}

// ---------- audit ----------
async function loadAudit() {
  try { S.audit = await api("/api/audit?limit=500"); } catch (e) { err(e); return; }
  const fill = (id, vals) => { const cur = $(id).value; $(id).replaceChildren($(id).options[0], ...[...new Set(vals)].sort().map(v => el("option", {}, v))); $(id).value = cur; };
  fill("au-event", S.audit.map(e => e.event)); fill("au-actor", S.audit.map(e => e.actor));
  renderAudit();
}
function auditRows() {
  const q = $("au-q").value.toLowerCase(), ev = $("au-event").value, ac = $("au-actor").value;
  return S.audit.filter(e => (!ev || e.event === ev) && (!ac || e.actor === ac) && (!q || JSON.stringify(e).toLowerCase().includes(q)));
}
function renderAudit() {
  $("au-table").replaceChildren(table(["Time", "Event", "Actor", "Action", "Details"], auditRows().map(e => el("tr", {},
    el("td", {class: "mono muted"}, t(e.ts)), el("td", {}, badge(e.event, EVENT_CLS[e.event] || "b-blue")), el("td", {}, e.actor),
    el("td", {class: "mono"}, e.action_id || "-"), el("td", {class: "wrap muted"}, JSON.stringify(e.details).slice(0, 260))))));
}
["au-q", "au-event", "au-actor"].forEach(id => $(id).addEventListener("input", renderAudit));
function download(name, text, type) {
  const a = el("a", {href: URL.createObjectURL(new Blob([text], {type})), download: name});
  document.body.append(a); a.click(); a.remove();
}
$("au-json").onclick = () => download(`audit-${Date.now()}.json`, JSON.stringify(auditRows(), null, 2), "application/json");
$("au-csv").onclick = () => {
  const q = v => `"${String(v ?? "").replace(/"/g, '""')}"`;
  download(`audit-${Date.now()}.csv`, ["ts,event,actor,action_id,details", ...auditRows().map(e => [e.ts, e.event, e.actor, e.action_id, JSON.stringify(e.details)].map(q).join(","))].join("\n"), "text/csv");
};

// ---------- agent activity ----------
function renderAgent() {
  const o = S.o; if (!o) return;
  const inv = o.alerts.filter(a => a.report || a.report_by || ((a.detail || {}).route === "ai"));
  $("ag-inv").replaceChildren(table(["Alert", "Severity", "AI verdict / report", "Decision", ""], inv.map(a => el("tr", {class: "row", onclick: () => openAlert(a.id)},
    el("td", {class: "wrap"}, `#${a.id} ${a.title}`), el("td", {}, sev(a.severity)),
    el("td", {class: "wrap muted"}, (a.report || a.report_summary || "not investigated yet").split("\n").slice(0, 3).join(" ").slice(0, 260)),
    el("td", {}, a.resolution ? badge(a.resolution, a.resolution === "execute" ? "b-ok" : a.resolution === "dismiss" ? "b-grey" : "b-pend") : badge("queued", "b-pend"),
      a.resolution_by ? el("div", {class: "muted", style: "font-size:12px"}, "by " + a.resolution_by) : null),
    el("td", {}, (a.actions || []).map(x => el("div", {class: "muted", style: "font-size:12px"}, `#${x.id} ${x.type} → ${x.status}`)))))));
  const ai = S.actions.filter(a => a.requested_by === "mcp-server" || /qwen|ai/i.test(a.approved_by || ""));
  $("ag-acts").replaceChildren(table(["ID", "Proposed", "Target", "What actually happened"], ai.map(a => el("tr", {},
    el("td", {class: "mono"}, a.id), el("td", {}, a.type, el("div", {class: "muted", style: "font-size:12px"}, "by " + (a.requested_by || "-"))),
    el("td", {class: "wrap src"}, String(a.target).slice(0, 60)), el("td", {}, badge(a.status), el("div", {class: "muted", style: "font-size:12px"}, a.approved_by ? "decided by " + a.approved_by : (a.error || "")))))));
  const turns = chat.msgs.filter(m => m.role !== "error");
  $("ag-chat").replaceChildren(...(turns.length ? turns.map(m => el("div", {class: "ev", style: "display:block"},
    el("div", {}, badge(m.role === "user" ? "analyst" : "AI", m.role === "user" ? "b-blue" : "b-ok")),
    el("div", {class: "wrap", style: "margin-top:4px;white-space:pre-wrap"}, m.content.slice(0, 1200)),
    (m.steps || []).length ? el("div", {class: "steps"}, m.steps.map(s => el("span", {class: "step"}, `${s.tool}(${Object.entries(s.args || {}).map(([k, v]) => k + "=" + v).join(", ").slice(0, 60)})`))) : null))
    : [el("div", {class: "empty"}, "No chat yet in this tab. Use the AI bubble (bottom right).")]));
}

// ---------- settings ----------
function renderSettings() {
  const o = S.o; if (!o) return;
  const st = o.status, d = st.decision || {};
  const kv = pairs => el("div", {class: "kv"}, pairs.flatMap(([k, v]) => [el("div", {}, k), el("div", {class: "wrap"}, v ?? "-")]));
  $("set-mode").replaceChildren(kv([["Mode", st.dry_run ? badge("DRY-RUN", "b-pend") : badge("LIVE", "b-crit")], ["Decisions", d.mode || "ai"],
    ["AI may execute", (d.allowed_actions || []).join(", ") || "reversible actions"], ["Human only", (d.human_only || ["kill_process"]).join(", ")],
    ["Platform", st.platform], ["Change", el("span", {class: "muted"}, "on the server: RESPONDER_DRY_RUN in /etc/threatintel/responder.env, then restart the agent")]]));
  $("set-gov").replaceChildren(kv([["Allowlist", "loopback, the server's own IPs, the gateway, DNS servers, the analyst PC, plus /etc/threatintel/allowlist.csv — never blocked"],
    ["Protected", "root and system accounts, PID 1 and the agent itself — never locked or killed"],
    ["Approval", "approve / reject / rollback go through the agent's authenticated admin channel (TLS, pinned certificate, admin token); the model has no approve tool"],
    ["Dashboard", "bound to 127.0.0.1, per-start token, threat-intel cache opened read-only"],
    ["Feeds", S.feeds ? S.feeds.feeds.map(f => f.source).join(", ") : "-"]]));
  $("set-comp").replaceChildren(kv([["Auto-detect", String(st.auto_detect)], ["Last detection run", t(st.last_detection_run)], ["Detection error", st.detection_error || "none"],
    ["DNS monitor", JSON.stringify(st.dns_monitor)], ["File watcher", JSON.stringify(st.file_watcher)], ["Behavior monitor", JSON.stringify(st.behavior_monitor)],
    ["Port-scan monitor", JSON.stringify(st.port_scan_monitor)], ["Intel on the agent", st.intel && st.intel.received_at ? "received " + ago(st.intel.received_at) : "not pushed yet"]]));
}

// ---------- alert dialog ----------
async function openAlert(id) {
  try {
    const a = await api(`/api/alerts/${id}`);
    const body = $("dlg-body"); body.replaceChildren();
    body.append(el("h2", {style: "margin-top:0"}, sev(a.severity), ` Alert #${a.id}: ${a.title}`));
    body.append(el("div", {class: "muted"}, `${t(a.ts)} — ${a.kind}` + (a.incident_id ? ` — incident #${a.incident_id} (${a.incident_event})` : "")));
    const src = needsOrigin(a) ? originOf(a) : sourceOf(a);
    body.append(el("h2", {}, "Source of the attack"), el("div", {}, el("span", {class: "src"}, src.text), src.note ? el("span", {class: "muted"}, " — " + src.note) : null));
    body.append(el("h2", {}, "Actions"));
    body.append(table(["#", "Action", "Target", "Status"], (a.actions || []).map(x => el("tr", {}, el("td", {}, x.id), el("td", {}, x.type), el("td", {class: "wrap src"}, x.target), el("td", {}, badge(x.status), x.error ? " " + x.error : "")))));
    body.append(el("h2", {}, "AI analysis (local model)"));
    if (a.report) body.append(el("pre", {}, a.report));
    else body.append(el("div", {class: "muted"}, "Not investigated yet. ",
      el("button", {class: "b primary", onclick: () => { $("dlg").close(); openChat(); sendChat(`Investigate alert ${a.id}`); }}, "Ask the AI to investigate")));
    if (a.resolution) body.append(el("div", {style: "margin-top:6px"}, `Decision: ${a.resolution} by ${a.resolution_by || "-"} — ${a.resolution_note || ""}`));
    body.append(el("h2", {}, "Evidence"), el("pre", {}, JSON.stringify(a.detail, null, 2)));
    $("dlg").showModal();
  } catch (e) { err(e); }
}
$("dlg-close").onclick = () => $("dlg").close();

// ---------- reports ----------
$("r-go").onclick = async () => {
  const inc = $("r-inc").value, hours = $("r-hours").value || 24;
  $("report").textContent = "Generating...";
  try {
    const r = await api(`/api/report?hours=${encodeURIComponent(hours)}` + (inc && inc !== "0" ? `&incident_id=${encodeURIComponent(inc)}` : ""));
    reportText = r.markdown; $("report").textContent = reportText; $("report").classList.remove("muted"); $("r-dl").disabled = false; $("r-pdf").disabled = false;
  } catch (e) { $("report").textContent = String(e.message || e); }
};
$("r-dl").onclick = () => download(`incident-report-${Date.now()}.md`, reportText, "text/markdown");
$("r-pdf").onclick = () => window.print();

// ---------- AI chat bubble ----------
const chat = {msgs: [], busy: false};
try { chat.msgs = JSON.parse(sessionStorage.getItem("ti-chat") || "[]"); } catch (e) { chat.msgs = []; }
const QUICK = [["Feed status", "What is the status of the threat feeds?"], ["Open incidents", "Summarize the open incidents in 3 lines."],
               ["Latest alert", "Investigate the latest alert."]];
function saveChat() { sessionStorage.setItem("ti-chat", JSON.stringify(chat.msgs.slice(-40))); }
function md(text) {
  return String(text).split(/(\*\*[^*\n]+\*\*|`[^`\n]+`)/).filter(Boolean).map(part =>
    /^\*\*[^*]+\*\*$/.test(part) ? el("strong", {}, part.slice(2, -2)) : /^`[^`]+`$/.test(part) ? el("code", {}, part.slice(1, -1)) : part);
}
function renderChat() {
  const log = $("ai-log"); log.replaceChildren();
  if (!chat.msgs.length) log.append(el("div", {class: "msg assistant"}, "Hi, I'm the local AI analyst. Ask me to investigate an alert, check an IP, a domain or a CVE, or block something."));
  for (const m of chat.msgs) {
    const b = el("div", {class: "msg " + m.role}, m.role === "assistant" ? md(m.content) : m.content);
    if (m.steps && m.steps.length) b.append(el("div", {class: "steps"}, m.steps.map(s =>
      el("span", {class: "step", title: JSON.stringify(s.args)}, s.tool + "(" + Object.values(s.args || {}).map(String).join(", ").slice(0, 40) + ")"))));
    log.append(b);
  }
  if (chat.busy) log.append(el("div", {class: "typing"}, el("span"), el("span"), el("span"), " the model is working (can take 1-3 min on this GPU)"));
  $("ai-quick").replaceChildren(...(chat.msgs.length ? [] : QUICK.map(([label, q]) => el("button", {type: "button", onclick: () => sendChat(q)}, label))));
  $("ai-send").disabled = chat.busy; $("ai-state").textContent = chat.busy ? "thinking..." : "ready";
  log.scrollTop = log.scrollHeight;
}
function openChat() { $("ai-panel").hidden = false; $("ai-dot").style.display = "none"; renderChat(); $("ai-in").focus(); }
async function sendChat(text) {
  text = String(text || "").trim();
  if (!text || chat.busy) return;
  chat.msgs.push({role: "user", content: text}); chat.busy = true; saveChat(); renderChat();
  try {
    const history = chat.msgs.filter(m => m.role === "user" || m.role === "assistant").map(m => ({role: m.role, content: m.content}));
    const r = await api("/api/chat", {method: "POST", body: JSON.stringify({messages: history})});
    chat.msgs.push({role: "assistant", content: r.reply, steps: r.steps || []});
    if (r.steps && r.steps.length) { refresh(); loadActions(); }
  } catch (e) { chat.msgs.push({role: "error", content: String(e.message || e)}); }
  chat.busy = false; saveChat(); renderChat(); renderAgent();
  if ($("ai-panel").hidden) $("ai-dot").style.display = "block";
}
$("ai-fab").onclick = () => $("ai-panel").hidden ? openChat() : ($("ai-panel").hidden = true);
$("ai-close").onclick = () => { $("ai-panel").hidden = true; };
$("ai-new").onclick = () => { if (chat.busy) return; chat.msgs = []; saveChat(); renderChat(); renderAgent(); };
$("ai-form").addEventListener("submit", ev => { ev.preventDefault(); const v = $("ai-in").value; $("ai-in").value = ""; sendChat(v); });
$("ai-in").addEventListener("keydown", ev => { if (ev.key === "Enter" && !ev.shiftKey) { ev.preventDefault(); $("ai-form").requestSubmit(); } });

// ---------- refresh loop (5 s) ----------
async function refresh() {
  try {
    S.o = await api("/api/overview"); err();
    renderHeader(); renderOverview(); renderApprovals(); renderScans(S.o.port_scans || []); renderAgent(); renderSettings();
  } catch (e) { err(e); S.o = null; renderHeader(); }
}
async function slow() {
  try { S.health = await api("/api/health"); } catch (e) { S.health = null; }
  try { S.feeds = await api("/api/intel/feeds"); } catch (e) { S.feeds = null; }
  try { S.ssh = await api("/api/ssh_series"); } catch (e) {}
  renderHeader(); renderChart(); renderOverview();
}
go(); refresh(); slow(); loadActions();
setInterval(refresh, 5000); setInterval(slow, 30000); setInterval(loadActions, 15000);
setInterval(() => { if (location.hash === "#host") refreshSsh(); }, 10000);
</script>
</body>
</html>
"""
