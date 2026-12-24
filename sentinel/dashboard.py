"""Single-page web dashboard, served by the Sentinel HTTP server at / .
No external assets/CDN. API token (if set) is kept in sessionStorage only."""

DASHBOARD_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sentinel Agent Dashboard</title>
<style>
:root{color-scheme:dark;--bg:#0b1020;--card:#141b33;--line:#26305a;--txt:#e8ecff;--mut:#93a0c9;--acc:#5eead4}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,sans-serif;background:var(--bg);color:var(--txt)}
header{padding:16px 20px;border-bottom:1px solid var(--line);display:flex;gap:12px;flex-wrap:wrap;align-items:center}
h1{font-size:20px;margin:0}.mut{color:var(--mut)}main{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:14px;padding:16px}
section{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}
h2{font-size:15px;margin:0 0 10px;color:var(--acc)}input,textarea,select{width:100%;margin:4px 0;padding:8px;border-radius:8px;border:1px solid var(--line);background:#0d1330;color:var(--txt)}
button{background:var(--acc);color:#04201a;border:0;border-radius:8px;padding:8px 14px;font-weight:600;cursor:pointer;margin:4px 4px 4px 0}
button.ghost{background:transparent;color:var(--txt);border:1px solid var(--line)}
pre{white-space:pre-wrap;word-break:break-word;background:#0d1330;border:1px solid var(--line);border-radius:8px;padding:10px;max-height:320px;overflow:auto;font-size:12px}
.row{display:flex;gap:6px}.row>*{flex:1}
</style></head><body>
<header><h1>🛡️ Sentinel Agent</h1><span class="mut" id="health">checking…</span>
<span style="flex:1"></span>
<input id="token" type="password" placeholder="API token (if set)" style="width:220px">
<button class="ghost" onclick="saveToken()">Save token</button></header>
<main>
<section><h2>Chat / Execute</h2>
<textarea id="chatMsg" rows="3" placeholder="hash hello · remember city=Example · recall city · open https://…"></textarea>
<div class="row"><input id="chatAction" placeholder="action (optional, e.g. public_post)">
<input id="chatApproval" placeholder="approval token (optional)"></div>
<button onclick="runChat()">Run</button><pre id="chatOut">—</pre></section>

<section><h2>Policy check (bug bounty)</h2>
<input id="polTech" placeholder="technique e.g. idor / brute_force">
<input id="polTarget" placeholder="target URL">
<textarea id="polRules" rows="4">{"in_scope":["*.example.com"],"allowed_techniques":["idor"],"banned_techniques":[],"rate_limit_per_min":60}</textarea>
<button onclick="runPolicy()">Check</button><pre id="polOut">—</pre></section>

<section><h2>Crypto</h2>
<input id="cryVal" placeholder="value / hash / JWT">
<div class="row"><select id="cryOp"><option>identify-hash</option><option>hash</option><option>encode</option><option>decode</option><option>jwt</option></select>
<select id="cryScheme"><option>base64</option><option>base32</option><option>hex</option><option>url</option><option>rot13</option></select></div>
<button onclick="runCrypto()">Run</button><pre id="cryOut">—</pre></section>

<section><h2>Reverse engineering / Forensics</h2>
<p class="mut">Static inspection only — sample is never executed. Own/authorised samples only, max 20 MB.</p>
<input id="revFile" type="file">
<button onclick="runReverse()">Analyse file</button><pre id="revOut">—</pre></section>

<section><h2>Memory</h2>
<div class="row"><input id="memKey" placeholder="fact key"><input id="memVal" placeholder="fact value"></div>
<button onclick="memSet()">Save fact</button>
<button class="ghost" onclick="memLoad()">Recent + facts</button>
<input id="memQ" placeholder="search messages"><button class="ghost" onclick="memSearch()">Search</button>
<pre id="memOut">—</pre></section>

<section><h2>Approval queue</h2>
<button class="ghost" onclick="loadApprovals()">Refresh queue</button>
<div id="apprList" class="mut">—</div><pre id="apprOut">—</pre></section>

<section><h2>Config (redacted) &amp; tools</h2>
<button class="ghost" onclick="loadConfig()">Load</button><pre id="cfgOut">—</pre></section>
</main>
<script>
const $=id=>document.getElementById(id);
function headers(){const t=sessionStorage.getItem('sentinel_token')||'';
 return {'Content-Type':'application/json',...(t?{Authorization:'Bearer '+t}:{})}}
function saveToken(){sessionStorage.setItem('sentinel_token',$('token').value);health()}
async function api(path,body){const r=await fetch(path,body?{method:'POST',headers:headers(),body:JSON.stringify(body)}:{headers:headers()});
 const d=await r.json().catch(()=>({error:'bad response'}));return{status:r.status,data:d}}
function show(id,v){$(id).textContent=typeof v==='string'?v:JSON.stringify(v,null,2)}
async function health(){const r=await api('/health');$('health').textContent=r.data.status?('● '+r.data.status+' v'+r.data.version):'○ offline'}
async function runChat(){show('chatOut','running…');
 const r=await api('/chat',{message:$('chatMsg').value,action:$('chatAction').value,approval_token:$('chatApproval').value});
 show('chatOut',r.data);loadApprovals()}
async function runPolicy(){let rules;try{rules=JSON.parse($('polRules').value)}catch(e){return show('polOut','rules JSON invalid')}
 show('polOut',(await api('/policy/check',{technique:$('polTech').value,target:$('polTarget').value,program_rules:rules})).data)}
async function runCrypto(){show('cryOut',(await api('/crypto/run',{op:$('cryOp').value,value:$('cryVal').value,scheme:$('cryScheme').value})).data)}
function runReverse(){const f=$('revFile').files[0];if(!f)return show('revOut','choose a file first');
 if(f.size>20000000)return show('revOut','file too large (20 MB max)');
 const rd=new FileReader();rd.onload=async()=>{show('revOut','analysing…');
  const b64=rd.result.split(',')[1];
  show('revOut',(await api('/reverse/analyze',{filename:f.name,data_base64:b64})).data)};
 rd.readAsDataURL(f)}
async function memSet(){show('memOut',(await api('/memory/fact',{key:$('memKey').value,value:$('memVal').value})).data)}
async function memLoad(){const a=await api('/memory/recent'),b=await api('/memory/facts');
 show('memOut',{recent:a.data,facts:b.data})}
async function memSearch(){show('memOut',(await api('/memory/search',{query:$('memQ').value})).data)}
async function loadApprovals(){const r=await api('/approvals');const list=r.data.pending||[];
 $('apprList').innerHTML=list.length?'':'No pending approvals.';
 list.forEach(a=>{const d=document.createElement('div');
  d.textContent=a.action+' — '+a.detail+' ('+a.expires_in_seconds+'s) ';
  const ok=document.createElement('button');ok.textContent='Approve';
  ok.onclick=async()=>{const x=await api('/approvals/approve',{id:a.id});
   show('apprOut',x.data);if(x.data.approval_token)$('chatApproval').value=x.data.approval_token;loadApprovals()};
  const no=document.createElement('button');no.textContent='Reject';no.className='ghost';
  no.onclick=async()=>{show('apprOut',(await api('/approvals/reject',{id:a.id})).data);loadApprovals()};
  d.append(ok,no);$('apprList').append(d)})}
async function loadConfig(){const a=await api('/config'),b=await api('/api/tools');
 show('cfgOut',{config:a.data,tools:b.data})}
health();loadApprovals();
</script></body></html>"""
