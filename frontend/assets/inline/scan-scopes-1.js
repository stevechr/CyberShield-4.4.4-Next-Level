
const API="/api";
const esc=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
function downloadReport(filename,content,mime){const url=URL.createObjectURL(new Blob([content],{type:mime}));const a=document.createElement("a");a.href=url;a.download=filename;a.style.display="none";document.body.appendChild(a);a.click();a.remove();window.setTimeout(()=>URL.revokeObjectURL(url),60000);}
function reportFilename(host){return ("cybersoft-shield-scan-"+String(host||"target")).replace(/[^a-z0-9.-]+/gi,"-").replace(/^-+|-+$/g,"").slice(0,120)||"cybersoft-shield-scan-target";}
document.getElementById("psAuthEnabled").addEventListener("change",e=>{document.getElementById("psAuthFields").style.display=e.target.checked?"block":"none";});
function collectAuthScan(){if(!document.getElementById("psAuthEnabled").checked)return null;const v=id=>document.getElementById(id).value.trim();const login={login_url:v("psAuthLoginUrl"),username:v("psAuthUsername"),password:document.getElementById("psAuthPassword").value,protected_path:v("psAuthProtectedPath")||"/",username_field:v("psAuthUsernameField"),password_field:v("psAuthPasswordField"),success_text:v("psAuthSuccessText")};if(!login.login_url||!login.username||!login.password)throw new Error("Enter the HTTPS login URL, username, and password, or turn off the sign-in check.");return login;}
let plans=[], selectedSlug=new URLSearchParams(location.search).get("tier")||"standard-scan";

function selectTier(slug){
  selectedSlug=slug;
  document.querySelectorAll(".tier-card").forEach(el=>el.classList.toggle("active",el.dataset.slug===slug));
  const p=plans.find(x=>x.slug===slug);
  if(p) document.getElementById("psBtn").textContent=p.slug==="basic-scan"?`Run ${p.name} Scan`:`Request ${p.name} Access`;
}

async function loadTiers(){
  // All scopes are free - no payment, no pricing
  plans=[
    {slug:"basic-scan",name:"Basic",label:"WEB & TLS BASIC",description:"Automated Web & TLS VA basic: IP/CMS detection, SSL/TLS expiry, HTTPS redirect and security headers.",features:{"IP and CMS detection":true,"TLS certificate audit":true,"HTTP security headers":true,"HTTPS redirect check":true,"Evidence summary":true}},
    {slug:"standard-scan",name:"Standard",label:"WEB & DNS STANDARD",description:"Standard automated Web & DNS VA: everything in Basic plus cookie/CORS audit, SPF/DMARC DNS check and sensitive path exposure.",features:{"IP and CMS detection":true,"TLS certificate audit":true,"HTTP security headers":true,"Cookie and CORS audit":true,"DNS SPF/DMARC audit":true,"Sensitive path exposure":true}},
    {slug:"advanced-scan",name:"Advanced",label:"INFRASTRUCTURE & WEB ADVANCED",description:"Advanced automated Infrastructure & Web VA: everything in Standard plus TCP port/banner scan, TLS cipher audit and full JSON evidence.",features:{"IP and CMS detection":true,"TLS certificate audit":true,"HTTP security headers":true,"HTTPS redirect check":true,"Cookie and CORS audit":true,"DNS SPF/DMARC audit":true,"Sensitive path exposure":true,"TCP port/banner scan":true,"TLS cipher audit":true,"Full JSON evidence":true}}
  ];
  const alias={"baseline-scan":"basic-scan","deep-scan":"standard-scan","full-scan":"advanced-scan"};
  if(alias[selectedSlug]) selectedSlug=alias[selectedSlug];
  if(!plans.some(p=>p.slug===selectedSlug) && plans.length) selectedSlug=plans[0].slug;
  document.getElementById("tierGrid").innerHTML=plans.map(p=>{
    const feats=Object.entries(p.features||{}).filter(([,v])=>v).map(([k])=>`<li>${esc(k)}</li>`).join("");
    return `<div class="tier-card ${p.slug===selectedSlug?"active":""}" data-slug="${esc(p.slug)}">
      <span class="eyebrow">${esc(p.label||p.name)}</span>
      <h3 style="margin:10px 0 6px;font-size:22px;color:var(--heading)">${esc(p.name)}</h3>
      <p class="muted small" style="margin:0">${esc(p.description)}</p>
      <ul class="tier-feats">${feats}</ul>
      <div style="margin-top:16px"><button class="btn primary" type="button" data-scan="${esc(p.slug)}" style="width:100%">${p.slug==="basic-scan"?"Run":"Request"} ${esc(p.name)}${p.slug==="basic-scan"?" Scan":" Access"}</button></div>
    </div>`;
  }).join("");
  document.querySelectorAll(".tier-card").forEach(el=>el.addEventListener('click',(e)=>{ if(e.target.closest('button[data-scan]')) return; selectTier(el.dataset.slug); }));
  document.querySelectorAll('button[data-scan]').forEach(btn=>btn.addEventListener('click',(e)=>{ e.stopPropagation(); selectTier(btn.dataset.scan); if(btn.dataset.scan!=="basic-scan"){ showRequest(btn.dataset.scan); return; } const host=document.getElementById('psHost').value.trim(); const consent=document.getElementById('psConsent').checked; if(host && consent){ document.getElementById('psBtn').click(); } else { const h=document.getElementById('psHost'); h.scrollIntoView({behavior:'smooth',block:'center'}); h.focus(); } }));
  selectTier(selectedSlug);
}

document.getElementById("psBtn").onclick=async()=>{
  const host=document.getElementById("psHost").value.trim();
  const consent=document.getElementById("psConsent").checked;
  const msg=document.getElementById("psMsg");
  if(!host){msg.innerHTML='<div class="err">Enter a hostname or URL.</div>';return;}
  if(!consent){msg.innerHTML='<div class="err">Please confirm you are authorised to scan this target.</div>';return;}
  if(selectedSlug!=="basic-scan"){ showRequest(selectedSlug); return; }
  let login;try{login=collectAuthScan();}catch(e){msg.innerHTML='<div class="err">'+esc(e.message)+'</div>';return;}
  const btn=document.getElementById("psBtn"); btn.disabled=true; btn.textContent="Scanning...";
  msg.innerHTML='<div class="notice">Running free scan. This may take a moment?</div>';
  try{
    const scope={"basic-scan":"basic","standard-scan":"standard","advanced-scan":"advanced"}[selectedSlug]||"basic";
    const payload={hostname:host,scope,confirmed_authorised:true};if(login)payload.login=login;
    const r=await fetch(API+"/free-scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
    const body=await r.json().catch(()=>({}));
    if(!r.ok) throw new Error(body.detail||"Scan failed ("+r.status+").");
    const scanResult=body.result||{}, apiMeta={...body}; delete apiMeta.result; const data={...scanResult,...apiMeta,hostname:body.hostname||scanResult.hostname||host,tier:selectedSlug,scan_scope:scope};
    renderResults(data, host);
    msg.innerHTML='<div class="notice">Scan complete. Free scope: '+esc(selectedSlug)+'.</div>';
  }catch(e){ msg.innerHTML='<div class="err">'+esc(e.message)+'</div>'; }
  finally{ document.getElementById("psAuthPassword").value="";btn.disabled=false; const p=plans.find(x=>x.slug===selectedSlug); btn.textContent=p?('Run '+p.name+' Scan'):'Run Scan'; }
};

function sevClass(s){ s=(s||'info').toLowerCase(); return ['critical','high','medium','low','info'].includes(s)?s:'info'; }
function renderResults(data, host){
  const card=document.getElementById("psResults"); card.style.display="block";
  document.getElementById("psResHost").textContent=data.hostname||host;
  document.getElementById("psResMeta").textContent="Scope: "+(data.tier||selectedSlug)+" · Free scan · "+new Date().toLocaleString();
  const checks=data.checks||data.results||[];
  const meta=data.meta||{};
  document.getElementById("psMetaGrid").innerHTML=Object.entries(meta).map(([k,v])=>`<div class="check-cell"><div><b>${esc(k.replaceAll('_',' '))}</b><div class="muted small">${esc(typeof v==='object'?JSON.stringify(v):String(v))}</div></div></div>`).join('') || '<div class="check-cell"><div><b>Scope</b><div class="muted small">'+esc(data.tier||selectedSlug)+'</div></div></div><div class="check-cell"><div><b>Status</b><div class="muted small">Complete</div></div></div>';
  document.getElementById("psChecksGrid").innerHTML=checks.length?checks.map(c=>`<div class="check-cell"><div style="width:8px;height:8px;border-radius:50%;background:${['pass','passed'].includes((c.status||'').toLowerCase())||c.ok?'#10b981':'#f59e0b'};margin-top:6px;flex-shrink:0"></div><div><b>${esc(c.name||c.check||(c.type?String(c.type).replace(/_/g,' '):'Check'))}</b><div class="muted small">${esc(c.detail||c.value||c.message||JSON.stringify(c.evidence||c).slice(0,140))}</div></div></div>`).join(''):'<div class="check-cell"><div><b>Scan completed</b><div class="muted small">No structured checks returned by this endpoint. Try the Free Scan page for the baseline check.</div></div></div>';
  const findings=data.findings||data.issues||[];
  document.getElementById("psFindings").innerHTML=findings.length?findings.map(f=>`<div class="finding-row ${sevClass(f.severity)}"><div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap"><b>${esc(f.title||f.name||'Finding')}</b><span class="muted small" style="text-transform:uppercase;font-weight:700">${esc(f.severity||'info')}</span></div><div class="muted small" style="margin-top:6px">${esc(f.description||f.detail||'')}</div>${f.evidence?`<details class="muted small"><summary>Evidence</summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(JSON.stringify(f.evidence,null,2))}</pre></details>`:''}${f.recommendation?'<div class="small" style="margin-top:6px"><b>Fix:</b> '+esc(f.recommendation)+'</div>':''}</div>`).join(''):'<div class="notice">No findings returned for this scope. For the baseline web check, use <a href="/free-scan.html">Free Scan</a>.</div>';
  const auth=data.authenticated_page,authBox=document.getElementById("psAuthResult");if(auth){authBox.style.display="block";authBox.innerHTML=`<b>Protected-page check</b><div class="muted small" style="margin-top:6px">Status: ${esc(auth.status)} · HTTP ${esc(auth.protected_status_code??auth.login_status_code??"unavailable")} · Path: ${esc(auth.protected_path||"")}</div>${auth.success_text_matched?'<div class="notice">Configured success text was found.</div>':''}${(auth.limitations||[]).map(x=>`<div class="notice">${esc(x)}</div>`).join('')}`;}else{authBox.style.display="none";authBox.innerHTML="";}
  document.getElementById("psExtra").innerHTML='';
  document.getElementById("psDownloadJson").onclick=()=>downloadReport(reportFilename(data.hostname)+".json",JSON.stringify(data,null,2),"application/json;charset=utf-8");
  card.scrollIntoView({behavior:'smooth',block:'start'});
}
function showRequest(slug){
  const box=document.getElementById("psRequest"), p=plans.find(x=>x.slug===slug);
  const select=document.getElementById("psReqFeature");
  box.dataset.label=p?p.name:"Standard";
  if(slug && [...select.options].some(o=>o.value===slug)) select.value=slug;
  box.style.display="block";
  document.getElementById("psReqMsg").innerHTML="";
  box.scrollIntoView({behavior:"smooth",block:"center"});
  document.getElementById("psReqEmail").focus();
}
document.getElementById("psReqBtn").onclick=async()=>{
  const box=document.getElementById("psRequest"), msg=document.getElementById("psReqMsg");
  const email=document.getElementById("psReqEmail").value.trim();
  const select=document.getElementById("psReqFeature");
  const feature=select.value||"standard-scan";
  const label=(select.options[select.selectedIndex]||{}).text||box.dataset.label||"Standard";
  if(!email){msg.innerHTML='<div class="err">Enter your email address.</div>';return;}
  const btn=document.getElementById("psReqBtn"), old=btn.textContent;
  btn.disabled=true; btn.textContent="Sending...";
  try{
    const r=await fetch(API+"/access-requests",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email,feature,note:document.getElementById("psReqNote").value.trim()})});
    const d=await r.json().catch(()=>({}));
    if(!r.ok) throw new Error(d.detail||"Request failed ("+r.status+").");
    msg.innerHTML='<div class="notice">Request sent for '+esc(label)+'. We will reply to '+esc(email)+' with scope and turnaround time (TAT).</div>';
    document.getElementById("psReqEmail").value=""; document.getElementById("psReqNote").value="";
  }catch(e){ msg.innerHTML='<div class="err">'+esc(e.message)+'</div>'; }
  finally{ btn.disabled=false; btn.textContent=old; }
};
loadTiers();
