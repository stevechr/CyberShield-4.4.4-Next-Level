const API="/api";
const esc=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let playbooks=[], selected="red_team_agent", lastResult=null, lastSavedRunId=null;
function reportUrl(id,ext){return API+"/redteam/history/"+encodeURIComponent(id)+"/report."+ext;}

function downloadReport(filename,content,mime){const url=URL.createObjectURL(new Blob([content],{type:mime}));const a=document.createElement("a");a.href=url;a.download=filename;a.style.display="none";document.body.appendChild(a);a.click();a.remove();window.setTimeout(()=>URL.revokeObjectURL(url),60000);}

async function loadPlaybooks(){
  const grid=document.getElementById("pbGrid");
  try{
    const r=await fetch(API+"/redteam/playbooks",{cache:"no-store"});
    const d=await r.json().catch(()=>({}));
    if(!r.ok) throw new Error(d.detail||("HTTP "+r.status));
    playbooks=d.playbooks||[];
  }catch(e){
    playbooks=[];
    grid.innerHTML='<div class="notice">Could not load playbooks: '+esc(e.message)+'. Reload the page to retry.</div>';
    return;
  }
  if(!playbooks.length){grid.innerHTML='<div class="notice">No playbooks are available right now.</div>';return;}
  if(!playbooks.some(p=>p.id===selected)) selected=playbooks[0].id;
  grid.innerHTML=playbooks.map(p=>`<article class="tier-card ${p.id===selected?"active":""}" data-id="${esc(p.id)}">
      <span class="eyebrow">${esc((p.depth||"standard").toUpperCase())} · ${esc(p.focus||"")}</span>
      <h3>${esc(p.name)}</h3>
      <p class="muted small" style="margin:0">${esc(p.tagline)}</p>
      <ul class="tier-feats">${(p.phases||[]).map(x=>`<li>${esc(x.name)}</li>`).join("")}</ul>
      <div class="muted small" style="margin-top:10px;font-style:italic">Inspired by: ${esc(p.inspiration||"public red-team workflows")}</div>
    </article>`).join("");
  grid.querySelectorAll(".tier-card").forEach(card=>card.addEventListener("click",()=>{
    selected=card.dataset.id;
    grid.querySelectorAll(".tier-card").forEach(c=>c.classList.toggle("active",c===card));
    document.getElementById("rtBtn").textContent="Run "+((playbooks.find(p=>p.id===selected)||{}).name||"Playbook");
  }));
  document.getElementById("rtBtn").textContent="Run "+((playbooks.find(p=>p.id===selected)||{}).name||"Playbook");
}

document.getElementById("rtBtn").onclick=async()=>{
  const host=document.getElementById("rtHost").value.trim();
  const consent=document.getElementById("rtConsent").checked;
  const msg=document.getElementById("rtMsg");
  if(!host){msg.innerHTML='<div class="err">Enter a hostname or URL.</div>';return;}
  if(!consent){msg.innerHTML='<div class="err">Please confirm you are authorised to assess this target.</div>';return;}
  const btn=document.getElementById("rtBtn"), label=btn.textContent;
  btn.disabled=true; btn.textContent="Running playbook…";
  msg.innerHTML='<div class="notice">Running the playbook. Deeper playbooks send more read-only requests and can take a moment.</div>';
  try{
    const r=await fetch(API+"/redteam/run",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({hostname:host,playbook:selected,confirmed_authorised:true,advanced:document.getElementById("rtAdvanced").checked,thorough:document.getElementById("rtThorough").checked})});
    const body=await r.json().catch(()=>({}));
    if(!r.ok){
      if(r.status===401) throw new Error((body.detail||"Sign in to run a playbook.")+" Sign in on the Free Scan page first.");
      throw new Error(body.detail||("Run failed (HTTP "+r.status+")."));
    }
    lastResult={...body.result,hostname:body.hostname,playbook_id:body.playbook,scans_remaining:body.scans_remaining,saved:!!body.saved};
    renderResult(lastResult);
    msg.innerHTML='<div class="notice">Playbook complete.</div>';
    loadHistory();
  }catch(e){
    msg.innerHTML='<div class="err">'+esc(e.message)+'</div>';
  }finally{
    btn.disabled=false; btn.textContent=label;
  }
};

function sevClass(s){s=(s||"info").toLowerCase();return ["critical","high","medium","low","info"].includes(s)?s:"info";}
function hide(id){document.getElementById(id).style.display="none";}
function show(id){document.getElementById(id).style.display="block";}

function renderResult(data){
  const card=document.getElementById("rtResults"); card.style.display="block";
  const pb=data.playbook||{};
  document.getElementById("rtBadge").textContent="RED TEAM · "+String(pb.name||"PLAYBOOK").toUpperCase()+" · SAFE VALIDATION";
  document.getElementById("rtResHost").textContent=data.hostname||(data.target||{}).hostname||"target";
  document.getElementById("rtResMeta").textContent="Tier: "+(pb.tier||"standard-scan")+" · Mode: "+(data.mode||"safe_validation_only")+" · "+new Date().toLocaleString();

  const risk=data.risk||{}, counts=risk.counts||{};
  document.getElementById("rtRiskGrid").innerHTML=
    `<div class="check-cell"><div><b>Risk rating</b><div class="muted small">${esc(String(risk.rating||"unknown").replaceAll("_"," "))}</div></div></div>`+
    ["critical","high","medium","low","info"].map(s=>`<div class="check-cell"><div><b>${esc(s[0].toUpperCase()+s.slice(1))}</b><div class="muted small">${esc(counts[s]||0)} finding(s)</div></div></div>`).join("")+
    `<div class="check-cell"><div><b>Target IP</b><div class="muted small">${esc((data.target||{}).primary_ip||"not resolved")}</div></div></div>`;

  const ev=data.evidence_summary;
  document.getElementById("rtEvidence").innerHTML=ev?
    `<h3 style="margin:18px 0 10px">Evidence quality</h3><div class="checks-grid">
       ${["verified","inferred","unverified"].map(k=>`<div class="check-cell"><div><b>${esc(k[0].toUpperCase()+k.slice(1))}</b><div class="muted small">${esc(ev[k]||0)} finding(s)</div></div></div>`).join("")}
     </div>
     ${(ev.unverified_titles||[]).length?`<div class="notice"><b>Findings without structured evidence:</b><ul style="margin:6px 0 0 18px">${ev.unverified_titles.map(t=>`<li>${esc(t)}</li>`).join("")}</ul></div>`:""}
     <p class="muted small">${esc(ev.note||"")}</p>`:"";

  const cov=data.coverage;
  document.getElementById("rtCoverage").innerHTML=cov?
    `<div class="checks-grid">
      <div class="check-cell"><div><b>Checks run</b><div class="muted small">${esc(cov.checks_run||0)}</div></div></div>
      ${Object.entries(cov.check_types||{}).map(([k,v])=>`<div class="check-cell"><div><b>${esc(k.replaceAll("_"," "))}</b><div class="muted small">${esc(v)} check(s)</div></div></div>`).join("")}
    </div>
    ${cov.depth?`<div class="notice" style="margin-bottom:8px"><b>Depth: ${esc(cov.depth.mode)}</b> · ${esc(cov.depth.tcp_ports)} TCP ports · ${esc(cov.depth.active_requests)} active requests · ${esc(cov.depth.subdomain_candidates)} subdomain candidates · ${esc(cov.depth.passive_limit)} passive-source names · ${esc(cov.depth.vuln_products)} CVE lookups · certificate transparency ${cov.depth.certificate_transparency?"on":"off"}</div>`:""}
    ${(cov.failed_checks||[]).length?`<div class="notice" style="margin-bottom:8px"><b>Checks that failed:</b> ${cov.failed_checks.map(f=>esc(f.type+(f.reason?(" ("+f.reason+")"):""))).join(", ")}</div>`:""}
    <div class="notice"><b>Not tested:</b><ul style="margin:6px 0 0 18px">${(cov.not_tested||[]).map(x=>`<li>${esc(x)}</li>`).join("")}</ul></div>
    <p class="muted small">${esc(cov.note||"")}</p>`
    :'<div class="notice">No coverage data returned.</div>';

  document.getElementById("rtPhases").innerHTML=(data.phases||[]).map(p=>{    const status=String(p.status||"completed").toLowerCase().replace(/[^a-z_]/g,"");
    return `<div class="phase"><span class="dot ${esc(status)}"></span><div><b>${esc(p.name)}</b> <span class="pill">${esc(p.status||"completed")}</span><div class="muted small">${esc(p.detail||"")}</div></div></div>`;
  }).join("");

  const mitre=data.mitre;
  if(mitre){show("rtMitreSection");
    const rows=mitre.techniques||[];
    const unmapped=mitre.unmapped_findings||[];
    const evidenceBlock=list=>`<details class="muted small" style="margin:-4px 0 10px"><summary>Evidence (${list.length})</summary>${list.map(f=>`<div style="padding:5px 0;border-bottom:1px solid var(--line)"><b>${esc(f.title)}</b> <span class="pill">${esc(f.severity)}</span> <span class="muted small">${esc(f.check_id||"")}</span><pre style="white-space:pre-wrap;overflow-wrap:anywhere;margin:4px 0 0">${esc(f.evidence||"no structured evidence")}</pre></div>`).join("")}</details>`;
    document.getElementById("rtMitre").innerHTML=
      (rows.length?rows.map(t=>`<div class="tech-row"><b>${esc(t.id)}</b><span>${esc(t.name)}<span class="tactic muted small" style="display:block">${esc(t.tactic)}</span></span><span class="muted small">${(t.findings||[]).slice(0,2).map(f=>esc(f.title)).join(" · ")||""}</span><span class="pill">${esc(t.count)}</span></div>`+evidenceBlock(t.findings||[])).join("")+
        `<p class="muted small" style="margin-top:10px">${esc(mitre.note||"")}</p>`
        :'<div class="notice">No ATT&CK technique matched the evidence.</div>')+
      (unmapped.length?`<h4 style="margin:14px 0 8px">Unmapped evidence (${esc(mitre.unmapped_count)})</h4><p class="muted small">These findings matched no ATT&CK rule. They are kept here instead of being dropped.</p>`+unmapped.map(f=>`<div class="finding-row ${sevClass(f.severity)}"><div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap"><b>${esc(f.title)}</b><span class="pill">${esc(f.severity)}</span></div><div class="muted small">${esc(f.check_id||"")}</div><pre class="muted small" style="white-space:pre-wrap;overflow-wrap:anywhere;margin:6px 0 0">${esc(f.evidence||"no structured evidence")}</pre>${f.recommendation?'<div class="small" style="margin-top:4px"><b>Fix:</b> '+esc(f.recommendation)+'</div>':''}</div>`).join(""):"");
  } else hide("rtMitreSection");

  const paths=data.attack_paths;
  if(paths){show("rtPathsSection");
    document.getElementById("rtPaths").innerHTML=paths.length?paths.map(p=>`<div class="path-card finding-row ${sevClass(p.severity)}">
        <div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap"><b>${esc(p.name)}</b><span><span class="pill">${esc(p.severity)}</span><span class="pill hypothesis">Hypothesis · not validated</span></span></div>
        <div class="muted small" style="margin:6px 0"><b>Objective:</b> ${esc(p.objective)}</div>
        <div class="small"><b>Techniques:</b> ${(p.techniques||[]).map(t=>esc(t.id+" "+t.name)).join(", ")}</div>
        <ol class="muted small" style="margin:8px 0 8px 18px">${(p.steps||[]).map(s=>`<li>${esc(s)}</li>`).join("")}</ol>
        <details class="muted small" style="margin-top:6px"><summary>Supporting evidence (${esc(p.supporting_count||0)})</summary>${(p.supporting_findings||[]).map(f=>`<div style="padding:5px 0;border-bottom:1px solid var(--line)"><b>${esc(f.title)}</b> <span class="pill">${esc(f.severity)}</span> <span class="muted small">${esc(f.check_id||"")}</span><pre style="white-space:pre-wrap;overflow-wrap:anywhere;margin:4px 0 0">${esc(f.evidence||"no structured evidence")}</pre></div>`).join("")}</details>
        <div class="notice" style="margin-top:8px"><b>Safe next step:</b> ${esc(p.safe_next_step)}</div>
      </div>`).join("")
      :'<div class="notice">No attack-path hypothesis was formed from this evidence.</div>';
  } else hide("rtPathsSection");

  const ai=data.ai_review;
  if(ai){show("rtAiSection");
    document.getElementById("rtAi").innerHTML=`<div class="box"><span class="eyebrow">AI · ${esc(ai.status||"unknown")} · ${esc(ai.provider||"no provider configured")}</span>
      <p class="small" style="margin:10px 0 0">${esc(ai.executive_summary||ai.summary||"No summary returned.")}</p>
      ${(ai.key_risks||[]).length?'<div class="small" style="margin-top:8px"><b>Key risks:</b><ul style="margin:6px 0 0 18px">'+ai.key_risks.map(x=>'<li>'+esc(x)+'</li>').join("")+'</ul></div>':""}
      ${(ai.prioritized_actions||[]).length?'<div class="small" style="margin-top:8px"><b>Prioritised actions:</b><ul style="margin:6px 0 0 18px">'+ai.prioritized_actions.map(x=>'<li>'+esc(x)+'</li>').join("")+'</ul></div>':""}
      <div class="muted small" style="margin-top:8px">${esc(ai.disclaimer||"AI output is advisory.")}</div></div>`;
  } else hide("rtAiSection");

  const comp=data.compliance;
  if(comp){show("rtComplianceSection");
    document.getElementById("rtCompliance").innerHTML=Object.entries(comp.summary||{}).map(([name,s])=>`<div class="check-cell" style="margin-bottom:8px"><div><b>${esc(name)}</b><div class="muted small">${esc(s.controls_touched)} control(s) touched · ${esc(s.findings_mapped)} finding(s) mapped</div></div></div>`).join("")+
      `<p class="muted small">${esc(comp.note||"")}</p>`;
  } else hide("rtComplianceSection");

  const rem=data.remediation_priorities;
  if(rem){show("rtRemediationSection");
    document.getElementById("rtRemediation").innerHTML=rem.length?rem.map(x=>`<div class="finding-row ${sevClass(x.severity)}"><div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap"><b>${esc(x.title)}</b><span class="pill">${esc(x.severity)}</span></div><div class="small" style="margin-top:6px">${esc(x.action)}</div>${x.evidence?`<pre class="muted small" style="white-space:pre-wrap;overflow-wrap:anywhere;margin:6px 0 0">${esc(x.evidence)}</pre>`:""}</div>`).join(""):'<div class="notice">No remediation items.</div>';
  } else hide("rtRemediationSection");

  const findings=data.findings||[];
  document.getElementById("rtFindings").innerHTML=findings.length?findings.map(f=>`<div class="finding-row ${sevClass(f.severity)}">
      <div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap"><b>${esc(f.title)}</b><span class="muted small" style="text-transform:uppercase;font-weight:700">${esc(f.severity)}</span></div>
      <div class="muted small">Check ${esc(f.check_id||"n/a")} · confidence ${esc(f.confidence||"unknown")} · evidence ${esc(f.evidence_quality||"unverified")}</div>
      <div class="muted small" style="margin-top:6px">${esc(f.description||"")}</div>
      ${f.evidence?`<details class="muted small"><summary>Evidence</summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(f.evidence)}</pre></details>`:""}
      ${f.recommendation?'<div class="small" style="margin-top:6px"><b>Fix:</b> '+esc(f.recommendation)+'</div>':""}
    </div>`).join(""):'<div class="notice">No findings were returned. That is not proof that the target is secure.</div>';

  document.getElementById("rtDownloadJson").onclick=()=>downloadReport(("redteam-"+String(data.hostname||"target")).replace(/[^a-z0-9.-]+/gi,"-")+".json",JSON.stringify(data,null,2),"application/json;charset=utf-8");
  lastSavedRunId = data.saved && data.run_id ? data.run_id : null;
  document.getElementById("rtExportHtml").disabled=!lastSavedRunId;
  document.getElementById("rtExportPdf").disabled=!lastSavedRunId;
  renderRetest(data.retest||null);
  card.scrollIntoView({behavior:"smooth",block:"start"});
}

function renderRetest(rt){
  const sec=document.getElementById("rtRetestSection");
  if(!rt){sec.style.display="none";return;}
  sec.style.display="block";
  const ps=rt.path_summary||{}, fs=(rt.findings||{}).summary||{};
  document.getElementById("rtRetest").innerHTML=
    `<div class="checks-grid">
       <div class="check-cell"><div><b>Paths still supported</b><div class="muted small">${esc(ps.still_supported||0)}</div></div></div>
       <div class="check-cell"><div><b>No longer supported</b><div class="muted small">${esc(ps.no_longer_supported||0)}</div></div></div>
       <div class="check-cell"><div><b>Cannot confirm</b><div class="muted small">${esc(ps.cannot_confirm||0)}</div></div></div>
       <div class="check-cell"><div><b>New paths</b><div class="muted small">${esc(ps.new_total||0)}</div></div></div>
     </div>
     <div class="notice">Findings: ${esc(fs.still_reproducible||0)} still reproducible, ${esc(fs.fixed||0)} fixed, ${esc(fs.cannot_confirm||0)} cannot confirm, ${esc(fs.new_total||0)} new.</div>
     ${(rt.paths||[]).map(p=>`<div class="finding-row ${sevClass(p.current_severity||p.previous_severity)}">
        <div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap"><b>${esc(p.name)}</b><span class="pill">${esc(String(p.status||"").replaceAll("_"," "))}</span></div>
        <div class="muted small">${esc(p.reason)}</div>
        <div class="muted small">Supporting findings: ${esc(p.previous_supporting||0)} → ${esc(p.current_supporting||0)} · Severity: ${esc(p.previous_severity||"n/a")} → ${esc(p.current_severity||"n/a")}</div>
      </div>`).join("")}
     <p class="muted small">${esc(rt.note||"")}</p>`;
}

document.getElementById("rtExportHtml").onclick=()=>{
  if(!lastSavedRunId){alert("Sign in to save a run and export it as HTML.");return;}
  window.open(reportUrl(lastSavedRunId,"html"),"_blank","noopener");
};
document.getElementById("rtExportPdf").onclick=()=>{
  if(!lastSavedRunId){alert("Sign in to save a run and export it as PDF.");return;}
  window.open(reportUrl(lastSavedRunId,"pdf"),"_blank","noopener");
};

async function loadHistory(){
  const card=document.getElementById("rtHistoryCard"), list=document.getElementById("rtHistoryList");
  try{
    const r=await fetch(API+"/redteam/history",{cache:"no-store"});
    if(r.status===401){card.style.display="none";return;}
    const d=await r.json().catch(()=>({}));
    if(!r.ok) throw new Error(d.detail||("HTTP "+r.status));
    card.style.display="block";
    const runs=d.runs||[];
    list.innerHTML = runs.length ? runs.map(run=>`<div class="finding-row ${sevClass(run.risk_rating)}">
        <div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap"><b>${esc(run.hostname)}</b><span class="pill">${esc(run.playbook_name||run.playbook)}</span></div>
        <div class="muted small">${esc(new Date(run.created_at).toLocaleString())} · risk: ${esc(String(run.risk_rating||"unknown").replaceAll("_"," "))} · ${esc(run.findings_count)} finding(s) · ${esc(run.paths_count)} path(s)${run.has_retest?" · retested":""}${run.parent_run_id?" · retest run":""}</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px">
          <button class="btn secondary" data-act="view" data-id="${esc(run.id)}" type="button">Open</button>
          <button class="btn secondary" data-act="html" data-id="${esc(run.id)}" type="button">HTML</button>
          <button class="btn secondary" data-act="pdf" data-id="${esc(run.id)}" type="button">PDF</button>
          <button class="btn secondary" data-act="trend" data-host="${esc(run.hostname)}" type="button">Trend</button>
          ${run.parent_run_id?"":`<button class="btn secondary" data-act="retest" data-id="${esc(run.id)}" type="button">Retest</button>`}
          <button class="btn secondary" data-act="delete" data-id="${esc(run.id)}" type="button">Delete</button>
        </div>
      </div>`).join("")
      : '<div class="notice">No saved runs yet. A run you make while signed in appears here.</div>';
  }catch(e){
    card.style.display="block";
    list.innerHTML='<div class="notice">Could not load saved runs: '+esc(e.message)+'</div>';
  }
}

async function showTrend(host){
  const box=document.getElementById("rtTrend");
  box.innerHTML='<div class="notice">Loading trend…</div>';
  try{
    const r=await fetch(API+"/redteam/history/trend?hostname="+encodeURIComponent(host),{cache:"no-store"});
    const d=await r.json().catch(()=>({}));
    if(!r.ok) throw new Error(d.detail||("HTTP "+r.status));
    if(!(d.series||[]).length){box.innerHTML='<div class="notice">No saved runs for this host yet.</div>';return;}
    const dir={improving:"improving",worsening:"worsening",stable:"stable",unknown:"unclear",not_enough_runs:"not enough runs"}[d.direction]||d.direction;
    const delta=d.delta_findings===null?"":(" · findings "+(d.delta_findings>=0?"+":"")+d.delta_findings);
    box.innerHTML=`<div class="box" style="margin-top:12px"><span class="eyebrow">TREND · ${esc(host)}</span>
      <p class="muted small" style="margin:8px 0">${esc(d.runs)} run(s) · ${esc(dir)}${esc(delta)}</p>
      <div>${d.series.map(p=>`<div class="muted small">${esc(new Date(p.at).toLocaleString())} · ${esc(p.playbook||"")} · risk ${esc(String(p.risk_rating).replaceAll("_"," "))} · ${esc(p.findings)} finding(s) · ${esc(p.paths)} path(s)</div>`).join("")}</div>
      <p class="muted small" style="margin:8px 0 0">${esc(d.note||"")}</p></div>`;
  }catch(e){box.innerHTML='<div class="notice">Could not load the trend: '+esc(e.message)+'</div>';}
}

document.getElementById("rtHistoryList").addEventListener("click",async ev=>{
  const btn=ev.target.closest("button[data-act]"); if(!btn) return;
  const id=btn.dataset.id, act=btn.dataset.act;
  if(act==="trend"){showTrend(btn.dataset.host);return;}
  if(act==="html"||act==="pdf"){window.open(reportUrl(id,act),"_blank","noopener");return;}
  if(act==="view"){
    try{
      const r=await fetch(API+"/redteam/history/"+encodeURIComponent(id),{cache:"no-store"});
      const d=await r.json().catch(()=>({}));
      if(!r.ok) throw new Error(d.detail||("HTTP "+r.status));
      lastResult={...d.result,hostname:d.hostname,playbook_id:d.playbook,saved:true,retest:d.retest||null};
      renderResult(lastResult);
    }catch(e){alert("Could not open the run: "+e.message);}
    return;
  }
  if(act==="retest"){
    if(!confirm("Retest this target now? It runs the same playbook again. Confirm you are still authorised to test it.")) return;
    btn.disabled=true; btn.textContent="Retesting…";
    try{
      const r=await fetch(API+"/redteam/history/"+encodeURIComponent(id)+"/retest",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({confirmed_authorised:true})});
      const d=await r.json().catch(()=>({}));
      if(!r.ok) throw new Error(d.detail||("HTTP "+r.status));
      lastResult={...d.result,hostname:d.hostname,playbook_id:d.playbook,saved:true,retest:d.retest};
      renderResult(lastResult);
      loadHistory();
    }catch(e){alert("Retest failed: "+e.message);btn.disabled=false;btn.textContent="Retest";}
    return;
  }
  if(act==="delete"){
    if(!confirm("Delete this saved run? Its report and evidence will be removed.")) return;
    try{
      const r=await fetch(API+"/redteam/history/"+encodeURIComponent(id),{method:"DELETE"});
      if(!r.ok){const d=await r.json().catch(()=>({}));throw new Error(d.detail||("HTTP "+r.status));}
      loadHistory();
    }catch(e){alert("Delete failed: "+e.message);}
  }
});

loadHistory();

const rtAdvanced=document.getElementById("rtAdvanced");
try{rtAdvanced.checked=localStorage.getItem("rt_advanced")!=="0";}catch(_){}
rtAdvanced.addEventListener("change",()=>{try{localStorage.setItem("rt_advanced",rtAdvanced.checked?"1":"0");}catch(_){}});
const rtThorough=document.getElementById("rtThorough");
try{rtThorough.checked=localStorage.getItem("rt_thorough")==="1";}catch(_){}
rtThorough.addEventListener("change",()=>{try{localStorage.setItem("rt_thorough",rtThorough.checked?"1":"0");}catch(_){}});

loadPlaybooks();
