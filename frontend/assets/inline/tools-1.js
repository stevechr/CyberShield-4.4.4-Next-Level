
(function(){
  const esc=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const verdictLabel=v=>({legitimate:"Legitimate",suspicious:"Suspicious",spam_or_phishing:"Spam / Phishing",clean:"Clean (signature scanned)",inconclusive:"Inconclusive â€” not fully scanned",malicious:"Malicious / Virus"}[v]||v);
  let lastSourceReport=null;
  function downloadReport(filename,content,mime){const url=URL.createObjectURL(new Blob([content],{type:mime}));const a=document.createElement("a");a.href=url;a.download=filename;a.style.display="none";document.body.appendChild(a);a.click();a.remove();window.setTimeout(()=>URL.revokeObjectURL(url),60000);}
  function sourceReportFilename(name){const safe=String(name||"source").replace(/[^a-z0-9.-]+/gi,"-").replace(/^-+|-+$/g,"").slice(0,100)||"source";return `cybersoft-shield-${safe}-source-audit.json`;}

  document.getElementById("uBtn").onclick=async()=>{
    const url=document.getElementById("uInput").value.trim();
    const msg=document.getElementById("uMsg");
    const out=document.getElementById("uResult");
    if(!url){msg.innerHTML='<div class="notice error">Please enter a URL.</div>';return;}
    msg.innerHTML=""; out.innerHTML="";
    const btn=document.getElementById("uBtn");
    btn.disabled=true; btn.textContent="Checking URLâ€¦";
    try{
      const r=await fetch("/api/tools/url-check",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url})});
      const d=await r.json();
      if(!r.ok) throw new Error(d.detail||"URL check failed");
      out.innerHTML=`
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <span class="verdict-pill ${esc(d.verdict)}">${esc(verdictLabel(d.verdict))}</span>
          <span class="muted small">Risk score: <b>${esc(d.risk_score)}/100</b></span>
        </div>
        <div class="meta-kv">
          <div class="meta-cell"><b>Hostname</b><span style="font-family:monospace">${esc(d.hostname)}</span></div>
          <div class="meta-cell"><b>DNS &amp; TLS</b><span>${d.dns_resolved?"DNS OK":"No DNS"} Â· ${d.tls_valid?"TLS Valid":"No Valid TLS"}</span></div>
        </div>
        ${(d.signals||[]).map(s=>`<div class="sig-row ${esc(s.severity)}"><span class="sev ${esc(s.severity)}">${esc(s.severity)}</span> <b>${esc(s.label)}</b><div class="muted small">${esc(s.detail)}</div></div>`).join("")}
      `;
    }catch(e){msg.innerHTML=`<div class="notice error">${esc(e.message)}</div>`;}
    finally{btn.disabled=false;btn.textContent="Check URL";}
  };

  document.getElementById("redirectBtn").onclick=async()=>{
    const url=document.getElementById("uInput").value.trim();
    const msg=document.getElementById("uMsg"), out=document.getElementById("uResult");
    if(!url){msg.innerHTML='<div class="notice error">Please enter a URL.</div>';return;}
    msg.innerHTML="";out.innerHTML="";
    const btn=document.getElementById("redirectBtn");btn.disabled=true;btn.textContent="Tracingâ€¦";
    try{
      const r=await fetch("/api/tools/redirect-check",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url})});
      const d=await r.json();if(!r.ok)throw new Error(d.detail||"Redirect trace failed");
      out.innerHTML=`
        <div class="meta-cell"><b>Final destination</b><span style="font-family:monospace;word-break:break-all">${esc(d.final_url||"Unavailable")}</span></div>
        <div class="meta-cell" style="margin-top:8px"><b>Trace status</b><span>${d.complete?"Completed":"Partial / stopped"} Â· ${esc((d.chain||[]).length)} hop(s)</span></div>
        ${(d.chain||[]).map((hop,i)=>`<div class="sig-row info"><b>Hop ${i+1} Â· HTTP ${esc(hop.status_code)}</b><div class="muted small" style="word-break:break-all">${esc(hop.url)}</div><div class="muted small">IP: ${esc(hop.ip)}${hop.location?" Â· Location: "+esc(hop.location):" Â· No further redirect"}</div></div>`).join("")}
        ${d.error?`<div class="notice">${esc(d.error)}</div>`:""}
        <div class="notice">${esc(d.note||"HEAD-only redirect trace; response body not downloaded.")}</div>`;
    }catch(e){msg.innerHTML=`<div class="notice error">${esc(e.message)}</div>`;}
    finally{btn.disabled=false;btn.textContent="Trace Redirects";}
  };

  document.getElementById("fBtn").onclick=async()=>{
    const file=document.getElementById("fInput").files[0];
    const msg=document.getElementById("fMsg");
    const out=document.getElementById("fResult");
    if(!file){msg.innerHTML='<div class="notice error">Please select a file first.</div>';return;}
    msg.innerHTML=""; out.innerHTML="";
    const btn=document.getElementById("fBtn");
    btn.disabled=true; btn.textContent="Scanning fileâ€¦";
    try{
      const fd=new FormData();
      fd.append("file",file);
      const r=await fetch("/api/tools/file-scan",{method:"POST",body:fd});
      const d=await r.json();
      if(!r.ok) throw new Error(d.detail||"File scan failed");
      out.innerHTML=`
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <span class="verdict-pill ${esc(d.verdict)}">${esc(verdictLabel(d.verdict))}</span>
          <span class="muted small">Risk score: <b>${esc(d.risk_score)}/100</b></span>
        </div>
        <div class="meta-kv">
          <div class="meta-cell"><b>Detected Type</b><span>${esc(d.detected_type)}</span></div>
          <div class="meta-cell"><b>Size &amp; Entropy</b><span>${esc(d.size_bytes)} B Â· Entropy ${esc(d.entropy)}/8</span></div>
          <div class="meta-cell"><b>Signature engine</b><span>${esc(d.clamav?.status||"unknown")} Â· ${esc(d.clamav?.verdict||"unknown")}</span></div>
          <div class="meta-cell"><b>Coverage</b><span>${esc(d.scan_coverage||"unknown")}</span></div>
          <div class="meta-cell" style="grid-column:1/-1"><b>SHA-256</b><span style="font-family:monospace;word-break:break-all">${esc(d.sha256)}</span></div>
        </div>
        ${(d.findings||[]).length
          ? d.findings.map(f=>`<div class="sig-row ${esc(f.severity)}"><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span> <b>${esc(f.label)}</b><div class="muted small">${esc(f.detail)}</div></div>`).join("")
          : '<div class="notice">No known static indicators were detected. This does not prove the file is safe.</div>'}
        ${(d.limitations||[]).map(x=>`<div class="notice">${esc(x)}</div>`).join("")}
      `;
    }catch(e){msg.innerHTML=`<div class="notice error">${esc(e.message)}</div>`;}
    finally{btn.disabled=false;btn.textContent="Scan File for Malware";}
  };

  document.getElementById("srcBtn").onclick=async()=>{
    const file=document.getElementById("srcZipInput").files[0], msg=document.getElementById("srcMsg"), out=document.getElementById("srcResult"), btn=document.getElementById("srcBtn"), download=document.getElementById("srcDownload");
    if(!file){msg.innerHTML='<div class="notice error">Choose a ZIP archive first.</div>';return;}
    if(file.size>25*1024*1024){msg.innerHTML='<div class="notice error">Maximum source ZIP size is 25 MB.</div>';return;}
    if(document.getElementById("srcProfile").value!=="basic"){
      const box=document.getElementById("srcRequest");box.style.display="block";box.scrollIntoView({behavior:"smooth",block:"center"});document.getElementById("srcReqEmail").focus();return;
    }
    msg.innerHTML="";out.innerHTML="";download.style.display="none";lastSourceReport=null;btn.disabled=true;btn.textContent="Scanning source archive...";
    try{
      const fd=new FormData();fd.append("file",file);fd.append("profile",document.getElementById("srcProfile").value);
      const r=await fetch("/api/source-scan",{method:"POST",body:fd}),d=await r.json();if(!r.ok)throw new Error(d.detail||"Source scan failed");lastSourceReport=d;
      const counts=(d.findings||[]).reduce((a,f)=>(a[f.severity]=(a[f.severity]||0)+1,a),{});
      out.innerHTML=`<div class="meta-kv"><div class="meta-cell"><b>Coverage</b><span>${esc(d.coverage)} &middot; ${esc(d.profile)} profile</span></div><div class="meta-cell"><b>Files inspected</b><span>${esc(d.files_scanned)} of ${esc(d.source_files_found)} source files found</span></div><div class="meta-cell"><b>Skipped</b><span>${esc(d.files_skipped)} files &middot; ${esc(d.bytes_scanned)} bytes inspected</span></div><div class="meta-cell"><b>Findings</b><span>${esc(d.finding_count)} total &middot; Critical ${esc(counts.critical||0)} &middot; High ${esc(counts.high||0)} &middot; Medium ${esc(counts.medium||0)}</span></div></div>
      ${(d.findings||[]).map(f=>`<div class="sig-row ${esc(f.severity)}"><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span> <b>${esc(f.title)}</b><div class="muted small">${esc(f.evidence?.file||"")}${f.evidence?.line?` &middot; line ${esc(f.evidence.line)}`:""}${f.evidence?.snippet?`<br><code>${esc(f.evidence.snippet)}</code>`:""}</div><div class="muted small">${esc(f.recommendation)}</div></div>`).join("")}
      ${d.findings_truncated?`<div class="notice">${esc(d.findings_truncated)} additional findings were omitted from this response.</div>`:""}
      ${(d.dependency_manifests||[]).length?`<div class="notice"><b>Manifests/config files:</b> ${d.dependency_manifests.map(esc).join(", ")}</div>`:""}
      ${(d.warnings||[]).map(x=>`<div class="notice error">${esc(x)}</div>`).join("")}${(d.limitations||[]).map(x=>`<div class="notice">${esc(x)}</div>`).join("")}<div class="notice">${esc(d.privacy_note||"")}</div>`;download.style.display="block";
    }catch(e){msg.innerHTML=`<div class="notice error">${esc(e.message)}</div>`;}finally{btn.disabled=false;btn.textContent="Scan Source ZIP";}
  };

  document.getElementById("srcDownload").onclick=()=>{if(lastSourceReport)downloadReport(sourceReportFilename(lastSourceReport.target),JSON.stringify(lastSourceReport,null,2),"application/json;charset=utf-8");};
  document.getElementById("srcReqBtn").onclick=async()=>{
    const email=document.getElementById("srcReqEmail").value.trim(), msg=document.getElementById("srcReqMsg");
    if(!email){msg.innerHTML='<div class="notice error">Enter your email address.</div>';return;}
    const btn=document.getElementById("srcReqBtn"), old=btn.textContent; btn.disabled=true; btn.textContent="Sending...";
    try{
      const r=await fetch("/api/access-requests",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email,feature:"source-audit",note:"Requested profile: "+document.getElementById("srcProfile").value})});
      const d=await r.json().catch(()=>({})); if(!r.ok) throw new Error(d.detail||"Request failed ("+r.status+").");
      msg.innerHTML='<div class="notice">Request sent. We will contact you at '+esc(email)+'.</div>';
      document.getElementById("srcReqEmail").value="";
    }catch(e){ msg.innerHTML='<div class="notice error">'+esc(e.message)+'</div>'; }
    finally{ btn.disabled=false; btn.textContent=old; }
  };

  document.getElementById("eBtn").onclick=async()=>{
    const domain=document.getElementById("eInput").value.trim();
    const msg=document.getElementById("eMsg"), out=document.getElementById("eResult");
    if(!domain){msg.innerHTML='<div class="notice error">Please enter a domain.</div>';return;}
    msg.innerHTML=""; out.innerHTML="";
    const btn=document.getElementById("eBtn");
    btn.disabled=true; btn.textContent="Checking DNSâ€¦";
    try{
      const r=await fetch("/api/tools/email-security",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({domain})});
      const d=await r.json();
      if(!r.ok) throw new Error(d.detail||"Email security check failed");
      out.innerHTML=`
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <span class="verdict-pill ${esc(d.verdict)}">${esc(d.verdict==="configured"?"No major issue detected":d.verdict==="needs_hardening"?"Needs Hardening":"High Configuration Risk")}</span>
          <span class="muted small">Risk score: <b>${esc(d.risk_score)}/100</b></span>
        </div>
        <div class="meta-kv">
          <div class="meta-cell"><b>SPF</b><span style="font-family:monospace;word-break:break-all">${esc((d.spf||[]).join(" | ")||"Missing")}</span></div>
          <div class="meta-cell"><b>DMARC</b><span style="font-family:monospace;word-break:break-all">${esc((d.dmarc||[]).join(" | ")||"Missing")}</span></div>
        </div>
        ${(d.findings||[]).map(f=>`<div class="sig-row ${esc(f.severity)}"><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span> <b>${esc(f.label)}</b><div class="muted small">${esc(f.detail)}</div></div>`).join("")}
      `;
    }catch(e){msg.innerHTML=`<div class="notice error">${esc(e.message)}</div>`;}
    finally{btn.disabled=false;btn.textContent="Check SPF & DMARC";}
  };

  const diagRun=async(endpoint,buttonId)=>{
    const host=document.getElementById("diagInput").value.trim();
    const msg=document.getElementById("diagMsg"), out=document.getElementById("diagResult");
    if(!host){msg.innerHTML='<div class="notice error">Enter a public hostname or IP address.</div>';return;}
    msg.innerHTML="";out.innerHTML="";
    const btn=document.getElementById(buttonId), old=btn.textContent;
    btn.disabled=true;btn.textContent="Checkingâ€¦";
    try{
      const r=await fetch("/api/tools/"+endpoint,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({host})});
      const d=await r.json();if(!r.ok)throw new Error(d.detail||"Diagnostic failed");
      if(endpoint==="ip-info"){
        out.innerHTML=`<div class="meta-kv">${(d.addresses||[]).map(a=>`<div class="meta-cell"><b>${esc(a.ip)} Â· IPv${esc(a.version)}</b><span>Global: ${esc(a.is_global)} Â· Reverse DNS: ${esc(a.reverse_dns||"Not published")}</span></div>`).join("")}</div><div class="notice">${esc(d.note)}</div>`;
      }else if(endpoint==="certificate-check"){
        const label={valid:"Trusted certificate",expiring_soon:"Certificate expiring soon",expired:"Certificate expired",untrusted:"Certificate not trusted"}[d.verdict]||d.verdict;
        out.innerHTML=`<span class="verdict-pill ${d.verdict==="valid"?"clean":d.verdict==="expiring_soon"?"suspicious":"malicious"}">${esc(label)}</span>
        <div class="meta-kv">
          <div class="meta-cell"><b>Days remaining</b><span>${esc(d.days_left??"Unknown")}</span></div>
          <div class="meta-cell"><b>Expiry date</b><span>${esc(d.expires_at??"Unavailable")}</span></div>
          <div class="meta-cell"><b>Issuer</b><span>${esc(d.issuer??"Unavailable")}</span></div>
          <div class="meta-cell"><b>Certificate verification</b><span>${d.verified?"Trusted chain verified":"Verification failed: "+esc(d.verification_error||"unknown")}</span></div>
        </div><div class="notice">${esc(d.note)}</div>`;
      }else if(endpoint==="dns-check"){
        out.innerHTML=Object.entries(d.records||{}).map(([k,v])=>`<div class="meta-cell" style="margin-top:8px"><b>${esc(k)}</b><span style="font-family:monospace;word-break:break-all">${esc(Array.isArray(v)?(v.join(" | ")||"No records"):JSON.stringify(v))}</span></div>`).join("");
      }else{
        out.innerHTML=`<span class="verdict-pill ${d.available?"clean":"malicious"}">${d.available?"UP / RESPONDING":"DOWN / NOT RESPONDING"}</span><div class="meta-kv">${(d.checks||[]).map(c=>`<div class="meta-cell"><b>${esc(c.scheme.toUpperCase())} Â· ${esc(c.port)}</b><span>${esc(c.status_code??c.error??"No response")} Â· ${esc(c.latency_ms??"â€”")} ms Â· TLS days: ${esc(c.tls_days_left??"â€”")} Â· Verified: ${esc(c.tls_verified??"N/A")} Â· Expires: ${esc(c.tls_expires_at??"â€”")}</span></div>`).join("")}</div><div class="notice">${esc(d.scope)}</div>`;
      }
    }catch(e){msg.innerHTML=`<div class="notice error">${esc(e.message)}</div>`;}
    finally{btn.disabled=false;btn.textContent=old;}
  };
  document.getElementById("ipInfoBtn").onclick=()=>diagRun("ip-info","ipInfoBtn");
  document.getElementById("dnsBtn").onclick=()=>diagRun("dns-check","dnsBtn");
  document.getElementById("hostBtn").onclick=()=>diagRun("host-check","hostBtn");
  document.getElementById("certBtn").onclick=()=>diagRun("certificate-check","certBtn");

  document.getElementById("subBtn").onclick=async()=>{
    const domain=document.getElementById("diagInput").value.trim();
    const msg=document.getElementById("diagMsg"), out=document.getElementById("diagResult"), btn=document.getElementById("subBtn");
    if(!domain){msg.innerHTML='<div class="notice error">Enter a domain name, for example example.com.</div>';return;}
    msg.innerHTML="";out.innerHTML="";btn.disabled=true;btn.textContent="Enumerating...";
    try{
      const r=await fetch("/api/tools/subdomains",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({domain})});
      const d=await r.json();if(!r.ok)throw new Error(d.detail||"Subdomain lookup failed");
      const rows=(d.subdomains||[]);
      const sourceText=Object.entries((d.passive_source_status||{}).source_status||{}).map(([k,v])=>k+": "+(v.status==="ok"?(v.found+" found"):(v.error||"error"))).join(" | ");
      out.innerHTML=`<div class="meta-kv">
          <div class="meta-cell"><b>Live subdomains</b><span>${esc(d.count)}</span></div>
          <div class="meta-cell"><b>Sources with a hit</b><span>${esc((d.sources||[]).join(", ")||"none")}</span></div>
        </div>
        ${rows.length?`<div class="meta-cell" style="margin-top:10px"><b>Hosts</b><span style="font-family:monospace;word-break:break-all">${rows.map(s=>esc(s.host)+((s.addresses||[]).length?` (${esc(s.addresses.join(", "))})`:"")+" ["+esc((s.sources||[]).join(", "))+"]").join("<br>")}</span></div>`:"<div class=\"notice\">No subdomain resolved.</div>"}
        ${sourceText?`<div class="notice">Source status: ${esc(sourceText)}</div>`:""}
        <div class="notice">${esc(d.note)}</div>`;
    }catch(e){msg.innerHTML=`<div class="notice error">${esc(e.message)}</div>`;}
    finally{btn.disabled=false;btn.textContent="Find Subdomains";}
  };

  const sha1Hex=async text=>{const buf=await crypto.subtle.digest("SHA-1",new TextEncoder().encode(text));return Array.from(new Uint8Array(buf)).map(b=>b.toString(16).padStart(2,"0")).join("").toUpperCase();};

  document.getElementById("bBtn").onclick=async()=>{
    const email=document.getElementById("bEmail").value.trim();
    const msg=document.getElementById("bMsg"), out=document.getElementById("bResult"), btn=document.getElementById("bBtn");
    if(!email){msg.innerHTML='<div class="notice error">Enter an email address.</div>';return;}
    msg.innerHTML="";out.innerHTML="";btn.disabled=true;btn.textContent="Checking breaches...";
    try{
      const r=await fetch("/api/tools/breach-check",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email})});
      const d=await r.json();if(!r.ok)throw new Error(d.detail||"Breach check failed");
      out.innerHTML=`
        <span class="verdict-pill ${d.found?"malicious":"clean"}">${d.found?`Exposed in ${esc(d.breach_count)} known breaches`:"No known breach"}</span>
        ${(d.breaches||[]).length?`<div class="meta-kv" style="grid-template-columns:1fr">${d.breaches.map(b=>`<div class="meta-cell"><b>${esc(b)}</b></div>`).join("")}</div>`:""}
        ${d.breaches_truncated?`<div class="notice">${esc(d.breaches_truncated)} more breaches were omitted.</div>`:""}
        <div class="notice">${esc(d.risk_note)}</div>
        <div class="notice">${esc(d.privacy_note)}</div>`;
    }catch(e){msg.innerHTML=`<div class="notice error">${esc(e.message)}</div>`;}
    finally{btn.disabled=false;btn.textContent="Check My Email";}
  };

  document.getElementById("pBtn").onclick=async()=>{
    const pw=document.getElementById("pCheck").value;
    const msg=document.getElementById("pMsg"), out=document.getElementById("pResult"), btn=document.getElementById("pBtn");
    if(!pw){msg.innerHTML='<div class="notice error">Enter a password to check.</div>';return;}
    if(!crypto.subtle){msg.innerHTML='<div class="notice error">This browser cannot hash locally on an insecure page. Open the site over HTTPS.</div>';return;}
    msg.innerHTML="";out.innerHTML="";btn.disabled=true;btn.textContent="Checking...";
    try{
      const hash=await sha1Hex(pw), prefix=hash.slice(0,5), suffix=hash.slice(5);
      const r=await fetch("/api/tools/pwned-password/"+prefix);
      const d=await r.json();if(!r.ok)throw new Error(d.detail||"Password check failed");
      const count=(d.suffixes||{})[suffix]||0;
      out.innerHTML=`
        <span class="verdict-pill ${count?"malicious":"clean"}">${count?`Found in breaches ${esc(count)} times`:"Not found"}</span>
        <div class="notice">${count?"This password appears in a known breach corpus. Stop using it everywhere and change it now, especially on email and banking accounts.":"This password is not in the Pwned Passwords corpus. That is not a guarantee: use a long unique password or a password manager."}</div>
        <div class="notice">${esc(d.privacy_note)}</div>`;
    }catch(e){msg.innerHTML=`<div class="notice error">${esc(e.message)}</div>`;}
    finally{btn.disabled=false;btn.textContent="Check Password Exposure";}
  };

  document.getElementById("pwInput").addEventListener("input",e=>{
    const pw=e.target.value, out=document.getElementById("pwResult");
    if(!pw){out.innerHTML="";return;}
    let pool=0;
    if(/[a-z]/.test(pw)) pool+=26;
    if(/[A-Z]/.test(pw)) pool+=26;
    if(/[0-9]/.test(pw)) pool+=10;
    if(/[^a-zA-Z0-9]/.test(pw)) pool+=32;
    const bits=Math.round(pw.length*Math.log2(pool||1));
    const verdict=bits>=75?"clean":bits>=48?"suspicious":"malicious";
    const label=bits>=75?"Strong":bits>=48?"Moderate":"Weak";
    out.innerHTML=`<span class="verdict-pill ${verdict}">${label} Â· ${bits} bits</span><div class="muted small" style="margin-top:8px">Length: <b>${pw.length}</b> chars Â· Charset size: <b>${pool}</b></div>`;
  });

  document.getElementById("jwtBtn").onclick=()=>{
    const raw=document.getElementById("jwtInput").value.trim(), out=document.getElementById("jwtResult");
    const parts=raw.split(".");
    if(parts.length<2){out.innerHTML='<div class="notice error">Invalid JWT format (expected header.payload.signature).</div>';return;}
    try{
      const dec=s=>JSON.parse(atob(s.replace(/-/g,"+").replace(/_/g,"/")));
      const hdr=dec(parts[0]), pay=dec(parts[1]);
      const algNone=String(hdr.alg||"").toLowerCase()==="none";
      const expired=pay.exp && (pay.exp*1000 < Date.now());
      out.innerHTML=`
        ${algNone?'<div class="notice error">Warning: Insecure <code>alg: none</code> detected!</div>':''}
        ${expired?'<div class="notice error">Token is expired (<code>exp</code> is in the past).</div>':''}
        <div class="meta-kv">
          <div class="meta-cell"><b>Header</b><pre style="margin:6px 0 0;white-space:pre-wrap;font-size:11.5px">${esc(JSON.stringify(hdr,null,2))}</pre></div>
          <div class="meta-cell"><b>Payload</b><pre style="margin:6px 0 0;white-space:pre-wrap;font-size:11.5px">${esc(JSON.stringify(pay,null,2))}</pre></div>
        </div>`;
    }catch(_){out.innerHTML='<div class="notice error">Could not decode Base64Url JSON in JWT.</div>';}
  };
})();
