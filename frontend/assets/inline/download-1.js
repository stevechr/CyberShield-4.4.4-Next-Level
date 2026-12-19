
fetch("/api/desktop/version",{cache:"no-store"}).then(r=>r.ok?r.json():null).then(v=>{
  if(!v) return;
  const el=document.getElementById("verLine");
  el.textContent="Latest version: "+v.version;
}).catch(()=>{});
