(()=>{
const $=id=>document.getElementById(id);
let signedIn=false;
let resetToken='';
let twoFactorChallenge='';
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=v=>{if(v===null||v===undefined||v==='')return 'n/a';const n=Number(v);const d=Number.isFinite(n)&&String(v).length<12?new Date(n*1000):new Date(v);return isNaN(d.getTime())?'n/a':d.toLocaleString()};
const note=(message,bad=false,which='notice')=>{const n=$(which);n.textContent=message;n.classList.add('show');n.classList.toggle('bad',bad)};
async function call(prefix,path,opts={}){
  const r=await fetch(prefix+path,{...opts,credentials:'same-origin',headers:{'Content-Type':'application/json',...(opts.headers||{})}});
  let d={};try{d=await r.json()}catch{}
  if(!r.ok){const e=Error(d.detail||('Request failed: '+r.status));e.status=r.status;throw e}
  return d;
}
const api=(path,opts)=>call('/api/admin',path,opts);
const login=(path,opts)=>call('/api/user-monitoring',path,opts);
function table(el,columns,rows,empty){
  el.innerHTML='<thead><tr>'+columns.map(c=>'<th>'+c[0]+'</th>').join('')+'</tr></thead><tbody>'+
    (rows.length?rows.map(r=>'<tr>'+columns.map(c=>'<td>'+c[1](r)+'</td>').join('')+'</tr>').join(''):'<tr><td class="muted" colspan="'+columns.length+'">'+empty+'</td></tr>')+'</tbody>';
}
const stats=[
 ['Accounts',d=>d.totals.accounts],['Guests',d=>d.totals.guests],['Active sessions',d=>d.totals.active_sessions],
 ['Monitored sites',d=>d.totals.monitors],['Open incidents',d=>d.totals.incidents_open],['Access requests',d=>d.totals.access_requests],
 ['Scans used',d=>d.totals.scans_used],['Pending login links',d=>d.totals.pending_login_links],['Admin actions',d=>d.totals.admin_actions??0],
 ['Disabled accounts',d=>d.totals.disabled_accounts??0],['Red-team runs',d=>d.totals.redteam_runs??0],
 ['Two-factor accounts',d=>d.totals.two_factor_accounts??0],
 ['Desktop downloads',d=>d.totals.downloads??0],['Unique downloaders',d=>d.totals.downloads_unique??0]
];
const action=(label,act,id,extra='')=>'<button class="monitor-btn secondary" style="padding:5px 8px;font-size:12px;margin:2px 4px 2px 0" data-act="'+esc(act)+'" data-id="'+esc(id)+'" '+extra+'>'+esc(label)+'</button>';
function render(d){
  $('adminEmail').textContent='Signed in as '+d.admin.email;
  $('updated').textContent='Last updated: '+fmt(d.generated_at)+'. Refreshes every 30 seconds.';
  $('stats').innerHTML=stats.map(([label,get])=>'<div class="monitor-card" style="margin:0"><div class="muted small">'+label+'</div><div class="stat-value">'+esc(get(d))+'</div></div>').join('');
  const c=d.configuration;
  const pill=(label,ok)=>'<span class="pill '+(ok?'ok':'bad')+'">'+esc(label)+'</span>';
  $('config').innerHTML=[
    '<span class="pill">Environment: '+esc(c.environment)+'</span>',
    '<span class="pill">Operator: '+esc(c.operator_email||'not set')+'</span>',
    '<span class="pill">Admins: '+esc((c.admin_emails||[]).join(', ')||'none')+'</span>',
    pill('Email '+(c.email_configured?'configured':'off'),c.email_configured),
    pill('Google sign-in '+(c.google_login_configured?'configured':'off'),c.google_login_configured),
    pill('Telegram '+(c.telegram_configured?'configured':'off'),c.telegram_configured),
    pill('Guest access '+(c.guest_access_enabled?'on':'off'),c.guest_access_enabled),
    '<span class="pill">Scheduler: '+esc(c.scheduler)+'</span>',
    pill('Storage: '+(c.temporary_storage?'temporary':'durable'),!c.temporary_storage)
  ].join('');
  table($('usersTable'),[
    ['Email',r=>esc(r.email)],['Created',r=>esc(fmt(r.created_at))],['Plan',r=>esc(r.plan+(r.plan_status?' / '+r.plan_status:''))],
    ['Type',r=>r.is_guest?'Guest (ends '+esc(fmt(r.guest_expires_at))+')':'Account'],
    ['Role',r=>r.role==='admin'?'Admin':'User'],
    ['2FA',r=>r.two_factor?'<span class="pill ok">On</span>':'<span class="pill">Off</span>'],
    ['Status',r=>r.disabled?'<span class="pill bad">Disabled</span>':'Active'],
    ['Password',r=>r.has_password?'Set':'None'],
    ['Sites',r=>esc(r.monitors)],['Open incidents',r=>esc(r.open_incidents)],['Scans',r=>esc(r.scans)],['Red-team runs',r=>esc(r.redteam_runs??0)],
    ['Sessions',r=>esc(r.active_sessions)],['Last seen',r=>esc(fmt(r.last_seen))],
    ['Manage',r=>action('Scans → 0','user-scans',r.id,'data-email="'+esc(r.email)+'"')+action('Sign out','user-signout',r.id,'data-email="'+esc(r.email)+'"')+action(r.disabled?'Enable':'Disable',r.disabled?'user-enable':'user-disable',r.id,'data-email="'+esc(r.email)+'"')+action(r.role==='admin'?'Make user':'Make admin','user-role',r.id,'data-email="'+esc(r.email)+'" data-role="'+(r.role==='admin'?'user':'admin')+'"')+action('Password','user-password',r.id,'data-email="'+esc(r.email)+'"')+(r.has_password?action('Remove password','user-password-clear',r.id,'data-email="'+esc(r.email)+'"'):'')+(r.two_factor?action('Reset 2FA','user-2fa-reset',r.id,'data-email="'+esc(r.email)+'"'):'')+action('Delete','user-delete',r.id,'data-email="'+esc(r.email)+'"')]
  ],d.users,'No accounts yet.');
  table($('monitorsTable'),[
    ['Site',r=>esc(r.hostname)],['Name',r=>esc(r.name)],['Owner',r=>esc(r.owner)],['Status',r=>esc(r.status)],
    ['Enabled',r=>r.enabled?'Yes':'Paused'],['SSL days',r=>esc(r.ssl_days_left??'n/a')],['Latency',r=>esc(r.last_latency_ms==null?'n/a':r.last_latency_ms+' ms')],
    ['Last checked',r=>esc(fmt(r.last_checked_at))],['Last error',r=>esc(r.last_error||'')],
    ['Manage',r=>action(r.enabled?'Pause':'Resume','monitor-toggle',r.id,'data-enabled="'+(r.enabled?'1':'0')+'" data-label="'+esc(r.hostname)+'"')+action('Delete','monitor-delete',r.id,'data-label="'+esc(r.hostname)+'"')]
  ],d.monitors,'No monitored sites yet.');
  table($('incidentsTable'),[
    ['Opened',r=>esc(fmt(r.opened_at))],['Severity',r=>esc(r.severity)],['Type',r=>esc(String(r.kind||'').replaceAll('_',' '))],
    ['Site',r=>esc(r.hostname)],['Owner',r=>esc(r.owner)],['Summary',r=>esc(r.summary)],
    ['Notified',r=>esc(r.notification_status)],['Resolved',r=>esc(r.resolved_at?fmt(r.resolved_at):'No')],
    ['Manage',r=>r.resolved_at?'<span class="muted small">done</span>':action('Resolve','incident-resolve',r.id,'data-label="'+esc(r.summary)+'"')]
  ],d.incidents,'No incidents recorded.');
  table($('requestsTable'),[
    ['When',r=>esc(fmt(r.created_at))],['Requester',r=>esc(r.email)],['Feature',r=>esc(r.feature)],['Note',r=>esc(r.note||'')],
    ['Manage',r=>action('Delete','request-delete',r.id,'data-label="'+esc(r.email)+'"')]
  ],d.access_requests,'No access requests yet.');
  table($('sessionsTable'),[
    ['User',r=>esc(r.email)],['Signed in',r=>esc(fmt(r.created_at))],['Expires',r=>esc(fmt(r.expires_at))],['Status',r=>r.active?'Active':'Expired'],
    ['Manage',r=>r.active?action('Revoke','session-revoke',r.id,'data-label="'+esc(r.email||'')+'"'):'<span class="muted small">expired</span>']
  ],d.sessions,'No sessions yet.');
  table($('auditTable'),[
    ['When',r=>esc(fmt(r.created_at))],['Admin',r=>esc(r.admin_email)],['Action',r=>esc(String(r.action||'').replaceAll('_',' '))],
    ['Target',r=>esc(r.target||'')],['Detail',r=>esc(r.detail||'')]
  ],d.audit||[],'No admin actions yet.');
  table($('downloadsTable'),[
    ['When',r=>esc(fmt(r.created_at))],['User',r=>esc(r.email)],['Platform',r=>esc(r.platform)],
    ['File',r=>esc(r.file)],['IP',r=>esc(r.ip)]
  ],d.downloads||[],'No downloads recorded yet.');
}
function renderDesktop(d){
  $('desktopStats').innerHTML=[['Licenses',d.licenses],['Active licenses',d.active_licenses],['Activated devices',d.activations]]
    .map(([label,value])=>'<div class="monitor-card" style="margin:0"><div class="muted small">'+label+'</div><div class="stat-value">'+esc(value)+'</div></div>').join('');
  table($('desktopTable'),[
    ['Computer name',r=>esc(r.device_name)],['Platform',r=>esc(r.platform)],['Plan',r=>esc(r.plan)],['Seats',r=>esc(r.seats)],
    ['License',r=>esc(r.license_status)],['Activated',r=>esc(fmt(r.activated_at))],['Last seen',r=>esc(fmt(r.last_seen_at))],
    ['Status',r=>r.revoked?'Revoked':'Active']
  ],d.devices,'No desktop devices activated yet.');
}
async function load(){
  try{render(await api('/snapshot?limit=100'))}
  catch(err){if(err.status===401||err.status===403){await signOutView()}else note(err.message,true);return}
  try{renderDesktop(await api('/desktop'))}
  catch(err){$('desktopStats').innerHTML='';$('desktopTable').innerHTML='<tbody><tr><td class="muted">Could not load desktop data: '+esc(err.message)+'</td></tr></tbody>'}
  loadTwoFactor().catch(()=>{});
}
function showPanel(email){
  signedIn=true;$('loginPanel').hidden=true;$('denied').hidden=true;$('panel').hidden=false;
  if(email)$('adminEmail').textContent='Signed in as '+email;
}
async function signOutView(){
  signedIn=false;$('panel').hidden=true;$('loginPanel').hidden=false;$('denied').hidden=true;$('twoFactorPanel').hidden=true;
}
async function signOut(){try{await login('/auth/logout',{method:'POST'})}catch{}await signOutView()}
$('logout').onclick=signOut;$('deniedLogout').onclick=signOut;
$('refresh').onclick=()=>load();
const post=(path,body)=>api(path,{method:'POST',body:JSON.stringify(body||{})});
async function runAction(btn){
  const act=btn.dataset.act,id=btn.dataset.id,label=btn.dataset.label||'',email=btn.dataset.email||'';
  try{
    if(act==='user-scans'){
      if(!confirm('Reset the used-scan counter for '+email+'?'))return;
      const d=await post('/users/scans',{user_id:id,scans:0});note('Scans reset for '+d.email+'.');
    }else if(act==='user-signout'){
      if(!confirm('Sign out every device of '+email+'?'))return;
      const d=await post('/users/sign-out',{user_id:id});note('Revoked '+d.revoked+' session(s) for '+d.email+'.');
    }else if(act==='user-delete'){
      const typed=prompt('This permanently deletes '+email+' and all its data.\nType the email to confirm:');
      if(typed===null)return;
      if(typed.trim().toLowerCase()!==email.toLowerCase()){note('Email did not match. Nothing was deleted.',true);return;}
      const d=await post('/users/delete',{user_id:id});note('Deleted '+d.email+'.');
    }else if(act==='user-disable'||act==='user-enable'){
      const disable=act==='user-disable';
      if(disable && !confirm('Disable '+email+'? Every session is revoked and sign-in is blocked until you enable it.'))return;
      const d=await post('/users/disabled',{user_id:id,disabled:disable});
      note((disable?'Disabled ':'Enabled ')+d.email+(disable?' and revoked '+d.revoked+' session(s).':'.'));
    }else if(act==='user-role'){
      const role=btn.dataset.role;
      if(!confirm('Set the role of '+email+' to '+role+'?'))return;
      const d=await post('/users/role',{user_id:id,role});note(d.email+' is now '+d.role+'.');
    }else if(act==='user-password'){
      openPassword(id,email);return;
    }else if(act==='user-2fa-reset'){
      if(!confirm('Turn off two-factor for '+email+'? They could then sign in with only a password or email link.'))return;
      const d=await post('/users/2fa/reset',{user_id:id});note('Two-factor reset for '+d.email+'.');
    }else if(act==='user-password-clear'){
      if(!confirm('Remove the password for '+email+'?'))return;
      const d=await post('/users/password/clear',{user_id:id});note('Password removed for '+d.email+'.');
    }else if(act==='monitor-toggle'){
      const on=btn.dataset.enabled!=='1';
      if(!confirm((on?'Resume':'Pause')+' monitoring for '+label+'?'))return;
      const d=await post('/monitors/enabled',{monitor_id:id,enabled:on});note((d.enabled?'Resumed ':'Paused ')+d.hostname+'.');
    }else if(act==='monitor-delete'){
      if(!confirm('Delete '+label+' and its incidents?'))return;
      const d=await post('/monitors/delete',{monitor_id:id});note('Deleted '+d.hostname+'.');
    }else if(act==='incident-resolve'){
      if(!confirm('Mark this incident resolved?\n'+label))return;
      const d=await post('/incidents/resolve',{incident_id:id});note(d.resolved?'Incident resolved.':'It was already resolved.');
    }else if(act==='request-delete'){
      if(!confirm('Delete the access request from '+label+'?'))return;
      await post('/requests/delete',{request_id:id});note('Access request deleted.');
    }else if(act==='session-revoke'){
      if(!confirm('Revoke this session'+(label?' of '+label:'')+'?'))return;
      await post('/sessions/revoke',{session_id:id});note('Session revoked.');
    }
    await load();
  }catch(err){note(err.message,true)}
}
$('panel').addEventListener('click',e=>{const b=e.target.closest('[data-act]');if(b)runAction(b)});
$('cleanupGuests').onclick=async()=>{try{const d=await post('/maintenance/guests',{});note('Removed '+d.removed+' expired guest account(s).');await load()}catch(err){note(err.message,true)}};
$('clearLinks').onclick=async()=>{if(!confirm('Delete every pending login link?'))return;try{const d=await post('/maintenance/login-links',{});note('Cleared '+d.cleared+' pending login link(s).');await load()}catch(err){note(err.message,true)}};
let pwTarget=null;
function openPassword(id,email){
  pwTarget={id,email};$('pwTitle').textContent='Set password';$('pwWho').textContent=email;
  $('pwValue').value='';$('pwNotice').classList.remove('show');$('pwDialog').classList.add('open');
  setTimeout(()=>$('pwValue').focus(),0);
}
function closePassword(){$('pwDialog').classList.remove('open');pwTarget=null}
$('pwCancel').onclick=closePassword;
$('pwForm').onsubmit=async e=>{
  e.preventDefault();
  if(!pwTarget)return;
  try{
    const d=await post('/users/password',{user_id:pwTarget.id,password:$('pwValue').value});
    closePassword();note('Password set for '+d.email+(d.revoked?'; '+d.revoked+' session(s) signed out':'')+'.');await load();
  }catch(err){note(err.message,true,'pwNotice')}
};
function showChallenge(d){
  if(!d||!d.two_factor_required)return false;
  twoFactorChallenge=d.challenge;
  $('twoFactorWho').textContent=(d.user&&d.user.email)?'Signing in as '+d.user.email+'.':'';
  $('loginPanel').hidden=true;$('resetPanel').hidden=true;$('twoFactorPanel').hidden=false;
  $('twoFactorCode').value='';$('twoFactorNotice').classList.remove('show');
  setTimeout(()=>$('twoFactorCode').focus(),0);
  return true;
}
$('passwordForm').onsubmit=async e=>{
  e.preventDefault();
  try{
    const d=await login('/auth/password',{method:'POST',body:JSON.stringify({email:$('pwLoginEmail').value,password:$('pwLoginPassword').value})});
    if(showChallenge(d))return;
    note('Signed in as '+d.user.email);showPanel(d.user.email);await load();
  }catch(err){note(err.message,true,'loginNotice')}
};
$('twoFactorForm').onsubmit=async e=>{
  e.preventDefault();
  try{
    const d=await login('/auth/2fa',{method:'POST',body:JSON.stringify({challenge:twoFactorChallenge,code:$('twoFactorCode').value})});
    twoFactorChallenge='';$('twoFactorPanel').hidden=true;
    note('Signed in as '+d.user.email);showPanel(d.user.email);await load();
  }catch(err){note(err.message,true,'twoFactorNotice')}
};
$('forgotPassword').onclick=async()=>{
  const email=($('pwLoginEmail').value||'').trim();
  if(!email)return note('Enter your email address first.',true,'loginNotice');
  try{
    const d=await login('/auth/forgot-password',{method:'POST',body:JSON.stringify({email})});
    note(d.development_link?'Open the reset link: '+d.development_link:'If that email has an account, a reset link was sent to '+email+'. Check your email.',false,'loginNotice');
  }catch(err){note(err.message,true,'loginNotice')}
};
$('resetForm').onsubmit=async e=>{
  e.preventDefault();
  if($('resetPassword').value!==$('resetPassword2').value)return note('The two passwords do not match.',true,'resetNotice');
  try{
    const d=await login('/auth/reset-password',{method:'POST',body:JSON.stringify({token:resetToken,password:$('resetPassword').value})});
    resetToken='';$('resetPanel').hidden=true;
    history.replaceState({},'',location.pathname);
    if(showChallenge(d))return;
    note('Password saved. You are signed in.');
    showPanel(d.user.email);await load();
  }catch(err){note(err.message,true,'resetNotice')}
};
$('createForm').onsubmit=async e=>{
  e.preventDefault();
  try{
    const d=await post('/users/create',{email:$('newEmail').value,password:$('newPassword').value,guest_minutes:Number($('newGuest').value||0)});
    note('Created '+d.email+(d.is_guest?' (guest)':'')+(d.has_password?' with a password':'')+'.');
    $('createForm').reset();$('newGuest').value='0';await load();
  }catch(err){note(err.message,true,'createNotice')}
};
async function loadTwoFactor(){
  const s=await login('/auth/2fa/status');
  $('twoFactorStatus').textContent=s.enabled
    ? 'On. A code is asked at every sign-in. Recovery codes left: '+s.recovery_codes_remaining+'.'
    : 'Off. Turn it on so a stolen password or email link is not enough to sign in.';
  $('twoFactorStart').hidden=s.enabled;
  $('twoFactorDisable').hidden=!s.enabled;
  if(s.enabled)$('twoFactorSetup').hidden=true;
}
$('twoFactorStart').onclick=async()=>{
  try{
    const d=await login('/auth/2fa/setup',{method:'POST'});
    $('twoFactorSecret').textContent=d.secret;
    const qr=$('twoFactorQr');
    if(d.qr){qr.src=d.qr;qr.hidden=false}else{qr.hidden=true}
    $('twoFactorSetup').hidden=false;$('twoFactorRecovery').hidden=true;
    $('twoFactorCardNotice').classList.remove('show');
    $('twoFactorEnableCode').value='';$('twoFactorEnableCode').focus();
  }catch(err){note(err.message,true,'twoFactorCardNotice')}
};
$('twoFactorEnableForm').onsubmit=async e=>{
  e.preventDefault();
  try{
    const d=await login('/auth/2fa/enable',{method:'POST',body:JSON.stringify({code:$('twoFactorEnableCode').value})});
    $('twoFactorSetup').hidden=true;
    $('twoFactorCodes').textContent=d.recovery_codes.join('\n');
    $('twoFactorRecovery').hidden=false;
    note('Two-factor is on. Store the recovery codes somewhere safe.');
    await loadTwoFactor();
  }catch(err){note(err.message,true,'twoFactorCardNotice')}
};
$('twoFactorDisable').onclick=async()=>{
  const code=prompt('Enter your 6-digit code or a recovery code to turn off two-factor:');
  if(!code)return;
  try{
    await login('/auth/2fa/disable',{method:'POST',body:JSON.stringify({code})});
    note('Two-factor is off.');
    $('twoFactorRecovery').hidden=true;
    await loadTwoFactor();
  }catch(err){note(err.message,true,'twoFactorCardNotice')}
};
async function init(){
  const params=new URLSearchParams(location.search);
  const reset=params.get('reset');
  if(reset){resetToken=reset;$('loginPanel').hidden=true;$('resetPanel').hidden=false;history.replaceState({},'',location.pathname);return}
  const magic=params.get('magic');
  if(magic){
    try{
      const d=await login('/auth/verify',{method:'POST',body:JSON.stringify({token:magic})});
      history.replaceState({},'',location.pathname);
      if(showChallenge(d))return;
    }catch(err){note(err.message,true,'loginNotice')}
  }
  if(params.get('twofactor')){
    showChallenge({two_factor_required:true,challenge:params.get('twofactor')});
    history.replaceState({},'',location.pathname);
    return;
  }
  try{
    const me=await api('/me');
    showPanel(me.email);
    await load();
    history.replaceState({},'',location.pathname);
  }catch(err){
    if(err.status===403){
      $('loginPanel').hidden=true;$('denied').hidden=false;
      try{const me=await login('/auth/me');$('deniedEmail').textContent=me.user.email}catch{}
    }else{
      $('loginPanel').hidden=false;
    }
  }
}
init();
setInterval(()=>{if(signedIn)load()},30000);
})();
