
(()=>{
const $=id=>document.getElementById(id);
let currentUser=null;
let resetToken='';
let twoFactorChallenge='';
const api=async(path,opts={})=>{
  const r=await fetch('/api/user-monitoring'+path,{...opts,credentials:'same-origin',headers:{'Content-Type':'application/json',...(opts.headers||{})}});
  let d={};try{d=await r.json()}catch{}
  if(!r.ok)throw Error(d.detail||('Request failed: '+r.status));
  return d;
};
const note=(message,bad=false,which='notice')=>{const n=$(which);n.textContent=message;n.classList.add('show');n.classList.toggle('bad',bad)};
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=v=>{if(!v)return 'n/a';const n=Number(v);const d=Number.isFinite(n)?new Date(n*1000):new Date(v);return isNaN(d.getTime())?'n/a':d.toLocaleString()};
const checksOf=j=>Array.isArray(j.checks)?j.checks:[];

function showDashboard(user){currentUser=user;$('loginPanel').hidden=true;$('dashboard').hidden=false;$('userEmail').textContent=user.email;$('adminLink').hidden=!user.is_admin;$('notificationChannel').value=user.notification_channel||'email';$('telegramStatus').textContent=user.telegram_connected?'Telegram connected.':'Telegram not connected yet.';}
async function refresh(){
  if(!currentUser)return;
  const [me,monitors,incidents,billing]=await Promise.all([api('/auth/me'),api('/monitors'),api('/incidents?limit=100'),api('/billing')]);
  currentUser=me.user;
  $('userEmail').textContent=currentUser.email;
  $('adminLink').hidden=!currentUser.is_admin;
  $('notificationChannel').value=currentUser.notification_channel||'email';
  $('telegramStatus').textContent=currentUser.telegram_connected?'Telegram connected.':'Telegram not connected yet.';
  const plan=billing.plan;
  $('planPill').textContent='Plan: '+(plan.plan==='free'?'free':plan.plan)+' · '+(plan.active?'active':(plan.billing_required?'not active':'no payment required'));
  $('upgrade').hidden=!(plan.billing_required&&!plan.active);
  const jobs=monitors.monitors;
  $('jobs').innerHTML=jobs.length?'<div class="simple-list">'+jobs.map(j=>`<article class="monitor-card" style="margin:0"><div class="monitor-row" style="justify-content:space-between"><div><b>${esc(j.name)}</b><div class="muted small">${esc(j.hostname+(j.check_path||'/'))}</div></div><span class="pill">${j.enabled?'Active':'Paused'} · ${esc(j.status)}</span></div><p class="muted small" style="margin-top:10px">Checks: ${checksOf(j).map(esc).join(', ')} · every ${j.interval_minutes} min</p><p class="muted small">SSL: ${j.ssl_days_left==null?'not checked':esc(j.ssl_days_left+' days left')} ${j.ssl_expires_at?'· expires '+esc(j.ssl_expires_at):''}</p><p class="muted small">Last checked: ${fmt(j.last_checked_at)} · Next: ${fmt(j.next_check_at)} ${j.last_latency_ms==null?'':'· '+esc(j.last_latency_ms)+' ms'}</p>${j.last_error?'<p class="danger small">Last check problem: '+esc(j.last_error)+'</p>':''}${j.verified?'':'<div class="notice show" style="display:block"><p><b>Verify ownership</b> before checks run. Add a DNS TXT record, or use an email address at the same domain.</p><p class="small">TXT name: <code>'+esc(j.verification.dns_name)+'</code><br>TXT value: <code>'+esc(j.verification.dns_value)+'</code></p><button class="monitor-btn secondary" data-verify-dns="'+j.id+'">Check DNS record</button><div class="monitor-row" style="margin-top:8px"><input id="vemail-'+j.id+'" type="email" placeholder="you@'+esc(j.hostname)+'" style="flex:1;padding:8px"><button class="monitor-btn secondary" data-verify-email="'+j.id+'">Send code</button><input id="vcode-'+j.id+'" inputmode="numeric" placeholder="6-digit code" style="width:130px;padding:8px"><button class="monitor-btn secondary" data-verify-code="'+j.id+'">Confirm</button></div></div>'}<div class="monitor-row" style="margin-top:10px"><button class="monitor-btn secondary" data-run="${j.id}">Check now</button><button class="monitor-btn secondary" data-toggle="${j.id}" data-enabled="${j.enabled}">${j.enabled?'Pause':'Resume'}</button><button class="monitor-btn secondary" data-history="${j.id}">Incidents</button><button class="monitor-btn danger" data-delete="${j.id}">Remove</button></div></article>`).join('')+'</div>':'<p class="muted">No monitored websites yet.</p>';
  const list=incidents.incidents;
  $('incidentList').innerHTML=list.length?list.map(i=>`<div class="incident"><strong class="${i.resolved_at?'muted':'danger'}">${esc(i.severity.toUpperCase())} · ${esc(i.kind.replaceAll('_',' '))}</strong><p>${esc(i.summary)}</p><small class="muted">${fmt(i.opened_at)} · ${i.resolved_at?'Resolved '+fmt(i.resolved_at):'Open'} · Notification: ${esc(i.notification_status)}</small><p class="muted small">${esc(JSON.stringify(i.evidence||{}).slice(0,1200))}</p>${i.resolved_at?'':'<button class="monitor-btn secondary" data-resolve="'+esc(i.id)+'">Mark resolved</button>'}</div>`).join(''):'<p class="muted">No incidents recorded.</p>';
}

$('loginForm').onsubmit=async e=>{e.preventDefault();try{const d=await api('/auth/request-link',{method:'POST',body:JSON.stringify({email:$('email').value})});let message=d.email_sent?'Login link sent. Check your email. It expires in 15 minutes.':'Login link created, but email could not be sent. Check server email settings.';if(d.development_link)message+=' Development link: '+d.development_link;note(message,!d.email_sent,'loginNotice')}catch(err){note(err.message,true,'loginNotice')}};
function showChallenge(d){if(!d||!d.two_factor_required)return false;twoFactorChallenge=d.challenge;$('twoFactorWho').textContent=(d.user&&d.user.email)?'Signing in as '+d.user.email+'.':'';$('loginPanel').hidden=true;$('resetPanel').hidden=true;$('devicePanel').hidden=true;$('twoFactorPanel').hidden=false;$('twoFactorCode').value='';$('twoFactorNotice').classList.remove('show');setTimeout(()=>$('twoFactorCode').focus(),0);return true}
$('twoFactorForm').onsubmit=async e=>{e.preventDefault();try{const d=await api('/auth/2fa',{method:'POST',body:JSON.stringify({challenge:twoFactorChallenge,code:$('twoFactorCode').value})});twoFactorChallenge='';$('twoFactorPanel').hidden=true;showDashboard(d.user);if(deviceCodeRequest)$('devicePanel').hidden=false;history.replaceState({},'',location.pathname+location.hash);await refresh()}catch(err){note(err.message,true,'twoFactorNotice')}};
$('passwordForm').onsubmit=async e=>{e.preventDefault();try{const d=await api('/auth/password',{method:'POST',body:JSON.stringify({email:$('pwEmail').value,password:$('pwPassword').value})});if(showChallenge(d))return;showDashboard(d.user);history.replaceState({},'',location.pathname+location.hash);await refresh()}catch(err){note(err.message,true,'loginNotice')}};
$('forgotPassword').onclick=async()=>{const email=($('pwEmail').value||$('email').value||'').trim();if(!email)return note('Enter your email address first.',true,'loginNotice');try{const d=await api('/auth/forgot-password',{method:'POST',body:JSON.stringify({email})});note(d.development_link?'Open the reset link: '+d.development_link:'If that email has an account, a reset link was sent. Check your email.',false,'loginNotice')}catch(err){note(err.message,true,'loginNotice')}};
$('resetForm').onsubmit=async e=>{e.preventDefault();if($('resetPassword').value!==$('resetPassword2').value)return note('The two passwords do not match.',true,'resetNotice');try{const d=await api('/auth/reset-password',{method:'POST',body:JSON.stringify({token:resetToken,password:$('resetPassword').value})});note('Password saved.');resetToken='';history.replaceState({},'',location.pathname+location.hash);if(showChallenge(d))return;showDashboard(d.user);await refresh()}catch(err){note(err.message,true,'resetNotice')}};
$('logout').onclick=async()=>{try{await api('/auth/logout',{method:'POST'})}catch{}currentUser=null;$('dashboard').hidden=true;$('loginPanel').hidden=false;$('twoFactorPanel').hidden=true};
$('notificationChannel').onchange=async e=>{try{const d=await api('/preferences',{method:'PUT',body:JSON.stringify({notification_channel:e.target.value})});currentUser=d.user;note('Notification preference saved.')}catch(err){note(err.message,true)}};
$('upgrade').onclick=async()=>{try{const d=await api('/billing/checkout',{method:'POST'});if(d.url)location.href=d.url}catch(err){note(err.message,true)}};
$('addForm').onsubmit=async e=>{e.preventDefault();const checks=[...document.querySelectorAll('input[name="checks"]:checked')].map(x=>x.value);checks.push('scheduled_scan','response_slow');try{await api('/monitors',{method:'POST',body:JSON.stringify({name:$('name').value,target:$('target').value,checks,interval_minutes:40,scan_interval_hours:168,response_threshold_ms:3000,confirmed_authorised:$('authorised').checked})});note('Website monitoring added. The first check is starting.');$('name').value='';$('target').value='';$('authorised').checked=false;setTimeout(refresh,1500);await refresh()}catch(err){note(err.message,true)}};
$('telegramConnect').onclick=async()=>{try{const d=await api('/telegram/link',{method:'POST'});const command='/start '+d.code;const instructions=$('telegramInstructions');instructions.textContent='';const p=document.createElement('p');p.textContent='Send this to your monitoring bot within 10 minutes: '+command;instructions.appendChild(p);if(d.bot_username){const a=document.createElement('a');a.href='https://t.me/'+d.bot_username+'?start='+encodeURIComponent(d.code);a.textContent='Open Telegram link';a.target='_blank';a.rel='noopener';instructions.appendChild(a)}else{const p2=document.createElement('p');p2.textContent='Open your monitoring bot in Telegram, press Start or send the command above.';instructions.appendChild(p2)}}catch(err){note(err.message,true)}};
$('telegramTest').onclick=async()=>{try{const d=await api('/telegram/test',{method:'POST'});note(d.sent?'Telegram test sent.':'Telegram test could not be sent. Connect Telegram and check server bot setup.',!d.sent)}catch(err){note(err.message,true)}};
$('telegramSetup').onclick=async()=>{try{await api('/telegram/setup-webhook',{method:'POST'});note('Telegram webhook registered.')}catch(err){note(err.message,true)}};
$('telegramDisconnect').onclick=async()=>{try{await api('/telegram/link',{method:'DELETE'});currentUser.telegram_connected=false;$('telegramStatus').textContent='Telegram not connected.';$('telegramInstructions').textContent='';note('Telegram disconnected.')}catch(err){note(err.message,true)}};
document.addEventListener('click',async e=>{const b=e.target.closest('button');if(!b)return;try{
 if(b.dataset.run){note('Checking website. This may take some time.');await api('/monitors/'+b.dataset.run+'/run',{method:'POST'});note('Check finished.');await refresh()}
 if(b.dataset.verifyDns){await api('/monitors/'+b.dataset.verifyDns+'/verify/dns',{method:'POST'});note('Ownership verified by DNS record.');await refresh()}
 if(b.dataset.verifyEmail){const id=b.dataset.verifyEmail;const email=($('vemail-'+id).value||'').trim();const d=await api('/monitors/'+id+'/verify/email',{method:'POST',body:JSON.stringify({email})});note(d.email_sent?'Verification code sent. Check your email.':'Code created, but email could not be sent. Check server email settings.',!d.email_sent)}
 if(b.dataset.verifyCode){const id=b.dataset.verifyCode;const code=($('vcode-'+id).value||'').trim();await api('/monitors/'+id+'/verify/email/confirm',{method:'POST',body:JSON.stringify({code})});note('Ownership verified by email.');await refresh()}
 if(b.dataset.toggle){await api('/monitors/'+b.dataset.toggle+'/'+(b.dataset.enabled==='true'?'pause':'resume'),{method:'POST'});await refresh()}
 if(b.dataset.history){const d=await api('/monitors/'+b.dataset.history+'/incidents');note('Showing saved incidents for this website.');$('incidentList').innerHTML=d.incidents.length?d.incidents.map(i=>`<div class="incident"><strong>${esc(i.kind)}</strong><p>${esc(i.summary)}</p><small>${fmt(i.opened_at)}</small></div>`).join(''):'<p class="muted">No incidents recorded.</p>'}
 if(b.dataset.delete){await api('/monitors/'+b.dataset.delete,{method:'DELETE'});await refresh()}
 if(b.dataset.resolve){await api('/incidents/'+b.dataset.resolve+'/resolve',{method:'POST'});await refresh()}
}catch(err){note(err.message,true)}});

const deviceParams=new URLSearchParams(location.search);
const deviceCodeRequest=deviceParams.get('device')||'';
if(deviceCodeRequest){
  $('devicePanel').hidden=false;$('deviceCode').value=deviceCodeRequest;
  const g=$('googleLink');
  if(g)g.href='/api/user-monitoring/auth/google/start?next='+encodeURIComponent('/monitor.html?device='+deviceCodeRequest);
}
$('deviceApprove').onclick=async()=>{
  const code=($('deviceCode').value||'').trim();
  if(!code)return note('Enter the code shown in the desktop app.',true,'deviceNotice');
  if(!currentUser)return note('Sign in first, then approve the desktop sign-in.',true,'deviceNotice');
  try{const d=await api('/auth/device/approve',{method:'POST',body:JSON.stringify({user_code:code})});note('Approved. The desktop app is now signed in as '+d.email+'. You can return to the app.','deviceNotice')}catch(err){note(err.message,true,'deviceNotice')}
};

async function init(){
  try{
    const params=new URLSearchParams(location.search);
    const magic=params.get('magic');
    const reset=params.get('reset');
    if(reset){resetToken=reset;history.replaceState({},'',location.pathname+location.hash);$('loginPanel').hidden=true;$('resetPanel').hidden=false;return}
    const google=params.get('google');
    if(google&&google!=='success'){note(google==='cancelled'?'Google sign-in cancelled.':'Google sign-in failed. Try again or use the email link.',true,'loginNotice')}
    if(params.get('twofactor')){showChallenge({two_factor_required:true,challenge:params.get('twofactor')});history.replaceState({},'',location.pathname+location.hash);return}
    if(magic){
      history.replaceState({},'',location.pathname+location.hash);
      const d=await api('/auth/verify',{method:'POST',body:JSON.stringify({token:magic})});
      if(showChallenge(d))return;
      showDashboard(d.user);await refresh();return
    }
    const d=await api('/auth/me');
    showDashboard(d.user);await refresh();
    if(params.has('google'))history.replaceState({},'',location.pathname+location.hash)
  }catch{currentUser=null}
}
fetch('/api/user-monitoring/status').then(r=>r.json()).then(s=>{if(s.google_login_configured)$('googleLogin').hidden=false}).catch(()=>{});
init();setInterval(()=>{if(currentUser)refresh().catch(()=>{})},30000);
})();
