/** Developer Portal: self-contained sign-up / log-in (email + 6-digit OTP) and session shell. */
import { createHash } from 'node:crypto';

const CSS = `
:root{color-scheme:light;--bg:#f6f6f4;--card:#ffffff;--text:#191919;--muted:#666666;--line:#e3e3df;--accent:#257de0;--warn:#b54708;--ok:#1d7a35}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#111111;--card:#191919;--text:#efefef;--muted:#9c9c9c;--line:#2e2e2e;--accent:#338ced;--warn:#f0a35e;--ok:#5fcf7a}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:720px;margin:0 auto;padding:24px 16px}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:24px}
h1{font-size:22px;margin:0}h2{font-size:17px;margin:0 0 10px}
.muted{color:var(--muted)}.small{font-size:13px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;margin-bottom:16px}
label{display:block;font-size:13px;font-weight:600;margin-bottom:6px}
input{width:100%;font:inherit;color:inherit;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:9px 12px;margin-bottom:12px}
button{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:8px 14px;cursor:pointer}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600}
button:disabled{opacity:.6;cursor:not-allowed}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.msg{min-height:20px;font-size:13px;margin:8px 0 0}
.err{color:var(--warn)}.ok{color:var(--ok)}
.code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:0.25em;font-size:18px;text-align:center}
[hidden]{display:none!important}
`;

const SCRIPT = `
(function(){
'use strict';
var $=function(id){return document.getElementById(id)};
var currentEmail='';

function setMsg(id,text,cls){var el=$(id);el.textContent=text||'';el.className='msg '+(cls||'muted')}

function csrfToken(){
  var m=/(?:^|;\s*)avow_portal_csrf=([^;]+)/.exec(document.cookie||'');
  return m?decodeURIComponent(m[1]):'';
}

async function api(path,opts){
  opts=opts||{};
  var headers=Object.assign({},opts.headers||{});
  if(opts.method&&opts.method.toUpperCase()!=='GET'){
    var tok=csrfToken();
    if(tok)headers['x-csrf-token']=tok;
  }
  var r=await fetch(path,Object.assign({credentials:'same-origin',cache:'no-store'},opts,{headers:headers}));
  var b=null;try{b=await r.json()}catch(e){}
  return {ok:r.ok,status:r.status,body:b||{}};
}

function showAuth(step){
  $('view-auth').hidden=false;$('view-app').hidden=true;
  $('step-email').hidden=step!=='email';
  $('step-code').hidden=step!=='code';
}

function showApp(user){
  $('view-auth').hidden=true;$('view-app').hidden=false;
  $('user-email').textContent=user.email;
  $('user-id').textContent=user.id;
  $('user-since').textContent=new Date(user.created_at*1000).toLocaleDateString();
}

async function checkSession(){
  var r=await api('/api/v1/portal/me');
  if(r.ok&&r.body.user){showApp(r.body.user)}
  else{showAuth('email')}
}

$('form-email').addEventListener('submit',async function(e){
  e.preventDefault();
  var email=$('email').value.trim();
  if(!email)return;
  $('btn-send').disabled=true;
  setMsg('msg-email','Sending code...','muted');
  var r=await api('/api/v1/portal/auth/start',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({email:email})
  });
  $('btn-send').disabled=false;
  if(!r.ok){setMsg('msg-email',r.body.detail||r.body.error||'Could not send code.','err');return}
  currentEmail=email;
  $('sent-to').textContent=email;
  setMsg('msg-code','','muted');
  $('code').value='';
  showAuth('code');
  $('code').focus();
});

$('form-code').addEventListener('submit',async function(e){
  e.preventDefault();
  var code=$('code').value.replace(/\\D/g,'');
  if(!/^\\d{6}$/.test(code)){setMsg('msg-code','Enter the 6-digit code from your email.','err');return}
  $('btn-verify').disabled=true;
  setMsg('msg-code','Verifying...','muted');
  var r=await api('/api/v1/portal/auth/verify',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({email:currentEmail,code:code})
  });
  $('btn-verify').disabled=false;
  if(!r.ok){setMsg('msg-code',r.body.detail||r.body.error||'Invalid or expired code.','err');return}
  showApp(r.body.user);
});

$('btn-back').addEventListener('click',function(){showAuth('email');$('email').focus()});

$('btn-logout').addEventListener('click',async function(){
  await api('/api/v1/portal/logout',{method:'POST'});
  showAuth('email');
});

checkSession();
})();
`;

const sha256 = (s: string) => createHash('sha256').update(s).digest('base64');

export const PORTAL_CSP = [
  "default-src 'none'",
  `style-src 'sha256-${sha256(CSS)}'`,
  `script-src 'sha256-${sha256(SCRIPT)}'`,
  "connect-src 'self'",
  "img-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

export const PORTAL_PAGE = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <title>Avow Developer Portal</title>
  <style>${CSS}</style>
</head>
<body>
  <main>
    <header>
      <div>
        <h1>Avow Developer Portal</h1>
        <p class="muted small" style="margin:2px 0 0">Manage your Avow developer account, keys, and agents</p>
      </div>
      <a href="/" class="small" style="color:var(--accent)">avowprotocol.dev</a>
    </header>

    <section id="view-auth" class="panel" hidden>
      <div id="step-email">
        <h2>Sign up or log in</h2>
        <p class="muted small" style="margin:0 0 14px">Enter your email address. We will send a 6-digit one-time code—no password needed.</p>
        <form id="form-email">
          <label for="email">Work or personal email</label>
          <input id="email" name="email" type="email" autocomplete="email" placeholder="you@company.com" required>
          <button id="btn-send" class="primary" type="submit">Send one-time code</button>
          <p id="msg-email" class="msg muted" role="status"></p>
        </form>
      </div>

      <div id="step-code" hidden>
        <h2>Check your email</h2>
        <p class="muted small" style="margin:0 0 14px">Enter the 6-digit code sent to <strong id="sent-to"></strong>. It expires in 10 minutes.</p>
        <form id="form-code">
          <label for="code">One-time code</label>
          <input id="code" name="code" class="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="000000" required>
          <div class="row">
            <button id="btn-verify" class="primary" type="submit">Verify &amp; sign in</button>
            <button id="btn-back" type="button">Use a different email</button>
          </div>
          <p id="msg-code" class="msg muted" role="status"></p>
        </form>
      </div>
    </section>

    <section id="view-app" hidden>
      <div class="panel">
        <div class="row" style="justify-content:space-between">
          <div>
            <h2 style="margin:0">Signed in</h2>
            <p class="muted small" style="margin:4px 0 0"><strong id="user-email"></strong> · ID <code id="user-id"></code> · Member since <span id="user-since"></span></p>
          </div>
          <button id="btn-logout" type="button">Sign out</button>
        </div>
      </div>
      <div class="panel">
        <h2>Next in your portal</h2>
        <p class="muted small" style="margin:0">Your developer session is active. Signing keys management and agent registration will appear here.</p>
      </div>
    </section>
  </main>
  <script>${SCRIPT}</script>
</body>
</html>`;
