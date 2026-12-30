/** Developer Portal: self-contained sign-up / log-in (email + 6-digit OTP) and session shell. */
import { createHash } from 'node:crypto';

const CSS = `
:root{color-scheme:light;--bg:#f5f7f6;--card:#ffffff;--text:#121715;--muted:#5b6762;--line:#dfe5e2;--accent:#0f9d73;--accent-ink:#ffffff;--warn:#b54708;--warn-bg:rgba(181,71,8,.08);--ok:#0f9d73}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#0c1110;--card:#131a18;--text:#eef3f1;--muted:#93a19b;--line:#24302c;--accent:#19b885;--accent-ink:#062118;--warn:#f0a35e;--warn-bg:rgba(240,163,94,.1);--ok:#34d399}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:780px;margin:0 auto;padding:28px 18px 48px}
header{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:24px;padding-bottom:16px;border-bottom:1px solid var(--line)}
.brand{display:flex;flex-direction:column;gap:4px}
.brand-top{display:flex;align-items:center;gap:10px}
.brand svg{flex-shrink:0}
h1{font-size:21px;margin:0;letter-spacing:-.01em}
h2{font-size:17px;margin:0 0 8px}
.muted{color:var(--muted)}.small{font-size:13px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px 22px;margin-bottom:16px}
.panel-head{display:flex;align-items:flex-start;justify-content:space-between;gap:14px}
.panel-head>div{min-width:0}
@media (max-width:560px){.panel-head{flex-wrap:wrap}}
.tabs{display:flex;gap:4px;flex-wrap:wrap;margin:16px 0 6px;border-bottom:1px solid var(--line)}
.tab{padding:8px 14px;min-height:36px;font-size:13px;border-radius:8px 8px 0 0;background:transparent;color:var(--muted);border:0;border-bottom:2px solid transparent;margin-bottom:-1px}
.tab:hover{color:var(--text)}
.tab.on{color:var(--accent);border-bottom-color:var(--accent);font-weight:600}
label{display:block;font-size:13px;font-weight:600;margin-bottom:6px}
input{width:100%;font:inherit;color:inherit;background:var(--bg);border:1px solid var(--line);border-radius:9px;padding:10px 12px;margin-bottom:12px;min-height:42px}
input:focus{outline:2px solid var(--accent);outline-offset:1px;border-color:transparent}
button{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:9px;padding:9px 15px;min-height:42px;cursor:pointer;font-weight:500;white-space:nowrap}
button:hover{border-color:var(--muted)}
button.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-ink);font-weight:600}
button:disabled{opacity:.6;cursor:not-allowed}
button.sm{padding:6px 12px;min-height:34px;font-size:13px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.key-form{display:grid;grid-template-columns:1fr auto;gap:10px;align-items:end}
.key-form input,.key-form button{height:42px;margin:0;line-height:1.2}
.key-form input{display:block}
@media (max-width:560px){.key-form{grid-template-columns:1fr}}
.msg{min-height:20px;font-size:13px;margin:10px 0 0}
.err{color:var(--warn)}.ok{color:var(--ok)}
.code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:0.25em;font-size:18px;text-align:center}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;word-break:break-all}
.secret-box{margin-top:14px;padding:16px;border-radius:12px;border:1px solid var(--warn);background:var(--warn-bg)}
pre.jwk{margin:10px 0;padding:12px;border-radius:9px;background:var(--bg);border:1px solid var(--line);overflow:auto;font-size:12px;line-height:1.45}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--line);vertical-align:middle}
.badge.active{color:var(--ok);border-color:var(--ok)}
.badge.rotated{color:var(--muted);border-color:var(--line)}
.badge.revoked{color:var(--warn);border-color:var(--warn)}
.key-item{padding:14px 0;border-top:1px solid var(--line)}
.key-item:first-child{border-top:0;padding-top:8px}
.key-item:last-child{padding-bottom:0}
.key-title{display:flex;align-items:center;gap:8px;margin-bottom:4px}
.key-meta{display:flex;flex-direction:column;gap:3px}
button.danger:hover{border-color:var(--warn);color:var(--warn)}
.link{color:var(--accent);text-decoration:none;font-weight:500}
.link:hover{text-decoration:underline}
[hidden]{display:none!important}
`;

const SCRIPT = `
(function(){
'use strict';
var $=function(id){return document.getElementById(id)};
var currentEmail='';
var allKeys=[];
var keyFilter='all';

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
  loadKeys();
}

function showSecret(kid,privJwk){
  $('secret-box').hidden=false;
  $('secret-kid').textContent=kid;
  $('secret-json').textContent=JSON.stringify(privJwk,null,2);
}

function renderKeys(keys){
  allKeys=keys||[];
  var counts={all:allKeys.length,active:0,rotated:0,revoked:0};
  allKeys.forEach(function(k){if(counts[k.status]!=null)counts[k.status]++});
  document.querySelectorAll('#key-tabs .tab').forEach(function(btn){
    var f=btn.getAttribute('data-filter');
    var label=f.charAt(0).toUpperCase()+f.slice(1);
    btn.textContent=label+' ('+(counts[f]||0)+')';
    btn.className='tab'+(f===keyFilter?' on':'');
  });
  var visible=keyFilter==='all'?allKeys:allKeys.filter(function(k){return k.status===keyFilter});
  var list=$('keys-list');
  list.textContent='';
  if(!visible.length){
    var p=document.createElement('p');p.className='muted small';
    p.textContent=allKeys.length?'No '+keyFilter+' keys.':'No signing keys yet. Create your first Ed25519 key above.';
    list.appendChild(p);return;
  }
  visible.forEach(function(k){
    var row=document.createElement('div');row.className='key-item';
    var top=document.createElement('div');top.className='row';top.style.justifyContent='space-between';
    var left=document.createElement('div');
    var head=document.createElement('div');head.className='key-title';
    var title=document.createElement('strong');title.textContent=k.label;
    var badge=document.createElement('span');badge.className='badge '+k.status;badge.textContent=k.status;
    head.appendChild(title);head.appendChild(badge);
    var metaBox=document.createElement('div');metaBox.className='key-meta';
    var meta=document.createElement('div');meta.className='mono muted';meta.textContent='kid: '+k.kid+' · Created '+new Date(k.created_at*1000).toLocaleDateString();
    metaBox.appendChild(meta);
    left.appendChild(head);left.appendChild(metaBox);
    if(k.replaced_by_kid){var rep=document.createElement('div');rep.className='small muted';rep.textContent='Rotated to: '+k.replaced_by_kid;metaBox.appendChild(rep)}
    if(k.revoked_reason){var rev=document.createElement('div');rev.className='small muted';rev.textContent='Reason: '+k.revoked_reason;metaBox.appendChild(rev)}
    top.appendChild(left);
    if(k.status==='active'){
      var actions=document.createElement('div');actions.className='row';
      var rot=document.createElement('button');rot.type='button';rot.className='sm';rot.textContent='Rotate';
      rot.addEventListener('click',function(){rotateKey(k.kid)});
      var rv=document.createElement('button');rv.type='button';rv.className='sm danger';rv.textContent='Revoke';
      rv.addEventListener('click',function(){revokeKey(k.kid)});
      actions.appendChild(rot);actions.appendChild(rv);
      top.appendChild(actions);
    }
    row.appendChild(top);
    list.appendChild(row);
  });
}

async function loadKeys(){
  var r=await api('/api/v1/portal/keys');
  if(r.ok&&Array.isArray(r.body.keys))renderKeys(r.body.keys);
}

async function rotateKey(kid){
  setMsg('msg-keys','Rotating key...','muted');
  var r=await api('/api/v1/portal/keys/'+encodeURIComponent(kid)+'/rotate',{method:'POST'});
  if(!r.ok){setMsg('msg-keys',r.body.detail||r.body.error||'Could not rotate key.','err');return}
  setMsg('msg-keys','Key rotated. Save your new private key below.','ok');
  showSecret(r.body.key.kid,r.body.private_jwk);
  loadKeys();
}

async function revokeKey(kid){
  setMsg('msg-keys','Revoking key...','muted');
  var r=await api('/api/v1/portal/keys/'+encodeURIComponent(kid)+'/revoke',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({reason:'revoked in portal'})
  });
  if(!r.ok){setMsg('msg-keys',r.body.detail||r.body.error||'Could not revoke key.','err');return}
  setMsg('msg-keys','Key '+kid+' revoked.','ok');
  loadKeys();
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
  $('secret-box').hidden=true;
  showAuth('email');
});

$('form-key').addEventListener('submit',async function(e){
  e.preventDefault();
  var label=$('key-label').value.trim();
  if(!label)return;
  $('btn-create-key').disabled=true;
  setMsg('msg-keys','Creating Ed25519 key...','muted');
  var r=await api('/api/v1/portal/keys',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({label:label})
  });
  $('btn-create-key').disabled=false;
  if(!r.ok){setMsg('msg-keys',r.body.detail||r.body.error||'Could not create key.','err');return}
  $('key-label').value='';
  setMsg('msg-keys','Key created. Save your private key below—it is shown only once.','ok');
  showSecret(r.body.key.kid,r.body.private_jwk);
  loadKeys();
});

$('btn-copy-secret').addEventListener('click',function(){
  if(navigator.clipboard)navigator.clipboard.writeText($('secret-json').textContent||'');
  setMsg('msg-keys','Private JWK copied to clipboard.','ok');
});

$('btn-download-secret').addEventListener('click',function(){
  var json=$('secret-json').textContent||'';
  var kid=($('secret-kid').textContent||'avow-key').replace(/[^A-Za-z0-9_-]/g,'_');
  var a=document.createElement('a');
  a.setAttribute('href','data:application/json;charset=utf-8,'+encodeURIComponent(json));
  a.setAttribute('download',kid+'.private.jwk.json');
  document.body.appendChild(a);a.click();document.body.removeChild(a);
  setMsg('msg-keys','Downloaded '+kid+'.private.jwk.json.','ok');
});

$('btn-copy-jwks').addEventListener('click',async function(){
  var r=await api('/api/v1/portal/jwks.json');
  if(!r.ok)return;
  var txt=JSON.stringify(r.body,null,2);
  if(navigator.clipboard)await navigator.clipboard.writeText(txt);
  setMsg('msg-keys','Copied active public JWKS ('+r.body.keys.length+' key'+(r.body.keys.length===1?'':'s')+').','ok');
});

$('btn-hide-secret').addEventListener('click',function(){
  $('secret-box').hidden=true;
  $('secret-json').textContent='';
});

document.querySelectorAll('#key-tabs .tab').forEach(function(btn){
  btn.addEventListener('click',function(){
    keyFilter=btn.getAttribute('data-filter')||'all';
    renderKeys(allKeys);
  });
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
      <div class="brand">
        <div class="brand-top">
          <svg width="28" height="28" viewBox="0 0 32 32" aria-hidden="true"><circle cx="16" cy="16" r="14.25" fill="none" stroke="currentColor" stroke-width="2.5"/><path d="M9.2 23.2 16 8.6l6.8 14.6" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/><path d="m12.1 18.3 2.6 2.5 5.3-5.2" fill="none" stroke="var(--accent)" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></svg>
          <h1>Avow Developer Portal</h1>
        </div>
        <p class="muted small" style="margin:0">Manage your Avow developer account, signing keys, and agents</p>
      </div>
      <a href="/" class="small link">avowprotocol.dev</a>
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
        <div class="panel-head">
          <div>
            <h2 style="margin:0">Signed in</h2>
            <p class="muted small" style="margin:4px 0 0"><strong id="user-email"></strong> · ID <code id="user-id"></code> · Member since <span id="user-since"></span></p>
          </div>
          <button id="btn-logout" type="button" class="sm">Sign out</button>
        </div>
      </div>
      <div class="panel">
        <div class="panel-head" style="margin-bottom:14px">
          <div>
            <h2 style="margin:0">Signing keys</h2>
            <p class="muted small" style="margin:4px 0 0">Create, rotate, or revoke Ed25519 keys for your agents. Private keys are shown once and never stored on the server.</p>
          </div>
          <button id="btn-copy-jwks" type="button" class="sm">Copy active JWKS</button>
        </div>
        <form id="form-key" class="key-form">
          <div>
            <label for="key-label">Key label</label>
            <input id="key-label" name="label" maxlength="80" placeholder="e.g. Production Voice Agent" style="margin-bottom:0" required>
          </div>
          <button id="btn-create-key" class="primary" type="submit">Create Ed25519 key</button>
        </form>
        <p id="msg-keys" class="msg muted" role="status"></p>

        <div id="secret-box" class="secret-box" hidden>
          <p class="small" style="margin:0"><strong>Save this private key now</strong> (<code id="secret-kid"></code>). It will not be shown again.</p>
          <pre id="secret-json" class="jwk"></pre>
          <div class="row">
            <button id="btn-copy-secret" type="button" class="sm">Copy private JWK</button>
            <button id="btn-download-secret" type="button" class="sm">Download .jwk.json</button>
            <button id="btn-hide-secret" type="button" class="sm">I saved it, hide</button>
          </div>
        </div>

        <div id="key-tabs" class="tabs" role="tablist" aria-label="Filter keys by status">
          <button type="button" class="tab on" data-filter="all">All (0)</button>
          <button type="button" class="tab" data-filter="active">Active (0)</button>
          <button type="button" class="tab" data-filter="rotated">Rotated (0)</button>
          <button type="button" class="tab" data-filter="revoked">Revoked (0)</button>
        </div>

        <div id="keys-list" style="margin-top:8px"></div>
      </div>
    </section>
  </main>
  <script>${SCRIPT}</script>
</body>
</html>`;
