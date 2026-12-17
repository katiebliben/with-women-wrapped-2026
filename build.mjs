#!/usr/bin/env node
// Builds the password-protected site.
//
//   PASSWORD='your passphrase' node build.mjs
//
// Reads src/index.html, inlines everything in src/assets as data URIs,
// gzips + encrypts it (PBKDF2-SHA256 -> AES-256-GCM, Node built-ins only),
// and writes index.html: a small password page that decrypts in the browser.
// The plaintext site never appears in the output.
import { readFileSync, writeFileSync } from 'node:fs';
import { randomBytes, pbkdf2Sync, createCipheriv } from 'node:crypto';
import { gzipSync } from 'node:zlib';

const password = process.env.PASSWORD;
if (!password || password.length < 8) {
  console.error("Set PASSWORD (8+ chars), e.g.  PASSWORD='correct horse battery' node build.mjs");
  process.exit(1);
}

const ITER = 600_000;
let html = readFileSync('src/index.html', 'utf8');

// Inline local assets so images are encrypted too.
const mime = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', svg: 'image/svg+xml', gif: 'image/gif', webp: 'image/webp' };
html = html.replace(/(\\?["'(])(assets\/[^"')\\]+\.(png|jpe?g|svg|gif|webp))(\\?["')])/gi, (m, a, path, ext, b) => {
  const data = readFileSync(`src/${path}`).toString('base64');
  return `${a}data:${mime[ext.toLowerCase()]};base64,${data}${b}`;
});
if (/assets\//.test(html)) console.warn('Warning: some assets/ references were not inlined');

const salt = randomBytes(16);
const iv = randomBytes(12);
const key = pbkdf2Sync(password, salt, ITER, 32, 'sha256');
const cipher = createCipheriv('aes-256-gcm', key, iv);
const ct = Buffer.concat([cipher.update(gzipSync(Buffer.from(html, 'utf8'))), cipher.final(), cipher.getAuthTag()]);
const payload = Buffer.concat([salt, iv, ct]).toString('base64'); // WebCrypto expects tag appended to ciphertext

const icon = readFileSync('src/assets/logo-icon.png').toString('base64');

const gate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>With-Women 2026 Wrapped</title>
<link rel="icon" href="data:image/png;base64,${icon}">
<style>
:root{--p:#A035D3;--n:#192852;--l:#EDCEFC}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--n);color:#fff;font-family:"Inter","Helvetica Neue",Helvetica,Arial,sans-serif}
form{width:min(92vw,360px);text-align:center}
img{width:72px;height:72px;margin-bottom:16px}
h1{font-size:1.4rem;margin:0 0 6px}
p{margin:0 0 20px;color:var(--l);font-size:.95rem}
input,button{width:100%;font:inherit;padding:12px 14px;border-radius:999px;border:0}
input{background:#fff;color:var(--n);margin-bottom:10px;text-align:center}
button{background:var(--p);color:#fff;font-weight:600;cursor:pointer}
button:disabled{opacity:.6;cursor:wait}
#err{min-height:1.4em;margin-top:12px;color:#ffb4c8;font-size:.9rem}
</style>
</head>
<body>
<form id="f">
<img src="data:image/png;base64,${icon}" alt="">
<h1>With-Women 2026 Wrapped</h1>
<p>Enter the password to view.</p>
<input id="pw" type="password" autocomplete="current-password" placeholder="Password" autofocus required>
<button id="go">View</button>
<div id="err" role="alert"></div>
</form>
<script>
const PAYLOAD="${payload}";
const ITER=${ITER};
const b64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
document.getElementById('f').addEventListener('submit',async e=>{
  e.preventDefault();
  const btn=document.getElementById('go'),err=document.getElementById('err');
  btn.disabled=true;err.textContent='';
  try{
    const raw=b64(PAYLOAD),salt=raw.slice(0,16),iv=raw.slice(16,28),ct=raw.slice(28);
    const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(document.getElementById('pw').value),'PBKDF2',false,['deriveKey']);
    const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:ITER,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
    const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv},key,ct);
    const html=await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
    document.open();document.write(html);document.close();
  }catch(_){
    err.textContent='Incorrect password, try again.';btn.disabled=false;
    document.getElementById('pw').select();
  }
});
</script>
</body>
</html>
`;
writeFileSync('index.html', gate);
console.log(`Wrote index.html (${(gate.length / 1024).toFixed(0)} KB)`);
