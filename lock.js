/* 密码只在本机使用，不会发送出去。密码 → PBKDF2 → AES-256-GCM 解密。 */
(async()=>{
const $=s=>document.querySelector(s),form=$('#f'),msg=$('#m'),btn=$('#b'),dec=new TextDecoder(),enc=new TextEncoder();
const get=async(u,o)=>{const r=await fetch(u,o);if(!r.ok)throw Error('net');return r};
const db=(mode,fn)=>new Promise((ok,no)=>{const q=indexedDB.open('lock',1);q.onupgradeneeded=()=>q.result.createObjectStore('k');q.onerror=()=>no(q.error);
 q.onsuccess=()=>{const t=q.result.transaction('k',mode),r=fn(t.objectStore('k'));t.oncomplete=()=>{q.result.close();ok(r.result)};t.onerror=()=>no(t.error)}});
const id=location.pathname;
const open=async(key,name)=>{const b=await(await get(name)).arrayBuffer();return crypto.subtle.decrypt({name:'AES-GCM',iv:b.slice(0,12),additionalData:enc.encode(name)},key,b.slice(12))};
let meta;const load=async()=>meta=await(await get('meta.json',{cache:'no-store'})).json();
async function show(key){
 const j=JSON.parse(dec.decode(await open(key,meta.main))),mem=new Map();
 const url=n=>{if(!mem.has(n))mem.set(n,open(key,j.files[n][0]).then(b=>URL.createObjectURL(new Blob([b],{type:j.files[n][1]}))).catch(e=>{mem.delete(n);throw e}));return mem.get(n)};
 const fill=i=>{const n=i.dataset.e;if(!n)return;i.removeAttribute('data-e');url(n).then(u=>i.src=u).catch(()=>{i.alt='图没有载入，请刷新网页。'+i.alt})};
 const io=new IntersectionObserver(es=>es.forEach(e=>{if(e.isIntersecting){io.unobserve(e.target);fill(e.target)}}),{rootMargin:'600px'});
 const scan=r=>{if(r.nodeType!==1)return;(r.matches('img[data-e]')?[r]:[...r.querySelectorAll('img[data-e]')]).forEach(i=>io.observe(i))};
 document.title=j.title;document.querySelector('style').textContent=j.css;document.body.innerHTML=j.body;
 new MutationObserver(ms=>ms.forEach(m=>m.addedNodes.forEach(scan))).observe(document.body,{childList:true,subtree:true});
 const p=document.createElement('p');p.className='src';p.style.textAlign='center';const b=document.createElement('button');b.className='btn';b.textContent='锁上并忘掉这台电脑上的密码';
 b.onclick=async()=>{try{await db('readwrite',s=>s.delete(id))}catch{}location.reload()};p.append(b);document.querySelector('main').append(p);
 const s=document.createElement('script');s.src=URL.createObjectURL(new Blob([j.js],{type:'text/javascript'}));
 s.onload=()=>{if(location.hash.length>1)setTimeout(()=>{const t=document.getElementById(location.hash.slice(1));t&&t.scrollIntoView({behavior:'instant'})},50)};document.body.append(s);
}
form.onsubmit=async e=>{e.preventDefault();btn.disabled=true;msg.textContent='';btn.textContent='正在打开…';
 try{if(!meta)await load();
  const raw=await crypto.subtle.importKey('raw',enc.encode($('#p').value.normalize('NFC')),'PBKDF2',false,['deriveKey']);
  const key=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:Uint8Array.from(atob(meta.salt),c=>c.charCodeAt(0)),iterations:meta.iter},raw,{name:'AES-GCM',length:256},false,['decrypt']);
  const keep=$('#r').checked;await show(key);if(keep)try{await db('readwrite',s=>s.put({key,salt:meta.salt},id))}catch{}
 }catch(x){if(!form.isConnected)throw x;msg.textContent=x.message==='net'?'网页内容没有下载成功，请检查网络后再试。':x.name==='OperationError'?'密码不对，请再试一次。':'打不开：这个浏览器可能太旧，或者不支持解密。';btn.disabled=false;btn.textContent='打开'}};
try{const k=await db('readonly',s=>s.get(id));if(k){await load();if(k.salt===meta.salt)await show(k.key);else msg.textContent='密码已经更换，请重新输入。'}}catch{if(form.isConnected)msg.textContent='没能自动打开，请输入密码。'}
})();
