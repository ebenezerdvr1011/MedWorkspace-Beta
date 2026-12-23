import { newSecret, matchTotp } from './totp.mjs';
import { ORIGIN, TTL, cookie, random, digest, token, initialize, readState, session, writeState, validUser, validPass, minPass, validAccount, hashPass, verifyPass, publicAccount } from './accounts.mjs';
const headers={'Cache-Control':'no-store','Content-Type':'application/json; charset=utf-8','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'};
const json=(status,data,extra={})=>new Response(JSON.stringify(data),{status,headers:{...headers,...extra}});
const err=(status,message)=>json(status,{error:message});
const redirect=(location,c)=>new Response(null,{status:303,headers:{...headers,Location:location,...(c?{'Set-Cookie':c}:{})}});
const fail=()=>redirect('/?login=failed',cookie('',0));
const conflict=()=>err(409,'Data akun berubah. Coba lagi.');
async function body(req,form=false){if(Number(req.headers.get('content-length')||0)>8192)throw Error('Data terlalu besar');const text=await req.text();if(text.length>8192)throw Error('Data terlalu besar');if(form){if(!req.headers.get('content-type')?.startsWith('application/x-www-form-urlencoded'))throw Error('Format salah');return Object.fromEntries(new URLSearchParams(text))}if(!req.headers.get('content-type')?.startsWith('application/json'))throw Error('Format salah');return JSON.parse(text)}
const dummy={salt:'0123456789abcdef0123456789abcdef',hash:'0'.repeat(64)};
const audit=(state,actor,action,target='')=>{state.audit=[...(state.audit||[]),{actor,action,target,at:new Date().toISOString()}].slice(-300)};
const cleanName=n=>typeof n==='string'&&n.trim().length>0&&n.trim().length<=100?n.trim():null;
const expiry=days=>days===null?null:[30,90,180,365].includes(days)?new Date(Date.now()+days*86400000).toISOString():undefined;
export function makeHandler(store, getBootstrap, origin=ORIGIN){return async req=>{try{
 const url=new URL(req.url),p=url.pathname;
 if(url.origin!==origin)return err(403,'Gunakan alamat produksi MedWorkspace.');
 if(!['/mw-login','/mw-logout','/mw-admin','/mw-change-password','/mw-security'].includes(p))return err(404,'Tidak ditemukan');
 if(req.method!=='GET'&&req.headers.get('origin')!==origin)return err(403,'Origin tidak sah.');
 if(req.method==='GET'&&!['/mw-admin','/mw-security'].includes(p))return err(405,'Metode tidak diizinkan.');
 if(!['GET','POST'].includes(req.method))return err(405,'Metode tidak diizinkan.');
 if(p==='/mw-login'){
  const data=await body(req,true),u=String(data.username||'').trim().toLowerCase(),pw=String(data.password||'');if(!validUser(u)||pw.length>512)return fail();
  const r=await initialize(store,getBootstrap());if(!r)return err(503,'Akun pemilik belum dikonfigurasi.');const a=r.state.accounts.find(x=>x.username===u);const ok=await verifyPass(pw,a||dummy);if(!ok||!validAccount(a))return fail();if(a.mfa){const otp=String(data.otp||'').trim();const step=await matchTotp(a.mfa.secret,otp,a.mfa.last);if(step!==null)a.mfa.last=step;else if(a.mfa.recovery&&/^[a-f0-9]{32}$/.test(otp)&&await digest(otp)===a.mfa.recovery){a.mfa.recovery=null;}else return fail();}
  const t=random(32);a.lastLogin=new Date().toISOString();audit(r.state,u,'login');const old=token(req);if(old){const oldId=await digest(old);r.state.sessions=r.state.sessions.filter(s=>s.id!==oldId)}
  const mine=r.state.sessions.filter(s=>s.user===u).sort((a,b)=>b.exp-a.exp).slice(0,7);r.state.sessions=r.state.sessions.filter(s=>s.user!==u).concat(mine,{id:await digest(t),user:u,version:a.version,exp:Date.now()+TTL*1000});
  if(!await writeState(store,r))return conflict();return redirect('/',cookie(t,TTL));
 }
 const r=await readState(store),auth=await session(req,r?.state);if(!auth){if(p==='/mw-logout')return redirect('/',cookie('',0));return err(401,'Login diperlukan.');}
 const a=auth.a;
 if(p==='/mw-security'){
  if(a.mustChange)return err(403,'Ganti password awal dahulu.');
  if(req.method==='GET')return json(200,{enabled:!!a.mfa});
  const d=await body(req);if(typeof d.password!=='string'||d.password.length>512||!await verifyPass(d.password,a))return err(403,'Password saat ini salah.');
  let recovery;
  if(d.action==='begin'){
   if(a.mfa)return err(409,'MFA sudah aktif.');a.mfaPending={secret:newSecret(),exp:Date.now()+300000};
   if(!await writeState(store,r))return conflict();return json(200,{secret:a.mfaPending.secret});
  }else if(d.action==='confirm'){
   if(a.mfa||!a.mfaPending||a.mfaPending.exp<Date.now())return err(400,'Ulangi pendaftaran MFA.');const step=await matchTotp(a.mfaPending.secret,d.otp);if(step===null)return err(400,'Kode authenticator tidak valid.');recovery=random(16);a.mfa={secret:a.mfaPending.secret,last:step,recovery:await digest(recovery)};delete a.mfaPending;
  }else if(d.action==='disable'){
   if(!a.mfa)return err(400,'MFA belum aktif.');const step=await matchTotp(a.mfa.secret,d.otp,a.mfa.last);if(step===null)return err(403,'Kode authenticator tidak valid atau sudah dipakai.');delete a.mfa;delete a.mfaPending;
  }else if(d.action==='revoke'){
   r.state.sessions=r.state.sessions.filter(s=>s.user!==a.username||s.id===auth.s.id);audit(r.state,a.username,'revoke_other_sessions');if(!await writeState(store,r))return conflict();return json(200,{ok:true});
  }else return err(400,'Tindakan tidak dikenali.');
  // Preserve the current session so the user can record recovery code; revoke all other sessions.
  a.version=random(16);auth.s.version=a.version;r.state.sessions=r.state.sessions.filter(s=>s.user!==a.username||s.id===auth.s.id);audit(r.state,a.username,'mfa_'+d.action);if(!await writeState(store,r))return conflict();return json(200,{ok:true,...(recovery?{recovery}:{})});
 }

 if(p==='/mw-logout'){r.state.sessions=r.state.sessions.filter(s=>s.id!==auth.s.id);if(!await writeState(store,r))return conflict();return redirect('/',cookie('',0))}
 if(p==='/mw-change-password'){
  const form=req.headers.get('content-type')?.startsWith('application/x-www-form-urlencoded');const d=await body(req,form);
  if(typeof d.current!=='string'||d.current.length>512||!validPass(d.password,a.role)||d.password===d.current||d.password!==d.confirm)return err(400,`Password baru minimal ${minPass(a.role)} karakter, berbeda dari password lama, dan konfirmasi harus sama.`);
  if(!await verifyPass(d.current,a))return err(403,'Password saat ini salah.');a.salt=random(16);a.hash=await hashPass(d.password,a.salt);a.version=random(16);a.mustChange=false;
  if(!await writeState(store,r))return conflict();return form?redirect('/',cookie('',0)):json(200,{ok:true},{'Set-Cookie':cookie('',0)});
 }
 if(a.role!=='admin'||a.mustChange)return err(403,'Khusus Super Admin.');
 if(req.method==='GET')return json(200,{accounts:r.state.accounts.map(publicAccount),audit:(r.state.audit||[]).slice(-100).reverse()});
 const d=await body(req),u=typeof d.username==='string'?d.username.trim().toLowerCase():'';if(!validUser(u))return err(400,'Username tidak valid.');const target=r.state.accounts.find(x=>x.username===u);
 if(d.action==='create'){
  if(target)return err(409,'Username sudah terdaftar.');if(r.state.accounts.length>=100)return err(400,'Maksimal 100 akun prototype.');const name=cleanName(d.name),expiresAt=expiry(d.days);if(!name||!validPass(d.password,'user')||expiresAt===undefined)return err(400,'Nama, password sementara atau masa berlaku tidak valid.');const salt=random(16);r.state.accounts.push({username:u,name,salt,hash:await hashPass(d.password,salt),role:'user',enabled:true,mustChange:true,expiresAt,version:random(16),createdAt:new Date().toISOString(),lastLogin:null});
 }else{
  if(!target)return err(404,'Akun tidak ditemukan.');if(target.role==='admin')return err(403,'Akun pemilik tidak dapat dikelola melalui tindakan ini.');
  if(d.action==='enable'||d.action==='disable'){target.enabled=d.action==='enable';target.version=random(16)}
  else if(d.action==='reset'){if(!validPass(d.password,target.role))return err(400,'Password minimal 8 karakter.');target.salt=random(16);target.hash=await hashPass(d.password,target.salt);target.mustChange=true;target.version=random(16)}
  else if(d.action==='expiry'){const e=expiry(d.days);if(e===undefined)return err(400,'Masa berlaku tidak valid.');target.expiresAt=e;target.version=random(16)}
  else if(d.action==='delete'){r.state.accounts=r.state.accounts.filter(x=>x!==target)}
  else return err(400,'Tindakan tidak dikenali.');
 }
 audit(r.state,a.username,d.action,u);if(!await writeState(store,r))return conflict();return json(200,{ok:true,accounts:r.state.accounts.map(publicAccount)});
 }catch(e){return err(503,'Layanan akun tidak tersedia atau input tidak valid. Coba lagi.')}}}
