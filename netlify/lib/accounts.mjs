// Shared account-store and session primitives. No clinical data in this store.
export const STORE='mw-membership-v1', STATE='accounts-and-sessions-v1', COOKIE='__Host-mw_member', TTL=8*3600, ORIGIN='https://medworkspace.netlify.app';
// Explicit per-site origin for an isolated beta deployment; invalid config fails closed.
export function configuredOrigin(raw){if(!raw)return ORIGIN;const url=new URL(raw);if(url.protocol!=='https:'||url.origin!==raw||url.username||url.password)throw Error('Invalid MW_APP_ORIGIN');return raw;}
const enc=new TextEncoder();
export const hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('');
export const random=n=>hex(crypto.getRandomValues(new Uint8Array(n)));
export const bytes=s=>Uint8Array.from(s.match(/../g),x=>parseInt(x,16));
export const digest=async s=>hex(await crypto.subtle.digest('SHA-256',enc.encode(s)));
export const validUser=u=>typeof u==='string'&&/^[a-z0-9_.@-]{3,64}$/.test(u)&&!['__proto__','constructor','prototype'].includes(u);
export const minPass=role=>role==='user'?8:14;
export const validPass=(p,role='admin')=>typeof p==='string'&&p.length>=minPass(role)&&p.length<=512;
export function bootstrap(raw){try{const a=JSON.parse(raw);if(!validUser(a.username)||!/^[a-f0-9]{32}$/.test(a.salt)||!/^[a-f0-9]{64}$/.test(a.hash))return null;return {username:a.username,name:'Pemilik MedWorkspace',salt:a.salt,hash:a.hash,role:'admin',enabled:true,expiresAt:null,mustChange:false,version:random(16),createdAt:new Date().toISOString(),lastLogin:null}}catch{return null}}
export async function hashPass(pass,salt){const k=await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveBits']);return hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:bytes(salt),iterations:600000},k,256))}
export async function verifyPass(pass,a){const actual=await hashPass(pass,a.salt);let diff=0;for(let i=0;i<64;i++)diff|=actual.charCodeAt(i)^a.hash.charCodeAt(i);return diff===0}
export function validAccount(a,now=Date.now()){return !!a&&a.enabled&&(!a.expiresAt||Date.parse(a.expiresAt)>now)}
export const cookie=(v,age)=>`${COOKIE}=${v}; Path=/; Max-Age=${age}; Secure; HttpOnly; SameSite=Strict`;
export function token(req){const t=(req.headers.get('cookie')||'').split(/;\s*/).find(x=>x.startsWith(COOKIE+'='))?.slice(COOKIE.length+1)||'';return /^[a-f0-9]{64}$/.test(t)?t:''}
export async function readState(store){const r=await store.getWithMetadata(STATE,{type:'json',consistency:'strong'});if(!r)return null;const s=r.data;if(!s||s.schema!==1||!Array.isArray(s.accounts)||!Array.isArray(s.sessions)||s.accounts.filter(a=>a.role==='admin').length!==1)throw Error('Invalid account store');return {state:s,etag:r.etag}}
export async function initialize(store,raw){let r=await readState(store);if(r)return r;const admin=bootstrap(raw);if(!admin)return null;await store.setJSON(STATE,{schema:1,accounts:[admin],sessions:[]},{onlyIfNew:true});return readState(store)}
export async function session(req,state){const t=token(req);if(!t||!state)return null;const id=await digest(t),s=state.sessions.find(x=>x.id===id&&x.exp>Date.now());if(!s)return null;const a=state.accounts.find(x=>x.username===s.user);return validAccount(a)&&a.version===s.version?{a,s}:null}
export const publicAccount=a=>({username:a.username,name:a.name,role:a.role,enabled:a.enabled,expiresAt:a.expiresAt,mustChange:a.mustChange,createdAt:a.createdAt,lastLogin:a.lastLogin});
export function prune(state){state.sessions=state.sessions.filter(s=>s.exp>Date.now()&&state.accounts.some(a=>validAccount(a)&&a.username===s.user&&a.version===s.version))}
export async function writeState(store,r){prune(r.state);const result=await store.setJSON(STATE,r.state,{onlyIfMatch:r.etag});return result.modified===true}
