// RFC 4226 / RFC 6238; authenticator interoperability, 6 digits / SHA-1 / 30 seconds.
const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32(bytes){let x=0,bits=0,out='';for(const b of bytes){x=(x<<8)|b;bits+=8;while(bits>=5){out+=alphabet[(x>>>(bits-5))&31];bits-=5}}if(bits)out+=alphabet[(x<<(5-bits))&31];return out}
export function decode32(s){if(typeof s!=='string'||!/^[A-Z2-7]{32}$/.test(s))throw Error('Invalid TOTP secret');let x=0,bits=0,out=[];for(const c of s){x=(x<<5)|alphabet.indexOf(c);bits+=5;if(bits>=8){out.push((x>>>(bits-8))&255);bits-=8}}return new Uint8Array(out)}
export async function hotp(secret,step,digits=6){const b=new Uint8Array(8);new DataView(b.buffer).setBigUint64(0,BigInt(step));const key=await crypto.subtle.importKey('raw',decode32(secret),{name:'HMAC',hash:'SHA-1'},false,['sign']);const h=new Uint8Array(await crypto.subtle.sign('HMAC',key,b)),i=h.at(-1)&15;const n=((h[i]&127)<<24)|(h[i+1]<<16)|(h[i+2]<<8)|h[i+3];return String(n%10**digits).padStart(digits,'0')}
export async function matchTotp(secret,code,last=-1,now=Date.now()){if(typeof code!=='string'||!/^\d{6}$/.test(code))return null;const current=Math.floor(now/30000);for(const t of [current,current-1,current+1])if(t>last&&await hotp(secret,t)===code)return t;return null}
export const newSecret=()=>base32(crypto.getRandomValues(new Uint8Array(20)));
