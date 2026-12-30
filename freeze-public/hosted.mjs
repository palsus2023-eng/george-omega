// Staged client integration. Do not publish against an inactive backend.
const API='https://freeze-payment-api.onrender.com',KEY='FREEZE-hosted-access-v1',encoder=new TextEncoder(),hex=x=>[...new Uint8Array(x)].map(n=>n.toString(16).padStart(2,'0')).join(''),sha=async x=>hex(await crypto.subtle.digest('SHA-256',x));
const random=()=>hex(crypto.getRandomValues(new Uint8Array(32)));
let sessionMembership=null;
const pendingArchiveKey='FREEZE-previous-checkouts-v1';
function previousCheckouts(){try{const x=JSON.parse(localStorage.getItem(pendingArchiveKey)||'[]');return Array.isArray(x)?x.filter(e=>e&&/^[a-f0-9]{64}$/.test(e.token)&&['single','monthly'].includes(e.plan)):[]}catch{return []}}
function archiveEntry(entry){if(!entry)return;const list=previousCheckouts();if(list.some(x=>x.token===entry.token))return;if(list.length>=50)throw Error('Too many previous checkouts. Recover a previous payment with its access code before starting another.');localStorage.setItem(pendingArchiveKey,JSON.stringify([entry,...list]));if(!previousCheckouts().some(x=>x.token===entry.token))throw Error('Could not save previous paid access; no new checkout opened.')}
export function hasPreviousCheckout(){return previousCheckouts().length>0}
export async function recoverPreviousPaid(){for(const entry of previousCheckouts().slice(0,10)){const status=await getEntitlement(entry);if(status.paid===true){const current=savedMembership();if(current&&current.token!==entry.token)archiveEntry(current);restoreMembership(entry.token,entry.plan);return {entry,status}}}return null}
export function savedMembership(){try{return JSON.parse(localStorage.getItem(KEY)||'null')||sessionMembership}catch{return sessionMembership}}
export function useSessionMembership(entry,removePersistent=false){sessionMembership=entry||null;if(removePersistent&&entry){const saved=JSON.parse(localStorage.getItem(KEY)||'null');if(saved?.token===entry.token&&saved?.plan===entry.plan)localStorage.removeItem(KEY)}}
export function selectAccountMembership(entry){if(!entry)return;const prior=savedMembership();if(prior&&prior.token!==entry.token)archiveEntry(prior);localStorage.removeItem(KEY);useSessionMembership(entry);}
export function lockSessionMembership(){sessionMembership=null}
export function clearMembership(){sessionMembership=null;localStorage.removeItem(KEY)}
export function restoreMembership(token,plan='monthly'){if(!/^[a-f0-9]{64}$/.test(token)||!['monthly','single'].includes(plan))throw Error('Invalid paid access key');const entry={token,plan};localStorage.setItem(KEY,JSON.stringify(entry));return entry;}
async function call(path,{method='GET',token,headers={},body}={}){const res=await fetch(API+path,{method,headers:{...(token?{Authorization:'Bearer '+token}:{}),...headers},body,cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer'});if(!res.ok){let d;try{d=await res.json()}catch{}const error=Error(d?.error||'Hosted vault unavailable; keep your local capsule and do not pay again.');error.status=res.status;throw error}return res;}
export async function getVaultStatus(){let r=await call('/health');let s=await r.json();return {active:s.active===true,storage:s.storageBindings===true}}
export async function getEntitlement(entry=savedMembership()){if(!entry)return {paid:false};return (await call('/api/entitlement',{token:entry.token})).json()}
export async function startHostedCheckout(plan){
 if(!['single','monthly'].includes(plan))throw Error('Choose a plan');
 let entry=savedMembership();
 if(entry){const status=await getEntitlement(entry);if(status.paid===true)return {alreadyPaid:true};if(entry.plan!==plan){archiveEntry(entry);entry=restoreMembership(random(),plan);}}
 else entry=restoreMembership(random(),plan);
 async function request(e){return (await call('/api/checkout',{method:'POST',token:e.token,headers:{'Content-Type':'application/json'},body:JSON.stringify({plan})})).json()}
 let data;
 try{data=await request(entry)}catch(error){
  // Expired requests cannot be resumed using the same server claim. Preserve the old
  // access code for reconciliation, recheck for payment and rotate once only.
  if(error.status!==409||!String(error.message).includes('Existing or expired request'))throw error;
  const status=await getEntitlement(entry);if(status.paid===true)return {alreadyPaid:true};
  archiveEntry(entry);entry=restoreMembership(random(),plan);data=await request(entry);
 }
 const url=new URL(data.url);if(url.protocol!=='https:'||!['checkout.stripe.com','buy.stripe.com'].includes(url.hostname))throw Error('Checkout URL could not be verified.');return {url:url.href,entry};
}
async function retrievalSecret(id,key){const raw=await crypto.subtle.importKey('raw',encoder.encode(key),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:encoder.encode('FREEZE hosted retrieval:'+id),iterations:300000,hash:'SHA-256'},raw,256);return hex(bits)}
export async function uploadEncryptedCapsule({id,key,container,entry=savedMembership()}){if(!entry)throw Error('Restore your paid access key.');// The authenticated upload endpoint itself verifies payment and quota before accepting bytes.
if(container.byteLength>10*1024*1024+65536+56)throw Error('Hosted capsule exceeds 10 MiB evidence allowance.');const secret=await retrievalSecret(id,key);const sha256=await sha(container);const accessHash=await sha(encoder.encode(secret));const r=await (await call('/api/capsules',{method:'POST',token:entry.token,headers:{'Content-Type':'application/octet-stream','X-Capsule-Id':id,'X-Access-Hash':accessHash,'X-Ciphertext-Sha256':sha256},body:container})).json();if(!r.ok||r.id!==id||r.sha!==sha256||r.status!=='sealed')throw Error('Hosted integrity verification not confirmed. Keep the local capsule.');return r;}
export async function retrieveEncryptedCapsule(id,key){if(!/^[a-f0-9-]{36}$/.test(id)||key.length<12)throw Error('Enter your capsule ID and private key.');const token=await retrievalSecret(id,key),response=await call('/api/capsules/'+encodeURIComponent(id),{token});return new Uint8Array(await response.arrayBuffer());}


export function restoreRecovery(token,plan){const old=savedMembership();if(old&&old.token!==token)archiveEntry(old);return restoreMembership(token,plan)}
