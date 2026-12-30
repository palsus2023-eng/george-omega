// A browser-local encrypted index of capsule recovery keys. Not a hosted account.
const KEY='FREEZE-dashboard-encrypted-v1', LEGACY='FREEZE-local-capsules-v1';
const enc=new TextEncoder(), dec=new TextDecoder(), iterations=600000;
const rand=n=>crypto.getRandomValues(new Uint8Array(n));
const hex=a=>Array.from(a,n=>n.toString(16).padStart(2,'0')).join('');
const unhex=(s,n)=>{if(typeof s!=='string'||s.length!==n*2||!/^[0-9a-f]+$/.test(s))throw Error('Invalid dashboard backup.');return Uint8Array.from(s.match(/../g),x=>parseInt(x,16))};
const b64=a=>{let s='';for(let i=0;i<a.length;i+=32768)s+=String.fromCharCode(...a.subarray(i,i+32768));return btoa(s)};
const unb64=s=>{if(typeof s!=='string'||s.length>6000000)throw Error('Invalid dashboard backup.');return Uint8Array.from(atob(s),c=>c.charCodeAt(0))};
const aad=enc.encode('FREEZE dashboard v1');
function validateRecord(r){return r&&typeof r.capsuleId==='string'&&/^[a-f0-9-]{36}$/.test(r.capsuleId)&&typeof r.privateKey==='string'&&r.privateKey.length>=12&&r.privateKey.length<=1024}
function validRecords(list){if(!Array.isArray(list)||list.length>5000||!list.every(validateRecord))throw Error('Invalid dashboard records.');return list}
function readLegacy(){return validRecords(JSON.parse(localStorage.getItem(LEGACY)||'[]'))}
function parseEnvelope(raw){const e=JSON.parse(raw);if(e.schema!=='freeze-dashboard-v1'||e.iterations!==iterations)throw Error('Not a FREEZE dashboard backup.');unhex(e.salt,16);unhex(e.iv,12);unb64(e.ciphertext);return e}
async function derive(password,salt){const material=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',iterations,salt},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
const validMember=m=>m===null||!!(m&&typeof m.token==='string'&&/^[a-f0-9]{64}$/.test(m.token)&&['single','monthly'].includes(m.plan));
function validateState(state){if(Array.isArray(state))return {records:validRecords(state),membership:null};if(!state||!validMember(state.membership))throw Error('Invalid dashboard payment record.');return {records:validRecords(state.records),membership:state.membership}}
async function seal(key,salt,state){const iv=rand(12),ciphertext=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},key,enc.encode(JSON.stringify(validateState(state)))));return JSON.stringify({schema:'freeze-dashboard-v1',iterations,salt:hex(salt),iv:hex(iv),ciphertext:b64(ciphertext)})}
async function open(key,envelope){try{return validateState(JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:unhex(envelope.iv,12),additionalData:aad},key,unb64(envelope.ciphertext)))));}catch{throw Error('Wrong password or damaged dashboard backup. Your old saved evidence was not changed.')}}
let key=null,salt=null,records=[],membership=null,lastEnvelope=null;
export const hasDashboard=()=>!!localStorage.getItem(KEY);
export const unlocked=()=>!!key;
export const dashboardRecords=()=>key?records.map(r=>({...r})):[];
export const dashboardMembership=()=>key&&membership?{...membership}:null;
async function persist(k,s,state,expected){const current=localStorage.getItem(KEY);if(current!==expected)throw Error('Dashboard was changed in another tab. Lock and reopen before saving.');const raw=await seal(k,s,state);if(localStorage.getItem(KEY)!==expected)throw Error('Dashboard was changed in another tab. Lock and reopen before saving.');localStorage.setItem(KEY,raw);if(localStorage.getItem(KEY)!==raw)throw Error('Dashboard backup could not be saved. Keep your private capsule backup.');await open(k,parseEnvelope(raw));lastEnvelope=raw}
export async function createDashboard(password){if(hasDashboard())throw Error('This browser already has a dashboard. Enter its password.');if(typeof password!=='string'||password.length<10||password.length>256)throw Error('Choose a password of at least 10 characters.');const s=rand(16),k=await derive(password,s),items=readLegacy();await persist(k,s,{records:items,membership:null},null);key=k;salt=s;records=items;membership=null;localStorage.removeItem(LEGACY)}
export async function unlockDashboard(password,backup=null){if(typeof password!=='string'||password.length>256)throw Error('Enter your dashboard password.');const stored=localStorage.getItem(KEY);if(backup&&stored)throw Error('A dashboard already exists here. Open it instead; the backup has not been imported.');const raw=backup||stored;if(!raw)throw Error('Create your dashboard first.');const e=parseEnvelope(raw),s=unhex(e.salt,16),k=await derive(password,s),state=await open(k,e);const items=state.records,legacy=readLegacy();const merged=[...items,...legacy.filter(r=>!items.some(x=>x.capsuleId===r.capsuleId))];if(backup||legacy.length){await persist(k,s,{records:merged,membership:state.membership},stored);localStorage.removeItem(LEGACY)}else lastEnvelope=stored;key=k;salt=s;records=merged;membership=state.membership}
export async function rememberDashboard(record){if(!key)throw Error('Unlock My capsules before saving a recovery key.');if(!validateRecord(record))throw Error('Invalid recovery record.');const items=[record,...records.filter(r=>r.capsuleId!==record.capsuleId)];await persist(key,salt,{records:items,membership},lastEnvelope);records=items}
export async function rememberPaidMember(m){if(!key||!validMember(m)||m===null)throw Error('Unlock your dashboard before saving paid access.');if(membership?.token===m.token&&membership?.plan===m.plan)return;await persist(key,salt,{records,membership:m},lastEnvelope);membership={...m}}
export function exportDashboard(){if(!key||!lastEnvelope)throw Error('Unlock My capsules first.');if(localStorage.getItem(KEY)!==lastEnvelope)throw Error('Open the current dashboard before downloading its backup.');return lastEnvelope}
export function lockDashboard(){key=null;salt=null;records=[];membership=null;lastEnvelope=null}
