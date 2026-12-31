// Standard uncompressed ZIP for a single, portable evidence download.
const enc=new TextEncoder(), dec=new TextDecoder();
const TABLE=Uint32Array.from({length:256},(_,n)=>{let c=n;for(let i=0;i<8;i++)c=c&1?0xedb88320^(c>>>1):c>>>1;return c>>>0});
function crc32(bytes){let n=0xffffffff;for(const b of bytes)n=TABLE[(n^b)&255]^(n>>>8);return (n^0xffffffff)>>>0}
const bytes=x=>typeof x==='string'?enc.encode(x):x instanceof Uint8Array?x:new Uint8Array(x);
function header(n){const a=new Uint8Array(n);return [a,new DataView(a.buffer)]}
function safeName(s){return String(s||'evidence').replace(/[\\/:*?"<>|\x00-\x1f\x7f]/g,'_').replace(/^\.+/,'_').slice(0,150)||'evidence'}
export function capsuleZip({report,files,originals,backup}){
 const entries=[['Evidence report.html',bytes(report)],...files.map((f,i)=>['Originals/'+String(i+1).padStart(2,'0')+'-'+safeName(f.name),bytes(originals[i])]),['Private capsule backup.json',bytes(JSON.stringify(backup))]];
 const body=[],dir=[];let offset=0,dsize=0;
 for(const [name,data] of entries){const fn=enc.encode(name),crc=crc32(data),[l,v]=header(30),[d,w]=header(46);
 v.setUint32(0,0x04034b50,true);v.setUint16(4,20,true);v.setUint16(6,0x800,true);v.setUint16(12,33,true);v.setUint32(14,crc,true);v.setUint32(18,data.length,true);v.setUint32(22,data.length,true);v.setUint16(26,fn.length,true);
 w.setUint32(0,0x02014b50,true);w.setUint16(4,20,true);w.setUint16(6,20,true);w.setUint16(8,0x800,true);w.setUint16(14,33,true);w.setUint32(16,crc,true);w.setUint32(20,data.length,true);w.setUint32(24,data.length,true);w.setUint16(28,fn.length,true);w.setUint32(42,offset,true);
 body.push(l,fn,data);dir.push(d,fn);offset+=l.length+fn.length+data.length;dsize+=d.length+fn.length;
 }
 const [e,v]=header(22);v.setUint32(0,0x06054b50,true);v.setUint16(8,entries.length,true);v.setUint16(10,entries.length,true);v.setUint32(12,dsize,true);v.setUint32(16,offset,true);
 return new Blob([...body,...dir,e],{type:'application/zip'});
}
export async function readBackup(file){
 if(!file||file.size>48*1024*1024)throw Error('Choose a saved FREEZE capsule.');
 if(!file.name.toLowerCase().endsWith('.zip')){if(file.size>15500000)throw Error('Choose a valid private backup.');return JSON.parse(await file.text())}
 const a=new Uint8Array(await file.arrayBuffer()),v=new DataView(a.buffer);let p=0;
 for(let n=0;n<24&&p+30<=a.length;n++){
 if(v.getUint32(p,true)!==0x04034b50)break;
 const flags=v.getUint16(p+6,true),method=v.getUint16(p+8,true),len=v.getUint32(p+18,true),raw=v.getUint32(p+22,true),nameLen=v.getUint16(p+26,true),extra=v.getUint16(p+28,true),start=p+30+nameLen+extra,end=start+len;
 if((flags&8)||method!==0||len!==raw||end>a.length)throw Error('Choose the original FREEZE ZIP file.');
 const name=dec.decode(a.subarray(p+30,p+30+nameLen));
 if(name==='Private capsule backup.json'){const data=a.subarray(start,end);if(len>15500000||crc32(data)!==v.getUint32(p+14,true))throw Error('Saved capsule is damaged.');return JSON.parse(dec.decode(data))}
 p=end;
 }
 throw Error('Saved FREEZE capsule backup not found.');
}
