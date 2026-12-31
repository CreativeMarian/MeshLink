// Run after installing the local simulator: npm install --no-save --no-package-lock miniflare@5.20261217.1
import { Miniflare,convertV4MiniflareOptions } from 'miniflare';
import {randomBytes} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
const root=fileURLToPath(new URL('.',import.meta.url));
const mf=new Miniflare(convertV4MiniflareOptions({workers:[{name:'meshlink-relay',modules:['worker.mjs','protocol.mjs'].map(path=>({type:'ESModule',path:root+path})),modulesRoot:root,compatibilityDate:'2025-11-01',durableObjects:{ROOMS:{className:'RoomRelay',useSQLite:true}}}],host:'127.0.0.1',port:0}));
function next(ws){return new Promise((resolve,reject)=>{const timeout=setTimeout(()=>reject(new Error('message timeout')),5000);ws.addEventListener('message',e=>{clearTimeout(timeout);resolve(new Uint8Array(e.data));},{once:true});});}
try{
 const health=await mf.dispatchFetch('http://localhost/health');assert.equal(health.status,200);assert.equal((await health.json()).protocol,'MLR1-WSS');
 const room=randomBytes(32).toString('hex');
 const make=async (id,group=room)=>{const res=await mf.dispatchFetch('http://localhost/meshlink/v1/'+group+'/'+id,{headers:{Upgrade:'websocket'}});assert.equal(res.status,101);const ws=res.webSocket;assert(ws);const hello=next(ws);ws.accept();assert.equal(Buffer.from(await hello).toString(),'MLR1');return ws;};
 const a=await make('11'.repeat(8)),b=await make('22'.repeat(8)),other=await make('22'.repeat(8),randomBytes(32).toString('hex'));
 let leaked=false;other.addEventListener('message',()=>{leaked=true;});let received=next(b);a.send(new Uint8Array([...Array(8).fill(0x22),7,8,9]));assert.deepEqual([...await received],[...Array(8).fill(0x11),7,8,9]);received=next(a);b.send(new Uint8Array([...Array(8).fill(0x11),10,11]));assert.deepEqual([...await received],[...Array(8).fill(0x22),10,11]);received=next(a);a.send(new Uint8Array([0]));assert.deepEqual([...await received],[0]);assert.equal(leaked,false);a.close(1000);b.close(1000);other.close(1000);console.log('MANAGED RELAY DURABLE OBJECT EMULATOR PASS');
} finally {await mf.dispose();}
