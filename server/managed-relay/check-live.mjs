// Operator-only smoke test of an explicitly provided deployed relay. It uses
// fresh random test rooms, no player data, and closes all three connections.
import {randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';
const url=new URL(process.argv[2]||'https://invalid.invalid');
if(url.protocol==='wss:')url.protocol='https:';
if(url.protocol!=='https:'||url.username||url.password||url.pathname!=='/'||url.search||url.hash)throw Error('Usage: node check-live.mjs https://your-relay.example');
const response=await fetch(new URL('/health',url),{signal:AbortSignal.timeout(6000)});
assert.equal(response.status,200);assert.equal((await response.json()).protocol,'MLR1-WSS');
const sockets=[];
function next(ws){return new Promise((resolve,reject)=>{const timer=setTimeout(()=>{cleanup();reject(Error('WebSocket message timeout'));},6000);const cleanup=()=>{clearTimeout(timer);ws.removeEventListener('message',receive);ws.removeEventListener('error',failure);ws.removeEventListener('close',failure);};const receive=e=>{cleanup();resolve(new Uint8Array(e.data));};const failure=()=>{cleanup();reject(Error('WebSocket closed or failed'));};ws.addEventListener('message',receive);ws.addEventListener('error',failure);ws.addEventListener('close',failure);});}
const room=randomBytes(32).toString('hex');
async function join(id,group=room){const dest=new URL(`/meshlink/v1/${group}/${id}`,url);dest.protocol='wss:';const ws=new WebSocket(dest);ws.binaryType='arraybuffer';sockets.push(ws);assert.equal(Buffer.from(await next(ws)).toString(),'MLR1');return ws;}
try{
 const a=await join('11'.repeat(8)),b=await join('22'.repeat(8)),other=await join('22'.repeat(8),randomBytes(32).toString('hex'));
 let leaked=false;other.addEventListener('message',()=>{leaked=true;});const start=performance.now();let incoming=next(b);a.send(new Uint8Array([...Array(8).fill(0x22),7,8,9]));assert.deepEqual([...await incoming],[...Array(8).fill(0x11),7,8,9]);incoming=next(a);b.send(new Uint8Array([...Array(8).fill(0x11),10,11]));assert.deepEqual([...await incoming],[...Array(8).fill(0x22),10,11]);incoming=next(a);a.send(new Uint8Array([0]));assert.deepEqual([...await incoming],[0]);assert.equal(leaked,false);console.log(`MLR1-WSS public relay smoke passed, 2 forward messages + heartbeat ${Math.round(performance.now()-start)} ms total`);
}finally{for(const socket of sockets)try{socket.close(1000);}catch{}}
