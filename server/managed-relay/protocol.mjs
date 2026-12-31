// MLR1 WSS transport: the envelope contains an eight-byte destination ID and
// an opaque room datagram. The server replaces destination ID with sender ID.
export const MAX_FRAME=65507+8;
export const MAX_MEMBERS=32;
export const HELLO=new Uint8Array([77,76,82,49]);
export const PING=new Uint8Array([0]);
export function parsePath(url){
  const match=new URL(url).pathname.match(/^\/meshlink\/v1\/([a-f0-9]{64})\/([a-f0-9]{16})$/);
  return match?{room:match[1],node:match[2]}:null;
}
export function hex(bytes){return Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');}
export function route(node,data){
  if(!/^[a-f0-9]{16}$/.test(node)||!(data instanceof ArrayBuffer))return {invalid:true};
  const bytes=new Uint8Array(data);
  if(bytes.length===1&&bytes[0]===0)return {ping:true};
  if(bytes.length<9||bytes.length>MAX_FRAME)return {invalid:true};
  const target=hex(bytes.subarray(0,8));
  if(target===node)return {drop:true};
  const payload=new Uint8Array(bytes.length);
  payload.set(bytes);
  for(let i=0;i<8;i++)payload[i]=parseInt(node.slice(i*2,i*2+2),16);
  return {target,payload};
}
