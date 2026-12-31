import { DurableObject } from 'cloudflare:workers';
import { parsePath,route,HELLO,PING,MAX_MEMBERS } from './protocol.mjs';
// One Durable Object per unguessable hashed room token. Each room is isolated
// and the worker cannot connect to external targets or allocate virtual IPs.
export default {
  async fetch(request,env){
    const url=new URL(request.url);
    if(url.pathname==='/health'&&request.method==='GET')return Response.json({service:'MeshLink relay',protocol:'MLR1-WSS',version:1});
    const key=parsePath(request.url);
    if(!key)return new Response('Not found',{status:404});
    if(request.method!=='GET'||request.headers.get('Upgrade')?.toLowerCase()!=='websocket')return new Response('WebSocket required',{status:426});
    return env.ROOMS.get(env.ROOMS.idFromName(key.room)).fetch(request);
  }
};
export class RoomRelay extends DurableObject {
  async fetch(request){
    const key=parsePath(request.url);
    if(!key||request.headers.get('Upgrade')?.toLowerCase()!=='websocket')return new Response('Bad request',{status:400});
    const peers=this.ctx.getWebSockets();
    const duplicate=this.ctx.getWebSockets(key.node);
    if(peers.length-duplicate.length>=MAX_MEMBERS)return new Response('Room full',{status:429});
    // Replace a stale reconnect with the same node ID. Noise authentication
    // remains end-to-end and a replacement cannot impersonate the host.
    for(const old of duplicate){try{old.close(1000,'Reconnected');}catch{}}
    const pair=new WebSocketPair();
    const client=pair[0],server=pair[1];
    this.ctx.acceptWebSocket(server,[key.node]);
    server.serializeAttachment({node:key.node});
    server.send(HELLO);
    return new Response(null,{status:101,webSocket:client});
  }
  webSocketMessage(ws,data){
    const node=ws.deserializeAttachment()?.node;
    const result=route(node,data);
    if(result.invalid){try{ws.close(1003,'Invalid room frame');}catch{}return;}
    if(result.ping){try{ws.send(PING);}catch{}return;}
    if(result.drop)return;
    for(const destination of this.ctx.getWebSockets(result.target)){
      if(destination.readyState!==1)continue;
      try{destination.send(result.payload);}catch{}
    }
  }
  webSocketClose(ws,code,reason){try{ws.close(code,reason);}catch{}}
  webSocketError(ws){try{ws.close(1011,'Relay error');}catch{}}
}
