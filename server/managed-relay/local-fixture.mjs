// Loopback-only test server. Not a production relay. Implements the same
// binary envelopes over WebSocket for Windows WinHTTP regression tests.
import http from 'node:http';
import crypto from 'node:crypto';
import {parsePath,route,HELLO,PING,MAX_FRAME} from './protocol.mjs';
const peers=new Map();
function frame(socket,bytes,opcode=2){
  bytes=Buffer.from(bytes);let header;
  if(bytes.length<126)header=Buffer.from([0x80|opcode,bytes.length]);
  else{header=Buffer.alloc(4);header[0]=0x80|opcode;header[1]=126;header.writeUInt16BE(bytes.length,2);}
  socket.write(Buffer.concat([header,bytes]));
}
const server=http.createServer((_,res)=>{res.writeHead(404);res.end();});
server.on('upgrade',(req,socket,head)=>{
  const key=parsePath('http://127.0.0.1'+req.url);const wskey=req.headers['sec-websocket-key'];
  if(!key||!wskey){socket.destroy();return;}
  const accept=crypto.createHash('sha1').update(wskey+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n');
  const id=key.room+'/'+key.node;peers.get(id)?.destroy();peers.set(id,socket);frame(socket,HELLO);
  let pending=Buffer.alloc(0);
  function read(chunk){
    pending=Buffer.concat([pending,chunk]);
    while(pending.length>=2){
      const op=pending[0]&15;const fin=(pending[0]&128)!==0;let len=pending[1]&127;let offset=2;
      if(!fin||!(pending[1]&128)||len===127){socket.destroy();return;}
      if(len===126){if(pending.length<4)return;len=pending.readUInt16BE(2);offset=4;}
      if(len>MAX_FRAME){socket.destroy();return;}
      if(pending.length<offset+4+len)return;
      const mask=pending.subarray(offset,offset+4);const body=Buffer.from(pending.subarray(offset+4,offset+4+len));pending=pending.subarray(offset+4+len);
      for(let i=0;i<body.length;i++)body[i]^=mask[i%4];
      if(op===8){frame(socket,body,8);socket.end();return;}
      if(op===9){frame(socket,body,10);continue;}
      if(op!==2){socket.destroy();return;}
      const result=route(key.node,body.buffer.slice(body.byteOffset,body.byteOffset+body.byteLength));
      if(result.invalid){socket.destroy();return;}
      if(result.ping){frame(socket,PING);continue;}
      if(result.target){const target=peers.get(key.room+'/'+result.target);if(target&&!target.destroyed)frame(target,result.payload);}
    }
  }
  socket.on('data',read);socket.on('error',()=>{});socket.on('close',()=>{if(peers.get(id)===socket)peers.delete(id);});if(head.length)read(head);
});
server.listen(0,'127.0.0.1',()=>console.log(server.address().port));
