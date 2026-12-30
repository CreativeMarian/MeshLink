// Room v2 UI contract: actual app.js with a mocked Tauri IPC transport.
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const markup = fs.readFileSync(path.join(__dirname, "../ui/index.html"), "utf8");
const css = fs.readFileSync(path.join(__dirname, "../ui/style.css"), "utf8");
const source = fs.readFileSync(path.join(__dirname, "../ui/app.js"), "utf8");
const ids = [...markup.matchAll(/\bid="([^"]+)"/g)].map(x=>x[1]);
assert.equal(new Set(ids).size, ids.length, "HTML IDs must be unique");
for (const id of ["room-create","room-join","room-copy","room-leave","room-members","room-service-list","room-idle-services","btn-new-room","btn-enter-room"]) assert(ids.includes(id), id);
assert(css.includes(".room-service-panel") && css.includes("@media(max-width:650px)"), "responsive dashboard CSS");
function el(id) {
  const set = new Set(), node = {id, children:[], dataset:{}, style:{}, value:"", disabled:false,
    classList:{add:c=>set.add(c),remove:c=>set.delete(c),contains:c=>set.has(c),toggle:(c,v)=>v===undefined?(set.has(c)?(set.delete(c),false):(set.add(c),true)):(v?(set.add(c),true):(set.delete(c),false))},
    addEventListener(type,cb){this[type]=cb;}, appendChild(n){this.children.push(n);return n;}, querySelector:()=>null,querySelectorAll:()=>[],setAttribute(){},focus(){},select(){},remove(){}};
  let txt="",html="";
  Object.defineProperties(node,{textContent:{get(){return txt;},set(v){txt=String(v);this.children=[];}},innerHTML:{get(){return html;},set(v){html=String(v);this.children=[];}}});
  return node;
}
const elements = Object.create(null), get = id=>elements[id] ||= el(id);
const calls = [];
let holdStatus=false,finishStatus=null;
let room = {active:false,state:"IDLE",max_members:32,signal_pool:[{address:"slow.example:8883",rtt_ms:60},{address:"fast.example:8883",rtt_ms:18}]};
const host = {active:true,state:"CONNECTED",role:"host",code:"ML2-example",short_code:"00123456",local_ip:"10.89.3.1",max_members:32,
  ipv6_available:true,path:"房主直连",members:[{id:"h",ip:"10.89.3.1",path:"房主"},{id:"g",ip:"10.89.3.2",path:"IPv6"}],
  signal_pool:room.signal_pool,signals:["fast.example:8883"]};
const sandbox={console,setTimeout:()=>1,clearTimeout(){},setInterval:()=>1,clearInterval(){},navigator:{clipboard:undefined},confirm:()=>true,
  window:{__MESHLINK_TEST__:{},__TAURI__:{core:{invoke:async(name,args)=>{
    if(name==="ipc_request"){calls.push([args.cmd,args.payload]);switch(args.cmd){
      case "GetRoomStatus":if(holdStatus){holdStatus=false;const snapshot=room;return new Promise(resolve=>{finishStatus=()=>resolve({ok:true,data:snapshot});});}return {ok:true,data:room};
      case "CreateRoomAdvanced": case "CreateRoomConfigured": case "CreateRoom":room={...host,short_code:args.payload?.options?.short_code||host.short_code};return {ok:true,data:room};
      case "JoinRoomConfigured": case "JoinRoom":room={...host,role:"client",code:null,local_ip:"10.89.3.2"};return {ok:true,data:room};
      case "LeaveRoom":room={active:false,state:"IDLE"};return {ok:true,data:room};
    }}
    return {ok:true,data:[]};
  }},event:{listen:async()=>()=>{}}}},
  document:{getElementById:get,createElement:el,querySelectorAll:()=>[],querySelector:()=>null,addEventListener(){},documentElement:{},body:{appendChild(){}},execCommand:()=>true}};
sandbox.window.document=sandbox.document;sandbox.globalThis=sandbox;vm.createContext(sandbox);vm.runInContext(source,sandbox);
(async()=>{
  await new Promise(r=>setImmediate(r));
  await sandbox.openRoom("host");
  assert.equal(get("room-idle-service-list").children[0].children[0].textContent,"fast.example:8883");
  get("room-host-code").value="00123456";get("room-route-mode").value="room";
  await sandbox.startRoom("host");
  assert(calls.some(([cmd,p])=>cmd==="CreateRoomAdvanced"&&p.options.short_code==="00123456"));
  assert.equal(get("room-code").value,"00123456");
  assert.equal(get("room-member-count").textContent,"2");
  assert.equal(get("room-signal-count").textContent,"1");
  assert.equal(get("room-role").textContent,"房主 · 服务端");
  assert.equal(get("room-service-list").children[0].children[1].textContent,"18 ms");
  assert(!get("room-live").classList.contains("hidden"));
  assert(get("room-idle-services").classList.contains("hidden"));
  holdStatus=true;const stale=sandbox.refreshRoom();
  await sandbox.leaveRoom();finishStatus();await stale;
  assert(get("room-live").classList.contains("hidden"));
  get("room-join-code").value="invalid";
  await sandbox.startRoom("join");
  assert(!calls.some(([cmd])=>cmd==="JoinRoom"));
  assert(!get("room-error").classList.contains("hidden"));
  get("room-join-code").value="ML2-example";
  await sandbox.startRoom("join");
  assert(calls.some(([cmd,p])=>cmd==="JoinRoom"&&p.code==="ML2-example"));
  assert(get("room-code-panel").classList.contains("hidden"));
  assert.equal(get("room-role").textContent,"成员 · 客户端");
  room={...room,state:"RECONNECTING",rtt_ms:32,path_switches:2};
  await sandbox.refreshRoom();
  assert.equal(get("room-status-text").textContent,"正在自动重连");
  assert.equal(get("room-path-health").textContent,"RTT 32 ms · 切换 2 次");
  await sandbox.applyInvite("meshlink://room/ML2-new-invite");
  assert(!get("room-invite-notice").classList.contains("hidden"));
  await sandbox.leaveRoom();
  assert.equal(get("room-join-code").value,"ML2-new-invite");
  assert(get("room-invite-notice").classList.contains("hidden"));
  await sandbox.applyInvite("meshlink://room/ML2-another");
  assert.equal(get("room-join-code").value,"ML2-another");
  assert.equal(sandbox.roomLinkCode("meshlink://room/ML2-bad?x"),null);
  await sandbox.startRoom("join");
  assert(calls.some(([cmd,p])=>cmd==="JoinRoom"&&p.code==="ML2-another"));
  await sandbox.leaveRoom();
  get("room-custom-toggle").checked=true;
  get("room-cidr").value="10.77.0.0/24";
  get("room-host-ip").value="10.77.0.1";
  get("room-route-mode").value="alias";
  get("room-vm-alias-input").value="10.77.0.10";
  get("room-vm-target").value="192.168.1.50";
  await sandbox.startRoom("host");
  assert(calls.some(([c,p])=>c==="CreateRoomAdvanced"&&p.options.network?.vm_bridge?.virtual_ip==="10.77.0.10"));
  await sandbox.leaveRoom();
  get("room-route-mode").value="lan";
  get("room-custom-toggle").checked=false;
  get("room-host-code").value="19210155";
  get("room-lan-target").value="192.168.10.155";
  get("room-lan-nat").checked=true;
  await sandbox.startRoom("host");
  assert(calls.some(([c,p])=>c==="CreateRoomAdvanced"&&p.options.short_code==="19210155"&&p.options.network===null&&p.options.lan.target_ip==="192.168.10.155"&&p.options.lan.auto_nat===true));
  room={...room,network_cidr:"10.89.3.0/24",lan_route:{subnet:"192.168.10.155",prefix:32,target:"192.168.10.155"},lan_status:{return_mode:"route",gateway_ip:"192.168.10.147",warning:"自动 NAT 不可用",windows_route:"route add 10.89.3.0 mask 255.255.255.0 192.168.10.147"}};
  await sandbox.refreshRoom();
  assert.equal(get("room-lan-ip").textContent,"192.168.10.155");
  assert(!get("room-lan-manual").classList.contains("hidden"));
  room.lan_status={...room.lan_status,return_mode:"nat",warning:null};
  await sandbox.refreshRoom();
  assert(!get("room-lan-manual").classList.contains("hidden"));
  assert(get("room-lan-return").textContent.includes("通信待验证"));
  await sandbox.leaveRoom();
  get("room-join-code").value="00123456";
  get("room-preferred-ip").value="10.77.0.20";
  await sandbox.startRoom("join");
  assert(calls.some(([c,p])=>c==="JoinRoomConfigured"&&p.code==="00123456"&&p.local_ip==="10.77.0.20"));
  room={...room,active:false,state:"FAILED",error:"直连超时"};
  await sandbox.refreshRoom();
  assert.equal(get("room-error").textContent,"直连超时");
  console.log("ROOM UI CONTRACT TESTS PASS");
})().catch(e=>{console.error(e);process.exitCode=1;});

