const fs=require("fs"),path=require("path"),vm=require("vm"),assert=require("assert");
const html=fs.readFileSync(path.join(__dirname,"../ui/index.html"),"utf8");
const app=fs.readFileSync(path.join(__dirname,"../ui/app.js"),"utf8");
assert(!html.includes('id="room-host-code"'));assert(!/<input[^>]*id="room-lan-nat"[^>]*checked/.test(html));assert(!html.includes("兼容旧版双人连接"));assert(!html.includes('id="mode-local"'));assert(!app.includes("CreateQuickSession"));
assert(html.indexOf('id="room-create"')<html.indexOf('id="view-join"'));assert(html.indexOf('id="room-join"')>html.indexOf('id="view-join"'));
const elements=new Map();
class Elem{constructor(id){this.id=id;this.value="";this.checked=false;this.textContent="";this.dataset={};this.children=[];this.handlers={};const set=new Set();this.classList={toggle:(c,v)=>v===undefined?(set.has(c)?(set.delete(c),false):(set.add(c),true)):(v?set.add(c):set.delete(c)),contains:c=>set.has(c)};this.style={};}
addEventListener(k,f){this.handlers[k]=f;}appendChild(e){this.children.push(e)}append(...e){this.children.push(...e)}replaceChildren(){this.children=[]}select(){}remove(){}}
for(const m of html.matchAll(/id="([^"]+)"/g))elements.set(m[1],new Elem(m[1]));
const get=id=>elements.get(id);const views=[...elements.values()].filter(e=>e.id.startsWith("view-"));
const nav=[...html.matchAll(/data-view="([^"]+)"/g)].map(m=>{const e=new Elem();e.dataset.view=m[1];return e;});
get("host-portmap").checked=true;get("guest-portmap").checked=true;get("guest-relay").checked=true;get("room-route-mode").value="same";get("guest-ip-mode").value="auto";
let updateResponse={current:"0.5.1",latest:"v0.5.1",available:false},installError=null;
let room={active:false,state:"IDLE",signal_pool:[{address:"slow.example:8883",rtt_ms:91},{address:"fast.example:8883",rtt_ms:12}]},calls=[],ticks=[],copied=[];
const savedPrefs=new Map([["meshlink.relay", ""]]);
const storage={getItem:k=>savedPrefs.has(k)?savedPrefs.get(k):null,setItem:(k,v)=>savedPrefs.set(k,v)};
let ethernetInventory={bridge_state_ok:true,bridge_count:1,bridge_members:["01234567-89ab-cdef-0123-456789abcdef","21234567-89ab-cdef-0123-456789abcdef"],vm_lan:{guid:"21234567-89ab-cdef-0123-456789abcdef",name:"MeshLink VM LAN",bridge_member:true},tap:{guid:"01234567-89ab-cdef-0123-456789abcdef",description:"TAP-Windows Adapter V9",bridge_member:true},bridge:{guid:"11234567-89ab-cdef-0123-456789abcdef",status:"Up",ipv4:[{ip:"192.168.10.147",prefix:24,preferred:true}]}};
const hook={};const win={confirm:()=>true,localStorage:storage,__MESHLINK_TEST__:hook,__TAURI__:{core:{invoke:async(name,args)=>{
  calls.push([name,args]);if(name==="ensure_agent_running")return {ok:true,data:{state:"READY"}};if(name==="take_pending_invite")return null;
  if(name==="prepare_ethernet_driver")return "TAP prepared";
  if(name==="prepare_ethernet_bridge"){ethernetInventory={...ethernetInventory,bridge_count:1,bridge_members:[ethernetInventory.tap.guid,ethernetInventory.vm_lan.guid],vm_lan:{...ethernetInventory.vm_lan,bridge_member:true},tap:{...ethernetInventory.tap,bridge_member:true},bridge:{guid:"11234567-89ab-cdef-0123-456789abcdef",status:"Up",ipv4:[{ip:"192.168.10.147",prefix:24,preferred:true}]}};return "bridge prepared";}
  if(name==="probe_game_route")return {interface_alias:"sing-box",description:"Wintun",destination_prefix:"192.168.1.0/24",source_ip:"172.19.0.1",suspected_proxy_route:true,tun_adapters:["sing-box"],proxy_processes:["v2rayN"]};
  if(name==="check_update")return updateResponse;
  if(name==="install_update"){if(installError)throw Error(installError);return null;}
  if(name==="open_github")return null;
  if(name==="probe_managed_relay")return {protocol:"MLR1-WSS",version:1,elapsed_ms:45};
  if(name==="probe_game_tcp")return {reachable:true,elapsed_ms:3,local_ip:"192.168.10.200"};
  if(name==="export_connection_log")return "logs/connection.txt";if(name!=="ipc_request")return {lines:[]};
  if(args.cmd==="GetRoomStatus")return {ok:true,data:room};
  if(args.cmd==="GetEthernetAdapters")return {ok:true,data:ethernetInventory};
  if(args.cmd==="CreateEthernetRoom"){room={active:true,state:"WAITING",role:"host",ethernet:true,short_code:"00123456",code:"ML2-test",members:[]};return {ok:true,data:room};}
  if(args.cmd==="CreateRoomAdvanced"){room={active:true,state:"WAITING",role:"host",short_code:"00012345",code:"ML2-test",same_lan:true,network_cidr:"192.168.10.0/24",host_ip:"192.168.10.147",local_ip:"192.168.10.147",members:[]};return {ok:true,data:room};}
  if(args.cmd==="KickRoomMember"){room={...room,members:room.members.filter(m=>m.id!==args.payload.member_id),blocked_members:1};return {ok:true,data:room};}
  if(args.cmd==="LeaveRoom"){room={active:false,state:"CLOSED"};return {ok:true,data:room};}
  if(args.cmd==="JoinRoomSmart"){room={active:true,state:"JOINING",role:"client",members:[]};return {ok:true,data:room};}
  return {ok:false,error:{message:"unexpected command"}};
}},event:{listen:async()=>{throw Error("unavailable");}}}};
const context={window:win,document:{getElementById:get,querySelectorAll:s=>s===".view"?views:s===".nav-btn"?nav:[],createElement:()=>new Elem(),body:{appendChild:()=>{}},execCommand:()=>true},navigator:{clipboard:{writeText:async content=>{copied.push(content);}}},setInterval:f=>ticks.push(f),Date,console};
vm.createContext(context);vm.runInContext(app,context);
(async()=>{await new Promise(r=>setImmediate(r));assert(ticks.length,"heartbeat must run even when listen fails");
  assert.equal(get("home-signal-count").textContent,"2");
  assert.equal(get("room-idle-service-list").children[0].children[0].textContent,"fast.example:8883");
  assert.equal(get("home-room-progress").value,0);
  get("home-modes").handlers.click();assert.equal(hook.S.view,"modes");
  get("settings-guide").handlers.click();
  assert(get("view-guide").classList.contains("active"));
  const modeBefore=get("room-route-mode").value;
  const topics=["overview","same","room","lan","ethernet","troubleshoot"];
  for(const topic of topics){
    get("guide-tab-"+topic).handlers.click();
    assert.equal(hook.S.guideTopic,topic);
    for(const key of topics){
      assert.equal(get("guide-page-"+key).classList.contains("hidden"),key!==topic);
      assert.equal(get("guide-tab-"+key).classList.contains("active"),key===topic);
    }
  }
  assert.equal(get("room-route-mode").value,modeBefore);
  get("guide-mode-lan").handlers.click();assert.equal(hook.S.guideTopic,"lan");
  get("guide-join").handlers.click();assert.equal(hook.S.guideTopic,"overview");
  get("guide-create-current").handlers.click();assert.equal(hook.S.guideTopic,"same");
  hook.show("create");assert(get("view-create").classList.contains("active"));assert(!get("view-join").classList.contains("active"));
  // Driver preparation is explicit. Cancelling must not invoke any native setup.
  const beforeSetup=calls.filter(([n])=>n==="prepare_ethernet_driver").length;
  win.confirm=()=>false;await hook.prepareEthernet("guest");
  assert.equal(calls.filter(([n])=>n==="prepare_ethernet_driver").length,beforeSetup);
  win.confirm=()=>true;
  ethernetInventory={bridge_state_ok:true,bridge_count:0,bridge_members:[],tap:{guid:"01234567-89ab-cdef-0123-456789abcdef",description:"TAP-Windows Adapter V9",bridge_member:false},bridge:null,vm_lan:{guid:"21234567-89ab-cdef-0123-456789abcdef",name:"MeshLink VM LAN",description:"VM-only NIC"}};
  await hook.prepareEthernet("host");
  assert.equal(calls.filter(([n])=>n==="prepare_ethernet_driver").length,beforeSetup+1);
  get("ethernet-cidr").value="192.168.10.0/24";get("ethernet-host").value="192.168.10.147";
  ethernetInventory.vm_lan.default_route=true;
  await hook.prepareEthernet("host",true);
  assert(!calls.some(([n])=>n==="prepare_ethernet_bridge"));
  ethernetInventory.vm_lan.default_route=false;
  await hook.prepareEthernet("host",true);
  assert(calls.some(([n,a])=>n==="prepare_ethernet_bridge"&&a.vmGuid===ethernetInventory.vm_lan.guid&&a.hostIp==="192.168.10.147"));
  const bridgeGuid="31234567-89ab-cdef-0123-456789abcdef";
  ethernetInventory.bridge={guid:bridgeGuid};ethernetInventory.bridge_count=1;ethernetInventory.tap.bridge_member=true;ethernetInventory.vm_lan.bridge_member=true;
  ethernetInventory.bridge_members=[ethernetInventory.tap.guid,ethernetInventory.vm_lan.guid,"unexpected"];
  await hook.prepareEthernet("host",false,true);assert(!calls.some(([n])=>n==="remove_ethernet_bridge"));
  ethernetInventory.bridge_members.pop();
  win.confirm=()=>false;await hook.prepareEthernet("host",false,true);assert(!calls.some(([n])=>n==="remove_ethernet_bridge"));
  win.confirm=()=>true;await hook.prepareEthernet("host",false,true);
  assert(calls.some(([n,a])=>n==="remove_ethernet_bridge"&&a.bridgeGuid===bridgeGuid&&a.vmGuid===ethernetInventory.vm_lan.guid));
  get("same-cidr").value="192.168.10.0/24";get("same-host").value="192.168.10.147";get("same-pool-start").value="192.168.10.200";get("same-pool-end").value="192.168.10.230";
  get("same-discovery-ports").value="27015,27016";hook.saveProfile();get("same-discovery-ports").value="";get("same-cidr").value="10.99.0.0/24";hook.loadProfile();assert.equal(get("same-cidr").value,"192.168.10.0/24");
  await hook.startRoom("host");
  const opts=calls.find(([n,a])=>n==="ipc_request"&&a.cmd==="CreateRoomAdvanced")[1].payload.options;
  assert.equal(opts.same_lan.cidr,"192.168.10.0/24");assert.equal(opts.same_lan.host_lan_ip,"192.168.10.147");assert(!("short_code" in opts));assert(opts.auto_port_mapping);assert.equal(opts.same_lan.zero_config,true);assert.equal(Array.from(opts.same_lan.discovery_ports).join(","),"27015,27016");assert.equal(opts.relay,"wss://meshlink-relay.dx19920210.workers.dev");assert.equal(savedPrefs.get("meshlink.relay.mode"),"auto");assert.equal(get("room-code").value,"00012345");
  assert(!get("room-leave").classList.contains("hidden"));assert(get("room-status-pill").classList.contains("mode-warning"));
  await get("room-copy").handlers.click();assert.equal(copied[0],"00012345");assert.equal(get("ui-toast").textContent,"已复制到剪贴板");
  hook.showGuide("same");assert(get("view-guide").classList.contains("active"));
  assert(hook.S.roomStatus.active);assert.equal(get("room-code").value,"00012345");
  await hook.leaveRoom();assert(get("room-leave").classList.contains("hidden"));hook.show("join");assert(get("view-join").classList.contains("active"));assert(!get("view-create").classList.contains("active"));
  assert.equal(hook.readRelayPrefs({getItem:()=>null}).mode,"auto");
  assert.equal(hook.readRelayPrefs({getItem:k=>k==="meshlink.relay"?"relay.example:34443":null}).mode,"custom");
  get("room-relay-mode").value="custom";get("room-relay-mode").handlers.change();
  assert(!get("room-relay-custom-field").classList.contains("hidden"));assert.throws(()=>hook.selectedRelay(),/自定义中继地址/);
  get("room-relay-address").value="relay.example:34443";assert.equal(hook.selectedRelay(),"relay.example:34443");
  await hook.startRoom("host");assert.equal(calls.filter(([n,a])=>n==="ipc_request"&&a.cmd==="CreateRoomAdvanced").at(-1)[1].payload.options.relay,"relay.example:34443");assert.equal(hook.readRelayPrefs(storage).mode,"custom");await hook.leaveRoom();
  get("room-relay-mode").value="off";get("room-relay-mode").handlers.change();assert(get("room-relay-custom-field").classList.contains("hidden"));
  await hook.startRoom("host");assert.equal(calls.filter(([n,a])=>n==="ipc_request"&&a.cmd==="CreateRoomAdvanced").at(-1)[1].payload.options.relay,null);assert.equal(hook.readRelayPrefs(storage).mode,"off");assert.equal(hook.readRelayPrefs(storage).address,"relay.example:34443");await hook.leaveRoom();
  // Overlapping physical LANs, unchanged game endpoint, previously saved whole-LAN settings.
  get("same-host").value="192.168.1.100";
  get("room-lan-whole").checked=true;
  get("room-lan-cidr").value="192.168.1.0/24";
  get("lan-return-mode").value="route";
  get("room-cidr").value="10.77.0.0/24";get("room-host-ip").value="10.77.0.1";
  get("use-single-server").handlers.click();
  assert.equal(get("room-route-mode").value,"lan");
  assert(get("room-lan-cidr-field").classList.contains("hidden"));
  get("room-lan-target").value="192.168.1.155";
  await hook.startRoom("host");
  const single=calls.filter(([n,a])=>n==="ipc_request"&&a.cmd==="CreateRoomAdvanced").at(-1)[1].payload.options;
  assert.equal(single.same_lan,null);
  assert.deepEqual(JSON.parse(JSON.stringify(single.lan)),{target_ip:"192.168.1.155",gateway_ip:"192.168.1.100",whole_lan:false,cidr:null,auto_nat:false,zero_config:true});
  await hook.leaveRoom();
  get("room-relay-mode").value="auto";get("room-relay-mode").handlers.change();assert.equal(hook.selectedRelay(),hook.DEFAULT_RELAY);hook.show("join");
  get("room-join-code").value="00012345";get("guest-ip-mode").value="manual";get("room-preferred-ip").value="192.168.10.201";
  await hook.startRoom("join");assert(calls.some(([n,a])=>n==="ipc_request"&&a.cmd==="JoinRoomSmart"&&a.payload.local_ip==="192.168.10.201"&&a.payload.code==="00012345"));
  await hook.leaveRoom();get("guest-ip-mode").value="auto";await hook.startRoom("join");assert(calls.some(([n,a])=>n==="ipc_request"&&a.cmd==="JoinRoomSmart"&&a.payload.local_ip===null));
  await hook.leaveRoom();hook.chooseMode("lan");assert(get("room-lan-fields").classList.contains("hidden")===false);hook.chooseMode("room");assert(get("room-same-fields").classList.contains("hidden"));
  get("probe-address").value="192.168.1.25";get("probe-port").value="10000";await hook.runProbe();assert(get("probe-result").textContent.includes("TCP 端口可达"));await hook.runRouteProbe();assert(get("route-probe-result").textContent.includes("疑似 TUN/代理网卡"));assert(get("route-probe-result").textContent.includes("sing-box"));
  assert.equal(hook.roomJoinCode("00123456"),"00123456");assert.equal(hook.roomJoinCode("123456"),null);assert(hook.formatError(null));
  hook.renderRoom({active:true,state:"CONNECTED",role:"host",same_lan:true,host_ip:"192.168.10.147",bridge_status:{host_lan_ip:"192.168.10.147",proxy_count:1},members:[{ip:"192.168.10.147",path:"房主"},{ip:"192.168.10.254",path:"IPv6"}]});
  assert(!get("room-same-return").classList.contains("hidden"));assert.equal(get("same-return-win").value,"route add 192.168.10.254 mask 255.255.255.255 192.168.10.147");
  await get("same-copy-cleanup-win").handlers.click();assert.equal(copied.at(-1),"route delete 192.168.10.254 mask 255.255.255.255 192.168.10.147");
  assert.equal(hook.sameReturnRoutes({active:true,role:"client",same_lan:true,host_ip:"192.168.10.147",members:[{ip:"192.168.10.254"}]}).win,"");
  const pool=hook.sameReturnRoutes({active:true,role:"host",same_lan:true,host_ip:"192.168.10.147",bridge_status:{host_lan_ip:"192.168.10.147",return_mode:"route",reserved_pool:true,pool_start:"192.168.10.200",pool_end:"192.168.10.207"},members:[{ip:"192.168.10.201"},{ip:"192.168.10.254"}]});
  assert.equal(pool.win,"route add 192.168.10.200 mask 255.255.255.248 192.168.10.147\nroute add 192.168.10.254 mask 255.255.255.255 192.168.10.147");
  assert.equal(pool.linux,"sudo ip route add 192.168.10.200/29 via 192.168.10.147\nsudo ip route add 192.168.10.254/32 via 192.168.10.147");
  hook.renderRoom({active:true,state:"CONNECTED",role:"host",same_lan:true,host_ip:"192.168.10.147",bridge_status:{host_lan_ip:"192.168.10.147",return_mode:"gateway",proxy_count:0},members:[{ip:"192.168.10.254",path:"IPv6"}],lan_gateway:{tcp_connected:1,udp_responses:2,echo_ok:1,last_success:"192.168.10.155"}});
  assert(get("room-same-return").classList.contains("hidden"));assert(!get("room-gateway-panel").classList.contains("hidden"));assert.equal(get("room-gateway-state").textContent,"目标已有响应");assert.equal(get("room-gateway-target").textContent,"192.168.10.155");
  room={active:true,state:"CONNECTED",room_id:"active-room",role:"host",members:[{id:"guest",ip:"192.168.10.254",path:"IPv6"}]};hook.renderRoom(room);
  await hook.kickMember(room.members[0]);assert(calls.some(([n,a])=>n==="ipc_request"&&a.cmd==="KickRoomMember"&&a.payload.room_id==="active-room"));assert(get("room-blocked-info").textContent.includes("1"));
  hook.renderQuality({active:true,room_id:"rate-room",transport:{direct_tx_bytes:0,direct_rx_bytes:0,relay_tx_bytes:0,relay_rx_bytes:0}},1000);
  hook.renderQuality({active:true,room_id:"rate-room",transport:{direct_tx_bytes:2048,direct_rx_bytes:1024,relay_tx_bytes:1024,relay_rx_bytes:0},probe_loss_pct:20,probe_samples:5},2000);
  assert(get("quality-rate").textContent.includes("3.0 KB/s"));assert(get("quality-loss").textContent.includes("20.0%"));
  await hook.checkUpdate();assert(get("update-install").classList.contains("hidden"));await get("relay-health-check").handlers.click();assert(get("relay-health-result").textContent.includes("45 ms"));
  hook.renderRoom({active:false,state:"FAILED",role:"client",code:"ML2-secret",short_code:"12345678",error:"UDP handshake timed out",connection_log:{attempt_id:"test-attempt",role:"client",phase:"连接失败",elapsed_ms:45000,events:[{time_ms:1,elapsed_ms:45000,level:"ERROR",code:"ROOM_FAILED",message:"UDP handshake timed out"}]}});
  assert(!get("room-connection-log").classList.contains("hidden"));
  assert(get("room-log-preview").textContent.includes("ROOM_FAILED"));
  await get("room-log-export").handlers.click();
  const exported=calls.find(([n])=>n==="export_connection_log")[1];
  assert.equal(exported.attemptId,"test-attempt");
  assert(exported.report.includes("UDP handshake timed out"));assert(!exported.report.includes("ML2-secret"));assert(!exported.report.includes("12345678"));
  assert(get("room-log-export-result").textContent.includes("logs/connection.txt"));
  hook.renderRoom({active:false,state:"CLOSED"});room={active:false,state:"CLOSED"};
  hook.chooseMode("ethernet");
  assert(!get("room-ethernet-fields").classList.contains("hidden"));assert(get("room-custom-fields").classList.contains("hidden"));
  get("ethernet-cidr").value="192.168.10.0/24";get("ethernet-host").value="192.168.10.147";get("ethernet-pool-start").value="192.168.10.200";get("ethernet-pool-end").value="192.168.10.230";
  // Disconnected bridge must have the exact persisted IPv4; the agent
  // checks active DHCP/DAD again once its TAP is opened.
  ethernetInventory.bridge={guid:bridgeGuid,status:"Disconnected",dhcp:true,persistent_ipv4:[]};
  const beforeRoom=calls.filter(([n,a])=>n==="ipc_request"&&a.cmd==="CreateEthernetRoom").length;
  await hook.startRoom("host");assert.equal(calls.filter(([n,a])=>n==="ipc_request"&&a.cmd==="CreateEthernetRoom").length,beforeRoom);
  ethernetInventory.bridge.persistent_ipv4=[{ip:"192.168.10.147",prefix:24}];
  await hook.startRoom("host");const l2=calls.find(([n,a])=>n==="ipc_request"&&a.cmd==="CreateEthernetRoom")[1].payload.options;
  assert.equal(l2.tap_guid,"01234567-89ab-cdef-0123-456789abcdef");assert.equal(l2.pool_end,"192.168.10.230");assert(!("short_code" in l2));
  assert(get("room-subtitle").textContent.includes("二层网桥"));assert(!get("room-ethernet-panel").classList.contains("hidden"));
  hook.renderRoom({...room,ethernet_diagnostics:{mac_count:1,mac_table:[{mac:"02:01:02:03:04:05",vlans:[null,null],owner:"房主 / VM LAN",age_secs:2}],dhcp_multiple:true,dhcp_probes:1,dhcp_servers:[{ip:"192.168.10.1",mac:"02:01:02:03:04:05",owner:"房主",offers:1,acks:0,naks:0,matched_probe:true}],dad_conflicts:[{address:"fe80::1",first_owner:"房主",second_owner:"成员"}],flood:{fps:123,bytes_per_sec:456,dropped:7,per_port_limit:128,room_limit:1024}},uplink_diagnostics:{tun_active:true,tun_adapters:["sing-box"],ipv4:{name:"Wi-Fi",index:4},bridge_platform:"VMware"}});
  assert.equal(get("room-l2-dropped").textContent,"7");assert.equal(get("room-l2-mac-body").children.length,1);assert(!get("room-l2-dhcp-warning").classList.contains("hidden"));assert.equal(get("room-l2-dad-list").children.length,1);assert(get("room-uplink-v4").textContent.includes("Wi-Fi"));assert(get("room-uplink-tun").textContent.includes("sing-box"));assert(get("room-uplink-compat").textContent.includes("VMware"));await hook.leaveRoom();
  // Mandatory update gate, startup/poll, active-room grace and offline retry.
  await hook.leaveRoom();
  assert(ticks.length>=2,"periodic official release check");
  await get("github-project").handlers.click();await get("github-star").handlers.click();
  assert(calls.some(([n,a])=>n==="open_github"&&a.page==="project"));
  assert(calls.some(([n,a])=>n==="open_github"&&a.page==="star"));
  room={active:true,state:"CONNECTED",role:"host",members:[]};hook.renderRoom(room);
  updateResponse={current:"0.5.1",latest:"v0.5.2",available:true};
  await hook.checkUpdate();
  assert(!get("update-required").classList.contains("hidden"));
  assert(get("room-create").disabled&&get("room-join").disabled);
  const oldJoinCount=calls.filter(([n,a])=>n==="ipc_request"&&a.cmd==="JoinRoomSmart").length;
  await hook.startRoom("join");assert.equal(calls.filter(([n,a])=>n==="ipc_request"&&a.cmd==="JoinRoomSmart").length,oldJoinCount);
  let numInstalls=calls.filter(([n])=>n==="install_update").length;
  await hook.advanceUpdate();assert.equal(calls.filter(([n])=>n==="install_update").length,numInstalls);
  updateResponse={...updateResponse,error:"offline"};await hook.checkUpdate();
  assert(get("room-create").disabled);
  hook.S.updateDeadline=0;installError="checksum mismatch";
  await hook.advanceUpdate();assert(!room.active);
  assert(get("update-required-detail").textContent.includes("checksum mismatch"));
  assert(get("room-join").disabled);
  assert(calls.filter(([n])=>n==="install_update").length===numInstalls+1);
  await hook.advanceUpdate();assert(calls.filter(([n])=>n==="install_update").length===numInstalls+1);
  installError=null;await hook.advanceUpdate(true);
  assert(calls.filter(([n,a])=>n==="install_update"&&a.version==="v0.5.2").length===numInstalls+2);
  assert(get("room-create").disabled);
  updateResponse={current:"0.5.2",latest:"v0.5.2",available:false};
  await hook.checkUpdate();assert(get("update-required").classList.contains("hidden"));assert(!get("room-create").disabled);
  console.log("ROOM-FIRST UI CONTRACT TESTS PASS");
})().catch(e=>{console.error(e);process.exitCode=1;});