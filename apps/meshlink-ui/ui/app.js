"use strict";
const {invoke}=window.__TAURI__.core;
const listen=window.__TAURI__.event?.listen;
const $=id=>document.getElementById(id);
const DEFAULT_RELAY="wss://meshlink-relay.dx19920210.workers.dev";
const S={view:"home",roomStatus:null,busy:false,polling:false,sequence:0,failures:0,lastRetry:0,pendingInvite:null,agentReady:false};
const STATES={IDLE:"未连接",STARTING:"正在准备",CHECKING_CODE:"生成连接码",RESOLVING:"正在查找房间",WAITING:"等待成员",JOINING:"正在建立连接",CONNECTED:"已连接",RECONNECTING:"自动重连",FAILED:"连接失败",CLOSING:"正在退出",CLOSED:"已退出"};
const MODES={
  same:{title:"同网段 IPv4 桥接",fit:"适合游戏服务端在房主桥接虚拟机或真实局域网设备。玩家在相同网段内拥有独立 IP，直接使用游戏服务端真实地址。",nodes:["远程玩家","同网段 IP","房主","代理 ARP","真实 LAN / 虚拟机","实际 IP"],limit:"物理网卡须实际连接该网段。客户端本地物理网段若重叠，请改用路由模式。只桥接 IPv4 单播，不宣称完整以太网广播。"},
  room:{title:"独立虚拟局域网",fit:"适合所有游戏参与者均运行 MeshLink，例如房主直接启动游戏服务端，或成员之间互联。",nodes:["远程玩家","虚拟 IP","房主","房间转发","房间成员","虚拟 IP"],limit:"房间与物理 LAN 独立，不能访问房主物理 LAN 的其他设备。"},
  lan:{title:"真实 LAN 路由",fit:"适合游戏服务端位于房主的实际 LAN，而玩家无需使用同网段虚拟 IP；适用于仅路由一个服务器 IP 或指定真实 LAN 网段。",nodes:["远程玩家","独立虚拟 IP","房主","IPv4 转发","实际服务器","原始 IP"],limit:"自动 NAT 可能不可用，需配置回程路由。若整个 LAN 与客户端实际网段冲突，请仅路由服务器 IP。"}
};
function formatError(e){return typeof e==="string"&&e.trim()?e:typeof e?.message==="string"&&e.message.trim()?e.message:typeof e?.code==="string"?e.code:"未知错误";}
function roomEl(id,text){const el=$(id);if(el)el.textContent=String(text??"");}
function roomVisible(id,visible){$(id)?.classList.toggle("hidden",!visible);}
function value(id){return ($(id)?.value||"").trim();}
function error(message){roomEl("room-error",message);roomVisible("room-error",!!message);}
function show(view){
  if(S.roomStatus?.active&&(view==="create"||view==="join")){error("已有活动房间，请先退出再创建或加入。");view="room";}
  const changed=S.view!==view; S.view=view;
  document.querySelectorAll(".view").forEach(v=>v.classList.toggle("active",v.id==="view-"+view));
  document.querySelectorAll(".nav-btn").forEach(b=>{const active=b.dataset.view===view;b.classList.toggle("active",active);if(active)b.setAttribute?.("aria-current","page");else b.removeAttribute?.("aria-current");});
  $("btn-diag")?.classList.toggle("active",view==="diag");
  if(changed)window.scrollTo?.(0,0);
  if(view==="diag"){renderDiag();}
}
const GUIDE_TOPICS=["overview","same","room","lan","troubleshoot"];
function showGuide(topic="overview"){
  if(!GUIDE_TOPICS.includes(topic))topic="overview";
  S.guideTopic=topic;
  show("guide");
  for(const key of GUIDE_TOPICS){
    const active=key===topic,tab=$("guide-tab-"+key);
    roomVisible("guide-page-"+key,active);
    tab?.classList.toggle("active",active);
    tab?.setAttribute?.("aria-pressed",String(active));
  }
  window.scrollTo?.(0,0);
}
function roomLinkCode(v){if(typeof v!=="string")return null;const c=v.trim().replace(/^meshlink:\/\/room\//,"");return /^ML2-[A-Za-z0-9_-]+$/.test(c)&&c.length<=8192?c:null;}
function roomJoinCode(v){const c=String(v??"").trim();return /^[0-9]{8}$/.test(c)?c:roomLinkCode(c);}
function ipv4(v){return /^\d{1,3}(\.\d{1,3}){3}$/.test(v)&&v.split(".").every(x=>Number(x)<=255);}
async function send(cmd,payload){
  let r;try{r=await invoke("ipc_request",{cmd,payload:payload||null});}catch(e){throw new Error(formatError(e));}
  if(!r?.ok)throw new Error(formatError(r?.error));
  return r.data;
}
async function copyText(text){
  if(!text)return;
  try{await navigator.clipboard.writeText(text);return;}catch{}
  const t=document.createElement("textarea");t.value=text;t.style.position="fixed";t.style.opacity="0";document.body.appendChild(t);t.select();try{if(!document.execCommand("copy"))throw Error("复制失败");}finally{t.remove();}
}
function syncMode(){
  const m=value("room-route-mode")||"same",d=MODES[m]||MODES.same;
  roomVisible("room-same-fields",m==="same");roomVisible("room-custom-fields",m!=="same");
  roomVisible("room-lan-fields",m==="lan");roomVisible("room-lan-cidr-field",m==="lan"&&$("room-lan-whole").checked);
  roomEl("mode-title",d.title);roomEl("mode-fit",d.fit);roomEl("mode-limit",d.limit);
  for(const [i,id] of ["mode-node-source","mode-node-source-note","mode-node-host","mode-node-host-note","mode-node-target","mode-node-target-note"].entries())roomEl(id,d.nodes[i]);
  if($("mode-icon"))$("mode-icon").className="mode-symbol symbol-"+m;
}
function chooseMode(m){if(!MODES[m])return;$("room-route-mode").value=m;syncMode();show("create");}
function syncRelayMode(){
  const mode=value("room-relay-mode")||"auto";
  roomVisible("room-relay-default-note",mode==="auto");
  roomVisible("room-relay-custom-field",mode==="custom");
  roomEl("room-relay-default-address",DEFAULT_RELAY);
}
function readRelayPrefs(storage){
  let saved="",mode=null;
  try{saved=(storage?.getItem("meshlink.relay")||"").trim();mode=storage?.getItem("meshlink.relay.mode");}catch{}
  if(!["auto","custom","off"].includes(mode))mode=saved&&saved!==DEFAULT_RELAY?"custom":"auto";
  return {mode,address:saved};
}
function selectedRelay(){
  const mode=value("room-relay-mode")||"auto";
  if(mode==="off")return null;
  if(mode==="custom"){
    const address=value("room-relay-address");if(!address)throw Error("请填写自定义中继地址，或选择自动中继 / 仅直连。");return address;
  }
  return DEFAULT_RELAY;
}
function roomList(id,items,render,empty){
  const el=$(id);if(!el)return;el.replaceChildren();
  if(!items.length){const p=document.createElement("p");p.className="muted";p.textContent=empty;el.appendChild(p);return;}
  for(const item of items)el.appendChild(render(item));
}
function statusPill(id,state){const pill=$(id);if(!pill)return;pill.classList.toggle("mode-offline",state==="offline");pill.classList.toggle("mode-warning",state==="warning");}
function setProgress(id,count,capacity){const p=$(id);if(p){p.max=capacity;p.value=Math.min(count,capacity);}}
let toastTimer;
function toast(message){roomEl("ui-toast",message);roomVisible("ui-toast",true);window.clearTimeout?.(toastTimer);toastTimer=window.setTimeout?.(()=>roomVisible("ui-toast",false),2400);}
function memberRow(m){const row=document.createElement("div");row.className="room-member-row";const avatar=document.createElement("span");avatar.className="member-avatar";avatar.textContent=m.path==="房主"?"主":"●";const info=document.createElement("div");const n=document.createElement("strong"),ip=document.createElement("span"),path=document.createElement("span");n.textContent=m.path==="房主"?"房主":String(m.id||"成员").slice(0,12);ip.textContent=m.ip||"--";info.append(n,ip);path.className="path-tag";path.textContent=(m.path||"--")+(Number.isFinite(m.rtt_ms)?" · "+Math.round(m.rtt_ms)+" ms":"");row.append(avatar,info,path);return row;}
function serviceRow(v){const r=document.createElement("div");r.className="room-service-row";const a=document.createElement("span"),b=document.createElement("strong");a.textContent=v.address;a.title=v.address;b.textContent=Number.isFinite(v.rtt_ms)?Math.round(v.rtt_ms)+" ms":"已连接";r.append(a,b);return r;}
function logLine(e){
  const dt=new Date(Number(e.time_ms));
  const time=Number.isFinite(dt.getTime())?dt.toLocaleTimeString("zh-CN",{hour12:false}):"--";
  return `${time} +${Math.floor((e.elapsed_ms||0)/1000)}s [${e.level||"INFO"}] ${e.code||""} · ${e.message||""}`;
}
function diagnosticSummary(v){
  return {状态:STATES[v.state]||v.state||"未连接",角色:v.role,本机房间IP:v.local_ip,房主IP:v.host_ip,网段:v.network_cidr,连接路径:v.path,端口映射:v.port_mapping,备用中继:v.relay_enabled? (v.relay_online?"就绪":"不可达"):"关闭",IPv6候选:v.ipv6_available,IPv6出口STUN:v.ipv6_stun_verified,IPv4映射数量:v.nat_v4_mappings,中继错误:v.relay_error,模式:!v.active?"未加入房间":v.same_lan?"同网段 IPv4 桥接":v.lan_route?"真实 LAN 路由":"独立虚拟局域网",成员数:v.members?.length||0,公共信令:v.signals||[],错误:v.error};
}
function renderConnectionLog(v){
  const log=v?.connection_log,events=Array.isArray(log?.events)?log.events:[];
  roomVisible("room-connection-log",!!log);
  const summary=log?log.phase+" · 已用 "+Math.floor((log.elapsed_ms||0)/1000)+" 秒"+(log.disk_error?" · "+log.disk_error:""):"尚未创建或加入房间";
  roomEl("room-log-state",summary);roomEl("diag-connection-state",summary);
  roomEl("room-log-preview",events.slice(-5).map(logLine).join("\n")||"等待连接日志…");
  const output=$("diag-connection-output"),text=(log?.dropped?"已省略 "+log.dropped+" 条较早日志；可从历史日志查看。\n":"")+events.map(logLine).join("\n");
  if(output&&output.textContent!==text){const atEnd=output.scrollHeight-output.scrollTop-output.clientHeight<35;output.textContent=text||"等待连接日志…";if(atEnd)output.scrollTop=output.scrollHeight;}
  if($("diag-copy-connection"))$("diag-copy-connection").disabled=!events.length;
}
function connectionReport(){
  const v=S.roomStatus||{},log=v.connection_log;
  if(!log)return "";
  return ["MeshLink 连接诊断 · "+(log.role==="host"?"房主":"客户端"),"尝试编号："+log.attempt_id,"阶段："+log.phase,"耗时："+Math.floor((log.elapsed_ms||0)/1000)+" 秒","导出时间："+new Date().toISOString(),JSON.stringify(diagnosticSummary(v),null,2),...(log.disk_error?[log.disk_error]:[]),...(log.dropped?["较早日志已省略："+log.dropped]:[]),"","本次连接事件：",...(log.events||[]).map(logLine)].join("\n");
}
async function exportConnectionLog(){
  if(S.logExport)return;S.logExport=true;
  for(const id of ["diag-export-connection","room-log-export"])if($(id))$(id).disabled=true;
  for(const id of ["diag-export-result","room-log-export-result"])roomEl(id,"正在导出日志…");
  try{
    const file=await invoke("export_connection_log",{report:connectionReport(),attemptId:S.roomStatus?.connection_log?.attempt_id||null});
    for(const id of ["diag-export-result","room-log-export-result"])roomEl(id,"日志已保存："+file);
    toast("日志已导出，请将文件发给排查人员");
  }catch(e){for(const id of ["diag-export-result","room-log-export-result"])roomEl(id,"导出失败："+formatError(e));}
  finally{S.logExport=false;for(const id of ["diag-export-connection","room-log-export"])if($(id))$(id).disabled=false;}
}
function renderDiag(){
  const v=S.roomStatus||{};
  roomEl("diag-status",JSON.stringify(diagnosticSummary(v),null,2));renderConnectionLog(v);
}
function renderRoom(v){
  if(!v||typeof v.state!=="string")return;
  if(S.roomStatus?.connection_log?.attempt_id!==v.connection_log?.attempt_id){roomEl("room-log-export-result","");roomEl("diag-export-result","");}
  S.roomStatus=v;const active=!!v.active,host=v.role==="host",members=Array.isArray(v.members)?v.members:[],signals=Array.isArray(v.signals)?v.signals:[];
  roomVisible("room-live",active);roomVisible("room-idle",!active);roomVisible("room-leave",active);
  roomVisible("room-code-panel",active&&host&&!!v.code);
  roomEl("room-title",active?(host?"我的房间 · 房主":"我的房间 · 成员"):"我的房间");
  roomEl("room-subtitle",active?(v.same_lan?"同网段 IPv4 桥接":v.lan_route?"真实 LAN 路由":"独立虚拟局域网"):"房间状态、成员和连接详情。");
  roomEl("room-status-text",["STARTING","JOINING","RESOLVING"].includes(v.state)&&v.connection_log?.phase?v.connection_log.phase:(STATES[v.state]||v.state));
  const capacity=v.max_members||32;
  statusPill("room-status-pill",!active?"offline":v.state==="CONNECTED"?"ok":"warning");
  roomEl("home-room-count",members.length);roomEl("home-room-capacity","/ "+capacity);setProgress("home-room-progress",members.length,capacity);setProgress("room-member-progress",members.length,capacity);
  roomEl("home-room-summary",active?(STATES[v.state]||v.state):"暂无活动房间");
  roomEl("room-member-count",members.length);roomEl("room-capacity","最多 "+(v.max_members||32)+" 人");roomEl("room-local-ip",v.local_ip||"--");
  roomEl("room-role",host?"房主 · 服务端":v.role==="client"?"成员 · 客户端":"--");
  roomEl("room-path",v.path||"检测中");roomEl("room-ipv6",v.ipv6_stun_verified?"IPv6 公网探测有响应（直连待验证）":v.ipv6_available?"发现 IPv6 候选，公网未验证":"未检测到 IPv6 候选");
  roomEl("room-portmap-status","端口映射："+(v.port_mapping||"检测中"));roomEl("room-relay-status","备用中继："+(v.relay_enabled?(v.relay_online?"已就绪（仅在需要时使用）":"正在连接 / 不可达"):"未启用（双 CGNAT 下可能无法连接）")+(v.relay_error?" · "+v.relay_error:""));
  roomEl("room-nat-status",v.nat_v4_mappings>1?"NAT：多个不同的 IPv4 映射，直连可能受限":"NAT：根据实际 UDP 探测判断");
  roomEl("room-path-health",(Number.isFinite(v.rtt_ms)?"RTT "+Math.round(v.rtt_ms)+" ms · ":"")+"切换 "+(v.path_switches||0)+" 次");
  const code=v.short_code||"";$("room-code").value=/^[0-9]{8}$/.test(code)?code:"";
  roomEl("room-directory-status",v.directory_signals?.length?"数字码公网查询就绪 · "+v.directory_signals.length+" 个公共服务":"等待公共信令，局域网查询或备用邀请链接可用");
  roomVisible("room-network-panel",active&&!!v.network_cidr);roomEl("room-network-cidr",v.network_cidr||"--");roomEl("room-network-host",v.host_ip||"--");
  roomVisible("room-game-server",active&&!!v.vm_alias);roomEl("room-vm-alias",v.vm_alias||"--");roomVisible("room-vm-status",active&&host&&!!v.vm_bridge);roomEl("room-vm-real",v.vm_bridge?.target_ip||"--");roomEl("room-vm-lan",v.vm_bridge?.gateway_ip||"--");$("room-vm-win-route").value=v.vm_bridge?.windows_route||"";$("room-vm-linux-route").value=v.vm_bridge?.linux_route||"";
  roomVisible("room-same-panel",active&&!!v.same_lan);roomEl("room-same-cidr",v.network_cidr||"--");roomEl("room-same-host",v.host_ip||"--");const bs=v.bridge_status;roomVisible("room-same-details",host&&!!bs);roomEl("room-same-pool",bs?bs.pool_start+" – "+bs.pool_end:"--");roomEl("room-same-count",bs?.proxy_count||0);
  const lan=v.lan_route,ls=v.lan_status;roomVisible("room-lan-panel",active&&!!lan);roomEl("room-lan-prefix",lan?lan.subnet+"/"+lan.prefix:"--");roomEl("room-lan-ip",lan?.target||"--");
  roomVisible("room-lan-host-status",active&&host&&!!ls);roomEl("room-lan-host-ip",ls?.gateway_ip||"--");roomEl("room-lan-return",ls?.return_mode==="nat"?"已配置自动 NAT（通信待验证）":"需要回程路由");roomEl("room-lan-warning",ls?.warning||"");roomVisible("room-lan-warning",!!ls?.warning);roomVisible("room-lan-manual",!!ls);$("room-lan-win-route").value=ls?.windows_route||"";$("room-lan-linux-route").value=ls?.linux_route||"";
  const services=Array.isArray(v.signal_pool)?v.signal_pool.filter(x=>Number.isFinite(x.rtt_ms)).sort((a,b)=>a.rtt_ms-b.rtt_ms):[];
  roomEl("home-signal-count",services.length);
  roomList("room-idle-service-list",services,serviceRow,"尚无实测可用服务");roomList("room-service-list",[...services,...signals.filter(a=>!services.some(x=>x.address===a)).map(address=>({address}))],serviceRow,"尚无可用公共信令");
  roomEl("room-signal-count",signals.length);roomEl("room-signal-status",signals.length?"已连接 "+signals.length+" 个服务":"尝试直连、等待信令");
  roomList("room-members",members,memberRow,"等待其他成员加入...");
  if(v.error)error(v.error);
  if(!active&&S.pendingInvite){$("room-join-code").value=S.pendingInvite;S.pendingInvite=null;roomVisible("room-invite-notice",false);show("join");}
  renderDiag();
}
function agentState(ready,message){S.agentReady=ready;for(const id of ["home-agent-pill","settings-agent-pill"])statusPill(id,ready?"ok":S.failures>=2?"offline":"warning");roomEl("home-agent-state",ready?"网络服务就绪":"服务启动中");roomEl("settings-agent",ready?"后台网络服务正常":message||"正在连接后台服务");roomEl("agent-warning-text",message||"正在连接后台服务");roomVisible("agent-warning",!ready&&S.failures>=2);}
async function ensureAgent(force=false){if(!force&&Date.now()-S.lastRetry<10000)return;S.lastRetry=Date.now();try{await invoke("ensure_agent_running");}catch(e){agentState(false,formatError(e));}}
async function refreshRoom(){
  if(S.busy||S.polling)return;S.polling=true;const seq=S.sequence;
  try{const v=await send("GetRoomStatus");if(seq!==S.sequence||S.busy)return;S.failures=0;agentState(true);renderRoom(v);}
  catch(e){if(seq!==S.sequence||S.busy)return;S.failures++;agentState(false,formatError(e));if(S.failures>=3)void ensureAgent();}
  finally{S.polling=false;}
}
async function openRoom(mode){show(mode==="host"?"create":mode==="join"?"join":"room");await refreshRoom();}
async function startRoom(mode){
  if(S.busy)return;if(S.roomStatus?.active){show("room");error("已有活动房间，请先退出。");return;}
  S.busy=true;S.sequence++;$("room-create").disabled=true;$("room-join").disabled=true;roomEl(mode==="host"?"room-create":"room-join",mode==="host"?"正在创建…":"正在连接…");error("");
  try{
    let status;
    if(mode==="host"){
      const m=value("room-route-mode")||"same";let network=null,lan=null,same_lan=null;
      if(m==="same"){
        if(!value("same-cidr"))throw Error("请填写宿主实际 LAN 网段，例如 192.168.10.0/24。");
        const start=value("same-pool-start"),end=value("same-pool-end");
        if(!!start!==!!end)throw Error("地址池起始和结束 IP 请同时填写，或全部留空。");
        same_lan={cidr:value("same-cidr"),host_lan_ip:value("same-host")||null,pool_start:start||null,pool_end:end||null};
      }else{
        if(!value("room-cidr")||!value("room-host-ip"))throw Error("请填写虚拟网段和房主 IP。");
        network={cidr:value("room-cidr"),host_ip:value("room-host-ip"),vm_bridge:null};
        if(m==="lan"){
          if(!ipv4(value("room-lan-target")))throw Error("请填写游戏服务端实际 IPv4。");
          lan={target_ip:value("room-lan-target"),gateway_ip:value("room-lan-gateway")||null,whole_lan:$("room-lan-whole").checked,cidr:value("room-lan-cidr")||null,auto_nat:$("room-lan-nat").checked};
        }
      }
      const relay=selectedRelay();
      status=await send("CreateRoomAdvanced",{options:{network,lan,same_lan,auto_port_mapping:$("host-portmap").checked,relay}});
      try{window.localStorage?.setItem("meshlink.relay.mode",value("room-relay-mode")||"auto");window.localStorage?.setItem("meshlink.relay",value("room-relay-address"));}catch{}
    }else{
      const code=roomJoinCode(value("room-join-code"));if(!code)throw Error("请输入完整的 8 位数字连接码或备用邀请链接。");
      const local_ip=value("guest-ip-mode")==="manual"?value("room-preferred-ip"):null;
      if(value("guest-ip-mode")==="manual"&&!ipv4(local_ip))throw Error("请输入有效的客户端虚拟 IPv4。");
      status=await send("JoinRoomSmart",{code,local_ip,auto_port_mapping:$("guest-portmap").checked,allow_relay:$("guest-relay").checked});
    }
    renderRoom(status);show("room");
  }catch(e){error(formatError(e));}finally{S.busy=false;$("room-create").disabled=false;$("room-join").disabled=false;roomEl("room-create","创建并生成连接码 ↗");roomEl("room-join","加入房间");void refreshRoom();}
}
async function leaveRoom(){if(S.busy)return;S.busy=true;S.sequence++;error("");try{renderRoom(await send("LeaveRoom"));}catch(e){error(formatError(e));}finally{S.busy=false;void refreshRoom();}}
async function applyInvite(v){const code=roomLinkCode(v);if(!code)return;if(S.roomStatus?.active){S.pendingInvite=code;roomVisible("room-invite-notice",true);show("room");}else{$("room-join-code").value=code;show("join");}}
async function pollInvite(){try{const v=await invoke("take_pending_invite");if(typeof v==="string")await applyInvite(v);}catch{}}
async function loadLogs(){
  const category=value("diag-log-category")||"room";const serial=(S.logQuery||0)+1;S.logQuery=serial;
  roomEl("diag-log-output","加载中...");
  try{const d=await invoke("read_log_files",{category,limit:300});if(S.logQuery===serial)roomEl("diag-log-output",d?.lines?.join("\n")||"暂无日志");}
  catch(e){if(S.logQuery===serial)roomEl("diag-log-output",formatError(e));}
}
async function runRouteProbe(){
  const address=value("probe-address");
  if(!ipv4(address)){roomEl("route-probe-result","请填写游戏服务端真实 IPv4。");return;}
  $("route-probe-run").disabled=true;
  roomEl("route-probe-result","正在查询 Windows 路由和活动网卡...");
  try{
    const r=await invoke("probe_game_route",{address});
    const v=S.roomStatus||{},asGuest=v.active&&v.role==="client";
    const hint=r.suspected_proxy_route?"疑似 TUN/代理网卡正在接管游戏目标路由。MeshLink 已自动检测代理并尝试为自己的 P2P UDP 选择非 TUN 出口，但游戏程序的流量仍可能被代理接管。请查看连接日志；若目标路由仍错误，请关闭 TUN 后重新尝试。":
      asGuest&&!r.meshlink_route?"警告：远程客户端的目标流量没有选择 MeshLink 网卡。请核对房间网段、地址冲突和 TUN 路由。":
      r.meshlink_route?"Windows 已选择 MeshLink 网卡；仍需要 TCP 端口检测验证往返通信。":"Windows 已选择非 MeshLink 网卡；房主访问自己的实体 LAN 时通常正常。";
    roomEl("route-probe-result",["实际网卡："+(r.interface_alias||"--")+"（"+(r.description||"--")+"）","匹配路由："+(r.destination_prefix||"--")+" · 下一跳 "+(r.next_hop||"--"),"源 IP："+(r.source_ip||"--"),"疑似活动 TUN："+(r.tun_adapters?.join("；")||"未发现"),"代理相关进程："+(r.proxy_processes?.join("、")||"未发现"),hint].join("\n"));
  }catch(e){roomEl("route-probe-result",formatError(e));}
  finally{$("route-probe-run").disabled=false;}
}
async function runProbe(){const address=value("probe-address"),port=Number(value("probe-port"));if(!ipv4(address)||!Number.isInteger(port)||port<1||port>65535){roomEl("probe-result","请填写服务器 IPv4 和实际 TCP 登录端口（1–65535）。");return;}
  $("probe-run").disabled=true;roomEl("probe-result","正在检测 TCP 连接...");try{const r=await invoke("probe_game_tcp",{address,port});roomEl("probe-result",r?.reachable?"TCP 端口可达 · "+r.elapsed_ms+" ms · 本机源 IP "+(r.local_ip||"--")+"。若仍登录失败，请检查游戏版本、协议握手及其他服务地址。":"TCP 端口不可达："+(r?.error||"未知错误")+"。请核对服务器地址、端口、网络路由和服务监听。");}catch(e){roomEl("probe-result",formatError(e));}finally{$("probe-run").disabled=false;}}
function bind(id,fn){$(id)?.addEventListener("click",fn);}
document.querySelectorAll(".nav-btn").forEach(b=>b.addEventListener("click",()=>{error("");if(b.dataset.view==="guide")showGuide(S.guideTopic);else show(b.dataset.view);}));
document.querySelectorAll(".select-mode").forEach(b=>b.addEventListener("click",()=>chooseMode(b.dataset.mode)));
for(const id of ["room-route-mode","room-lan-whole"])$(id).addEventListener("change",syncMode);
$("room-relay-mode").addEventListener("change",syncRelayMode);
$("guest-ip-mode").addEventListener("change",()=>roomVisible("guest-ip-field",value("guest-ip-mode")==="manual"));
for(const id of ["btn-new-room","idle-create"])bind(id,()=>openRoom("host"));
for(const id of ["btn-enter-room","idle-join"])bind(id,()=>openRoom("join"));
for(const topic of GUIDE_TOPICS)bind("guide-tab-"+topic,()=>showGuide(topic));
for(const topic of ["same","room","lan"])for(const prefix of ["guide-mode-","guide-overview-"])bind(prefix+topic,()=>showGuide(topic));
for(const id of ["settings-guide","guide-join"])bind(id,()=>showGuide("overview"));
bind("guide-create-current",()=>showGuide(value("room-route-mode")));
bind("guide-diag",()=>showGuide("troubleshoot"));
bind("guide-create",()=>openRoom("host"));bind("guide-join-now",()=>openRoom("join"));
bind("btn-open-room",()=>openRoom());for(const id of ["more-modes","home-modes"])bind(id,()=>show("modes"));
bind("room-create",()=>startRoom("host"));bind("room-join",()=>startRoom("join"));bind("room-leave",leaveRoom);
for(const [id,fn] of [["room-copy",()=>S.roomStatus?.short_code],["room-copy-link",()=>S.roomStatus?.code?"meshlink://room/"+S.roomStatus.code:""],["room-copy-lan-ip",()=>S.roomStatus?.lan_route?.target],["room-copy-lan-win",()=>S.roomStatus?.lan_status?.windows_route],["room-copy-lan-linux",()=>S.roomStatus?.lan_status?.linux_route],["room-copy-vm-ip",()=>S.roomStatus?.vm_alias],["room-copy-win-route",()=>S.roomStatus?.vm_bridge?.windows_route],["room-copy-linux-route",()=>S.roomStatus?.vm_bridge?.linux_route],["diag-copy",()=>$("diag-status").textContent]])bind(id,async()=>{try{const content=fn();if(!content)return;await copyText(content);toast("已复制到剪贴板");}catch(e){error(formatError(e));}});
for(const id of ["agent-retry","settings-retry"])bind(id,async()=>{await ensureAgent(true);await refreshRoom();});
for(const id of ["btn-diag","settings-diag","guide-open-diag"])bind(id,()=>{show("diag");if(S.roomStatus?.lan_route?.target&&!value("probe-address"))$("probe-address").value=S.roomStatus.lan_route.target;});
bind("route-probe-run",runRouteProbe);bind("probe-run",runProbe);bind("diag-logs",loadLogs);
$("diag-log-category")?.addEventListener("change",loadLogs);
bind("room-log-open",()=>{show("diag");void loadLogs();});
for(const id of ["diag-export-connection","room-log-export"])bind(id,exportConnectionLog);
bind("diag-copy-connection",async()=>{try{const report=connectionReport();if(report){await copyText(report);toast("已复制本次连接日志");}}catch(e){error(formatError(e));}});
bind("diag-copy-history",async()=>{try{await copyText($("diag-log-output")?.textContent||"");toast("已复制历史日志");}catch(e){error(formatError(e));}});
async function boot(){
  let relayPrefs;try{relayPrefs=readRelayPrefs(window.localStorage);}catch{relayPrefs=readRelayPrefs(null);}$("room-relay-mode").value=relayPrefs.mode;$("room-relay-address").value=relayPrefs.address;syncRelayMode();
  syncMode();setInterval(()=>{void refreshRoom();void pollInvite();},1200);
  void ensureAgent(true);void refreshRoom();void pollInvite();
  if(listen){try{await listen("meshlink-invite",e=>void applyInvite(e.payload?.value));}catch{}}
}
boot();
if(window.__MESHLINK_TEST__)Object.assign(window.__MESHLINK_TEST__,{S,MODES,DEFAULT_RELAY,readRelayPrefs,selectedRelay,show,showGuide,chooseMode,startRoom,refreshRoom,leaveRoom,runProbe,runRouteProbe,roomJoinCode,renderRoom,formatError,connectionReport,exportConnectionLog,loadLogs});
