"use strict";
const {invoke}=window.__TAURI__.core;
const listen=window.__TAURI__.event?.listen;
const $=id=>document.getElementById(id);
const DEFAULT_RELAY="wss://meshlink-relay.dx19920210.workers.dev";
const S={view:"home",roomStatus:null,busy:false,polling:false,sequence:0,failures:0,lastRetry:0,pendingInvite:null,agentReady:false,updateReady:false,updateDeadline:0,updateAutoAt:0,updateError:null};
const STATES={IDLE:"未连接",STARTING:"正在准备",CHECKING_CODE:"生成连接码",RESOLVING:"正在查找房间",WAITING:"等待成员",JOINING:"正在建立连接",CONNECTED:"已连接",RECONNECTING:"自动重连",FAILED:"连接失败",CLOSING:"正在退出",CLOSED:"已退出"};
const MODES={
  same:{title:"同网段 IPv4 桥接",fit:"适合游戏服务端在房主桥接虚拟机或真实局域网设备。玩家在相同网段内拥有独立 IP，直接使用游戏服务端真实地址。",nodes:["远程玩家","同网段 IP","房主","免配置转发","真实 LAN / 虚拟机","实际 IP"],limit:"物理网卡须实际连接该网段。客户端本地物理网段若重叠，请改用路由模式。免配置模式支持主动发起的 TCP/UDP 与 Ping；需要虚拟机主动访问成员时选保留原始 IP。"},
  room:{title:"独立虚拟局域网",fit:"适合所有游戏参与者均运行 MeshLink，例如房主直接启动游戏服务端，或成员之间互联。",nodes:["远程玩家","虚拟 IP","房主","房间转发","房间成员","虚拟 IP"],limit:"房间与物理 LAN 独立，不能访问房主物理 LAN 的其他设备。"},
  lan:{title:"真实 LAN 路由",fit:"适合游戏服务端位于房主的实际 LAN，而玩家无需使用同网段虚拟 IP；适用于仅路由一个服务器 IP 或指定真实 LAN 网段。",nodes:["远程玩家","独立虚拟 IP","房主","免配置转发","实际服务器","原始 IP"],limit:"默认免配置，保留原始成员 IP 时需配置回程路由。若整个 LAN 与客户端实际网段冲突，请仅路由服务器 IP。"},
  ethernet:{title:"完整二层网桥",fit:"保留原始 Ethernet 帧，适合 ARP、局域网广播或虚拟机主动访问成员。",nodes:["远程成员","专用 TAP","房主","MAC 学习交换机","独立 VM 网络","实际 Ethernet"],limit:"可在界面准备专用 TAP 和独立 Windows 网桥。禁止桥接 Wi-Fi、TUN 或上网网卡；客户端地址自动分配，退出后回收。专用 VM 网络必须实际连通，具体服务仍需按教程核对。"}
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
const GUIDE_TOPICS=["overview","same","room","lan","ethernet","troubleshoot"];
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
  roomVisible("room-same-fields",m==="same");roomVisible("room-custom-fields",m!=="same"&&m!=="ethernet");roomVisible("room-ethernet-fields",m==="ethernet");
  roomVisible("room-lan-fields",m==="lan");roomVisible("room-lan-cidr-field",m==="lan"&&$("room-lan-whole").checked);
  roomEl("mode-title",d.title);roomEl("mode-fit",d.fit);roomEl("mode-limit",d.limit);
  for(const [i,id] of ["mode-node-source","mode-node-source-note","mode-node-host","mode-node-host-note","mode-node-target","mode-node-target-note"].entries())roomEl(id,d.nodes[i]);
  if($("mode-icon"))$("mode-icon").className="mode-symbol symbol-"+(m==="ethernet"?"same":m);
  const sameRoute=value("same-return-mode")==="route",lanMode=value("lan-return-mode")||"gateway";
  roomVisible("same-discovery-fields",!sameRoute);
  roomEl("same-mode-note",sameRoute?"通过代理 ARP 或回程路由保留成员原始 IP，可供虚拟机主动访问成员；部分 Wi-Fi/VMware 环境需要在虚拟机配置回程。":"游戏服务器无需安装软件或添加路由，玩家仍访问原始 IP 和任意 TCP/UDP 端口；服务端看到宿主 LAN IP。");
  roomEl("lan-mode-note",lanMode==="route"?"虚拟机需执行回程命令以保留成员真实房间 IP。":lanMode==="nat"?"系统 WinNAT 可能不可用；若失败请切换免配置转发或手动回程。":"默认用宿主机 LAN IP 转发所有 TCP/UDP 端口，不依赖 WinNAT 或虚拟机回程路由。");
  if(m==="same"&&sameRoute)roomEl("mode-node-host-note","原始 IP 路由");if(m==="lan"&&lanMode!=="gateway")roomEl("mode-node-host-note",lanMode==="nat"?"系统 NAT":"原始 IP 路由");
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
async function kickMember(m){
  const v=S.roomStatus;if(S.kicking||!v?.active||v.role!=="host"||!v.room_id||!m.id||m.path==="房主")return;
  if(!window.confirm("移除成员 "+m.ip+"？此设备在当前房间内无法重新加入。"))return;
  S.kicking=true;try{const next=await send("KickRoomMember",{room_id:v.room_id,member_id:m.id});renderRoom(next);toast("成员已移除");}catch(e){error(formatError(e));}finally{S.kicking=false;}
}
function memberRow(m){const row=document.createElement("div");row.className="room-member-row";const avatar=document.createElement("span");avatar.className="member-avatar";avatar.textContent=m.path==="房主"?"主":"●";const info=document.createElement("div");const n=document.createElement("strong"),ip=document.createElement("span"),path=document.createElement("span");n.textContent=m.path==="房主"?"房主":String(m.id||"成员").slice(0,12);ip.textContent=m.ip||"--";info.append(n,ip);path.className="path-tag";path.textContent=(m.path||"--")+(Number.isFinite(m.rtt_ms)?" · "+Math.round(m.rtt_ms)+" ms":"");if(Number.isFinite(m.probe_loss_pct))path.title="未应答探测 "+m.probe_loss_pct.toFixed(1)+"%（"+m.probe_samples+" 个样本）";row.append(avatar,info,path);if(S.roomStatus?.role==="host"&&m.path!=="房主"&&m.id){const b=document.createElement("button");b.type="button";b.className="btn btn-secondary btn-sm member-remove";b.textContent="移除";b.addEventListener("click",()=>void kickMember(m));row.appendChild(b);}return row;}
function byteSize(n){if(!Number.isFinite(n))return "--";let i=0;const units=["B","KB","MB","GB","TB"];while(n>=1024&&i<units.length-1){n/=1024;i++;}return n.toFixed(i?1:0)+" "+units[i];}
function renderQuality(v,now=Date.now()){
  const t=v.transport||{},keys=["direct_tx_bytes","direct_rx_bytes","relay_tx_bytes","relay_rx_bytes"];
  const valid=keys.every(k=>Number.isFinite(t[k])&&t[k]>=0),prev=S.qualitySample;
  let rate="等待采样";if(valid&&prev?.id===v.room_id&&now-prev.time>=300&&keys.every(k=>t[k]>=prev.data[k])){
    const dt=(now-prev.time)/1000,tx=(t.direct_tx_bytes+t.relay_tx_bytes-prev.data.direct_tx_bytes-prev.data.relay_tx_bytes)/dt,rx=(t.direct_rx_bytes+t.relay_rx_bytes-prev.data.direct_rx_bytes-prev.data.relay_rx_bytes)/dt;
    rate=byteSize(tx)+"/s / "+byteSize(rx)+"/s";
  }
  S.qualitySample=valid&&v.active?{id:v.room_id,time:now,data:{...t}}:null;
  roomEl("quality-rate",valid?rate:"--");roomEl("quality-loss",(Number.isFinite(v.rtt_ms)?Math.round(v.rtt_ms)+" ms":"--")+" / "+(Number.isFinite(v.probe_loss_pct)?v.probe_loss_pct.toFixed(1)+"%（"+v.probe_samples+" 样本）":"等待探测"));
  roomEl("quality-direct",valid?byteSize(t.direct_tx_bytes)+" / "+byteSize(t.direct_rx_bytes):"--");
  roomEl("quality-relay",valid?byteSize(t.relay_tx_bytes)+" / "+byteSize(t.relay_rx_bytes):"--");
  roomEl("room-relay-traffic",valid?"中继入队 / 接收："+byteSize(t.relay_tx_bytes)+" / "+byteSize(t.relay_rx_bytes)+" · 发送失败 "+(t.relay_send_errors||0):"中继流量：--");
}
const PROFILE_FIELDS=["room-route-mode","ethernet-cidr","ethernet-host","ethernet-pool-start","ethernet-pool-end","same-cidr","same-host","same-pool-start","same-pool-end","same-return-mode","same-discovery-ports","room-cidr","room-host-ip","room-lan-target","room-lan-gateway","room-lan-cidr","lan-return-mode","room-relay-mode","room-relay-address"];
const PROFILE_CHECKS=["room-lan-whole","host-portmap"];
function discoveryPorts(raw){
  const v=String(raw||"").trim();if(!v)return [];
  const parts=v.split(/[,，]/).map(s=>s.trim());
  if(parts.length>8||parts.some(s=>!/^\d{1,5}$/.test(s)||Number(s)<1||Number(s)>65535))throw Error("请输入最多 8 个有效 UDP 端口（1–65535），用逗号分隔。");
  const ports=parts.map(Number);if(new Set(ports).size!==ports.length)throw Error("UDP 搜房端口不能重复。");
  return ports;
}
function saveProfile(){try{const data={version:1,fields:{},checks:{}};for(const id of PROFILE_FIELDS)data.fields[id]=value(id);for(const id of PROFILE_CHECKS)data.checks[id]=!!$(id).checked;window.localStorage.setItem("meshlink.profile",JSON.stringify(data));roomEl("profile-result","已保存本机房间配置，不保存连接码。");}catch(e){roomEl("profile-result","保存失败："+formatError(e));}}
function loadProfile(){try{const data=JSON.parse(window.localStorage.getItem("meshlink.profile")||"null");if(data?.version!==1)throw Error("尚未保存配置");for(const id of PROFILE_FIELDS){const val=data.fields?.[id];if(typeof val==="string"&&val.length<=512&&$(id))$(id).value=val;}for(const id of PROFILE_CHECKS)if(typeof data.checks?.[id]==="boolean")$(id).checked=data.checks[id];syncMode();syncRelayMode();roomEl("profile-result","已载入，请核对本机实际 IP 后创建房间。");}catch(e){roomEl("profile-result",formatError(e));}}
const UPDATE_CHECK_MS=5*60*1000,UPDATE_GRACE_MS=60*1000,UPDATE_RETRY_MS=60*1000;
function blockedByUpdate(){return !S.updateReady||!!S.update?.available;}
function updateControls(){
  const blocked=blockedByUpdate(),required=!!S.update?.available;
  for(const id of ["room-create","room-join","btn-new-room","btn-enter-room","idle-create","idle-join"])if($(id))$(id).disabled=blocked||S.busy;
  roomVisible("update-required",required);
  roomVisible("update-install",required);
  for(const id of ["update-install","update-required-install"])if($(id))$(id).disabled=S.updateBusy;
  roomEl("update-required-version",required?"必须升级至 "+S.update.latest:"");
  if(required&&!S.updateBusy&&!S.updateError){
    const sec=Math.max(0,Math.ceil((S.updateDeadline-Date.now())/1000));
    roomEl("update-required-detail",S.roomStatus?.active&&sec>0?"当前房间将在 "+sec+" 秒后正常退出并自动升级；请保存工作。也可立即升级。":"暂停创建和加入房间，等待后台退出房间并自动升级。");
  }
}
function updateBlocked(){if(!blockedByUpdate())return false;error(S.update?.available?"请先完成正式版升级，旧版无法创建或加入房间。":"正在检查正式版本，请稍候。");return true;}
async function checkUpdate(){
  if(S.updateBusy)return;
  S.updateBusy=true;roomEl("update-status","正在检查 GitHub 正式版本…");updateControls();
  try{
    const r=await invoke("check_update");if(!r?.current)throw Error("版本信息无效");
    const same=S.update?.available&&S.update.latest===r.latest;
    S.update=r;S.updateReady=true;
    if(r.available){
      if(!same){S.updateDeadline=Date.now()+UPDATE_GRACE_MS;S.updateAutoAt=0;S.updateError=null;}
      if(r.install_error){S.updateError="上次安装失败："+r.install_error;S.updateAutoAt=Infinity;}
      roomEl("update-status","当前 "+r.current+" · 必须更新至 "+r.latest+(r.error?"（暂时无法访问 GitHub）":""));
      if(S.updateError)roomEl("update-required-detail",S.updateError+"。点击立即升级重试，或在 GitHub 手动下载安装。");
    }else{
      S.updateError=null;
      roomEl("update-status","当前 "+r.current+" · "+(r.error?"暂时无法检查，将自动重试":r.latest?"已是最新或测试版本":"未发现正式版"));
    }
  }catch(e){S.updateReady=true;roomEl("update-status","检查失败："+formatError(e));}
  finally{S.updateBusy=false;updateControls();}
}
async function advanceUpdate(force=false){
  if(!S.update?.available||S.updateBusy||S.busy||!S.roomStatus)return;
  if(!force&&(Date.now()<S.updateAutoAt||S.roomStatus.active&&Date.now()<S.updateDeadline)){updateControls();return;}
  if(force){S.updateError=null;S.updateAutoAt=0;S.updateDeadline=0;}
  S.updateBusy=true;updateControls();
  try{
    if(S.roomStatus.active){
      roomEl("update-required-detail","正在正常退出房间，释放网络资源…");
      await leaveRoom();
      if(S.roomStatus.active)throw Error("房间尚未退出，请重试");
    }
    roomEl("update-status","正在自动下载并校验正式安装包，请勿关闭软件…");
    roomEl("update-required-detail","正在下载、校验和安装，完成后会自动重启。");
    await invoke("install_update",{version:S.update.latest});
    // Native handoff owns orderly shutdown and restart; don't send a second install.
    S.updateAutoAt=Infinity;
  }catch(e){
    S.updateError="更新失败："+formatError(e);S.updateAutoAt=Date.now()+UPDATE_RETRY_MS;
    roomEl("update-status",S.updateError);
    roomEl("update-required-detail",S.updateError+"。60 秒后自动重试，也可立即重试或手动下载安装。");
  }finally{S.updateBusy=false;updateControls();}
}
async function openGithub(page){try{await invoke("open_github",{page});if(page==="star")toast("已打开 GitHub，请登录后点击 Star。");}catch(e){toast("打开失败："+formatError(e));}}
async function checkRelayHealth(){if(S.healthBusy)return;S.healthBusy=true;roomEl("relay-health-result","默认中继 HTTPS 健康：检测中…");try{const r=await invoke("probe_managed_relay");if(r?.protocol!=="MLR1-WSS")throw Error("健康响应无效");roomEl("relay-health-result","默认中继 HTTPS 健康："+r.elapsed_ms+" ms（仅服务探测）");}catch(e){roomEl("relay-health-result","默认中继健康检测失败："+formatError(e));}finally{S.healthBusy=false;}}
function serviceRow(v){const r=document.createElement("div");r.className="room-service-row";const a=document.createElement("span"),b=document.createElement("strong");a.textContent=v.address;a.title=v.address;b.textContent=Number.isFinite(v.rtt_ms)?Math.round(v.rtt_ms)+" ms":"已连接";r.append(a,b);return r;}
function logLine(e){
  const dt=new Date(Number(e.time_ms));
  const time=Number.isFinite(dt.getTime())?dt.toLocaleTimeString("zh-CN",{hour12:false}):"--";
  return `${time} +${Math.floor((e.elapsed_ms||0)/1000)}s [${e.level||"INFO"}] ${e.code||""} · ${e.message||""}`;
}
function ipNumber(ip){return ipv4(ip)?ip.split(".").reduce((n,x)=>n*256+Number(x),0):NaN;}
function numberIP(n){return [24,16,8,0].map(b=>Math.floor(n/2**b)%256).join(".");}
function poolCIDRs(start,end){const out=[];for(let n=start;Number.isFinite(n)&&n<=end;){let size=1;while(size<256&&n%(size*2)===0&&n+size*2-1<=end)size*=2;out.push({ip:numberIP(n),prefix:32-Math.log2(size)});n+=size;}return out;}
function sameReturnRoutes(v){
  const b=v?.bridge_status,host=b?.host_lan_ip||v?.host_ip;
  const active=v?.active&&v.role==="host"&&v.same_lan&&ipv4(host)&&b?.return_mode!=="gateway";
  const ips=active?[...new Set((v.members||[]).map(m=>m.ip).filter(ip=>ipv4(ip)&&ip!==host))]:[];
  const start=ipNumber(b?.pool_start),end=ipNumber(b?.pool_end),hostN=ipNumber(host);
  const reserved=active&&b?.reserved_pool&&Number.isFinite(start)&&Number.isFinite(end)&&end>=start&&end-start<256&&!(start<=hostN&&hostN<=end);
  const entries=[...(reserved?poolCIDRs(start,end):[]),...ips.filter(ip=>!reserved||ipNumber(ip)<start||ipNumber(ip)>end).map(ip=>({ip,prefix:32}))];
  const mask=p=>numberIP(2**32-2**(32-p));
  return {win:entries.map(x=>`route add ${x.ip} mask ${mask(x.prefix)} ${host}`).join("\n"),linux:entries.map(x=>`sudo ip route add ${x.ip}/${x.prefix} via ${host}`).join("\n"),cleanWin:entries.map(x=>`route delete ${x.ip} mask ${mask(x.prefix)} ${host}`).join("\n"),cleanLinux:entries.map(x=>`sudo ip route del ${x.ip}/${x.prefix} via ${host}`).join("\n")};
}
function renderEthernetDiagnostics(v){
  const d=v.ethernet_diagnostics,f=d?.flood,u=v.uplink_diagnostics;
  roomVisible("room-l2-details",!!v.active&&!!v.ethernet&&v.role==="host"&&!!d);
  roomVisible("room-uplink-panel",!!v.active&&!!u);
  if(u){const iface=a=>a?`${a.name} (#${a.index})`:"无独立出口 / 自动选路";
    roomEl("room-uplink-mode",u.tun_active?"TUN 共存 · UDP 独立出口":"普通网络");roomEl("room-uplink-v4",iface(u.ipv4));roomEl("room-uplink-v6",iface(u.ipv6));roomEl("room-uplink-tun",u.tun_adapters?.join("、")||"未检测到活动 TUN");roomEl("room-uplink-proxy",`${u.proxy_processes?.join("、")||"未检测到代理进程"} · 系统代理 ${u.system_proxy?"开启":"关闭"}${u.env_proxy?" · 环境代理":""}`);roomEl("room-uplink-compat",u.bridge_platform?`VM 专用网卡类型：${u.bridge_platform} · 业务兼容性须实测`:"");}
  if(!d)return;
  roomEl("room-l2-mac-count",d.mac_count||0);roomEl("room-l2-rate",`${Math.round(f?.fps||0)} 帧/s · ${byteSize(f?.bytes_per_sec||0)}/s`);roomEl("room-l2-dropped",f?.dropped||0);
  roomEl("room-l2-flood",`${f?.broadcast||0} / ${f?.multicast||0} / ${f?.unknown_unicast||0}`);roomEl("room-l2-forwarded",`${f?.forwarded||0} / ${f?.copies||0}`);roomEl("room-l2-limit",`自动限速：普通泛洪 ${f?.per_port_limit||0} 帧/s/端口，房间 ${f?.room_limit||0} 帧/s；地址发现独立 ${f?.control_per_port_limit||0}/${f?.control_room_limit||0} 帧/s（控制帧限速 ${f?.control_dropped||0}）。允许 2 秒突发，已知单播不受此限速。`);
  const vlan=a=>(a||[]).filter(x=>x!=null).join(" / ")||"无标签";const rows=d.mac_table||[];
  roomEl("room-l2-mac-meta",`当前 ${d.mac_count||0} 条 · 显示最近 ${rows.length} 条，离开或 300 秒空闲后清除。`);
  const sig=JSON.stringify(d);if(S.l2Signature!==sig){S.l2Signature=sig;
    const body=$("room-l2-mac-body");if(body){body.replaceChildren();for(const r of rows){const tr=document.createElement("tr");for(const value of [r.mac,vlan(r.vlans),r.owner,`${r.age_secs||0}s`]){const td=document.createElement("td");td.textContent=value||"--";tr.appendChild(td);}body.appendChild(tr);}}
    const observation=(title,desc)=>{const el=document.createElement("div"),a=document.createElement("strong"),b=document.createElement("small");el.className="l2-observation";a.textContent=title;b.textContent=desc;el.append(a,b);return el;};
    const ds=d.dhcp_servers||[];roomEl("room-l2-dhcp-status",`已探测 ${d.dhcp_probes||0} 次 · 本地注入失败 ${d.dhcp_probe_failures||0} 次 · 最近 5 分钟发现 ${ds.length} 个服务。仅观察，不申请租约。`);
    roomVisible("room-l2-dhcp-warning",!!d.dhcp_multiple);roomEl("room-l2-dhcp-warning","同一 VLAN 检测到多个 DHCP 服务标识，请确认各服务的地址池没有重叠。");
    roomList("room-l2-dhcp-list",ds,r=>observation(`${r.ip} · ${r.matched_probe?"主动探测响应":"观察到回复"}`,`${r.owner} · VLAN ${vlan(r.vlans)} · ${r.mac} · Offer/ACK/NAK ${r.offers}/${r.acks}/${r.naks} · ${r.age_secs}s 前`),"尚未发现 DHCP 服务（不代表网段没有 DHCP）。");
    roomEl("room-l2-dad-status",`DAD 探测 ${d.dad_probes||0} · NA 声明 ${d.dad_claims||0} · 累计竞争 ${d.dad_conflict_events||0}。IPv6 地址是否可用由系统决定。`);
    roomList("room-l2-dad-list",d.dad_conflicts||[],r=>observation(`地址竞争：${r.address}`,`${r.first_owner} (${r.first_mac}) ↔ ${r.second_owner} (${r.second_mac}) · VLAN ${vlan(r.vlans)} · ${r.age_secs}s 前`),"未观察到 DAD 竞争（不代表离线设备地址未占用）。");
    roomVisible("room-l2-overflow",!!d.monitor_overflow);roomEl("room-l2-overflow",`诊断记录容量达到上限，省略 ${d.monitor_overflow||0} 条观测。`);
  }
}
function diagnosticSummary(v){
  return {状态:STATES[v.state]||v.state||"未连接",角色:v.role,本机房间IP:v.local_ip,房主IP:v.host_ip,网段:v.network_cidr,连接路径:v.path,端口映射:v.port_mapping,备用中继:v.relay_enabled? (v.relay_online?"就绪":"不可达"):"关闭",IPv6候选:v.ipv6_available,IPv6出口STUN:v.ipv6_stun_verified,IPv4映射数量:v.nat_v4_mappings,中继错误:v.relay_error,模式:!v.active?"未加入房间":v.ethernet?"完整二层网桥":v.same_lan?"同网段 IPv4 桥接":v.lan_route?"真实 LAN 路由":"独立虚拟局域网",成员数:v.members?.length||0,成员IP:(v.members||[]).map(m=>({ip:m.ip,path:m.path})),桥接:v.bridge_status,二层观测:v.ethernet_diagnostics,网络出口:v.uplink_diagnostics,数据通道:v.data_flow,LAN业务转发:v.lan_gateway,公共信令:v.signals||[],错误:v.error};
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
  S.roomStatus=v;renderQuality(v);const active=!!v.active,host=v.role==="host",members=Array.isArray(v.members)?v.members:[],signals=Array.isArray(v.signals)?v.signals:[];
  roomVisible("room-live",active);roomVisible("room-idle",!active);roomVisible("room-leave",active);
  roomVisible("room-code-panel",active&&host&&!!v.code);
  roomEl("room-title",active?(host?"我的房间 · 房主":"我的房间 · 成员"):"我的房间");
  roomEl("room-subtitle",active?(v.ethernet?"完整二层网桥":v.same_lan?"同网段 IPv4 桥接":v.lan_route?"真实 LAN 路由":"独立虚拟局域网"):"房间状态、成员和连接详情。");
  roomEl("room-status-text",["STARTING","JOINING","RESOLVING"].includes(v.state)&&v.connection_log?.phase?v.connection_log.phase:(STATES[v.state]||v.state));
  const capacity=v.max_members||32;
  statusPill("room-status-pill",!active?"offline":v.state==="CONNECTED"?"ok":"warning");
  roomEl("home-room-count",members.length);roomEl("home-room-capacity","/ "+capacity);setProgress("home-room-progress",members.length,capacity);setProgress("room-member-progress",members.length,capacity);
  roomEl("home-room-summary",active?(STATES[v.state]||v.state):"暂无活动房间");
  roomVisible("room-blocked-info",active&&host&&!!v.blocked_members);roomEl("room-blocked-info","本房间已移除 "+(v.blocked_members||0)+" 位设备。");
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
  roomVisible("room-same-panel",active&&!!v.same_lan);roomEl("room-same-cidr",v.network_cidr||"--");roomEl("room-same-host",v.host_ip||"--");const bs=v.bridge_status;roomVisible("room-same-details",host&&!!bs);roomEl("room-same-pool",bs?bs.pool_start+" – "+bs.pool_end:"--");roomEl("room-same-count",bs?.proxy_count||0);roomEl("room-same-mode",bs?.return_mode==="gateway"?"免配置转发":"保留原始 IP / 回程路由");roomVisible("room-same-proxy-row",bs?.return_mode!=="gateway");roomEl("room-same-warning",bs?.proxy_warning||"");roomVisible("room-same-warning",!!bs?.proxy_warning);
  const returnRoutes=sameReturnRoutes(v);roomVisible("room-same-return",!!returnRoutes.win);$("same-return-win").value=returnRoutes.win;$("same-return-linux").value=returnRoutes.linux;
  const lan=v.lan_route,ls=v.lan_status;roomVisible("room-lan-panel",active&&!!lan);roomEl("room-lan-prefix",lan?lan.subnet+"/"+lan.prefix:"--");roomEl("room-lan-ip",lan?.target||"--");
  roomVisible("room-lan-host-status",active&&host&&!!ls);roomEl("room-lan-host-ip",ls?.gateway_ip||"--");roomEl("room-lan-return",ls?.return_mode==="gateway"?"免配置转发（通信待验证）":ls?.return_mode==="nat"?"已配置系统 NAT（通信待验证）":"需要回程路由");roomEl("room-lan-warning",ls?.warning||"");roomVisible("room-lan-warning",!!ls?.warning);roomVisible("room-lan-manual",!!ls&&ls.return_mode!=="gateway");$("room-lan-win-route").value=ls?.windows_route||"";$("room-lan-linux-route").value=ls?.linux_route||"";
  roomVisible("room-ethernet-panel",active&&!!v.ethernet);roomEl("room-ethernet-traffic",v.ethernet?`网卡出站帧：${v.data_flow?.from_vnic||0} · 网卡注入：${v.data_flow?.to_vnic_queued||0} · 注入失败：${v.data_flow?.to_vnic_failed||0} · 丢弃：${v.data_flow?.unforwarded||0}`:"");
  renderEthernetDiagnostics(v);
  const g=v.lan_gateway;roomVisible("room-gateway-panel",active&&host&&!!g);
  roomEl("room-gateway-state",g?.last_success?"目标已有响应":g?.last_error?"连接异常":"等待实际业务测试");
  roomEl("room-gateway-flows",`${g?.tcp_connected||0} / ${g?.udp_responses||0}`);roomEl("room-gateway-echo",`${g?.echo_ok||0} / ${g?.echo_failed||0}`);roomEl("room-gateway-target",g?.last_success||"--");roomEl("room-gateway-bytes",`${g?.to_lan_bytes||0} / ${g?.from_lan_bytes||0} 字节`);roomEl("room-gateway-error",g?.last_error?`最近错误（累计 ${g.failures||0} 次）：${g.last_error}`:"");roomVisible("room-gateway-error",!!g?.last_error);
  roomEl("room-gateway-discovery",`${g?.discovery_queries||0} / ${g?.discovery_replies||0} / ${g?.discovery_dropped||0}`);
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
async function checkEthernet(role){
  const result=role==="host"?"ethernet-host-result":"ethernet-guest-result";
  roomEl(result,"正在只读检测…");
  try{
    const i=await send("GetEthernetAdapters");const t=i?.tap,b=i?.bridge;
    if(!t?.guid)throw Error("未找到 MeshLink Ethernet 专用 TAP，请先准备网卡。");
    if(i.bridge_state_ok!==true)throw Error("无法确认 Windows 网桥成员状态，请检查系统版本。");
    if(!/tap-windows/i.test(t.description||"")||t.default_route||t.dhcp||t.router_discovery||t.dns?.length)throw Error("TAP 驱动或网络配置不符合专用无网关模式。");
    if(role==="host"){
      const connected=String(b?.status||"").toLowerCase()==="up";
      const configured=connected?b?.ipv4:b?.persistent_ipv4;
      if(!b||!t.bridge_member||!i.vm_lan?.bridge_member||i.bridge_count!==1||i.bridge_members?.length!==2||b.default_route||(connected&&b.dhcp)||b.router_discovery||b.dns?.length||!configured?.some(a=>!a.ip.startsWith("169.254.")))throw Error("未找到符合条件的 MeshLink Bridge；不可桥接上网网卡。");
    }
    if(role==="guest"&&(t.bridge_member||b||t.ipv4?.some(a=>!a.ip.startsWith("169.254."))))throw Error("客户端 TAP 必须独立且无残留 IPv4。");
    roomEl(result,role==="host"?"已检测专用 TAP 与网桥："+((String(b.status||"").toLowerCase()==="up"?b.ipv4:b.persistent_ipv4)||[]).map(a=>a.ip+"/"+a.prefix).join("，")+"；VM 网卡类型："+(i.vm_platform||i.vm_lan?.description||"未知")+"；创建时激活并再次核对，厂商兼容性仍须业务验证。":"已检测专用 TAP；房主分配地址后才启用。");
    return i;
  }catch(e){roomEl(result,"检测未通过："+formatError(e));throw e;}
}
// Setup is separate from room creation and never triggered by an invite.
async function prepareEthernet(role,bridge=false,remove=false){
  const result=role==="host"?"ethernet-setup-host":"ethernet-setup-guest";
  if(updateBlocked())return;
  if(S.busy||S.roomStatus?.active){roomEl(result,"请先退出活动房间或等待当前任务完成。");return;}
  S.busy=true;S.sequence++;
  const buttons=["ethernet-prepare-host","ethernet-prepare-guest","ethernet-create-bridge","ethernet-remove-bridge","room-create","room-join"];
  for(const id of buttons)if($(id))$(id).disabled=true;
  try{
    let msg,opts;
    if(remove){
      const i=await send("GetEthernetAdapters"),vm=i?.vm_lan,b=i?.bridge,t=i?.tap;
      if(!vm?.guid||!b?.guid||!t?.guid||i.bridge_state_ok!==true||i.bridge_count!==1||!vm.bridge_member||!t.bridge_member||i.bridge_members?.length!==2)throw Error("无法确认唯一的两端专用网桥，不会拆除任何网桥。");
      if(!window.confirm("拆除 MeshLink Bridge，并将房主网桥 IPv4 迁回 MeshLink VM LAN。房间必须已退出；不会拆除其他网桥。继续？")){roomEl(result,"已取消。");return;}
      roomEl(result,"正在拆除专用网桥，请确认管理员权限…");
      msg=await invoke("remove_ethernet_bridge",{vmGuid:vm.guid,bridgeGuid:b.guid});
    }else if(bridge){
      const cidr=value("ethernet-cidr"),hostIp=value("ethernet-host");
      if(!cidr||!ipv4(hostIp))throw Error("请先填写正确的实际网段及房主网桥 IPv4。");
      const i=await send("GetEthernetAdapters"),vm=i?.vm_lan;
      if(!i?.tap?.guid)throw Error("请先准备专用 TAP。");
      if(i?.bridge)throw Error("已有专用网桥，请直接检测。不会覆盖已有网桥。");
      if(!vm?.guid)throw Error("未找到 MeshLink VM LAN。请先将独立 VM 专用宿主网卡命名为 MeshLink VM LAN，不能选择上网网卡。");
      if(vm.default_route||vm.dhcp||vm.router_discovery||vm.dns?.length||vm.bridge_member)throw Error("VM 专用网卡仍有默认路由、DHCP、IPv6 路由器发现、DNS 或已桥接，请先按教程配置。");
      opts={vmGuid:vm.guid,cidr,hostIp};
      if(!window.confirm("将专用 TAP 与以下 VM 网卡桥接：\n"+vm.name+" · "+vm.description+"\n房主地址："+hostIp+"（"+cidr+"）\n请确认该网卡是独立 VM 网络，未承担上网或代理。此配置在退出房间后保留。继续？")){roomEl(result,"已取消。");return;}
      roomEl(result,"正在请求管理员权限并配置专用网桥，请等待…");
      msg=await invoke("prepare_ethernet_bridge",opts);
    }else{
      if(!window.confirm("准备独立 MeshLink Ethernet TAP。若未安装驱动，将从 OpenVPN 官方下载签名包并准备 TAP 驱动，不安装 OpenVPN 服务。需要管理员权限。继续？")){roomEl(result,"已取消。");return;}
      roomEl(result,"正在准备专用驱动和网卡，请确认 UAC 并等待…");
      msg=await invoke("prepare_ethernet_driver");
    }
    const i=await send("GetEthernetAdapters");
    if(remove&&(i?.bridge||i?.bridge_count!==0||i?.tap?.bridge_member||i?.vm_lan?.bridge_member))throw Error("拆除命令已结束，但无法验证网桥已完整拆除。"+msg);
    if(!i?.tap?.guid||(bridge&&!i?.bridge?.guid))throw Error("准备命令已结束，但未检测到预期网卡。"+msg);
    roomEl(result,msg||"准备完成。");
    if(remove)roomEl("ethernet-host-result","专用网桥已拆除；重新创建二层房间前请再次准备网桥。");
    else if(bridge||role==="guest"){try{await checkEthernet(role);}catch{}}
    else roomEl("ethernet-host-result","专用 TAP 已出现，请配置或检测专用网桥。");
  }catch(e){roomEl(result,"准备未完成："+formatError(e));}
  finally{S.busy=false;for(const id of buttons)if($(id))$(id).disabled=false;updateControls();void refreshRoom();}
}
async function startRoom(mode){
  if(S.busy||updateBlocked())return;if(S.roomStatus?.active){show("room");error("已有活动房间，请先退出。");return;}
  S.busy=true;S.sequence++;$("room-create").disabled=true;$("room-join").disabled=true;roomEl(mode==="host"?"room-create":"room-join",mode==="host"?"正在创建…":"正在连接…");error("");
  try{
    let status;
    if(mode==="host"){
      const m=value("room-route-mode")||"same";let network=null,lan=null,same_lan=null;
      if(m==="ethernet"){
        const cidr=value("ethernet-cidr"),host_ip=value("ethernet-host"),pool_start=value("ethernet-pool-start"),pool_end=value("ethernet-pool-end");
        if(!cidr||![host_ip,pool_start,pool_end].every(ipv4))throw Error("请填写专用网桥网段、房主 IPv4 和完整预留地址池。");
        const i=await checkEthernet("host");
        status=await send("CreateEthernetRoom",{options:{cidr,host_ip,tap_guid:i.tap.guid,pool_start,pool_end,auto_port_mapping:$("host-portmap").checked,relay:selectedRelay()}});
      }else if(m==="same"){
        if(!value("same-cidr"))throw Error("请填写宿主实际 LAN 网段，例如 192.168.10.0/24。");
        const start=value("same-pool-start"),end=value("same-pool-end");
        if(!!start!==!!end)throw Error("地址池起始和结束 IP 请同时填写，或全部留空。");
        same_lan={cidr:value("same-cidr"),host_lan_ip:value("same-host")||null,pool_start:start||null,pool_end:end||null,zero_config:value("same-return-mode")!=="route",discovery_ports:value("same-return-mode")!=="route"?discoveryPorts(value("same-discovery-ports")):[]};
      }else{
        if(!value("room-cidr")||!value("room-host-ip"))throw Error("请填写虚拟网段和房主 IP。");
        network={cidr:value("room-cidr"),host_ip:value("room-host-ip"),vm_bridge:null};
        if(m==="lan"){
          if(!ipv4(value("room-lan-target")))throw Error("请填写游戏服务端实际 IPv4。");
          lan={target_ip:value("room-lan-target"),gateway_ip:value("room-lan-gateway")||null,whole_lan:$("room-lan-whole").checked,cidr:$("room-lan-whole").checked?(value("room-lan-cidr")||null):null,auto_nat:value("lan-return-mode")==="nat",zero_config:!value("lan-return-mode")||value("lan-return-mode")==="gateway"};
        }
      }
      const relay=selectedRelay();
      if(m!=="ethernet")status=await send("CreateRoomAdvanced",{options:{network,lan,same_lan,auto_port_mapping:$("host-portmap").checked,relay}});
      try{window.localStorage?.setItem("meshlink.relay.mode",value("room-relay-mode")||"auto");window.localStorage?.setItem("meshlink.relay",value("room-relay-address"));}catch{}
    }else{
      const code=roomJoinCode(value("room-join-code"));if(!code)throw Error("请输入完整的 8 位数字连接码或备用邀请链接。");
      const local_ip=value("guest-ip-mode")==="manual"?value("room-preferred-ip"):null;
      if(value("guest-ip-mode")==="manual"&&!ipv4(local_ip))throw Error("请输入有效的客户端虚拟 IPv4。");
      status=await send("JoinRoomSmart",{code,local_ip,auto_port_mapping:$("guest-portmap").checked,allow_relay:$("guest-relay").checked});
    }
    renderRoom(status);show("room");
  }catch(e){error(formatError(e));}finally{S.busy=false;$("room-create").disabled=false;$("room-join").disabled=false;roomEl("room-create","创建并生成连接码 ↗");roomEl("room-join","加入房间");updateControls();void refreshRoom();}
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
$("use-single-server").addEventListener("click",()=>{
  $("room-lan-whole").checked=false;
  $("lan-return-mode").value="gateway";
  $("room-lan-gateway").value=value("same-host");
  chooseMode("lan");
  $("room-lan-target").focus?.();
});
document.querySelectorAll(".select-mode").forEach(b=>b.addEventListener("click",()=>chooseMode(b.dataset.mode)));
for(const id of ["room-route-mode","room-lan-whole","same-return-mode","lan-return-mode"])$(id).addEventListener("change",syncMode);
$("room-relay-mode").addEventListener("change",syncRelayMode);
$("guest-ip-mode").addEventListener("change",()=>roomVisible("guest-ip-field",value("guest-ip-mode")==="manual"));
for(const id of ["btn-new-room","idle-create"])bind(id,()=>openRoom("host"));
for(const id of ["btn-enter-room","idle-join"])bind(id,()=>openRoom("join"));
for(const topic of GUIDE_TOPICS)bind("guide-tab-"+topic,()=>showGuide(topic));
for(const topic of ["same","room","lan","ethernet"])for(const prefix of ["guide-mode-","guide-overview-"])bind(prefix+topic,()=>showGuide(topic));
for(const id of ["settings-guide","guide-join"])bind(id,()=>showGuide("overview"));
bind("ethernet-prepare-host",()=>prepareEthernet("host"));bind("ethernet-prepare-guest",()=>prepareEthernet("guest"));bind("ethernet-create-bridge",()=>prepareEthernet("host",true));bind("ethernet-remove-bridge",()=>prepareEthernet("host",false,true));
bind("ethernet-check-host",()=>checkEthernet("host").catch(()=>{}));bind("ethernet-check-guest",()=>checkEthernet("guest").catch(()=>{}));
bind("guide-create-current",()=>showGuide(value("room-route-mode")));
bind("guide-diag",()=>showGuide("troubleshoot"));
bind("guide-create",()=>openRoom("host"));bind("guide-join-now",()=>openRoom("join"));
bind("btn-open-room",()=>openRoom());for(const id of ["more-modes","home-modes"])bind(id,()=>show("modes"));
bind("relay-health-check",checkRelayHealth);bind("profile-save",saveProfile);bind("profile-load",loadProfile);bind("update-check",checkUpdate);bind("update-install",()=>advanceUpdate(true));bind("update-required-install",()=>advanceUpdate(true));bind("github-project",()=>openGithub("project"));bind("github-star",()=>openGithub("star"));bind("update-release",()=>openGithub("releases"));bind("update-required-release",()=>openGithub("releases"));
bind("room-create",()=>startRoom("host"));bind("room-join",()=>startRoom("join"));bind("room-leave",leaveRoom);
for(const [id,fn] of [["same-copy-return-win",()=>sameReturnRoutes(S.roomStatus).win],["same-copy-return-linux",()=>sameReturnRoutes(S.roomStatus).linux],["same-copy-cleanup-win",()=>sameReturnRoutes(S.roomStatus).cleanWin],["same-copy-cleanup-linux",()=>sameReturnRoutes(S.roomStatus).cleanLinux],["room-copy",()=>S.roomStatus?.short_code],["room-copy-link",()=>S.roomStatus?.code?"meshlink://room/"+S.roomStatus.code:""],["room-copy-lan-ip",()=>S.roomStatus?.lan_route?.target],["room-copy-lan-win",()=>S.roomStatus?.lan_status?.windows_route],["room-copy-lan-linux",()=>S.roomStatus?.lan_status?.linux_route],["room-copy-vm-ip",()=>S.roomStatus?.vm_alias],["room-copy-win-route",()=>S.roomStatus?.vm_bridge?.windows_route],["room-copy-linux-route",()=>S.roomStatus?.vm_bridge?.linux_route],["diag-copy",()=>$("diag-status").textContent]])bind(id,async()=>{try{const content=fn();if(!content)return;await copyText(content);toast("已复制到剪贴板");}catch(e){error(formatError(e));}});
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
  syncMode();updateControls();setInterval(()=>{void refreshRoom();void pollInvite();void advanceUpdate();},1200);
  setInterval(()=>{void checkUpdate();},UPDATE_CHECK_MS);
  void ensureAgent(true);void refreshRoom();void pollInvite();
  void checkUpdate();
  if(listen){try{await listen("meshlink-invite",e=>void applyInvite(e.payload?.value));}catch{}}
}
boot();
if(window.__MESHLINK_TEST__)Object.assign(window.__MESHLINK_TEST__,{S,MODES,DEFAULT_RELAY,prepareEthernet,readRelayPrefs,selectedRelay,sameReturnRoutes,show,showGuide,chooseMode,startRoom,refreshRoom,leaveRoom,runProbe,runRouteProbe,roomJoinCode,renderRoom,formatError,connectionReport,exportConnectionLog,loadLogs,saveProfile,loadProfile,renderQuality,kickMember,checkUpdate,advanceUpdate,updateControls,openGithub});
