/* Test-only fixture: actual browser renders the production HTML/CSS/JS with local mocked IPC. */
(() => {
  const calls = [];
  let room={active:false,state:"IDLE",max_members:32,signal_pool:[{address:"a.example:8883",rtt_ms:20},{address:"b.example:8883",rtt_ms:90}]};
  const host={...room,active:true,state:"CONNECTED",role:"host",code:"ML2-preview-only",short_code:"00123456",local_ip:"10.77.0.1",network_cidr:"10.77.0.0/24",host_ip:"10.77.0.1",lan_route:{subnet:"192.168.10.155",prefix:32,target:"192.168.10.155"},directory_signals:["a.example:8883"],lan_status:{return_mode:"nat",gateway_ip:"192.168.10.147"},path:"房主直连",ipv6_available:true,path_switches:1,signals:["a.example:8883"],members:[{id:"host",ip:"10.89.1.1",path:"房主"},{id:"friend",ip:"10.89.1.2",path:"IPv6",rtt_ms:20}]};
  const ready={state:"READY",user_facing:"已就绪",device_id:"preview"};
  window.__TAURI__={core:{invoke:async(name,args)=>{
    if(name==="ensure_agent_running")return {ok:true,data:ready};
    if(name==="take_pending_invite")return null;
    if(name!=="ipc_request")return {ok:true,data:[]};
    calls.push(args.cmd);
    if(args.cmd==="GetStatus")return {ok:true,data:ready};
    if(args.cmd==="GetRoomStatus")return {ok:true,data:room};
    if(args.cmd==="CreateRoom"||args.cmd==="CreateRoomAdvanced"){room=host;return {ok:true,data:host};}
    if(args.cmd==="LeaveRoom"){room={active:false,state:"IDLE"};return {ok:true,data:room};}
    return {ok:true,data:[]};
  }},event:{listen:async()=>()=>{}}};
  window.addEventListener("load",async()=>{
    try {
      const check=(v,m)=>{if(!v)throw new Error(m);};
      const visible=id=>{const e=document.getElementById(id);return e&&e.getBoundingClientRect().width>0&&e.getBoundingClientRect().height>0;};
      await new Promise(r=>setTimeout(r,200));
      check(visible("btn-new-room"),"home create invisible");
      check(document.documentElement.scrollWidth<=innerWidth+2,"home horizontal overflow");
      await openRoom("host");
      const mode=document.getElementById("room-route-mode");mode.value="lan";mode.dispatchEvent(new Event("change"));
      document.getElementById("room-host-code").value="00123456";
      document.getElementById("room-lan-target").value="192.168.10.155";
      check(visible("room-lan-target"),"actual LAN target invisible");
      check(document.documentElement.scrollWidth<=innerWidth+2,"custom configuration horizontal overflow");
      await startRoom("host");
      await new Promise(r=>setTimeout(r,100));
      for(const id of ["room-live","room-code-panel","room-copy-link","room-members","room-service-list","room-path-health"])check(visible(id),"invisible "+id);
      check(document.getElementById("room-member-count").textContent==="2","member status");
      check(document.getElementById("room-code").value==="00123456","eight-digit code");
      check(visible("room-lan-host-status")&&document.getElementById("room-lan-ip").textContent==="192.168.10.155","real LAN status");
      check(document.documentElement.scrollWidth<=innerWidth+2,"room horizontal overflow");
      check(getComputedStyle(document.getElementById("room-live")).display==="grid","dashboard layout");
      document.documentElement.dataset.meshlinkRenderCheck="PASS";
    }catch(e){document.documentElement.dataset.meshlinkRenderCheck="FAIL: "+e.message;}
  });
})();
