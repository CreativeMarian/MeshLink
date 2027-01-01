//! MeshLink 桌面客户端（Tauri 2 UI）。
//!
//! 规格三：网络功能（Controller/Identity/DirectLink/Noise/Overlay/Wintun）
//! 全部在 MeshAgentService 进程；本进程只做用户操作、状态展示、命令下发、
//! 事件接收（经 `\\.\pipe\MeshLink-Agent`）。
//!
//! M1-1：启动参数 `--invite <meshlink://invite/…|token>` 或自定义 URI 触发时，
//! 通过 `meshlink-invite` 事件把邀请透传给 webview（规格三：粘贴邀请 / 启动参数）。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ipc;
mod supervisor;
mod invite;
mod diagnostics;
mod update;
mod ethernet_setup;

use tauri::Manager;

fn main() {
    let args:Vec<_>=std::env::args().collect();
    let initial=invite::parse_args(&args);
    let mut instance=match invite::start(initial){
        Ok(Some(instance))=>instance,
        Ok(None)=>return, // running UI receives link via its one-time inbox
        Err(e)=>{eprintln!("MeshLink UI startup: {e}");return;}
    };
    // Keep the native instance guard alive until the main event loop exits.
    let inbox=instance.take_inbox();
    tauri::Builder::default()
        .manage(ipc::IpcState::new())
        .manage(inbox)
        .invoke_handler(tauri::generate_handler![
            invite::take_pending_invite,
            ipc::agent_connect,
            ipc::ensure_agent_running,
            ipc::ipc_request,
            update::check_update,
            update::open_github,
            update::probe_managed_relay,
            update::install_update,
            ethernet_setup::prepare_ethernet_driver,
            ethernet_setup::prepare_ethernet_bridge,
            ethernet_setup::remove_ethernet_bridge,
            diagnostics::probe_game_tcp,
            diagnostics::probe_game_route,
            ipc::read_log_files,
            ipc::export_connection_log,
        ])
        .build(tauri::generate_context!())
        .expect("MeshLink UI 构建失败")
        .run(|app, event| {
            if matches!(event, tauri::RunEvent::Exit) {
                ipc::shutdown(&app.state::<ipc::IpcState>());
            }
        });
}
