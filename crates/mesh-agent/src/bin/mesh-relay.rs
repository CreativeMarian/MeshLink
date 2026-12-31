use std::{net::TcpListener,sync::atomic::AtomicBool};
fn main()->Result<(),Box<dyn std::error::Error>>{
    let args:Vec<_>=std::env::args().collect();
    if args.len()!=3||args[1]!="--listen"{eprintln!("Usage: mesh-relay --listen 0.0.0.0:34443");std::process::exit(2);}
    let listener=TcpListener::bind(&args[2])?;
    println!("MeshLink relay listening on {} (opaque room frames only)",listener.local_addr()?);
    mesh_agent::relay::serve(listener,&AtomicBool::new(false))?;
    Ok(())
}
