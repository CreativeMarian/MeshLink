//! Experimental Ethernet adapter for the room's existing Noise transport.
//! This is an integration boundary, not a selectable room mode yet.
//! Callers must negotiate Ethernet capability before constructing it, and
//! attach/detach on authenticated READY/session replacement/leave/kick.
use super::wire;
use directlink::crypto::{self, NoiseChannel, RecvOutcome};
use mesh_l2::{plane::{GuestPlane,HostPlane,Output,PlaneError}, switch::PortId};
use std::collections::HashMap;
use std::time::Instant;
use mesh_l2::{frame::Mac,switch::{self,FloodStats}};

pub const ETHERNET_FRAGMENT:u8=10;
#[derive(Debug,PartialEq,Eq)]
pub enum EthernetError {
    Plane(PlaneError), UnknownSession, WrongKind, Channel, SessionLimit,
}
impl From<PlaneError> for EthernetError {
    fn from(e:PlaneError)->Self{Self::Plane(e)}
}
/// Pack the Ethernet-specific kind inside Noise's authenticated plaintext.
pub fn encrypt(channel:&mut NoiseChannel, fragment:&[u8])->Result<Vec<u8>,EthernetError> {
    let mut packet=Vec::new();
    channel.send(&wire::wrap(ETHERNET_FRAGMENT,fragment),&mut packet).map_err(|_|EthernetError::Channel)?;
    Ok(packet)
}
pub fn decrypt(channel:&mut NoiseChannel, packet:&[u8])->Result<Vec<u8>,EthernetError> {
    let frame=crypto::decode_frame(packet).map_err(|_|EthernetError::Channel)?;
    let RecvOutcome::Accepted(data)=channel.recv(&frame)else{return Err(EthernetError::Channel);};
    let Some((&ETHERNET_FRAGMENT,fragment))=data.split_first()else{return Err(EthernetError::WrongKind);};
    Ok(fragment.to_vec())
}
type Session=[u8;16];

/// Maps authenticated sessions to unique switching ports. A member can have
/// one live session; replacement immediately discards old MAC/reassembly state.
#[derive(Default)]
pub struct HostEthernet {
    plane:HostPlane,
    sessions:HashMap<Session,(String,PortId)>,
    next_port:PortId,
    previous:Option<(Instant,FloodStats)>,
    probe_failures:u64,
}
#[derive(Debug,PartialEq,Eq)]
pub enum Delivery {
    Tap(Vec<u8>),
    Member { session:Session, fragment:Vec<u8> },
}
impl HostEthernet {
    pub fn attach(&mut self, channel:&NoiseChannel)->Result<(),EthernetError> {
        let session=channel.session_id();
        let member=channel.remote_device_id();
        if let Some((existing,_))=self.sessions.get(&session){
            return if existing==member {Ok(())}else{Err(EthernetError::UnknownSession)};
        }
        let port=self.next_port.checked_add(1).ok_or(EthernetError::SessionLimit)?;
        if let Some(old)=self.sessions.iter().find_map(|(id,(name,_))|(name==member).then_some(*id)){
            self.detach(old);
        }
        self.plane.add_member(port).map_err(|e|EthernetError::Plane(PlaneError::Switch(e)))?;
        self.next_port=port;
        self.sessions.insert(session,(member.to_owned(),port));
        Ok(())
    }
    pub fn detach(&mut self,session:Session) {
        if let Some((_,port))=self.sessions.remove(&session){self.plane.remove_member(port);}
    }
    /// Called only after Noise acceptance by the room dispatcher.
    pub fn authenticated_fragment(&mut self,session:Session,fragment:&[u8],now:Instant)
        ->Result<Vec<Delivery>,EthernetError>{
        let (_,port)=self.sessions.get(&session).ok_or(EthernetError::UnknownSession)?;
        let out=self.plane.from_member(*port,fragment,now)?;
        self.deliveries(out)
    }
    pub fn from_tap(&mut self,frame:&[u8],now:Instant)->Result<Vec<Delivery>,EthernetError>{
        let out=self.plane.from_local(frame,now)?;
        self.deliveries(out)
    }
    pub fn record_probe(&mut self,mac:Mac,xid:u32,now:Instant,local_ok:bool){
        self.plane.record_probe(mac,xid,now);if !local_ok{self.probe_failures+=1;}
    }
    /// A bounded metadata-only snapshot for the room UI. No frame payload,
    /// DHCP client identity, invitation, or session key is exported.
    pub fn snapshot(&mut self,now:Instant)->serde_json::Value{
        let owner=|p:PortId|if p==switch::HOST{"房主 / VM LAN".into()}else{self.sessions.values().find(|(_,id)|*id==p).map(|(name,_)|name.clone()).unwrap_or_else(||format!("端口 {p}"))};
        let mac=|m:Mac|m.iter().map(|b|format!("{b:02X}")).collect::<Vec<_>>().join(":");
        let (table,stats,monitor)=self.plane.snapshot(now);
        let elapsed=|t:Instant|now.saturating_duration_since(t).as_secs();
        let table_count=table.len();let rows:Vec<_>=table.into_iter().take(256).map(|e|serde_json::json!({"mac":mac(e.mac),"vlans":e.vlans,"port":e.port,"owner":owner(e.port),"age_secs":elapsed(e.last)})).collect();
        let servers:Vec<_>=monitor.servers().into_iter().map(|s|serde_json::json!({"ip":s.ip,"mac":mac(s.mac),"port":s.port,"owner":owner(s.port),"vlans":s.vlans,"offered":s.offered,"offers":s.offers,"acks":s.acks,"naks":s.naks,"matched_probe":s.matched_probe,"age_secs":elapsed(s.last)})).collect();
        let conflicts:Vec<_>=monitor.conflicts().into_iter().map(|c|serde_json::json!({"address":c.address,"vlans":c.vlans,"first_mac":mac(c.first_mac),"first_owner":owner(c.first_port),"second_mac":mac(c.second_mac),"second_owner":owner(c.second_port),"age_secs":elapsed(c.last)})).collect();
        let (fps,bps)=self.previous.as_ref().map(|(at,old)|{let dt=now.saturating_duration_since(*at).as_secs_f64().max(0.001);let n=stats.broadcast+stats.multicast+stats.unknown_unicast;let prev=old.broadcast+old.multicast+old.unknown_unicast;(n.saturating_sub(prev) as f64/dt,stats.flood_bytes.saturating_sub(old.flood_bytes) as f64/dt)}).unwrap_or_default();
        let data=serde_json::json!({"mac_count":table_count,"mac_table":rows,"dhcp_servers":servers,"dhcp_multiple":monitor.duplicate_server_vlan(),"dhcp_probes":monitor.probes,"dhcp_probe_failures":self.probe_failures,"dad_probes":monitor.dad_probes,"dad_claims":monitor.dad_claims,"dad_conflict_events":monitor.conflict_events,"dad_conflicts":conflicts,"monitor_overflow":monitor.overflow,"flood":{"broadcast":stats.broadcast,"multicast":stats.multicast,"unknown_unicast":stats.unknown_unicast,"forwarded":stats.forwarded,"copies":stats.copies,"dropped":stats.dropped,"control_dropped":stats.control_dropped,"known_unicast":stats.known_unicast,"bytes":stats.flood_bytes,"fps":fps,"bytes_per_sec":bps,"per_port_limit":switch::FLOOD_PER_PORT,"room_limit":switch::FLOOD_TOTAL,"control_per_port_limit":switch::CONTROL_PER_PORT,"control_room_limit":switch::CONTROL_TOTAL}});
        self.previous=Some((now,stats));data
    }
    fn deliveries(&self,out:Vec<Output>)->Result<Vec<Delivery>,EthernetError>{
        out.into_iter().map(|output|match output{
            Output::LocalFrame(frame)=>Ok(Delivery::Tap(frame)),
            Output::ToMember{port,datagram}=>{
                let session=self.sessions.iter().find_map(|(id,(_,p))|(*p==port).then_some(*id))
                    .ok_or(EthernetError::UnknownSession)?;
                Ok(Delivery::Member{session,fragment:datagram})
            }
        }).collect()
    }
}
#[derive(Default)]
pub struct GuestEthernet { plane:GuestPlane, session:Option<Session> }
impl GuestEthernet {
    pub fn attach(&mut self,channel:&NoiseChannel){
        let session=channel.session_id();
        if self.session!=Some(session){self.plane.reset_channel();self.session=Some(session);}
    }
    pub fn from_tap(&mut self,frame:&[u8])->Result<Vec<Vec<u8>>,EthernetError>{
        if self.session.is_none(){return Err(EthernetError::UnknownSession);}
        Ok(self.plane.from_local(frame)?)
    }
    pub fn authenticated_fragment(&mut self,session:Session,fragment:&[u8],now:Instant)
        ->Result<Option<Vec<u8>>,EthernetError>{
        if self.session!=Some(session){return Err(EthernetError::UnknownSession);}
        Ok(self.plane.from_host(fragment,now)?)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use directlink::crypto::{StaticIdentity,CryptoPolicy,Role};
    fn pair(host:&StaticIdentity,guest:&StaticIdentity)->(NoiseChannel,NoiseChannel){
        let hs=crypto::initiate(guest,"ethernet-room-test",host.device_id(),host.public(),1,None).unwrap();
        let sid=hs.session_id();
        let (epoch,response)=crypto::respond(host,"ethernet-room-test",hs.msg1_frame(),Some(guest.public())).unwrap();
        let remote=hs.complete(&response).unwrap();
        (NoiseChannel::from_epoch(epoch,Role::Responder,host.device_id(),guest.device_id(),CryptoPolicy::default()).with_session_id(sid),
         NoiseChannel::from_epoch(remote,Role::Initiator,guest.device_id(),host.device_id(),CryptoPolicy::default()).with_session_id(sid))
    }
    fn frame(dst:[u8;6],src:[u8;6],kind:u16,len:usize)->Vec<u8>{
        let mut out=dst.to_vec();out.extend(src);out.extend(kind.to_be_bytes());out.resize(14+len,42);out
    }
    #[test]
    fn encrypted_three_party_ethernet_and_reconnect(){
        let hi=StaticIdentity::generate("host").unwrap();
        let ai=StaticIdentity::generate("guest-a").unwrap();
        let bi=StaticIdentity::generate("guest-b").unwrap();
        let (mut ha,mut a)=pair(&hi,&ai);let (mut hb,mut b)=pair(&hi,&bi);
        let mut host=HostEthernet::default();let mut ga=GuestEthernet::default();let mut gb=GuestEthernet::default();
        host.attach(&ha).unwrap();host.attach(&hb).unwrap();ga.attach(&a);gb.attach(&b);
        let t=Instant::now();
        let am=[2,0,0,0,0,1];let vm=[2,0,0,0,0,3];
        let arp=frame([255;6],am,0x0806,28);
        let f=ga.from_tap(&arp).unwrap().remove(0);
        let enc=encrypt(&mut a,&f).unwrap();
        assert!(enc.len()<=1200);
        assert!(decrypt(&mut hb,&enc).is_err());
        let data=decrypt(&mut ha,&enc).unwrap();
        assert!(decrypt(&mut ha,&enc).is_err()); // replay
        let deliveries=host.authenticated_fragment(ha.session_id(),&data,t).unwrap();
        assert_eq!(deliveries[0],Delivery::Tap(arp.clone()));
        let Delivery::Member{session,fragment}= &deliveries[1] else {panic!()};
        assert_eq!(*session,hb.session_id());
        let cipher=encrypt(&mut hb,fragment).unwrap();
        let f=decrypt(&mut b,&cipher).unwrap();
        assert_eq!(gb.authenticated_fragment(b.session_id(),&f,t),Ok(Some(arp)));
        // IPv6 maximum sized frame is routed to guest A and encrypted in two
        // fragments, without needing IP payload parsing by room transport.
        let raw=frame(am,vm,0x86dd,1500);
        let resp=host.from_tap(&raw,t).unwrap();
        assert_eq!(resp.len(),2);
        let mut result=None;
        let mut packets=Vec::new();
        for delivery in resp {
            let Delivery::Member{session,fragment}=delivery else{panic!()};
            assert_eq!(session,ha.session_id());
            packets.push(encrypt(&mut ha,&fragment).unwrap());
        }
        for packet in packets.iter().rev(){
            assert!(packet.len()<=1200);
            let f=decrypt(&mut a,packet).unwrap();
            result=ga.authenticated_fragment(a.session_id(),&f,t).unwrap().or(result);
        }
        assert_eq!(result,Some(raw));
        let old=ha.session_id();let (new_ha,new_a)=pair(&hi,&ai);
        host.attach(&new_ha).unwrap();ga.attach(&new_a);
        assert_eq!(host.authenticated_fragment(old,&data,t),Err(EthernetError::UnknownSession));
        assert_eq!(ga.authenticated_fragment(old,&data,t),Err(EthernetError::UnknownSession));
        host.detach(new_ha.session_id());
        assert_eq!(host.authenticated_fragment(new_ha.session_id(),&data,t),Err(EthernetError::UnknownSession));
    }
}
