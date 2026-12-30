//! Room data-plane PathManager: authenticated per-endpoint UDP probes, IPv6 preference and
//! stable failover without replacing the Noise channel or the virtual IP.
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration,Instant};
use super::wire::{valid_endpoint,MAX_CANDIDATES};

const DEAD:Duration=Duration::from_secs(6);
const STABLE:Duration=Duration::from_secs(5);
const MAX_PATHS:usize=MAX_CANDIDATES+2;
#[derive(Clone,Debug)]
struct Health {
    last_ok:Option<Instant>,
    good_since:Option<Instant>,
    rtt_ms:f64,
    outstanding:Option<(u64,Instant)>,
}
impl Default for Health {
    fn default()->Self{Self{last_ok:None,good_since:None,rtt_ms:f64::INFINITY,outstanding:None}}
}
impl Health {
    fn fresh(&self,now:Instant)->bool{self.last_ok.is_some_and(|t|now.saturating_duration_since(t)<DEAD)}
    fn success(&mut self,now:Instant,ms:Option<f64>){
        if !self.fresh(now){self.good_since=Some(now);}
        self.last_ok=Some(now);
        if let Some(ms)=ms {self.rtt_ms=if self.rtt_ms.is_finite(){self.rtt_ms*0.7+ms*0.3}else{ms};}
    }
}
#[derive(Default)]
pub struct DirectPaths{
    paths:HashMap<SocketAddr,Health>,
    active:Option<SocketAddr>,
    serial:u64,
    switches:u32,
}
impl DirectPaths{
    pub fn initial(&mut self,addr:SocketAddr,now:Instant){
        self.paths.clear();self.active=None;
        self.learn(addr);
        if let Some(h)=self.paths.get_mut(&addr){h.success(now,None);self.active=Some(addr);}
    }
    fn learn(&mut self,addr:SocketAddr){
        if !valid_endpoint(&addr)||self.paths.contains_key(&addr){return;}
        if self.paths.len()>=MAX_PATHS{
            // Keep the active and measured paths; remove an oldest/unverified alternative first.
            if let Some(old)=self.paths.iter().filter(|(a,_)|Some(**a)!=self.active)
                .min_by_key(|(_,h)|h.last_ok).map(|(a,_)|*a){self.paths.remove(&old);}
            else{return;}
        }
        self.paths.insert(addr,Health::default());
    }
    pub fn receive(&mut self,addr:SocketAddr,now:Instant){
        self.learn(addr);
        // Mere authenticated traffic on an alternative is not a two-way path proof.
        if self.active==Some(addr){if let Some(h)=self.paths.get_mut(&addr){h.success(now,None);}}
    }
    pub fn probes(&mut self,candidates:&[SocketAddr],now:Instant)->Vec<(SocketAddr,[u8;8])>{
        for &a in candidates {self.learn(a);}
        let mut targets:Vec<_>=self.paths.keys().copied().collect();
        targets.sort_by_key(|a| (Some(*a)!=self.active,!a.is_ipv6(),*a));
        let mut out=Vec::with_capacity(targets.len());
        for a in targets {
            self.serial=self.serial.wrapping_add(1);
            let n=self.serial;
            self.paths.get_mut(&a).unwrap().outstanding=Some((n,now));
            out.push((a,n.to_be_bytes()));
        }
        out
    }
    pub fn ack(&mut self,addr:SocketAddr,data:&[u8],now:Instant)->bool{
        let Ok(raw)=<&[u8;8]>::try_from(data)else{return false;};
        let n=u64::from_be_bytes(*raw);
        let Some(h)=self.paths.get_mut(&addr)else{return false;};
        let Some((expected,sent))=h.outstanding else{return false;};
        if expected!=n||now.saturating_duration_since(sent)>=DEAD{return false;}
        h.outstanding=None;
        h.success(now,Some(now.saturating_duration_since(sent).as_secs_f64()*1000.0));
        true
    }
    pub fn choose(&mut self,now:Instant)->Option<SocketAddr>{
        let current=self.active.and_then(|a|self.paths.get(&a).map(|h|(a,h))).filter(|(_,h)|h.fresh(now));
        let best=self.paths.iter().filter(|(_,h)|h.fresh(now))
            .min_by(|(a,x),(b,y)|(!a.is_ipv6()).cmp(&(!b.is_ipv6())).then(x.rtt_ms.total_cmp(&y.rtt_ms)).then(a.cmp(b)))
            .map(|(a,h)|(*a,h));
        let selected=match (current,best){
            (Some((a,old)),Some((b,new))) if a!=b=>{
                let stable=new.good_since.is_some_and(|t|now.saturating_duration_since(t)>=STABLE);
                let preferred=b.is_ipv6()&&!a.is_ipv6() || (a.is_ipv6()==b.is_ipv6() && new.rtt_ms+20.0<old.rtt_ms && new.rtt_ms<old.rtt_ms*0.7);
                if stable&&preferred{Some(b)}else{Some(a)}
            }
            (Some((a,_)),_)=>Some(a),
            (None,Some((a,_)))=>Some(a),
            (None,None)=>None,
        };
        if selected!=self.active{if selected.is_some(){self.switches=self.switches.saturating_add(1);}self.active=selected;}
        selected
    }
    pub fn active(&self)->Option<SocketAddr>{self.active}
    pub fn rtt(&self)->Option<f64>{self.active.and_then(|a|self.paths.get(&a)).map(|h|h.rtt_ms).filter(|x|x.is_finite())}
    pub fn switches(&self)->u32{self.switches}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn rejects_unmatched_ack_and_fails_over_then_prefers_stable_v6(){
        let a:SocketAddr="[::1]:1001".parse().unwrap();let b:SocketAddr="127.0.0.1:1002".parse().unwrap();let t=Instant::now();
        let mut p=DirectPaths::default();p.initial(a,t);
        let sent=p.probes(&[a,b],t+Duration::from_secs(1));
        let token=sent.iter().find(|(x,_)|*x==b).unwrap().1;
        assert!(!p.ack(b,&[0;8],t+Duration::from_secs(1)));
        assert!(p.ack(b,&token,t+Duration::from_millis(1100)));
        assert_eq!(p.choose(t+Duration::from_secs(2)),Some(a));
        let sent=p.probes(&[a,b],t+Duration::from_secs(5));
        assert!(p.ack(b,&sent.iter().find(|(x,_)|*x==b).unwrap().1,t+Duration::from_millis(5100)));
        assert_eq!(p.choose(t+Duration::from_secs(7)),Some(b));
        for n in [8,10,12,14]{
            let now=t+Duration::from_secs(n);
            for (addr,token) in p.probes(&[a,b],now){assert!(p.ack(addr,&token,now+Duration::from_millis(10)));}
            let want=if n>=14{a}else{b};
            assert_eq!(p.choose(now+Duration::from_millis(20)),Some(want));
        }
        assert_eq!(p.switches(),2);
    }
    #[test]
    fn alternate_traffic_without_roundtrip_does_not_activate(){
        let a:SocketAddr="127.0.0.1:1001".parse().unwrap();let b:SocketAddr="[::1]:1002".parse().unwrap();let t=Instant::now();
        let mut p=DirectPaths::default();p.initial(a,t);p.receive(b,t+Duration::from_secs(7));
        assert_eq!(p.choose(t+Duration::from_secs(7)),None);
    }
}
