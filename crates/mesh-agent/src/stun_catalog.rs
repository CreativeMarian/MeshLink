//! 启动时/空闲时更新公共 STUN 目录；仅用标准 UDP Binding 探测，绝不转发数据。
//! 公共目录是候选来源而不是可用性证明；排名以本机实际探测为准。

use controller_client::Client;
use directlink::transport::{DirectLinkTransport, RankedStunServer};
use std::collections::HashSet;
use std::net::{SocketAddr, SocketAddrV4};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CATALOG_ORIGIN: &str = "https://raw.githubusercontent.com";
const CATALOG_PATH: &str = "/pradt2/always-online-stun/master/valid_ipv4s.txt";
const BOOTSTRAP: &[&str] = &["stun.l.google.com:19302", "stun.cloudflare.com:3478"];
const CACHE_NAME: &str = "public_stun_cache.json";
const MAX_CATALOG: usize = 1024;
const MAX_PROBES: usize = 24;
const MAX_CACHE: usize = 8;
pub(crate) const REFRESH_INTERVAL: Duration = Duration::from_secs(3600);

#[derive(serde::Serialize, serde::Deserialize)]
struct Cache {
    checked_at_unix: u64,
    servers: Vec<RankedStunServer>,
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// 目录只消费公开的 IPv4 UDP 端点。拒绝无端口、非公开地址及无效格式。
fn public_endpoint(addr: SocketAddrV4) -> bool {
    let ip = addr.ip();
    let [a, b, _, _] = ip.octets();
    addr.port() != 0 && a != 0 && a < 224
        && !ip.is_private() && !ip.is_loopback() && !ip.is_link_local()
        && !ip.is_documentation() && !ip.is_unspecified()
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 198 && (b == 18 || b == 19))
}

fn parse_catalog(text: &str) -> Vec<SocketAddrV4> {
    let mut unique = HashSet::new();
    text.lines().filter_map(|line| line.trim().parse::<SocketAddrV4>().ok())
        .filter(|addr| public_endpoint(*addr) && unique.insert(*addr))
        .take(MAX_CATALOG).collect()
}

fn cached_addresses(data_dir: &Path) -> Vec<SocketAddrV4> {
    let path = data_dir.join(CACHE_NAME);
    let Ok(meta) = std::fs::metadata(&path) else { return Vec::new() };
    if meta.len() > 64 * 1024 { return Vec::new(); }
    let Ok(data) = std::fs::read(&path) else { return Vec::new() };
    let Ok(cache) = serde_json::from_slice::<Cache>(&data) else { return Vec::new() };
    cache.servers.into_iter().map(|s| s.address).filter(|a| public_endpoint(*a))
        .take(MAX_CACHE).collect()
}

fn save_cache(data_dir: &Path, ranked: &[RankedStunServer]) {
    // 断网时不覆盖上次可用目录；下次仍必须实际重测，不能把旧 RTT 当现时可用性。
    if ranked.is_empty() { return; }
    let cache = Cache {
        checked_at_unix: now_unix(),
        servers: ranked.iter().take(MAX_CACHE).cloned().collect(),
    };
    if let Ok(data) = serde_json::to_vec_pretty(&cache) {
        let path = data_dir.join(CACHE_NAME);
        let temp = data_dir.join("public_stun_cache.tmp");
        if let Err(e) = std::fs::write(&temp, data).and_then(|_| std::fs::rename(&temp, &path)) {
            tracing::warn!(target: "stun_catalog", error = %e, "STUN 目录缓存写入失败");
        }
    }
}

async fn fetch_catalog() -> Vec<SocketAddrV4> {
    let job = tokio::task::spawn_blocking(|| {
        Client::new(CATALOG_ORIGIN)?.get_public_text(CATALOG_PATH)
    });
    match tokio::time::timeout(Duration::from_secs(4), job).await {
        Ok(Ok(Ok(text))) => parse_catalog(&text),
        _ => {
            tracing::warn!(target: "stun_catalog", "在线 STUN 目录不可达，使用缓存与内置发现地址重新探测");
            Vec::new()
        }
    }
}

async fn bootstrap_addresses() -> Vec<SocketAddrV4> {
    let mut out = Vec::new();
    // 两个 DNS 解析并行且各自有限时；单个服务异常不阻塞整个启动。
    let mut jobs = tokio::task::JoinSet::new();
    for &host in BOOTSTRAP {
        jobs.spawn(async move {
            match tokio::time::timeout(Duration::from_millis(1500), tokio::net::lookup_host(host)).await {
                Ok(Ok(addrs)) => addrs.filter_map(|a| match a {
                    SocketAddr::V4(v4) if public_endpoint(v4) => Some(v4),
                    _ => None,
                }).take(2).collect::<Vec<_>>(),
                _ => Vec::new(),
            }
        });
    }
    while let Some(result) = jobs.join_next().await {
        if let Ok(v) = result { out.extend(v); }
    }
    out
}

/// 留出更新名额，缓存与内置地址优先测试，其余从当前目录轮换抽样。
/// 不对来自第三方目录的数百台服务全量广播；排名限定为本次实测集合。
fn select_probes(cached: &[SocketAddrV4], bootstrap: &[SocketAddrV4], online: &[SocketAddrV4], hour: u64) -> Vec<SocketAddrV4> {
    let mut probes = Vec::new();
    let mut seen = HashSet::new();
    for &addr in cached.iter().take(MAX_CACHE).chain(bootstrap.iter().take(4)) {
        if public_endpoint(addr) && seen.insert(addr) { probes.push(addr); }
    }
    if !online.is_empty() {
        let offset = ((hour % online.len() as u64) as usize * 17) % online.len();
        for addr in online.iter().cycle().skip(offset).take(online.len()).copied() {
            if probes.len() >= MAX_PROBES { break; }
            if public_endpoint(addr) && seen.insert(addr) { probes.push(addr); }
        }
    }
    probes
}

/// 启动和空闲时从上游更新，再在真实 DirectLink socket 上并发测 RTT。
pub(crate) async fn refresh(transport: &DirectLinkTransport, data_dir: &Path) {
    let cached = cached_addresses(data_dir);
    let (online, bootstrap) = tokio::join!(fetch_catalog(), bootstrap_addresses());
    let probes = select_probes(&cached, &bootstrap, &online, now_unix() / 3600);
    let ranked = transport.refresh_stun_servers(probes).await;
    save_cache(data_dir, &ranked);
    tracing::info!(target: "stun_catalog", online = online.len(), available = ranked.len(), "公共 STUN 更新完成");
}

/// 每次建立房间重新取得实际 UDP 端口映射；不会把启动时可能已过期的地址上传。
pub(crate) async fn recheck_for_room(transport: &DirectLinkTransport, data_dir: &Path) {
    let candidates = transport.ranked_stun_servers().into_iter().map(|server| server.address).collect::<Vec<_>>();
    if candidates.is_empty() {
        refresh(transport, data_dir).await;
        return;
    }
    let ranked = transport.refresh_stun_servers(candidates).await;
    if ranked.is_empty() {
        refresh(transport, data_dir).await;
    } else {
        save_cache(data_dir, &ranked);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn addr(s: &str) -> SocketAddrV4 { s.parse().unwrap() }

    #[test]
    fn parse_catalog_filters_bad_and_duplicate_endpoints() {
        let input = "8.8.8.8:3478\r\n8.8.8.8:3478\n127.0.0.1:3478\n100.64.1.1:1\n10.0.0.8:42\n[::1]:3478\n8.8.4.4:0\nbad\n1.1.1.1:3478\n";
        assert_eq!(parse_catalog(input), vec![addr("8.8.8.8:3478"), addr("1.1.1.1:3478")]);
    }

    #[test]
    fn probe_selection_is_bounded_deduplicated_and_rotates() {
        let cached = [addr("8.8.8.8:3478")];
        let bootstrap = [cached[0], addr("1.1.1.1:3478")];
        let online: Vec<_> = (1..=100).map(|i| SocketAddrV4::new(Ipv4Addr::new(9, 9, 9, i), 3478)).collect();
        let a = select_probes(&cached, &bootstrap, &online, 0);
        let b = select_probes(&cached, &bootstrap, &online, 1);
        assert_eq!(a.len(), MAX_PROBES);
        assert_eq!(a[..2], [cached[0], bootstrap[1]]);
        assert_eq!(a.iter().collect::<HashSet<_>>().len(), a.len());
        assert_ne!(a, b);
        assert_eq!(select_probes(&cached, &bootstrap, &[], 0), a[..2]);
    }

    #[test]
    fn offline_cache_preserves_last_successful_ranking() {
        let dir = std::env::temp_dir().join(format!("meshlink-stun-test-{}-{}", std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        let ranked = vec![RankedStunServer { address: addr("1.1.1.1:3478"), rtt_ms: 12.0 }];
        save_cache(&dir, &ranked);
        save_cache(&dir, &[]);
        assert_eq!(cached_addresses(&dir), vec![ranked[0].address]);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
