/**
 * Sub-Store 脚本操作：适配 CMToolbox/WARP.yaml 订阅到 Stash iOS (Sub-Store 2.17.36 / 2.46.2)
 * 针对中国电信三网（家里电信 Wi-Fi / 班上电信 Wi-Fi / 电信 4G/5G 流量）优化：
 *   1. 将 WireGuard 节点的 peers[0] 字段扁平化到顶层（server / port / public-key / reserved / keepalive），
 *      并移除 Stash 不支持的 peers 数组与 amnezia-wg-option。
 *   2. 将 MASQUE 节点的 uri 映射为 Stash 字段 connect-uri，并移除 Mihomo 专属字段。
 *   3. 桶内优选排序 + 交叉保留 IPv4/IPv6：
 *      - MASQUE_H2（排最前，TCP 抗电信 UDP/QUIC QoS）：443 > 8443 > 4443 > 其他，首节点固定 IPv4 443。
 *      - MASQUE_H3：443/500/8443 优先，IPv4 与 IPv6 交替保留（兼顾电信 5G/Wi-Fi 原生 IPv6）。
 *      - AmneziaWG：电信实测黄金网段优先（8.35.211.* / 8.39.125.* > 8.39.204.* / 8.39.214.* / 8.47.69.* > IPv6 > 其他）。
 *      默认数量上限 h2=14, h3=10, wg=10（共 34 个 WARP + 全部链式国家节点），
 *      可在脚本链接末尾加 #h2=14&h3=10&wg=10 覆盖（设为 0 或负数表示不限制）。
 *   4. 原样保留所有非 WARP 链式国家节点及其 underlying-proxy / dialer-proxy。
 */
function parseLimit(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  const n = Number(value);
  return Number.isFinite(n) ? Math.floor(n) : fallback;
}

function isIPv6(server) {
  return typeof server === 'string' && server.indexOf(':') !== -1;
}

function h2PortRank(port) {
  const n = Number(port);
  if (n === 443) return 0;
  if (n === 8443) return 1;
  if (n === 4443) return 2;
  return 3;
}

function h3PortRank(port) {
  const n = Number(port);
  if (n === 443) return 0;
  if (n === 500) return 1;
  if (n === 8443) return 2;
  return 3;
}

function awgSubnetRank(server) {
  if (typeof server !== 'string') return 3;
  if (server.startsWith('8.35.211.') || server.startsWith('8.39.125.')) return 0;
  if (
    server.startsWith('8.39.204.') ||
    server.startsWith('8.39.214.') ||
    server.startsWith('8.47.69.')
  ) {
    return 1;
  }
  if (isIPv6(server)) return 2;
  return 3;
}

function interleaveByFamily(list, portRankFn) {
  const v4 = list.filter((p) => !isIPv6(p.server)).sort((a, b) => portRankFn(a.port) - portRankFn(b.port));
  const v6 = list.filter((p) => isIPv6(p.server)).sort((a, b) => portRankFn(a.port) - portRankFn(b.port));
  const out = [];
  const maxLen = Math.max(v4.length, v6.length);
  for (let i = 0; i < maxLen; i++) {
    if (i < v4.length) out.push(v4[i]);
    if (i < v6.length) out.push(v6[i]);
  }
  return out;
}

function takeCap(list, limit) {
  return limit > 0 ? list.slice(0, limit) : list;
}

function operator(proxies) {
  const args = typeof $arguments === 'object' && $arguments !== null ? $arguments : {};
  const cap = {
    MASQUE_H2: parseLimit(args.h2, 14),
    MASQUE_H3: parseLimit(args.h3, 10),
    AmneziaWG: parseLimit(args.wg, 10),
  };
  const buckets = {
    MASQUE_H2: [],
    MASQUE_H3: [],
    AmneziaWG: [],
    CHAIN: [],
  };

  for (const raw of proxies || []) {
    if (!raw || typeof raw !== 'object') continue;
    const p = { ...raw };

    const m = typeof p.name === 'string' && p.name.match(/^(MASQUE_H2|MASQUE_H3|AmneziaWG)-/);
    if (m) {
      const k = m[1];
      if (p.type === 'wireguard' && Array.isArray(p.peers) && p.peers[0]) {
        const peer = p.peers[0];
        p.server = p.server || peer.server;
        p.port = p.port || peer.port;
        p['public-key'] = p['public-key'] || peer['public-key'];
        if (peer.reserved && !p.reserved) p.reserved = peer.reserved;
        if (peer['persistent-keepalive'] && !p.keepalive) p.keepalive = peer['persistent-keepalive'];
        delete p.peers;
        delete p['amnezia-wg-option'];
      }

      if (p.type === 'masque') {
        if (p.uri && !p['connect-uri']) p['connect-uri'] = p.uri;
        delete p.uri;
        delete p['ip-stack'];
        delete p['congestion-controller'];
        delete p['handshake-timeout'];
      }

      buckets[k].push(p);
    } else {
      buckets.CHAIN.push(p);
    }
  }

  const h2 = takeCap(interleaveByFamily(buckets.MASQUE_H2, h2PortRank), cap.MASQUE_H2);
  const h3 = takeCap(interleaveByFamily(buckets.MASQUE_H3, h3PortRank), cap.MASQUE_H3);
  const awgSorted = buckets.AmneziaWG.slice().sort(
    (a, b) => awgSubnetRank(a.server) - awgSubnetRank(b.server)
  );
  const awg = takeCap(awgSorted, cap.AmneziaWG);

  // TCP MASQUE_H2 排最前（首节点固定 IPv4 TCP 443），其次 MASQUE_H3、AmneziaWG/WireGuard，最后链式国家节点
  return [...h2, ...h3, ...awg, ...buckets.CHAIN];
}
