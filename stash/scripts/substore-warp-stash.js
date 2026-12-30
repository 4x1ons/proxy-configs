/**
 * Sub-Store 脚本操作：适配 CMToolbox/WARP.yaml 订阅到 Stash iOS (Sub-Store 2.17.36 / 2.46.2)
 *
 * 功能：
 *   1. 将 WireGuard 节点的 peers[0] 字段扁平化到顶层（server / port / public-key / reserved / keepalive），
 *      并移除 Stash 不支持的 peers 数组与 amnezia-wg-option。
 *   2. 将 MASQUE 节点的 uri 映射为 Stash 字段 connect-uri，并移除 Mihomo 专属字段。
 *   3. 按协议限制 WARP 节点数量以降低 iOS Network Extension 内存占用（默认 wg=16, h2=14, h3=16；
 *      可在脚本链接末尾加 #wg=20&h2=14&h3=20 覆盖，设为 0 或负数表示不限制）。
 *   4. 原样保留所有非 WARP 链式国家节点及其 underlying-proxy / dialer-proxy。
 */
function parseLimit(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  const n = Number(value);
  return Number.isFinite(n) ? Math.floor(n) : fallback;
}

function operator(proxies) {
  const args = typeof $arguments === 'object' && $arguments !== null ? $arguments : {};
  const cap = {
    AmneziaWG: parseLimit(args.wg, 16),
    MASQUE_H2: parseLimit(args.h2, 14),
    MASQUE_H3: parseLimit(args.h3, 16),
  };
  const cnt = { AmneziaWG: 0, MASQUE_H2: 0, MASQUE_H3: 0 };
  const out = [];

  for (const raw of proxies || []) {
    if (!raw || typeof raw !== 'object') continue;
    const p = { ...raw };

    const m = typeof p.name === 'string' && p.name.match(/^(AmneziaWG|MASQUE_H2|MASQUE_H3)-/);
    if (m) {
      const k = m[1];
      if (cap[k] > 0 && cnt[k] >= cap[k]) continue;
      cnt[k]++;
    }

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

    out.push(p);
  }

  return out;
}
