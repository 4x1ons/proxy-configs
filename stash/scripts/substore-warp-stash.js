/**
 * Sub-Store 脚本操作：适配 CMToolbox/WARP.yaml 订阅到 Stash iOS (Sub-Store 2.17.36 / 2.46.2)
 * 针对中国电信网络优化：
 *   1. 将 WireGuard 节点的 peers[0] 字段扁平化到顶层（server / port / public-key / reserved / keepalive），
 *      并移除 Stash 不支持的 peers 数组与 amnezia-wg-option。
 *   2. 将 MASQUE 节点的 uri 映射为 Stash 字段 connect-uri，并移除 Mihomo 专属字段。
 *   3. 默认按 TCP 抗干扰优先排序输出（MASQUE_H2 在前，MASQUE_H3 与 WireGuard 在后），
 *      让 Stash 冷启动时首节点即为 TCP MASQUE_H2；默认数量上限 h2=14, h3=10, wg=10
 *      （共 34 个 WARP + 全部链式国家节点），控制 iOS Network Extension 内存并加快 Auto 测速。
 *      可在脚本链接末尾加 #h2=14&h3=10&wg=10 覆盖（设为 0 或负数表示不限制）。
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
      if (cap[k] > 0 && buckets[k].length >= cap[k]) continue;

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

  // TCP MASQUE_H2 排最前（抗电信 UDP/QUIC QoS），其次 MASQUE_H3、WireGuard，最后链式国家节点
  return [
    ...buckets.MASQUE_H2,
    ...buckets.MASQUE_H3,
    ...buckets.AmneziaWG,
    ...buckets.CHAIN,
  ];
}
