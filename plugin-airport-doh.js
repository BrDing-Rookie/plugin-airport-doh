/**
 * 机场私有 DoH 注入
 *
 * 很多 V2Board 机场对 Clash 家族 UA 返回带 `dns.nameserver-policy` 的 YAML，
 * 里面为服务器域名指定私有 DoH（这些 DoH 解析出的才是真实 relay IP，
 * 公共 DNS 只会返回诱饵 IP）。非 Clash UA 拿到的裸订阅不含 DNS 策略，
 * 导致 sing-box/mihomo/curl 直连全部 timeout。
 *
 * 本插件在 onSubscribe 时用 clash-verge UA 再拉一份 YAML，缓存其中
 * dns.nameserver-policy，onGenerate 时把它翻译成 sing-box DNS servers+rules。
 */

const CACHE_PATH = 'data/airport-doh-cache.json'
const CLASH_UA = 'clash-verge/2.0.0'
const BOOTSTRAP_RESOLVER_TAG = 'Local-DNS-Resolver'
const TAG_PREFIX = 'airport-doh'
const PROBE_TIMEOUT = 5
const PROBE_STALE_MS = 3 * 60 * 1000       // onGenerate 若缓存超过 3 分钟就复探
const BAIT_ANCOUNT = 10                    // ancount ≥ 10 判为诱饵
const BAIT_BODY_LEN = 300                  // body 长度 > 300 判为诱饵

/** @type {EsmPlugin} */
export default async () => {
  const readCache = async () => {
    if (!(await Plugins.FileExists(CACHE_PATH))) return {}
    try {
      return JSON.parse(await Plugins.ReadFile(CACHE_PATH))
    } catch {
      return {}
    }
  }

  const writeCache = async (cache) => {
    await Plugins.WriteFile(CACHE_PATH, JSON.stringify(cache, null, 2))
  }

  const parseDoH = (url) => {
    const m = url.match(/^https?:\/\/([^:/\s]+)(?::(\d+))?(\/[^\s]*)?$/i)
    if (!m) return null
    return {
      host: m[1],
      port: m[2] ? parseInt(m[2]) : url.startsWith('https') ? 443 : 80,
      path: m[3] || '/dns-query',
      raw: url,
    }
  }

  /** 构造 DNS wire format 查询 (A 记录) */
  const buildDnsQuery = (name) => {
    const bytes = [0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]  // header: RD=1, qd=1
    for (const part of name.split('.')) {
      bytes.push(part.length)
      for (let i = 0; i < part.length; i++) bytes.push(part.charCodeAt(i) & 0xff)
    }
    bytes.push(0, 0, 1, 0, 1)  // end + QTYPE=A + QCLASS=IN
    return bytes
  }

  /** base64url (无 padding) */
  const b64url = (bytes) => {
    const s = String.fromCharCode(...bytes)
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  }

  /** 单次探测 DoH：返回 { healthy, ancount, len, rtt, reason } */
  const probeDoh = async (rawUrl, probeName) => {
    const info = parseDoH(rawUrl)
    if (!info) return { healthy: false, reason: 'bad-url', rtt: 0 }
    const q = buildDnsQuery(probeName)
    const sep = rawUrl.includes('?') ? '&' : '?'
    const url = `${rawUrl}${sep}dns=${b64url(q)}`
    const t0 = Date.now()
    try {
      const { body, status } = await Plugins.HttpGet(
        url,
        { 'Accept': 'application/dns-message' },
        { Timeout: PROBE_TIMEOUT }
      )
      const rtt = Date.now() - t0
      if (status !== 200) return { healthy: false, reason: `status=${status}`, rtt }
      let ancount = 0
      const s = typeof body === 'string' ? body : ''
      if (s.length >= 12) {
        ancount = ((s.charCodeAt(6) & 0xff) << 8) | (s.charCodeAt(7) & 0xff)
      }
      const len = s.length
      const healthy = ancount < BAIT_ANCOUNT && len < BAIT_BODY_LEN
      return { healthy, ancount, len, rtt, reason: `an=${ancount} len=${len}` }
    } catch (e) {
      return { healthy: false, reason: `err:${String(e).slice(0, 60)}`, rtt: Date.now() - t0 }
    }
  }

  /** 并发探测一组 DoH，按健康 > 快 排序返回 */
  const sortByHealth = async (urls, probeName) => {
    const results = await Promise.all(urls.map(async (u) => ({ u, r: await probeDoh(u, probeName) })))
    results.sort((a, b) => {
      if (a.r.healthy !== b.r.healthy) return a.r.healthy ? -1 : 1
      return (a.r.rtt || 99999) - (b.r.rtt || 99999)
    })
    const diag = results.map((x) => {
      const host = (x.u.match(/^https?:\/\/([^/]+)/) || [])[1] || x.u
      return `${host}=${x.r.healthy ? 'H' : '.'}(${x.r.reason},${x.r.rtt}ms)`
    }).join(' ')
    return { sorted: results.map((x) => x.u), diag }
  }

  /** 对 policy 里每个 pattern 做健康探测并按健康度重排其 DoH 列表
   * @param policy pattern -> [dohUrls...]
   * @param realHostMap pattern -> 一个真实 server host（必须匹配 pattern 后缀）；
   *   有真实域名时探测才准（机场 DoH 对 NXDOMAIN 会塞诱饵，用不存在的子域探不出污染）。
   *   pattern 没有真实域名时退化：不重排该 pattern。
   */
  const rankPolicy = async (policy, realHostMap, tag) => {
    const out = {}
    for (const [pattern, urls] of Object.entries(policy)) {
      if (!Array.isArray(urls) || urls.length <= 1) { out[pattern] = urls; continue }
      const probe = realHostMap && realHostMap.get(pattern)
      if (!probe) {
        out[pattern] = urls  // 无探测目标，保持原顺序
        console.log(`[airport-doh] ${tag} skip ${pattern}: 无匹配真实域名`)
        continue
      }
      const { sorted, diag } = await sortByHealth(urls, probe)
      out[pattern] = sorted
      console.log(`[airport-doh] ${tag} probe ${pattern} via ${probe}: ${diag}`)
    }
    return out
  }

  /** 后缀匹配辅助 */
  const suffixOf = (pattern) => {
    const p = pattern.replace(/^[*+]\./, '').replace(/^\./, '')
    return '.' + p.toLowerCase()
  }
  const buildRealHostMap = (policy, hosts) => {
    // hosts: 可迭代的真实 server 域名列表；为每个 pattern 挑一个匹配的
    const map = new Map()
    const suffixes = Object.keys(policy).map((p) => [p, suffixOf(p)])
    for (const host of hosts) {
      if (typeof host !== 'string') continue
      const h = host.toLowerCase()
      for (const [pattern, suf] of suffixes) {
        if (map.has(pattern)) continue
        if (h.endsWith(suf) || h === suf.slice(1)) { map.set(pattern, host); break }
      }
      if (map.size === suffixes.length) break
    }
    return map
  }

  /** 用 Clash UA 拉订阅，抽出 dns.nameserver-policy */
  const fetchPolicy = async (subUrl) => {
    if (!subUrl || !subUrl.startsWith('http')) return null
    const cacheBuster = (subUrl.includes('?') ? '&' : '?') + `_doh_probe=${Date.now()}`
    const { body, status } = await Plugins.HttpGet(subUrl + cacheBuster, {
      'User-Agent': CLASH_UA,
      'Cache-Control': 'no-cache',
      'Pragma': 'no-cache',
    }, { Timeout: 15 })
    if (status !== 200 || !body) return null
    let yaml
    try {
      yaml = Plugins.YAML.parse(body)
    } catch {
      return null
    }
    if (!yaml || typeof yaml !== 'object') return null
    const policy = yaml.dns && yaml.dns['nameserver-policy']
    if (!policy || typeof policy !== 'object') return null
    // 只保留至少含一个可解析 DoH 的规则
    const filtered = {}
    for (const [pattern, servers] of Object.entries(policy)) {
      const dohs = (Array.isArray(servers) ? servers : [servers])
        .filter((s) => typeof s === 'string' && /^https?:\/\//i.test(s))
        .map(parseDoH)
        .filter(Boolean)
      if (dohs.length) filtered[pattern] = dohs.map((d) => d.raw)
    }
    return Object.keys(filtered).length ? filtered : null
  }

  const updateCacheForSub = async (sub, proxies) => {
    const cache = await readCache()
    try {
      const policy = await fetchPolicy(sub.url)
      if (!policy) {
        // 没找到 policy 就清掉旧缓存，避免过期数据污染
        if (cache[sub.id]) {
          delete cache[sub.id]
          await writeCache(cache)
        }
        return
      }
      // 健康探测排序：从 proxies 里挑真实域名做探测目标（机场 DoH 对 NXDOMAIN 会塞诱饵）
      const hosts = Array.isArray(proxies)
        ? proxies.map((p) => (p && (p.server || p.host))).filter(Boolean)
        : []
      const realMap = buildRealHostMap(policy, hosts)
      const ranked = await rankPolicy(policy, realMap, `onSubscribe「${sub.name}」`)
      cache[sub.id] = {
        name: sub.name,
        url: sub.url,
        policy: ranked,
        ts: Date.now(),
        probeAt: Date.now(),
      }
      await writeCache(cache)
      const count = Object.keys(ranked).length
      console.log(`[airport-doh] 订阅「${sub.name}」抓到 ${count} 条 DNS 策略（探测目标数=${realMap.size}）`)
    } catch (e) {
      console.log(`[airport-doh] 订阅「${sub.name}」抓取失败: ${e}`)
    }
  }

  const onSubscribe = async (proxies, sub) => {
    // 异步跑，不阻塞订阅流程；就算失败也不影响原始节点导入
    await updateCacheForSub(sub, proxies)
    return proxies
  }

  /** 把域名 pattern（Clash 风格）转成 sing-box domain_suffix 值 */
  const normalizeSuffix = (pattern) => {
    // `*.foo.com` -> `.foo.com`，`+.foo.com` -> `.foo.com`
    if (pattern.startsWith('*.') || pattern.startsWith('+.')) return pattern.slice(1)
    // 无通配前缀，视为精确后缀
    return pattern.startsWith('.') ? pattern : '.' + pattern
  }

  const onGenerate = async (config /*, metadata */) => {
    const cache = await readCache()
    if (!Object.keys(cache).length) return config

    // 缓存 > 3 分钟就重探（应对 DoH 污染名单动态变化）
    // 探测目标必须是真实 server 域名（否则机场 DoH 见 NXDOMAIN 也塞诱饵，探测失真）
    let refreshed = 0
    const outboundHosts = Array.isArray(config.outbounds)
      ? config.outbounds.map((o) => (o && typeof o.server === 'string' ? o.server : null)).filter(Boolean)
      : []
    for (const [id, entry] of Object.entries(cache)) {
      if (!entry || !entry.policy) continue
      if (!entry.probeAt || Date.now() - entry.probeAt > PROBE_STALE_MS) {
        try {
          const realMap = buildRealHostMap(entry.policy, outboundHosts)
          entry.policy = await rankPolicy(entry.policy, realMap, `onGenerate「${entry.name || id}」`)
          entry.probeAt = Date.now()
          refreshed++
        } catch (e) {
          console.log(`[airport-doh] onGenerate 探测失败 ${id}: ${e}`)
        }
      }
    }
    if (refreshed) await writeCache(cache)

    if (!config.dns) config.dns = { servers: [], rules: [] }
    if (!Array.isArray(config.dns.servers)) config.dns.servers = []
    if (!Array.isArray(config.dns.rules)) config.dns.rules = []
    if (!Array.isArray(config.outbounds)) config.outbounds = []

    // 幂等：清掉自己上次注入的东西
    config.dns.servers = config.dns.servers.filter(
      (s) => !s.tag || !s.tag.startsWith(TAG_PREFIX)
    )
    config.dns.rules = config.dns.rules.filter(
      (r) => !r || typeof r.server !== 'string' || !r.server.startsWith(TAG_PREFIX)
    )

    // 检测 bootstrap resolver 是否存在
    const hasBootstrap = config.dns.servers.some((s) => s.tag === BOOTSTRAP_RESOLVER_TAG)
    const bootstrap = hasBootstrap
      ? BOOTSTRAP_RESOLVER_TAG
      : (() => {
          config.dns.servers.push({
            tag: BOOTSTRAP_RESOLVER_TAG,
            type: 'udp',
            server: '223.5.5.5',
            server_port: 53,
          })
          return BOOTSTRAP_RESOLVER_TAG
        })()

    // 收集所有 pattern -> [dohTag, ...]
    const patternTags = new Map()   // '*.foo.com' -> [tag1, tag2, ...]
    const dohTag = new Map()         // raw doh URL -> tag
    const injectedServers = []

    for (const entry of Object.values(cache)) {
      for (const [pattern, dohList] of Object.entries(entry.policy)) {
        const tags = []
        for (const raw of dohList) {
          const info = parseDoH(raw)
          if (!info) continue
          if (!dohTag.has(raw)) {
            const tag = `${TAG_PREFIX}-${dohTag.size + 1}`
            dohTag.set(raw, tag)
            injectedServers.push({
              tag,
              type: 'https',
              server: info.host,
              server_port: info.port,
              path: info.path,
              domain_resolver: bootstrap,
            })
          }
          tags.push(dohTag.get(raw))
        }
        if (tags.length) {
          const existing = patternTags.get(pattern) || []
          patternTags.set(pattern, [...new Set([...existing, ...tags])])
        }
      }
    }

    if (!patternTags.size) return config

    // 生成 dns.rules（去重后每个 pattern 一条，取该 pattern 的第一个 tag）
    const injectedRules = []
    for (const [pattern, tags] of patternTags.entries()) {
      injectedRules.push({
        action: 'route',
        domain_suffix: [normalizeSuffix(pattern)],
        server: tags[0],
      })
    }

    // 追加 servers、把 rules 插到最前面（优先命中）
    config.dns.servers.push(...injectedServers)
    config.dns.rules.unshift(...injectedRules)

    // 关键修复：为 outbound.server 域名匹配的每个出站，注入 domain_resolver
    // sing-box 的 dns.rules 只对入站客户端查询生效；出站服务器域名解析用 outbound.domain_resolver
    const suffixToTag = new Map()  // '.foo.com' -> tag
    for (const [pattern, tags] of patternTags.entries()) {
      suffixToTag.set(normalizeSuffix(pattern), tags[0])
    }
    let patchedOut = 0
    for (const ob of config.outbounds) {
      const srv = ob && typeof ob.server === 'string' ? ob.server.toLowerCase() : ''
      if (!srv) continue
      for (const [suffix, tag] of suffixToTag.entries()) {
        if (srv.endsWith(suffix.toLowerCase()) || srv === suffix.slice(1).toLowerCase()) {
          ob.domain_resolver = tag
          patchedOut++
          break
        }
      }
    }

    console.log(
      `[airport-doh] 注入 ${injectedServers.length} DoH server / ${injectedRules.length} DNS rule / ${patchedOut} outbound.domain_resolver`
    )
    return config
  }

  /** 手动触发：为所有订阅刷新 DoH 缓存 */
  const onRun = async () => {
    const subs = await Plugins.getSubscribesStore?.().subscribes ?? []
    // 兼容不同 GUI 版本：从 subscribes.yaml 直接读
    let list = subs
    if (!list.length && (await Plugins.FileExists('subscribes.yaml'))) {
      try {
        list = Plugins.YAML.parse(await Plugins.ReadFile('subscribes.yaml')) || []
      } catch { list = [] }
    }
    let ok = 0
    for (const s of list) {
      if (!s || !s.url) continue
      await updateCacheForSub(s, s.proxies || [])
      ok++
    }
    Plugins.message?.success?.(`已刷新 ${ok} 条订阅的 DoH 缓存`)
  }

  return { onSubscribe, onGenerate, onRun }
}
