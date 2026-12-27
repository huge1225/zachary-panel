import { ref, computed, watch, nextTick, onMounted, onUnmounted, type InjectionKey, type Ref } from 'vue'
import { router, tabFromPath, type PanelTab } from '../router'
import {
  api,
  formatBytes,
  safeExternalUrl,
  sanitizeExportField,
  sanitizeCSVCell,
  sanitizeDownloadFilename,
  type User,
  type NodeItem,
  type TunnelLine,
  type ForwardRule,
  type Plan,
  type RedeemCodeItem,
  type BillingOrder,
  type AuditLogItem,
  type RoleGroup,
  type EngineType,
  type LoadBalanceStrategy,
  type TargetEndpoint,
  type ProbeLeg,
  type IngressFailoverGroupItem,
  type SystemConfig,
  type CouponItem,
  type CouponPreviewResp,
  type AffiliateOverviewResp,
  type AffiliateWithdrawalItem,
  type SupportTicketItem,
  type TicketMessageItem,
} from '../api/client'


export type PanelContext = ReturnType<typeof usePanel>
export const PANEL_KEY: InjectionKey<PanelContext> = Symbol('zachary-panel')

export function usePanel() {
  const isDark = ref(
    typeof document !== 'undefined' && document.documentElement.classList.contains('dark'),
  )
  function toggleTheme() {
    isDark.value = !isDark.value
    document.documentElement.classList.toggle('dark', isDark.value)
    try {
      localStorage.setItem('nexus_theme', isDark.value ? 'dark' : 'light')
    } catch {
      // ignore storage quota errors
    }
  }

  function useDebouncedRef<T>(source: Ref<T>, delayMs = 220): Ref<T> {
    const debounced = ref(source.value) as Ref<T>
    let timer: ReturnType<typeof setTimeout> | null = null
    watch(source, (val) => {
      if (timer) clearTimeout(timer)
      timer = setTimeout(() => {
        debounced.value = val
      }, delayMs)
    })
    onUnmounted(() => {
      if (timer) clearTimeout(timer)
    })
    return debounced
  }

  const autoRefresh = ref(true)
  const showMobileNav = ref(false)

  const token = ref<string | null>(localStorage.getItem('nexus_token'))
  const isRegisterMode = ref(false)
  const emailInput = ref('')
  const passwordInput = ref('')
  const inviteCodeInput = ref('')
  const authError = ref('')

  type TabId = PanelTab
  const activeTab = ref<TabId>(
    typeof window !== 'undefined' ? tabFromPath(window.location.pathname) : 'dashboard',
  )
  const tabTitleMap: Record<string, string> = {
    dashboard: '概览',
    rules: '转发管理',
    lines: '隧道管理',
    nodes: '节点管理',
    roles: '角色管理',
    users: '用户管理',
    store: '套餐管理',
    affiliate: '推广返利',
    tickets: '工单客服',
    settings: '系统设置',
  }
  const currentTabTitle = computed(() => tabTitleMap[activeTab.value] || '')

  function switchTab(tab: TabId) {
    activeTab.value = tab
    showMobileNav.value = false
    if (tab === 'settings') {
      syncSettingsForm()
    }
    if (typeof window !== 'undefined' && tabFromPath(window.location.pathname) !== tab) {
      void router.push('/' + tab)
    }
  }

  // Keep browser back/forward, deep links and programmatic navigation in sync with the visible tab.
  watch(
    () => router.currentRoute.value.path,
    (path) => {
      const tab = tabFromPath(path)
      if (tab !== activeTab.value) {
        activeTab.value = tab
        showMobileNav.value = false
        if (tab === 'settings') {
          syncSettingsForm()
        }
      }
    },
  )

  // After login, normalize the URL to the active tab so refresh/deep-link matches what is shown.
  watch(token, (val) => {
    if (!val || typeof window === 'undefined') return
    const path = window.location.pathname
    if (path === '/' || tabFromPath(path) !== activeTab.value) {
      void router.replace('/' + activeTab.value)
    }
  })

  const siteConfig = ref<SystemConfig>({
    id: 1,
    site_name: 'Zachary Panel',
    site_logo: 'ZP',
    announcement: '深港 IEPL 专线状态稳定，角色决定可用隧道，套餐绑定角色，用户分配套餐与角色。',
    allow_register: false,
    default_quota_gb: 20,
    default_max_rules: 5,
    default_speed_mbps: 100,
    default_role_group_id: 1,
    default_tunnels: '1',
    affiliate_enabled: true,
    affiliate_commission_rate: 10,
    affiliate_min_withdraw_cents: 1000,
    offpeak_enabled: false,
    offpeak_start: '00:00',
    offpeak_end: '08:00',
    offpeak_multiplier: 0.5,
    offpeak_timezone: 'Asia/Shanghai',
  })

  const user = ref<User | null>(null)
  const usersList = ref<User[]>([])
  const rolesList = ref<RoleGroup[]>([])
  const nodes = ref<NodeItem[]>([])
  const lines = ref<TunnelLine[]>([])
  const rules = ref<ForwardRule[]>([])
  const plans = ref<Plan[]>([])
  const redeemCodesList = ref<RedeemCodeItem[]>([])
  const ordersList = ref<BillingOrder[]>([])
  const auditLogsList = ref<AuditLogItem[]>([])
  const couponsList = ref<CouponItem[]>([])
  const affiliateOverview = ref<AffiliateOverviewResp | null>(null)
  const adminWithdrawalsList = ref<AffiliateWithdrawalItem[]>([])
  const ticketsList = ref<SupportTicketItem[]>([])
  const dnsFailoverList = ref<IngressFailoverGroupItem[]>([])

  const isAdmin = computed(() => user.value?.role === 'admin')

  // O(1) lookup maps for high-density table rendering
  const roleMap = computed(() => new Map(rolesList.value.map((r) => [r.id, r])))
  const planMap = computed(() => new Map(plans.value.map((p) => [p.id, p])))
  const nodeMap = computed(() => new Map(nodes.value.map((n) => [n.id, n])))
  const lineMap = computed(() => new Map(lines.value.map((l) => [l.id, l])))
  const userMap = computed(() => new Map(usersList.value.map((u) => [u.id, u])))

  const lineRuleCountMap = computed(() => {
    const m = new Map<number, number>()
    for (const r of rules.value) {
      m.set(r.tunnel_line_id, (m.get(r.tunnel_line_id) || 0) + 1)
    }
    return m
  })

  const rolePlanCountMap = computed(() => {
    const m = new Map<number, number>()
    for (const p of plans.value) {
      m.set(p.role_group_id, (m.get(p.role_group_id) || 0) + 1)
    }
    return m
  })

  const roleUserCountMap = computed(() => {
    const m = new Map<number, number>()
    for (const u of usersList.value) {
      if (u.role !== 'admin' && u.role_group_id) {
        m.set(u.role_group_id, (m.get(u.role_group_id) || 0) + 1)
      }
    }
    return m
  })

  function parseAllowedIds(str?: string): number[] {
    if (!str) return []
    return str
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => n > 0)
  }

  function getRoleById(id?: number): RoleGroup | undefined {
    if (!id) return undefined
    return roleMap.value.get(id)
  }

  function roleNameById(id?: number): string {
    return getRoleById(id)?.name || '未分配角色'
  }

  function planNameById(id?: number): string {
    if (!id) return '自定义配额'
    return planMap.value.get(id)?.name || '自定义配额'
  }

  function allowedTunnelIdsForUser(u: User | null | undefined): number[] {
    if (!u) return []
    if (u.role === 'admin' || u.allowed_tunnels === '*') return lines.value.map((l) => l.id)
    const rg = getRoleById(u.role_group_id)
    if (rg) return parseAllowedIds(rg.allowed_tunnels)
    return parseAllowedIds(u.allowed_tunnels)
  }

  function userHasTunnel(u: User | null | undefined, tunnelId: number): boolean {
    if (!u) return false
    if (u.role === 'admin') return true
    const raw = (u.allowed_tunnels || '').trim()
    if (raw === '*') return true
    return allowedTunnelIdsForUser(u).includes(Number(tunnelId))
  }

  const authorizedLines = computed(() => {
    if (isAdmin.value) return lines.value
    return lines.value.filter((l) => userHasTunnel(user.value, l.id))
  })

  const visibleRules = computed(() => {
    if (isAdmin.value) return rules.value
    return rules.value.filter((r) => r.user_id === user.value?.id)
  })

  const ruleSearchQuery = ref('')
  const debouncedRuleSearch = useDebouncedRef(ruleSearchQuery, 220)
  const ruleFilterTunnelId = ref<number>(0)
  const ruleFilterProtocol = ref<string>('all')
  const ruleFilterStatus = ref<string>('all')
  const rulesPage = ref(1)
  const rulesPageSize = ref(20)

  const filteredRules = computed(() => {
    const q = debouncedRuleSearch.value.trim().toLowerCase()
    return visibleRules.value.filter((r) => {
      if (ruleFilterTunnelId.value > 0 && r.tunnel_line_id !== ruleFilterTunnelId.value) return false
      if (ruleFilterProtocol.value !== 'all' && r.protocol !== ruleFilterProtocol.value) return false
      if (ruleFilterStatus.value === 'running' && !r.enabled) return false
      if (ruleFilterStatus.value === 'paused' && r.enabled) return false
      if (
        ruleFilterStatus.value === 'quota_exceeded' &&
        !['quota_exceeded', 'rule_quota_exceeded', 'daily_quota_exceeded'].includes(r.status)
      ) {
        return false
      }
      if (q) {
        const matchName = (r.name || '').toLowerCase().includes(q)
        const matchPort = String(r.listen_port).includes(q)
        const matchTarget = (r.targets_json || '').toLowerCase().includes(q)
        const matchDomain = (r.match_domains || '').toLowerCase().includes(q)
        const matchOutIP = (r.outbound_ip || '').toLowerCase().includes(q)
        const matchUser = isAdmin.value && userEmailById(r.user_id).toLowerCase().includes(q)
        if (!matchName && !matchPort && !matchTarget && !matchDomain && !matchOutIP && !matchUser) return false
      }
      return true
    })
  })

  const rulesTotalPages = computed(() => Math.max(1, Math.ceil(filteredRules.value.length / rulesPageSize.value)))
  const pagedRules = computed(() => {
    const p = Math.min(rulesPage.value, rulesTotalPages.value)
    const start = (p - 1) * rulesPageSize.value
    return filteredRules.value.slice(start, start + rulesPageSize.value)
  })
  watch([debouncedRuleSearch, ruleFilterTunnelId, ruleFilterProtocol, ruleFilterStatus, rulesPageSize], () => {
    rulesPage.value = 1
  })

  const userSearchQuery = ref('')
  const debouncedUserSearch = useDebouncedRef(userSearchQuery, 220)
  const userFilterPlanId = ref<number>(-1)
  const userFilterRoleId = ref<number>(-1)
  const userFilterStatus = ref<string>('all')
  const usersPage = ref(1)
  const usersPageSize = ref(20)

  const filteredUsersList = computed(() => {
    const q = debouncedUserSearch.value.trim().toLowerCase()
    return usersList.value.filter((u) => {
      if (userFilterPlanId.value >= 0 && (u.plan_id || 0) !== userFilterPlanId.value) return false
      if (userFilterRoleId.value >= 0 && (u.role_group_id || 0) !== userFilterRoleId.value) return false
      const expired = isUserExpired(u)
      const overQuota = u.quota_bytes > 0 && u.used_bytes >= u.quota_bytes
      if (userFilterStatus.value === 'banned' && u.status === 'active') return false
      if (userFilterStatus.value === 'expired' && (u.status !== 'active' || !expired)) return false
      if (userFilterStatus.value === 'over_quota' && (u.status !== 'active' || !overQuota)) return false
      if (userFilterStatus.value === 'active' && (u.status !== 'active' || expired || overQuota)) return false
      if (q) {
        const matchEmail = (u.email || '').toLowerCase().includes(q)
        const matchId = String(u.id) === q
        if (!matchEmail && !matchId) return false
      }
      return true
    })
  })

  const usersTotalPages = computed(() => Math.max(1, Math.ceil(filteredUsersList.value.length / usersPageSize.value)))
  const pagedUsersList = computed(() => {
    const p = Math.min(usersPage.value, usersTotalPages.value)
    const start = (p - 1) * usersPageSize.value
    return filteredUsersList.value.slice(start, start + usersPageSize.value)
  })
  watch([debouncedUserSearch, userFilterPlanId, userFilterRoleId, userFilterStatus, usersPageSize], () => {
    usersPage.value = 1
  })

  const toastMsg = ref('')
  let toastTimer: ReturnType<typeof setTimeout> | null = null
  function showToast(msg: string) {
    toastMsg.value = msg
    if (toastTimer) clearTimeout(toastTimer)
    toastTimer = setTimeout(() => {
      toastMsg.value = ''
    }, 2000)
  }

  function copyConnectAddr(text: string) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => {
        showToast(`已复制: ${text}`)
      })
    }
  }

  function loadBalanceLabel(lb?: string): string {
    switch (lb) {
      case 'weighted':
        return '加权调度'
      case 'least_rtt':
        return '最低延迟'
      case 'failover':
        return '主备容灾'
      case 'random':
        return '随机调度'
      default:
        return '轮询'
    }
  }

  function parseTargetLine(rawLine: string): TargetEndpoint | null {
    const trimmed = rawLine.trim()
    if (!trimmed) return null
    if (trimmed.includes('|')) {
      const parts = trimmed.split('|').map((s) => s.trim())
      const address = parts[0] || ''
      if (!address) return null
      const ep: TargetEndpoint = { address }
      for (let i = 1; i < parts.length; i++) {
        const tok = (parts[i] || '').toLowerCase()
        if (tok === 'backup') ep.backup = true
        else if (/^\d+$/.test(tok)) ep.weight = Number(tok)
      }
      return ep
    }
    const [addrPart, ...metaParts] = trimmed.split('#').map((s) => s.trim())
    if (!addrPart) return null
    const ep: TargetEndpoint = { address: addrPart }
    for (const meta of metaParts) {
      for (const token of meta.split(',').map((s) => s.trim().toLowerCase())) {
        if (!token) continue
        if (token === 'backup') {
          ep.backup = true
        } else if (token.startsWith('weight=')) {
          const w = Number(token.slice(7))
          if (w > 0) ep.weight = w
        } else if (/^\d+$/.test(token)) {
          ep.weight = Number(token)
        }
      }
    }
    return ep
  }

  function formatTargetLine(t: TargetEndpoint): string {
    const tags: string[] = []
    if (t.weight && t.weight > 0 && t.weight !== 100) tags.push(`weight=${t.weight}`)
    if (t.backup) tags.push('backup')
    return tags.length > 0 ? `${t.address}#${tags.join(',')}` : t.address
  }

  function ruleStatusLabel(rule: ForwardRule): string {
    if (rule.enabled) return '正常'
    switch (rule.status) {
      case 'daily_quota_exceeded':
        return '今日限额耗尽'
      case 'rule_quota_exceeded':
        return '规则限额耗尽'
      case 'quota_exceeded':
        return '套餐流量耗尽'
      case 'node_quota_exceeded':
        return '节点流量耗尽'
      case 'error':
        return '端口/配置异常'
      default:
        return '已暂停'
    }
  }

  function ruleStatusBadge(rule: ForwardRule): string {
    if (rule.enabled) return 'badge-success'
    if (
      ['daily_quota_exceeded', 'rule_quota_exceeded', 'quota_exceeded', 'node_quota_exceeded'].includes(
        rule.status,
      )
    ) {
      return 'badge-warning'
    }
    if (rule.status === 'error') return 'badge-danger'
    return 'badge-neutral'
  }

  function effectiveRuleProxyProto(rule: ForwardRule): number {
    const rpp = Number(rule.proxy_protocol || 0)
    if (rpp < 0) return 0
    if (rpp === 1 || rpp === 2) return rpp
    const line = getTunnelById(rule.tunnel_line_id)
    return Number(line?.proxy_protocol || 0)
  }

  // --- 转发新增与编辑 ---
  const GB = 1024 * 1024 * 1024
  const showRuleModal = ref(false)
  const editingRuleId = ref<number | null>(null)
  const ruleForm = ref({
    name: '',
    tunnel_line_id: 1,
    protocol: 'tcp' as 'tcp' | 'udp' | 'both',
    listen_port: 0,
    load_balance: 'round_robin' as LoadBalanceStrategy,
    targetsText: '1.1.1.1:443',
    speed_mbps: 0,
    access_mode: 'off' as 'off' | 'allow' | 'deny',
    access_cidrs: '',
    match_domains: '',
    proxy_protocol: 0,
    outbound_ip: '',
    rule_quota_gb: 0,
    daily_quota_gb: 0,
  })

  // 当前选中隧道（或其入口节点）的可用端口范围，用于监听端口输入提示
  const selectedRuleFormLine = computed(() =>
    lines.value.find((l) => l.id === ruleForm.value.tunnel_line_id),
  )

  const ruleFormPortHint = computed(() => {
    const line = selectedRuleFormLine.value
    if (!line) return '留空自动分配'
    const range = line.port_range || nodes.value.find((n) => n.id === line.ingress_node_id)?.port_range || ''
    return range ? `留空自动分配（${range}）` : '留空自动分配'
  })

  const ruleFormAllowedOutboundIPs = computed(() => {
    const raw = selectedRuleFormLine.value?.allowed_outbound_ips || ''
    return raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  })

  function openCreateRuleModal() {
    if (authorizedLines.value.length === 0) {
      showToast('当前账号暂无可用隧道权限，请联系管理员分配')
      return
    }
    editingRuleId.value = null
    ruleForm.value = {
      name: '',
      tunnel_line_id: authorizedLines.value[0]?.id || 1,
      protocol: 'tcp',
      listen_port: 0,
      load_balance: 'round_robin',
      targetsText: '1.1.1.1:443',
      speed_mbps: 0,
      access_mode: 'off',
      access_cidrs: '',
      match_domains: '',
      proxy_protocol: 0,
      outbound_ip: '',
      rule_quota_gb: 0,
      daily_quota_gb: 0,
    }
    showRuleModal.value = true
  }

  function openEditRuleModal(rule: ForwardRule) {
    if (!isAdmin.value && rule.user_id !== user.value?.id) {
      showToast('禁止越权操作他人规则')
      return
    }
    editingRuleId.value = rule.id
    const targets = parseTargets(rule.targets_json)
    ruleForm.value = {
      name: rule.name,
      tunnel_line_id: rule.tunnel_line_id,
      protocol: rule.protocol,
      listen_port: rule.listen_port,
      load_balance: rule.load_balance || 'round_robin',
      targetsText: targets.map((t) => formatTargetLine(t)).join('\n'),
      speed_mbps: rule.speed_mbps,
      access_mode: (rule.access_mode as 'off' | 'allow' | 'deny') || 'off',
      access_cidrs: rule.access_cidrs || '',
      match_domains: rule.match_domains || '',
      proxy_protocol: Number(rule.proxy_protocol || 0),
      outbound_ip: rule.outbound_ip || '',
      rule_quota_gb: rule.rule_quota_bytes ? Number((rule.rule_quota_bytes / GB).toFixed(2)) : 0,
      daily_quota_gb: rule.daily_quota_bytes ? Number((rule.daily_quota_bytes / GB).toFixed(2)) : 0,
    }
    showRuleModal.value = true
  }

  function quickCreateRuleForTunnel(line: TunnelLine) {
    if (!userHasTunnel(user.value, line.id)) {
      showToast('无该隧道的使用权限')
      return
    }
    activeTab.value = 'rules'
    editingRuleId.value = null
    ruleForm.value = {
      name: '',
      tunnel_line_id: line.id,
      protocol: 'tcp',
      listen_port: 0,
      load_balance: 'round_robin',
      targetsText: '1.1.1.1:443',
      speed_mbps: 0,
      access_mode: 'off',
      access_cidrs: '',
      match_domains: '',
      proxy_protocol: 0,
      outbound_ip: '',
      rule_quota_gb: 0,
      daily_quota_gb: 0,
    }
    showRuleModal.value = true
  }

  // --- 隧道新增与编辑 (支持多跳链式转发 + 多出口带宽聚合池 + Mux / Bonding + PROXY Protocol + 专属闲时倍率) ---
  const showLineModal = ref(false)
  const editingLineId = ref<number | null>(null)
  const hopPickerNodeId = ref<number>(0)
  const egressPoolPickerNodeId = ref<number>(0)
  const egressPoolPickerWeight = ref<number>(100)
  const egressPoolPickerBackup = ref<boolean>(false)
  const lineForm = ref({
    name: '',
    type: 'direct' as 'direct' | 'encrypt',
    ingress_node_id: 1,
    hop_node_ids: '',
    egress_node_id: 2,
    egress_node_ids: '',
    load_balance: 'round_robin' as LoadBalanceStrategy,
    accel_mode: 'none' as 'none' | 'mux' | 'bonding',
    bond_links: 4,
    proxy_protocol: 0,
    offpeak_multiplier: 0,
    transport: 'tls' as 'raw' | 'tls' | 'ws' | 'wss' | 'quic' | 'custom' | 'reality',
    reality_target: '',
    engine: 'realm' as EngineType,
    billing_mode: 'one_way' as 'one_way' | 'two_way',
    rate_multiplier: 1.0,
    max_port_count: 50,
    port_range: '',
  })

  // Selecting REALITY forces the xray engine and disables Mux/Bonding/PROXY-Protocol (unsupported).
  watch(
    () => lineForm.value.transport,
    (t) => {
      if (t === 'reality') {
        lineForm.value.engine = 'xray'
        lineForm.value.accel_mode = 'none'
        lineForm.value.proxy_protocol = 0
      }
    },
  )

  const lineHopIds = computed(() => parseAllowedIds(lineForm.value.hop_node_ids))

  function addHopToLineForm() {
    const nid = Number(hopPickerNodeId.value)
    if (!nid) return
    if (nid === lineForm.value.ingress_node_id) {
      showToast('中间跳点不能与入口节点相同')
      return
    }
    if (lineHopIds.value.includes(nid)) {
      showToast('该节点已在链式跳点列表中')
      return
    }
    if (lineHopIds.value.length >= 8) {
      showToast('单条隧道最多支持 8 个中间跳点')
      return
    }
    lineForm.value.hop_node_ids = [...lineHopIds.value, nid].join(',')
  }

  function removeHopFromLineForm(idx: number) {
    const next = lineHopIds.value.filter((_, i) => i !== idx)
    lineForm.value.hop_node_ids = next.join(',')
  }

  function moveHopInLineForm(idx: number, delta: number) {
    const arr = [...lineHopIds.value]
    const target = idx + delta
    if (target < 0 || target >= arr.length) return
    const tmp = arr[idx]
    arr[idx] = arr[target]
    arr[target] = tmp
    lineForm.value.hop_node_ids = arr.join(',')
  }

  function addMemberToEgressPool() {
    const nid = Number(egressPoolPickerNodeId.value)
    if (!nid) return
    const w = Math.max(1, Math.min(10000, Math.round(Number(egressPoolPickerWeight.value) || 100)))
    const token = egressPoolPickerBackup.value ? `${nid}:${w}:backup` : `${nid}:${w}`
    const existing = (lineForm.value.egress_node_ids || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
    if (existing.some((item) => Number(item.split(':')[0]) === nid)) {
      showToast('该出口节点已在多出口聚合池中')
      return
    }
    existing.push(token)
    lineForm.value.egress_node_ids = existing.join(',')
  }

  function parseLineEgressCount(line: TunnelLine): number {
    if (!line.egress_node_ids) return line.egress_node_id ? 1 : 0
    return line.egress_node_ids
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean).length
  }

  function openCreateLineModal() {
    if (!isAdmin.value) return
    editingLineId.value = null
    const firstId = nodes.value[0]?.id || 1
    const lastId = nodes.value[nodes.value.length - 1]?.id || firstId
    hopPickerNodeId.value = nodes.value[1]?.id || firstId
    egressPoolPickerNodeId.value = lastId
    egressPoolPickerWeight.value = 100
    egressPoolPickerBackup.value = false
    lineForm.value = {
      name: '',
      type: 'direct',
      ingress_node_id: firstId,
      hop_node_ids: '',
      egress_node_id: lastId,
      egress_node_ids: '',
      load_balance: 'round_robin',
      accel_mode: 'none',
      bond_links: 4,
      proxy_protocol: 0,
      offpeak_multiplier: 0,
      transport: 'tls',
      reality_target: '',
      engine: 'realm',
      billing_mode: 'one_way',
      rate_multiplier: 1.0,
      max_port_count: 50,
      port_range: '',
    }
    showLineModal.value = true
  }

  function openEditLineModal(line: TunnelLine) {
    if (!isAdmin.value) return
    editingLineId.value = line.id
    hopPickerNodeId.value = nodes.value[0]?.id || 1
    egressPoolPickerNodeId.value = line.egress_node_id || nodes.value[0]?.id || 1
    egressPoolPickerWeight.value = 100
    egressPoolPickerBackup.value = false
    lineForm.value = {
      name: line.name,
      type: line.type,
      ingress_node_id: line.ingress_node_id,
      hop_node_ids: line.hop_node_ids || '',
      egress_node_id: line.egress_node_id || nodes.value[0]?.id || 1,
      egress_node_ids: line.egress_node_ids || '',
      load_balance: line.load_balance || 'round_robin',
      accel_mode: line.enable_bonding ? 'bonding' : line.enable_mux ? 'mux' : 'none',
      bond_links: line.bond_links || 4,
      proxy_protocol: Number(line.proxy_protocol || 0),
      offpeak_multiplier: Number(line.offpeak_multiplier || 0),
      transport: line.transport || 'tls',
      reality_target: line.reality_target || '',
      engine: line.engine,
      billing_mode: line.billing_mode || 'one_way',
      rate_multiplier: line.rate_multiplier,
      max_port_count: line.max_port_count || 50,
      port_range: line.port_range || '',
    }
    showLineModal.value = true
  }

  // --- 节点新增与编辑 (支持默认出站源 IP、授权出站 IP 白名单与维护模式) ---
  const showNodeModal = ref(false)
  const editingNodeId = ref<number | null>(null)
  const nodeForm = ref({
    name: '',
    connect_ip: '',
    server_ip: '',
    outbound_ip: '',
    allowed_outbound_ips: '',
    maintenance: false,
    port_range: '10000-50000',
    traffic_rate: 1.0,
    quota_gb: 2000,
    used_gb: 0,
    reset_day: 0,
  })

  function openCreateNodeModal() {
    if (!isAdmin.value) return
    editingNodeId.value = null
    nodeForm.value = {
      name: '',
      connect_ip: '',
      server_ip: '',
      outbound_ip: '',
      allowed_outbound_ips: '',
      maintenance: false,
      port_range: '10000-50000',
      traffic_rate: 1.0,
      quota_gb: 2000,
      used_gb: 0,
      reset_day: 0,
    }
    showNodeModal.value = true
  }

  function openEditNodeModal(node: NodeItem) {
    if (!isAdmin.value) return
    editingNodeId.value = node.id
    nodeForm.value = {
      name: node.name,
      connect_ip: node.connect_ip || node.public_host,
      server_ip: node.server_ip,
      outbound_ip: node.outbound_ip || '',
      allowed_outbound_ips: node.allowed_outbound_ips || '',
      maintenance: node.status === 'maintenance',
      port_range: node.port_range,
      traffic_rate: node.traffic_rate,
      quota_gb: Math.round((node.quota_bytes || 0) / GB),
      used_gb: Number(((node.used_bytes || 0) / GB).toFixed(1)),
      reset_day: node.reset_day || 0,
    }
    showNodeModal.value = true
  }

  // --- 多入口高可用与 DNS 自动容灾切换 (IngressFailoverGroup) ---
  const showFailoverModal = ref(false)
  const editingFailoverId = ref<number | null>(null)
  const failoverBackupPickerId = ref<number>(0)
  const reconcilingFailoverId = ref<number | null>(null)
  const failoverForm = ref({
    name: '',
    domain: '',
    record_type: 'A' as 'A' | 'AAAA',
    ttl: 60,
    proxied: false,
    primary_node_id: 1,
    backup_node_ids: '',
    provider: 'cloudflare' as 'cloudflare' | 'dnspod' | 'webhook',
    zone_id: '',
    record_id: '',
    sub_domain: '',
    api_token: '',
    webhook_url: '',
    offline_threshold_sec: 30,
    cooldown_sec: 120,
    auto_failback: true,
    enabled: true,
    has_api_token: false,
  })

  const failoverBackupIds = computed(() => parseAllowedIds(failoverForm.value.backup_node_ids))

  function addFailoverBackupNode() {
    const nid = Number(failoverBackupPickerId.value)
    if (!nid) return
    if (nid === failoverForm.value.primary_node_id) {
      showToast('备用入口节点不能与主入口节点相同')
      return
    }
    if (failoverBackupIds.value.includes(nid)) {
      showToast('该节点已在备用入口队列中')
      return
    }
    failoverForm.value.backup_node_ids = [...failoverBackupIds.value, nid].join(',')
  }

  function removeFailoverBackupNode(idx: number) {
    failoverForm.value.backup_node_ids = failoverBackupIds.value.filter((_, i) => i !== idx).join(',')
  }

  function openCreateFailoverModal() {
    if (!isAdmin.value) return
    editingFailoverId.value = null
    const primaryId = nodes.value[0]?.id || 1
    const secondId = nodes.value.find((n) => n.id !== primaryId)?.id || 0
    failoverBackupPickerId.value = secondId || primaryId
    failoverForm.value = {
      name: '',
      domain: '',
      record_type: 'A',
      ttl: 60,
      proxied: false,
      primary_node_id: primaryId,
      backup_node_ids: secondId ? String(secondId) : '',
      provider: 'cloudflare',
      zone_id: '',
      record_id: '',
      sub_domain: '',
      api_token: '',
      webhook_url: '',
      offline_threshold_sec: 30,
      cooldown_sec: 120,
      auto_failback: true,
      enabled: true,
      has_api_token: false,
    }
    showFailoverModal.value = true
  }

  function openEditFailoverModal(g: IngressFailoverGroupItem) {
    if (!isAdmin.value) return
    editingFailoverId.value = g.id
    failoverBackupPickerId.value = nodes.value.find((n) => n.id !== g.primary_node_id)?.id || g.primary_node_id
    failoverForm.value = {
      name: g.name,
      domain: g.domain,
      record_type: g.record_type || 'A',
      ttl: g.ttl || 60,
      proxied: Boolean(g.proxied),
      primary_node_id: g.primary_node_id,
      backup_node_ids: g.backup_node_ids || '',
      provider: g.provider || 'cloudflare',
      zone_id: g.zone_id || '',
      record_id: g.record_id || '',
      sub_domain: g.sub_domain || '',
      api_token: '',
      webhook_url: g.webhook_url || '',
      offline_threshold_sec: g.offline_threshold_sec ?? 30,
      cooldown_sec: g.cooldown_sec ?? 120,
      auto_failback: Boolean(g.auto_failback),
      enabled: Boolean(g.enabled),
      has_api_token: Boolean(g.has_api_token),
    }
    showFailoverModal.value = true
  }

  async function submitFailoverForm() {
    if (!isAdmin.value) return
    const f = failoverForm.value
    const payload: Record<string, unknown> = {
      name: f.name.trim(),
      domain: f.domain.trim(),
      record_type: f.record_type,
      ttl: Math.max(1, Math.round(Number(f.ttl) || 60)),
      proxied: Boolean(f.proxied),
      primary_node_id: Number(f.primary_node_id) || 0,
      backup_node_ids: f.backup_node_ids.trim(),
      provider: f.provider,
      zone_id: f.zone_id.trim(),
      record_id: f.record_id.trim(),
      sub_domain: f.sub_domain.trim(),
      webhook_url: f.webhook_url.trim(),
      offline_threshold_sec: Math.max(0, Math.round(Number(f.offline_threshold_sec) || 0)),
      cooldown_sec: Math.max(0, Math.round(Number(f.cooldown_sec) || 0)),
      auto_failback: Boolean(f.auto_failback),
      enabled: Boolean(f.enabled),
    }
    if (f.api_token.trim() || !editingFailoverId.value) {
      payload.api_token = f.api_token.trim()
    }
    try {
      if (editingFailoverId.value) {
        await api.adminUpdateDNSFailover(editingFailoverId.value, payload)
        showToast('DNS 容灾组配置已更新')
      } else {
        await api.adminCreateDNSFailover(payload)
        showToast('DNS 容灾组已创建')
      }
      showFailoverModal.value = false
      dnsFailoverList.value = await api.adminListDNSFailover().catch(() => dnsFailoverList.value)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function reconcileFailoverGroup(g: IngressFailoverGroupItem) {
    if (!isAdmin.value) return
    reconcilingFailoverId.value = g.id
    try {
      const res = await api.adminReconcileDNSFailover(g.id)
      const idx = dnsFailoverList.value.findIndex((x) => x.id === g.id)
      if (idx >= 0 && res.group) {
        dnsFailoverList.value[idx] = res.group
      }
      showToast(res.message || '已完成巡检与同步')
    } catch (e: any) {
      showToast(e.message)
    } finally {
      reconcilingFailoverId.value = null
    }
  }

  async function deleteFailoverGroup(g: IngressFailoverGroupItem) {
    if (!isAdmin.value) return
    if (!window.confirm(`确定删除多入口 DNS 容灾组「${g.name}」(${g.domain}) 吗？`)) return
    try {
      await api.adminDeleteDNSFailover(g.id)
      dnsFailoverList.value = dnsFailoverList.value.filter((x) => x.id !== g.id)
      showToast(`已删除容灾组「${g.name}」`)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  const probeResults = ref<Record<number, { tunnel_ms?: number; latencies: Record<string, number>; legs?: ProbeLeg[] }>>({})
  const probingRuleId = ref<number | null>(null)
  const showInstallModal = ref(false)
  const installMode = ref<'systemd' | 'docker'>('systemd')
  const installInfo = ref<{
    node_id: number
    install_cmd: string
    systemd_install: string
    systemd_uninstall: string
    docker_install: string
    docker_uninstall: string
    direct_run?: string
    warnings?: string[]
  } | null>(null)
  const redeemInput = ref('')

  function nodeTrafficPercent(node: NodeItem): number {
    if (!node.quota_bytes || node.quota_bytes <= 0) return 0
    return Math.min(100, Number((((node.used_bytes || 0) / node.quota_bytes) * 100).toFixed(1)))
  }

  function formatUptime(sec: number): string {
    if (!sec || sec <= 0) return '0分钟'
    const days = Math.floor(sec / 86400)
    const hours = Math.floor((sec % 86400) / 3600)
    if (days > 0) return `${days}天 ${hours}小时`
    const mins = Math.floor((sec % 3600) / 60)
    return `${hours}小时 ${mins}分`
  }

  // --- 规则批量导入、导出与批量删除 ---
  const showBatchModal = ref(false)
  const batchFileInput = ref<HTMLInputElement | null>(null)
  const batchForm = ref({
    tunnel_line_id: 1,
    protocol: 'tcp' as 'tcp' | 'udp' | 'both',
    rawText: '业务节点A|0|1.1.1.1:443\n业务节点B|0|8.8.8.8:53',
  })

  const selectedRuleIds = ref<number[]>([])
  const validSelectedRuleIds = computed(() => {
    const visibleSet = new Set(filteredRules.value.map((r) => r.id))
    return selectedRuleIds.value.filter((id) => visibleSet.has(id))
  })
  const allVisibleSelected = computed(
    () =>
      pagedRules.value.length > 0 &&
      pagedRules.value.every((r) => selectedRuleIds.value.includes(r.id)),
  )

  function toggleSelectAllRules(e: Event) {
    const checked = (e.target as HTMLInputElement).checked
    const pageIds = pagedRules.value.map((r) => r.id)
    if (checked) {
      const merged = new Set([...selectedRuleIds.value, ...pageIds])
      selectedRuleIds.value = Array.from(merged)
    } else {
      const pageSet = new Set(pageIds)
      selectedRuleIds.value = selectedRuleIds.value.filter((id) => !pageSet.has(id))
    }
  }

  async function handleBatchDeleteRules() {
    const ids = validSelectedRuleIds.value
    if (ids.length === 0) {
      showToast('请先勾选要删除的规则')
      return
    }
    if (!window.confirm(`确认删除选中的 ${ids.length} 条转发规则吗？`)) {
      return
    }
    try {
      const res = await api.batchDeleteRules(ids)
      const deletedSet = new Set(res.ids || ids)
      rules.value = rules.value.filter((r) => !deletedSet.has(r.id))
      selectedRuleIds.value = selectedRuleIds.value.filter((id) => !deletedSet.has(id))
      showToast(`已批量删除 ${res.deleted} 条规则`)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  function openBatchModal() {
    if (authorizedLines.value.length === 0) {
      showToast('当前账号暂无可用隧道权限')
      return
    }
    batchForm.value = {
      tunnel_line_id: authorizedLines.value[0]?.id || 1,
      protocol: 'tcp',
      rawText: '业务节点A|0|1.1.1.1:443\n业务节点B|0|8.8.8.8:53',
    }
    showBatchModal.value = true
  }

  function parseBatchRuleItems(rawText: string): Array<{
    name: string
    listen_port: number
    port_range?: string
    targets: TargetEndpoint[]
    protocol?: 'tcp' | 'udp' | 'both'
    load_balance?: LoadBalanceStrategy
  }> {
    const trimmed = rawText.trim()
    if (!trimmed) return []
    if (trimmed.startsWith('[')) {
      try {
        const arr = JSON.parse(trimmed)
        if (Array.isArray(arr)) {
          return arr
            .map((item, idx) => {
              if (!item || typeof item !== 'object') return null
              const name = String(item.name || `批量规则-${idx + 1}`).trim()
              const listen_port = Number(item.listen_port) || 0
              let targets: TargetEndpoint[] = []
              if (Array.isArray(item.targets)) {
                targets = item.targets
                  .map((t: any) => ({ address: String(typeof t === 'string' ? t : t?.address || '').trim() }))
                  .filter((t: TargetEndpoint) => Boolean(t.address))
              } else if (typeof item.targets_json === 'string') {
                targets = parseTargets(item.targets_json)
              } else if (typeof item.target === 'string' && item.target.trim()) {
                targets = item.target
                  .split(',')
                  .map((s: string) => ({ address: s.trim() }))
                  .filter((t: TargetEndpoint) => Boolean(t.address))
              }
              if (targets.length === 0) return null
              const proto = ['tcp', 'udp', 'both'].includes(String(item.protocol || '').toLowerCase())
                ? (String(item.protocol).toLowerCase() as 'tcp' | 'udp' | 'both')
                : undefined
              const lb = ['round_robin', 'weighted', 'least_rtt', 'failover', 'random'].includes(
                String(item.load_balance || ''),
              )
                ? (String(item.load_balance) as LoadBalanceStrategy)
                : undefined
              const port_range = item.port_range ? String(item.port_range).trim() : undefined
              return { name, listen_port, port_range, targets, protocol: proto, load_balance: lb }
            })
            .filter(Boolean) as Array<{
            name: string
            listen_port: number
            port_range?: string
            targets: TargetEndpoint[]
            protocol?: 'tcp' | 'udp' | 'both'
            load_balance?: LoadBalanceStrategy
          }>
        }
      } catch {
        // fall through to line parser
      }
    }

    const rows = trimmed
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => Boolean(s) && !s.startsWith('#'))
    return rows
      .map((row, idx) => {
        const sep = row.includes('|') ? '|' : ','
        const parts = row.split(sep).map((s) => s.trim())
        if (parts.length < 2) return null
        const name = parts.length >= 3 ? parts[0] : `批量规则-${idx + 1}`
        const portToken = parts.length >= 3 ? parts[1] : parts[0]
        const isRange = /^\d+\s*-\s*\d+$/.test(portToken || '')
        const listen_port = isRange ? 0 : Number(portToken) || 0
        const port_range = isRange ? portToken.replace(/\s+/g, '') : undefined
        const rawAddr = parts.length >= 3 ? parts[2] : parts[1]
        const targets = (rawAddr || '')
          .split(';')
          .map((a) => ({ address: a.trim() }))
          .filter((t) => Boolean(t.address))
        if (targets.length === 0) return null
        const protoRaw = parts.length >= 4 ? (parts[3] || '').toLowerCase() : ''
        const protocol = ['tcp', 'udp', 'both'].includes(protoRaw)
          ? (protoRaw as 'tcp' | 'udp' | 'both')
          : undefined
        return { name, listen_port, port_range, targets, protocol }
      })
      .filter(Boolean) as Array<{
      name: string
      listen_port: number
      port_range?: string
      targets: TargetEndpoint[]
      protocol?: 'tcp' | 'udp' | 'both'
    }>
  }

  function handleBatchFileSelect(e: Event) {
    const input = e.target as HTMLInputElement
    const file = input.files?.[0]
    if (!file) return
    if (file.size > 1024 * 1024) {
      showToast('导入文件大小不能超过 1MB')
      input.value = ''
      return
    }
    const reader = new FileReader()
    reader.onload = () => {
      batchForm.value.rawText = String(reader.result || '')
      showToast(`已读取文件 ${sanitizeExportField(file.name, 80)}`)
    }
    reader.readAsText(file)
    input.value = ''
  }

  async function submitBatchRules() {
    if (!userHasTunnel(user.value, batchForm.value.tunnel_line_id)) {
      showToast('无权在该隧道下导入规则')
      return
    }
    const items = parseBatchRuleItems(batchForm.value.rawText)
    if (items.length === 0) {
      showToast('请输入有效规则')
      return
    }
    try {
      const created = await api.batchCreateRules({
        tunnel_line_id: batchForm.value.tunnel_line_id,
        protocol: batchForm.value.protocol,
        items,
      })
      showBatchModal.value = false
      showToast(`成功批量导入 ${created.length} 条规则`)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  function downloadSafeCSV(filename: string, headers: string[], rows: unknown[][]) {
    const safeName = sanitizeDownloadFilename(filename, 'export.csv')
    const csvLines = [
      headers.map((h) => sanitizeCSVCell(h, 64)).join(','),
      ...rows.map((row) => row.map((cell) => sanitizeCSVCell(cell, 512)).join(',')),
    ]
    const blob = new Blob(['\uFEFF' + csvLines.join('\r\n')], {
      type: 'text/csv;charset=utf-8',
    })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = safeName
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  }

  function exportRulesToClipboard() {
    const source =
      validSelectedRuleIds.value.length > 0
        ? filteredRules.value.filter((r) => validSelectedRuleIds.value.includes(r.id))
        : filteredRules.value
    const text = source
      .map((r) => {
        const addrs = parseTargets(r.targets_json)
          .map((t) => sanitizeExportField(t.address, 255))
          .filter(Boolean)
          .join(';')
        const safeName = sanitizeExportField(r.name, 64)
        const safeProto = sanitizeExportField(r.protocol || 'tcp', 16)
        return `${safeName}|${Number(r.listen_port) || 0}|${addrs}|${safeProto}`
      })
      .join('\n')
    copyConnectAddr(text)
    showToast(`已安全导出 ${source.length} 条规则到剪贴板`)
  }

  function exportRulesToCSV() {
    const source =
      validSelectedRuleIds.value.length > 0
        ? filteredRules.value.filter((r) => validSelectedRuleIds.value.includes(r.id))
        : filteredRules.value
    if (source.length === 0) {
      showToast('当前没有可导出的规则')
      return
    }
    downloadSafeCSV(
      `zachary-rules-${new Date().toISOString().slice(0, 10)}.csv`,
      ['ID', '规则名称', '协议', '入口端口', '目标地址', '状态', '计费流量'],
      source.map((r) => [
        r.id,
        r.name,
        r.protocol,
        r.listen_port,
        parseTargets(r.targets_json).map((t) => t.address).join(';'),
        r.status,
        formatBytes(r.billed_bytes),
      ]),
    )
    showToast(`已导出 ${source.length} 条规则 CSV 文件`)
  }

  // --- 角色管理 (管理员：角色决定可用隧道) ---
  const showRoleModal = ref(false)
  const editingRoleId = ref<number | null>(null)
  const roleForm = ref({
    id: 0,
    name: '',
    description: '',
    tunnelIds: [] as number[],
  })

  function openCreateRoleModal() {
    if (!isAdmin.value) return
    editingRoleId.value = null
    roleForm.value = {
      id: 0,
      name: '',
      description: '',
      tunnelIds: lines.value[0] ? [lines.value[0].id] : [],
    }
    showRoleModal.value = true
  }

  function openEditRoleModal(rg: RoleGroup) {
    if (!isAdmin.value) return
    editingRoleId.value = rg.id
    roleForm.value = {
      id: rg.id,
      name: rg.name,
      description: rg.description || '',
      tunnelIds: parseAllowedIds(rg.allowed_tunnels),
    }
    showRoleModal.value = true
  }

  async function submitRoleForm() {
    if (!isAdmin.value) return
    if (!roleForm.value.name.trim()) {
      showToast('请输入角色名称')
      return
    }
    const allowedStr = roleForm.value.tunnelIds.join(',')
    try {
      if (editingRoleId.value) {
        await api.adminUpdateRole(editingRoleId.value, {
          name: roleForm.value.name.trim(),
          description: roleForm.value.description.trim(),
          allowed_tunnels: allowedStr,
        })
        showToast('角色已更新，绑定该角色的套餐与用户隧道权限已同步')
      } else {
        await api.adminCreateRole({
          name: roleForm.value.name.trim(),
          description: roleForm.value.description.trim(),
          allowed_tunnels: allowedStr,
        })
        showToast('角色已创建')
      }
      showRoleModal.value = false
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function deleteRoleGroup(rg: RoleGroup) {
    if (!isAdmin.value) return
    try {
      await api.adminDeleteRole(rg.id)
      showToast(`已删除角色「${rg.name}」`)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  // --- 套餐管理 (管理员：套餐绑定角色) ---
  const showPlanModal = ref(false)
  const editingPlanId = ref<number | null>(null)
  const planForm = ref({
    id: 0,
    name: '',
    price_yuan: 19.9,
    duration_days: 30,
    quota_gb: 200,
    max_rules: 10,
    speed_mbps: 200,
    role_group_id: 1,
    monthly_reset: false,
  })

  function openCreatePlanModal() {
    if (!isAdmin.value) return
    editingPlanId.value = null
    planForm.value = {
      id: 0,
      name: '',
      price_yuan: 29.9,
      duration_days: 30,
      quota_gb: 300,
      max_rules: 15,
      speed_mbps: 300,
      role_group_id: rolesList.value[0]?.id || 1,
      monthly_reset: false,
    }
    showPlanModal.value = true
  }

  function openEditPlanModal(p: Plan) {
    if (!isAdmin.value) return
    editingPlanId.value = p.id
    planForm.value = {
      id: p.id,
      name: p.name,
      price_yuan: Number(((p.price_cents || 0) / 100).toFixed(2)),
      duration_days: p.duration_days || 30,
      quota_gb: Math.round((p.quota_bytes || 0) / GB),
      max_rules: p.max_rules || 10,
      speed_mbps: p.speed_mbps || 100,
      role_group_id: p.role_group_id || rolesList.value[0]?.id || 1,
      monthly_reset: Boolean(p.monthly_reset),
    }
    showPlanModal.value = true
  }

  async function submitPlanForm() {
    if (!isAdmin.value) return
    if (!planForm.value.name.trim()) {
      showToast('请输入套餐名称')
      return
    }
    const payload = {
      name: planForm.value.name.trim(),
      price_cents: Math.round((Number(planForm.value.price_yuan) || 0) * 100),
      duration_days: Math.max(1, Number(planForm.value.duration_days) || 30),
      quota_bytes: Math.max(1, Number(planForm.value.quota_gb) || 100) * GB,
      max_rules: Math.max(1, Number(planForm.value.max_rules) || 10),
      speed_mbps: Math.max(10, Number(planForm.value.speed_mbps) || 100),
      role_group_id: Number(planForm.value.role_group_id) || 1,
      monthly_reset: Boolean(planForm.value.monthly_reset),
    }
    try {
      if (editingPlanId.value) {
        await api.adminUpdatePlan(editingPlanId.value, payload)
        showToast('套餐配置与绑定角色已更新')
      } else {
        await api.adminCreatePlan(payload)
        showToast('新增套餐成功')
      }
      showPlanModal.value = false
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function deletePlanItem(p: Plan) {
    if (!isAdmin.value) return
    try {
      await api.adminDeletePlan(p.id)
      showToast(`已删除套餐「${p.name}」`)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  // --- 用户与套餐/角色分配管理 (管理员) ---
  const showUserModal = ref(false)
  const editingUserId = ref<number | null>(null)
  const userForm = ref({
    id: 0,
    email: '',
    password: '',
    role: 'user' as 'admin' | 'user',
    plan_id: 1,
    role_group_id: 1,
    quota_gb: 100,
    used_gb: 0,
    balance_yuan: 0,
    max_rules: 20,
    speed_mbps: 100,
    monthly_reset: false,
    expire_at: '',
  })

  function formatDateInput(iso?: string): string {
    if (!iso || iso.startsWith('0001-')) return ''
    const d = new Date(iso)
    if (Number.isNaN(d.getTime())) return ''
    const yyyy = d.getFullYear()
    const mm = String(d.getMonth() + 1).padStart(2, '0')
    const dd = String(d.getDate()).padStart(2, '0')
    return `${yyyy}-${mm}-${dd}`
  }

  function formatDateDisplay(iso?: string): string {
    const s = formatDateInput(iso)
    return s || '-'
  }

  function isUserExpired(u?: User | null): boolean {
    if (!u || u.role === 'admin' || !u.expire_at || u.expire_at.startsWith('0001-')) return false
    const d = new Date(u.expire_at)
    if (Number.isNaN(d.getTime())) return false
    return d.getTime() < Date.now()
  }

  function onUserPlanChange() {
    const p = plans.value.find((x) => x.id === Number(userForm.value.plan_id))
    if (p) {
      if (p.role_group_id) userForm.value.role_group_id = p.role_group_id
      userForm.value.quota_gb = Math.round((p.quota_bytes || 0) / GB)
      userForm.value.max_rules = p.max_rules
      userForm.value.speed_mbps = p.speed_mbps
      userForm.value.monthly_reset = Boolean(p.monthly_reset)
    }
  }

  function openCreateUserModal() {
    if (!isAdmin.value) return
    editingUserId.value = null
    const defPlan = plans.value[0]
    const nextMonth = new Date(Date.now() + (defPlan?.duration_days || 30) * 86400000)
    userForm.value = {
      id: 0,
      email: '',
      password: '',
      role: 'user',
      plan_id: defPlan?.id || 1,
      role_group_id: defPlan?.role_group_id || siteConfig.value.default_role_group_id || rolesList.value[0]?.id || 1,
      quota_gb: defPlan ? Math.round(defPlan.quota_bytes / GB) : siteConfig.value.default_quota_gb || 20,
      used_gb: 0,
      balance_yuan: 0,
      max_rules: defPlan ? defPlan.max_rules : siteConfig.value.default_max_rules || 5,
      speed_mbps: defPlan ? defPlan.speed_mbps : siteConfig.value.default_speed_mbps || 100,
      monthly_reset: Boolean(defPlan?.monthly_reset),
      expire_at: formatDateInput(nextMonth.toISOString()),
    }
    showUserModal.value = true
  }

  function openEditUserModal(u: User) {
    if (!isAdmin.value) return
    editingUserId.value = u.id
    userForm.value = {
      id: u.id,
      email: u.email,
      password: '',
      role: u.role,
      plan_id: u.plan_id || 0,
      role_group_id: u.role_group_id || rolesList.value[0]?.id || 1,
      quota_gb: Math.round(u.quota_bytes / GB),
      used_gb: Number(((u.used_bytes || 0) / GB).toFixed(1)),
      balance_yuan: Number(((u.balance_cents || 0) / 100).toFixed(2)),
      max_rules: u.max_rules,
      speed_mbps: u.speed_mbps,
      monthly_reset: Boolean(u.monthly_reset),
      expire_at: formatDateInput(u.expire_at),
    }
    showUserModal.value = true
  }

  async function submitUserEdit() {
    if (!isAdmin.value) return
    const rg = getRoleById(userForm.value.role_group_id)
    const allowedStr = userForm.value.role === 'admin' ? '*' : rg ? rg.allowed_tunnels : ''
    try {
      if (editingUserId.value) {
        await api.adminUpdateUser(userForm.value.id, {
          role: userForm.value.role,
          plan_id: Number(userForm.value.plan_id) || 0,
          role_group_id: Number(userForm.value.role_group_id) || 1,
          quota_bytes: Math.max(0, Number(userForm.value.quota_gb) || 0) * GB,
          used_bytes: Math.round(Math.max(0, Number(userForm.value.used_gb) || 0) * GB),
          balance_cents: Math.round(Math.max(0, Number(userForm.value.balance_yuan) || 0) * 100),
          max_rules: userForm.value.max_rules,
          speed_mbps: userForm.value.speed_mbps,
          monthly_reset: Boolean(userForm.value.monthly_reset),
          allowed_tunnels: allowedStr,
          expire_at: userForm.value.expire_at ? userForm.value.expire_at.trim() : undefined,
          password: userForm.value.password || undefined,
        })
        showToast('用户的套餐、角色、配额与到期时间已保存')
      } else {
        if (!userForm.value.email || !userForm.value.password) {
          showToast('请填写账号邮箱与登录密码')
          return
        }
        await api.adminCreateUser({
          email: userForm.value.email,
          password: userForm.value.password,
          role: userForm.value.role,
          plan_id: Number(userForm.value.plan_id) || 0,
          role_group_id: Number(userForm.value.role_group_id) || 1,
          quota_bytes: Math.max(0, Number(userForm.value.quota_gb) || 0) * GB,
          max_rules: userForm.value.max_rules,
          speed_mbps: userForm.value.speed_mbps,
          monthly_reset: Boolean(userForm.value.monthly_reset),
          allowed_tunnels: allowedStr,
          expire_at: userForm.value.expire_at ? userForm.value.expire_at.trim() : undefined,
        })
        showToast('新增用户成功')
      }
      showUserModal.value = false
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function resetUserTraffic(u: User) {
    if (!isAdmin.value) return
    try {
      await api.adminResetUserTraffic(u.id)
      showToast(`已重置 ${u.email} 的已用流量`)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function resetUserSubscriptionAdmin(u: User) {
    if (!isAdmin.value) return
    if (
      !window.confirm(
        `确定重置用户 ${u.email} 的订阅吗？\n这将清零已用流量、按绑定套餐刷新到期时间与配额，并自动恢复因流量超额暂停的转发规则。`,
      )
    ) {
      return
    }
    try {
      await api.adminResetUserSubscription(u.id)
      showToast(`已重置 ${u.email} 的订阅周期与已用流量`)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function resetUserSubTokenAdmin(u: User) {
    if (!isAdmin.value) return
    if (!window.confirm(`确定重置用户 ${u.email} 的订阅链接吗？重置后旧订阅链接将立即失效。`)) {
      return
    }
    try {
      const res = await api.adminResetUserSubToken(u.id)
      u.sub_token = res.sub_token
      if (user.value && user.value.id === u.id) {
        user.value.sub_token = res.sub_token
      }
      showToast(`已重置 ${u.email} 的订阅链接`)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  // 管理员重置用户密码弹窗
  const showAdminResetPwdModal = ref(false)
  const adminResetPwdTarget = ref<User | null>(null)
  const adminResetPwdInput = ref('')
  const adminResetPwdResult = ref('')
  const adminResetPwdError = ref('')

  function openAdminResetPwdModal(u: User) {
    if (!isAdmin.value) return
    adminResetPwdTarget.value = u
    adminResetPwdInput.value = ''
    adminResetPwdResult.value = ''
    adminResetPwdError.value = ''
    showAdminResetPwdModal.value = true
  }

  async function submitAdminResetPwd(randomGenerate = false) {
    if (!isAdmin.value || !adminResetPwdTarget.value) return
    adminResetPwdError.value = ''
    const customPw = randomGenerate ? '' : adminResetPwdInput.value.trim()
    if (!randomGenerate && (customPw.length < 8 || customPw.length > 72)) {
      adminResetPwdError.value = '自定义新密码长度需为 8-72 位，或直接点击「随机生成并重置」'
      return
    }
    try {
      const res = await api.adminResetUserPassword(adminResetPwdTarget.value.id, customPw)
      if (res.token && user.value?.id === adminResetPwdTarget.value.id) {
        localStorage.setItem('nexus_token', res.token)
        token.value = res.token
      }
      adminResetPwdResult.value = res.password
      adminResetPwdInput.value = ''
      try {
        await navigator.clipboard.writeText(res.password)
        showToast('密码已重置并复制到剪贴板，该用户旧登录会话已失效')
      } catch {
        showToast(res.message || '密码已重置')
      }
    } catch (e: any) {
      adminResetPwdError.value = e.message || '重置密码失败'
    }
  }

  async function toggleUserBan(u: User) {
    if (!isAdmin.value) return
    try {
      const nextStatus = u.status === 'active' ? 'banned' : 'active'
      await api.adminUpdateUser(u.id, { status: nextStatus })
      showToast(nextStatus === 'banned' ? `已封禁 ${u.email}` : `已解封 ${u.email}`)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function deleteUserAccount(u: User) {
    if (!isAdmin.value || u.role === 'admin') return
    try {
      await api.adminDeleteUser(u.id)
      showToast(`已删除用户 ${u.email}`)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  // --- 系统设置 (管理员) ---
  const settingsForm = ref({
    site_name: 'Zachary Panel',
    site_logo: 'ZP',
    announcement: '',
    allow_register: false,
    default_quota_gb: 20,
    default_max_rules: 5,
    default_speed_mbps: 100,
    default_role_group_id: 1,
    payment_enabled: false,
    epay_url: '',
    epay_pid: '',
    epay_key: '',
    usdt_address: '',
    usdt_webhook_secret: '',
    recharge_notice: '',
    notify_telegram_bot_token: '',
    notify_telegram_chat_id: '',
    notify_webhook_url: '',
    notify_on_node_events: false,
    notify_on_quota_events: false,
    notify_on_ticket_events: false,
    affiliate_enabled: true,
    affiliate_commission_rate: 10,
    affiliate_min_withdraw_yuan: 10,
    offpeak_enabled: false,
    offpeak_start: '00:00',
    offpeak_end: '08:00',
    offpeak_multiplier: 0.5,
    offpeak_timezone: 'Asia/Shanghai',
  })

  function syncSettingsForm() {
    settingsForm.value = {
      site_name: siteConfig.value.site_name,
      site_logo: siteConfig.value.site_logo,
      announcement: siteConfig.value.announcement,
      allow_register: siteConfig.value.allow_register,
      default_quota_gb: siteConfig.value.default_quota_gb ?? 20,
      default_max_rules: siteConfig.value.default_max_rules ?? 5,
      default_speed_mbps: siteConfig.value.default_speed_mbps ?? 100,
      default_role_group_id: siteConfig.value.default_role_group_id || rolesList.value[0]?.id || 1,
      payment_enabled: !!siteConfig.value.payment_enabled,
      epay_url: siteConfig.value.epay_url || '',
      epay_pid: siteConfig.value.epay_pid || '',
      epay_key: siteConfig.value.epay_key || '',
      usdt_address: siteConfig.value.usdt_address || '',
      usdt_webhook_secret: siteConfig.value.usdt_webhook_secret || '',
      recharge_notice: siteConfig.value.recharge_notice || '',
      notify_telegram_bot_token: siteConfig.value.notify_telegram_bot_token || '',
      notify_telegram_chat_id: siteConfig.value.notify_telegram_chat_id || '',
      notify_webhook_url: siteConfig.value.notify_webhook_url || '',
      notify_on_node_events: !!siteConfig.value.notify_on_node_events,
      notify_on_quota_events: !!siteConfig.value.notify_on_quota_events,
      notify_on_ticket_events: !!siteConfig.value.notify_on_ticket_events,
      affiliate_enabled: siteConfig.value.affiliate_enabled ?? true,
      affiliate_commission_rate: siteConfig.value.affiliate_commission_rate ?? 10,
      affiliate_min_withdraw_yuan: Number(((siteConfig.value.affiliate_min_withdraw_cents ?? 1000) / 100).toFixed(2)),
      offpeak_enabled: !!siteConfig.value.offpeak_enabled,
      offpeak_start: siteConfig.value.offpeak_start || '00:00',
      offpeak_end: siteConfig.value.offpeak_end || '08:00',
      offpeak_multiplier: siteConfig.value.offpeak_multiplier ?? 0.5,
      offpeak_timezone: siteConfig.value.offpeak_timezone || 'Asia/Shanghai',
    }
  }

  async function saveSystemSettings() {
    if (!isAdmin.value) return
    const defRole = getRoleById(settingsForm.value.default_role_group_id)
    try {
      const updated = await api.adminUpdateSettings({
        site_name: settingsForm.value.site_name.trim() || 'Zachary Panel',
        site_logo: settingsForm.value.site_logo.trim() || 'ZP',
        announcement: settingsForm.value.announcement.trim(),
        allow_register: settingsForm.value.allow_register,
        default_quota_gb: Number(settingsForm.value.default_quota_gb) || 20,
        default_max_rules: Number(settingsForm.value.default_max_rules) || 5,
        default_speed_mbps: Number(settingsForm.value.default_speed_mbps) || 100,
        default_role_group_id: Number(settingsForm.value.default_role_group_id) || 1,
        default_tunnels: defRole ? defRole.allowed_tunnels : siteConfig.value.default_tunnels,
        payment_enabled: settingsForm.value.payment_enabled,
        epay_url: settingsForm.value.epay_url.trim(),
        epay_pid: settingsForm.value.epay_pid.trim(),
        epay_key: settingsForm.value.epay_key.trim(),
        usdt_address: settingsForm.value.usdt_address.trim(),
        usdt_webhook_secret: settingsForm.value.usdt_webhook_secret.trim(),
        recharge_notice: settingsForm.value.recharge_notice.trim(),
        notify_telegram_bot_token: settingsForm.value.notify_telegram_bot_token.trim(),
        notify_telegram_chat_id: settingsForm.value.notify_telegram_chat_id.trim(),
        notify_webhook_url: settingsForm.value.notify_webhook_url.trim(),
        notify_on_node_events: settingsForm.value.notify_on_node_events,
        notify_on_quota_events: settingsForm.value.notify_on_quota_events,
        notify_on_ticket_events: settingsForm.value.notify_on_ticket_events,
        affiliate_enabled: settingsForm.value.affiliate_enabled,
        affiliate_commission_rate: Math.max(0, Math.min(50, Number(settingsForm.value.affiliate_commission_rate) || 0)),
        affiliate_min_withdraw_cents: Math.round(Math.max(1, Number(settingsForm.value.affiliate_min_withdraw_yuan) || 10) * 100),
        offpeak_enabled: settingsForm.value.offpeak_enabled,
        offpeak_start: settingsForm.value.offpeak_start.trim() || '00:00',
        offpeak_end: settingsForm.value.offpeak_end.trim() || '08:00',
        offpeak_multiplier: Math.max(0, Number(settingsForm.value.offpeak_multiplier) || 0),
        offpeak_timezone: settingsForm.value.offpeak_timezone.trim() || 'Asia/Shanghai',
      })
      siteConfig.value = updated
      document.title = siteConfig.value.site_name
      showToast('面板基础、闲时倍率、支付、分销与告警配置已保存')
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function sendTestNotify() {
    if (!isAdmin.value) return
    await saveSystemSettings()
    try {
      const res = await api.adminTestNotify()
      showToast(res.message || '测试通知已发送')
    } catch (e: any) {
      showToast(e.message)
    }
  }

  const auditFilterAction = ref('all')
  const auditSearchQuery = ref('')
  const debouncedAuditSearch = useDebouncedRef(auditSearchQuery, 220)
  const auditPage = ref(1)
  const auditPageSize = ref(20)

  const filteredAuditLogs = computed(() => {
    const q = debouncedAuditSearch.value.trim().toLowerCase()
    return auditLogsList.value.filter((item) => {
      if (auditFilterAction.value !== 'all' && item.action !== auditFilterAction.value) return false
      if (q) {
        const hay = `${item.user_email || ''} ${item.action || ''} ${item.target || ''} ${item.detail || ''} ${item.client_ip || item.ip || ''}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  })

  const auditTotalPages = computed(() => Math.max(1, Math.ceil(filteredAuditLogs.value.length / auditPageSize.value)))
  const pagedAuditLogs = computed(() => {
    const p = Math.min(auditPage.value, auditTotalPages.value)
    const start = (p - 1) * auditPageSize.value
    return filteredAuditLogs.value.slice(start, start + auditPageSize.value)
  })
  watch([debouncedAuditSearch, auditFilterAction, auditPageSize], () => {
    auditPage.value = 1
  })

  async function refreshAuditLogs() {
    if (!isAdmin.value) return
    try {
      auditLogsList.value = await api.adminListAuditLogs()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function downloadSQLiteBackup() {
    if (!isAdmin.value) return
    try {
      const filename = await api.adminDownloadSQLiteBackup()
      showToast(`已生成并下载 SQLite 热备快照 ${filename}`)
      await refreshAuditLogs()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  const quotaPercent = computed(() => {
    if (!user.value || !user.value.quota_bytes) return 0
    return Math.min(100, Number(((user.value.used_bytes / user.value.quota_bytes) * 100).toFixed(1)))
  })

  // 修改密码与双因素认证 (2FA)
  const showPasswordModal = ref(false)
  const pwdForm = ref({ old: '', next: '', confirm: '' })
  const pwdError = ref('')
  const totpInput = ref('')
  const totpRequired = ref(false)
  const totpSetupData = ref<{ secret: string; otpauth_url: string } | null>(null)
  const totpVerifyInput = ref('')
  const totpDisableInput = ref('')
  const generatedAdminAPIKey = ref('')

  function openPasswordModal() {
    pwdForm.value = { old: '', next: '', confirm: '' }
    pwdError.value = ''
    totpSetupData.value = null
    totpVerifyInput.value = ''
    totpDisableInput.value = ''
    showPasswordModal.value = true
  }

  async function handleStartTOTPSetup() {
    try {
      totpSetupData.value = await api.setupTOTP()
      totpVerifyInput.value = ''
      showToast('已生成 2FA 密钥，请使用身份验证器扫描或输入密钥后填写 6 位验证码')
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function handleConfirmEnableTOTP() {
    if (!totpVerifyInput.value.trim()) {
      showToast('请输入身份验证器显示的 6 位动态验证码')
      return
    }
    try {
      const res = await api.enableTOTP(totpVerifyInput.value.trim())
      if (user.value) user.value.totp_enabled = true
      totpSetupData.value = null
      totpVerifyInput.value = ''
      showToast(res.message)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function handleConfirmDisableTOTP() {
    if (!totpDisableInput.value.trim()) {
      showToast('请输入当前登录密码或 6 位 2FA 验证码以确认关闭')
      return
    }
    const v = totpDisableInput.value.trim()
    const payload = /^\d{6}$/.test(v) ? { code: v } : { password: v }
    try {
      const res = await api.disableTOTP(payload)
      if (user.value) user.value.totp_enabled = false
      totpDisableInput.value = ''
      totpSetupData.value = null
      showToast(res.message)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function generateAdminAPIKey() {
    if (!isAdmin.value) return
    try {
      const res = await api.adminGenerateAPIKey()
      generatedAdminAPIKey.value = res.api_key
      siteConfig.value.admin_api_key_prefix = res.admin_api_key_prefix
      try {
        await navigator.clipboard.writeText(res.api_key)
        showToast('管理 API Key 已生成并复制到剪贴板')
      } catch {
        showToast(res.message)
      }
      await refreshAuditLogs()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function revokeAdminAPIKey() {
    if (!isAdmin.value) return
    if (!window.confirm('确定吊销当前管理 API Key 吗？吊销后外部系统的调用将立即失效。')) {
      return
    }
    try {
      const res = await api.adminRevokeAPIKey()
      generatedAdminAPIKey.value = ''
      siteConfig.value.admin_api_key_prefix = ''
      showToast(res.message)
      await refreshAuditLogs()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function submitChangePassword() {
    pwdError.value = ''
    if (pwdForm.value.next.length < 8 || pwdForm.value.next.length > 72) {
      pwdError.value = '新密码长度需为 8-72 位'
      return
    }
    if (pwdForm.value.next !== pwdForm.value.confirm) {
      pwdError.value = '两次输入的新密码不一致'
      return
    }
    try {
      const res = await api.changePassword(pwdForm.value.old, pwdForm.value.next)
      localStorage.setItem('nexus_token', res.token)
      token.value = res.token
      showPasswordModal.value = false
      showToast(res.message || '密码已修改')
    } catch (e: any) {
      pwdError.value = e.message || '修改失败'
    }
  }

  async function handleAuth() {
    authError.value = ''
    try {
      const res = isRegisterMode.value
        ? await api.register(emailInput.value.trim(), passwordInput.value, inviteCodeInput.value.trim())
        : await api.login(emailInput.value.trim(), passwordInput.value, totpInput.value.trim())
      passwordInput.value = ''
      totpInput.value = ''
      totpRequired.value = false
      isRegisterMode.value = false
      localStorage.setItem('nexus_token', res.token)
      token.value = res.token
      user.value = res.user
      if (res.user.role !== 'admin' && ['lines', 'nodes', 'roles', 'users', 'settings'].includes(activeTab.value)) {
        activeTab.value = 'dashboard'
      }
      await refreshAll()
    } catch (e: any) {
      if (e?.totp_required) {
        totpRequired.value = true
      }
      authError.value = e.message || (isRegisterMode.value ? '注册失败' : '登录失败')
    }
  }

  function logout() {
    localStorage.removeItem('nexus_token')
    token.value = null
    user.value = null
  }

  const hourlyStats = ref<Array<{ hour_bucket: string; upload_bytes: number; down_bytes: number; billed_bytes: number }>>([])
  const globalHourlyStats = ref<Array<{ hour_bucket: string; upload_bytes: number; down_bytes: number; billed_bytes: number }>>([])
  const chartViewScope = ref<'global' | 'personal'>('global')
  const topUsers = ref<Array<{ id: number; email: string; used_bytes: number; quota_bytes: number; plan_id: number }>>([])
  const topNodes = ref<Array<{ id: number; name: string; used_bytes: number; quota_bytes: number; status: string }>>([])

  const activeHourlySeries = computed(() => {
    if (isAdmin.value && chartViewScope.value === 'global' && globalHourlyStats.value.length > 0) {
      return globalHourlyStats.value
    }
    return hourlyStats.value
  })

  const maxHourlyBilled = computed(() => {
    let max = 1
    for (const pt of activeHourlySeries.value) {
      const val = Math.max(pt.billed_bytes || 0, (pt.upload_bytes || 0) + (pt.down_bytes || 0))
      if (val > max) max = val
    }
    return max
  })

  const total24hBilled = computed(() =>
    activeHourlySeries.value.reduce((acc, pt) => acc + (pt.billed_bytes || 0), 0),
  )

  async function refreshAll() {
    try {
      const cfg = await api.getSiteConfig().catch(() => null)
      if (cfg) {
        siteConfig.value = cfg
        document.title = cfg.site_name || 'Zachary Panel'
        if (!cfg.allow_register) {
          isRegisterMode.value = false
        } else if (!token.value && inviteCodeInput.value) {
          isRegisterMode.value = true
        }
      }
    } catch {
      // ignore
    }
    if (!token.value) return
    try {
      const [dash, nodeList, lineList, planList, roleList, affOv] = await Promise.all([
        api.getDashboard(),
        api.getNodes(),
        api.getLines(),
        api.getPlans(),
        api.getRoles().catch(() => []),
        api.getAffiliateOverview().catch(() => null),
      ])
      user.value = dash.user
      hourlyStats.value = dash.hourly_stats || []
      globalHourlyStats.value = dash.global_hourly_stats || []
      topUsers.value = dash.top_users || []
      topNodes.value = dash.top_nodes || []
      nodes.value = nodeList
      lines.value = lineList
      plans.value = planList
      rolesList.value = roleList
      if (affOv) {
        affiliateOverview.value = affOv
      }
      if (dash.user.role === 'admin') {
        const [ruleList, uList, adminCfg, rcList, ordList, aLogs, cpList, wdList, tkList, foList] = await Promise.all([
          api.getRules({ all: true }),
          api.adminListUsers().catch(() => []),
          api.adminGetSettings().catch(() => null),
          api.adminListRedeemCodes().catch(() => []),
          api.getOrders({ all: true }).catch(() => []),
          api.adminListAuditLogs().catch(() => []),
          api.adminListCoupons().catch(() => []),
          api.adminListWithdrawals().catch(() => []),
          api.adminListTickets().catch(() => []),
          api.adminListDNSFailover().catch(() => []),
        ])
        rules.value = ruleList
        usersList.value = uList
        redeemCodesList.value = rcList
        ordersList.value = ordList
        auditLogsList.value = aLogs
        couponsList.value = cpList
        adminWithdrawalsList.value = wdList
        ticketsList.value = tkList
        dnsFailoverList.value = foList
        if (adminCfg) {
          siteConfig.value = adminCfg
          syncSettingsForm()
        }
      } else {
        const [ruleList, ordList, tkList] = await Promise.all([
          api.getRules(),
          api.getOrders().catch(() => []),
          api.listTickets().catch(() => []),
        ])
        rules.value = ruleList
        ordersList.value = ordList
        ticketsList.value = tkList
        if (['lines', 'nodes', 'roles', 'users', 'settings'].includes(activeTab.value)) {
          activeTab.value = 'dashboard'
        }
      }
    } catch (e: any) {
      if (String(e.message).includes('401')) logout()
    }
  }

  async function submitRule() {
    const targets: TargetEndpoint[] = ruleForm.value.targetsText
      .split('\n')
      .map((s) => parseTargetLine(s))
      .filter(Boolean) as TargetEndpoint[]

    const tun = getTunnelById(ruleForm.value.tunnel_line_id) || authorizedLines.value[0]
    if (!ruleForm.value.name || targets.length === 0 || !tun) {
      showToast('请填写完整信息')
      return
    }
    if (!userHasTunnel(user.value, tun.id)) {
      showToast('禁止越权使用未授权的隧道')
      return
    }

    const matchDomains = ruleForm.value.protocol === 'tcp' ? ruleForm.value.match_domains.trim() : ''
    const proxyProto = ruleForm.value.protocol === 'udp' ? 0 : Number(ruleForm.value.proxy_protocol || 0)
    const outboundIP = ruleForm.value.outbound_ip.trim()
    const ruleQuotaBytes = Math.round(Math.max(0, Number(ruleForm.value.rule_quota_gb) || 0) * GB)
    const dailyQuotaBytes = Math.round(Math.max(0, Number(ruleForm.value.daily_quota_gb) || 0) * GB)

    try {
      if (editingRuleId.value) {
        await api.updateRule(editingRuleId.value, {
          name: ruleForm.value.name,
          tunnel_line_id: tun.id,
          protocol: ruleForm.value.protocol,
          listen_port: Number(ruleForm.value.listen_port) || 0,
          load_balance: ruleForm.value.load_balance,
          targets,
          speed_mbps: Number(ruleForm.value.speed_mbps) || 0,
          access_mode: ruleForm.value.access_mode,
          access_cidrs: ruleForm.value.access_cidrs.trim(),
          match_domains: matchDomains,
          proxy_protocol: proxyProto,
          outbound_ip: outboundIP,
          rule_quota_bytes: ruleQuotaBytes,
          daily_quota_bytes: dailyQuotaBytes,
        })
        showToast('修改已保存')
      } else {
        await api.createRule({
          name: ruleForm.value.name,
          mode: tun.type === 'encrypt' ? 'tunnel' : 'direct',
          ingress_node_id: tun.ingress_node_id,
          tunnel_line_id: tun.id,
          engine: tun.engine,
          protocol: ruleForm.value.protocol,
          listen_port: Number(ruleForm.value.listen_port) || 0,
          load_balance: ruleForm.value.load_balance,
          targets,
          speed_mbps: Number(ruleForm.value.speed_mbps) || 0,
          access_mode: ruleForm.value.access_mode,
          access_cidrs: ruleForm.value.access_cidrs.trim(),
          match_domains: matchDomains,
          proxy_protocol: proxyProto,
          outbound_ip: outboundIP,
          rule_quota_bytes: ruleQuotaBytes,
          daily_quota_bytes: dailyQuotaBytes,
        })
        showToast('创建成功')
      }
      showRuleModal.value = false
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function handleToggleRule(rule: ForwardRule) {
    try {
      const updated = await api.toggleRule(rule.id)
      rule.enabled = updated.enabled
      rule.status = updated.status
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function handleProbeRule(rule: ForwardRule) {
    probingRuleId.value = rule.id
    try {
      const res = await api.probeRule(rule.id)
      probeResults.value[rule.id] = res
    } catch (e: any) {
      showToast(e.message)
    } finally {
      probingRuleId.value = null
    }
  }

  async function handleDeleteRule(id: number) {
    try {
      await api.deleteRule(id)
      rules.value = rules.value.filter((r) => r.id !== id)
      selectedRuleIds.value = selectedRuleIds.value.filter((rid) => rid !== id)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function submitLine() {
    if (!isAdmin.value) return
    const f = lineForm.value
    const payload: Partial<TunnelLine> = {
      name: f.name.trim(),
      type: f.type,
      ingress_node_id: Number(f.ingress_node_id) || 0,
      hop_node_ids: f.type === 'encrypt' ? f.hop_node_ids.trim() : '',
      egress_node_id: f.type === 'encrypt' ? Number(f.egress_node_id) || 0 : 0,
      egress_node_ids: f.type === 'encrypt' ? f.egress_node_ids.trim() : '',
      load_balance: f.load_balance || 'round_robin',
      enable_mux: f.type === 'encrypt' && f.transport !== 'reality' && f.accel_mode === 'mux',
      enable_bonding: f.type === 'encrypt' && f.transport !== 'reality' && f.accel_mode === 'bonding',
      bond_links: Math.max(2, Math.min(8, Math.round(Number(f.bond_links) || 4))),
      proxy_protocol: f.transport === 'reality' ? 0 : Number(f.proxy_protocol || 0),
      offpeak_multiplier: Math.max(0, Number(f.offpeak_multiplier) || 0),
      transport: f.type === 'encrypt' ? f.transport : 'raw',
      reality_target: f.type === 'encrypt' && f.transport === 'reality' ? f.reality_target.trim() : '',
      engine: f.engine,
      billing_mode: f.billing_mode,
      rate_multiplier: Number(f.rate_multiplier) ?? 1,
      max_port_count: Number(f.max_port_count) ?? 50,
      port_range: f.port_range.trim(),
    }
    try {
      if (editingLineId.value) {
        await api.adminUpdateLine(editingLineId.value, payload)
        showToast('隧道已更新')
      } else {
        await api.adminCreateLine(payload)
        showToast('隧道已创建')
      }
      showLineModal.value = false
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function deleteLine(id: number) {
    if (!isAdmin.value) return
    try {
      await api.adminDeleteLine(id)
      lines.value = lines.value.filter((l) => l.id !== id)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function submitNode() {
    if (!isAdmin.value) return
    const payload: Partial<NodeItem> = {
      name: nodeForm.value.name,
      connect_ip: nodeForm.value.connect_ip,
      server_ip: nodeForm.value.server_ip,
      outbound_ip: nodeForm.value.outbound_ip.trim(),
      allowed_outbound_ips: nodeForm.value.allowed_outbound_ips.trim(),
      port_range: nodeForm.value.port_range,
      traffic_rate: nodeForm.value.traffic_rate,
      quota_bytes: Math.max(0, Number(nodeForm.value.quota_gb) || 0) * GB,
      used_bytes: Math.max(0, Number(nodeForm.value.used_gb) || 0) * GB,
      reset_day: Math.min(28, Math.max(0, Number(nodeForm.value.reset_day) || 0)),
    }
    if (editingNodeId.value) {
      const curNode = nodeMap.value.get(editingNodeId.value)
      if (nodeForm.value.maintenance) {
        payload.status = 'maintenance'
      } else if (curNode?.status === 'maintenance') {
        payload.status = 'online'
      }
    }
    try {
      if (editingNodeId.value) {
        await api.adminUpdateNode(editingNodeId.value, payload)
        showToast('节点配置与流量已更新')
      } else {
        await api.adminCreateNode(payload)
        showToast('节点已添加')
      }
      showNodeModal.value = false
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function resyncNodeRules(node: NodeItem) {
    if (!isAdmin.value) return
    try {
      await api.adminResyncNode(node.id)
      showToast(`已重启并同步节点「${node.name}」的转发规则`)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function resetNodeTraffic(node: NodeItem) {
    if (!isAdmin.value) return
    if (!window.confirm(`确定清零节点「${node.name}」的已用流量并恢复超额暂停规则吗？`)) {
      return
    }
    try {
      const res = await api.adminResetNodeTraffic(node.id)
      showToast(`节点已用流量已清零（已自动恢复 ${res.resumed_rules} 条规则）`)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function deleteNode(id: number) {
    if (!isAdmin.value) return
    try {
      await api.adminDeleteNode(id)
      nodes.value = nodes.value.filter((n) => n.id !== id)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function openInstallCmd(nodeId: number) {
    if (!isAdmin.value) return
    try {
      installInfo.value = await api.adminGetNodeInstallCmd(nodeId)
      showInstallModal.value = true
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function upgradeNodeRemote(node: NodeItem) {
    if (!isAdmin.value) return
    if (node.status !== 'online') {
      showToast(`节点「${node.name}」当前离线，无法远程升级`)
      return
    }
    try {
      const res = await api.adminUpgradeNode(node.id)
      showToast(res.message)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function batchUpgradeOnlineNodes() {
    if (!isAdmin.value) return
    try {
      const res = await api.adminBatchUpgradeNodes()
      showToast(res.message)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  const currentBoundPlan = computed<Plan | undefined>(() => {
    if (!user.value || !user.value.plan_id) return undefined
    return plans.value.find((p) => p.id === user.value?.plan_id)
  })

  function subscriptionUrlForToken(subToken?: string, query = ''): string {
    if (!subToken) return ''
    return `${window.location.origin}/api/v1/sub/${subToken}${query}`
  }

  const currentSubscriptionUrl = computed(() => subscriptionUrlForToken(user.value?.sub_token))

  async function handleResetSubToken() {
    if (!window.confirm('确定重置您的订阅链接吗？重置后原有的订阅链接将立即失效。')) {
      return
    }
    try {
      const res = await api.resetSubToken()
      if (user.value) {
        user.value.sub_token = res.sub_token
      }
      showToast(res.message || '订阅链接已重置')
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function handleResetSubscription() {
    const p = currentBoundPlan.value
    if (!p) {
      showToast('当前账号未绑定套餐，请先在下方选购套餐')
      return
    }
    if (p.price_cents > 0) {
      openCheckoutModal('plan_reset', p)
      return
    }
    try {
      const res = await api.resetSubscription()
      user.value = res.user
      showToast(res.message)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function handleRedeem() {
    if (!redeemInput.value.trim()) {
      showToast('请输入兑换码')
      return
    }
    try {
      const res = await api.redeemCode(redeemInput.value.trim())
      redeemInput.value = ''
      showToast(res.message)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  // --- 管理员兑换码 / 卡密管理 ---
  const showRedeemGenModal = ref(false)
  const redeemFilterStatus = ref<'all' | 'unused' | 'used'>('all')
  const redeemSearchKeyword = ref('')
  const debouncedRedeemSearch = useDebouncedRef(redeemSearchKeyword, 220)
  const redeemPage = ref(1)
  const redeemPageSize = ref(20)
  const lastGeneratedCodes = ref<string[]>([])
  const redeemGenForm = ref({
    cardType: 'plan' as 'plan' | 'balance' | 'quota',
    count: 5,
    plan_id: 1,
    balance_yuan: 50,
    quota_gb: 100,
    duration_days: 30,
    prefix: 'ZP',
    note: '',
  })

  const filteredRedeemCodes = computed(() => {
    const kw = debouncedRedeemSearch.value.trim().toLowerCase()
    return redeemCodesList.value.filter((rc) => {
      if (redeemFilterStatus.value === 'unused' && rc.used_by > 0) return false
      if (redeemFilterStatus.value === 'used' && rc.used_by === 0) return false
      if (kw) {
        const hay = `${rc.code} ${rc.note || ''} ${rc.plan_name || ''} ${rc.used_by_email || ''}`.toLowerCase()
        if (!hay.includes(kw)) return false
      }
      return true
    })
  })

  const redeemTotalPages = computed(() => Math.max(1, Math.ceil(filteredRedeemCodes.value.length / redeemPageSize.value)))
  const pagedRedeemCodes = computed(() => {
    const p = Math.min(redeemPage.value, redeemTotalPages.value)
    const start = (p - 1) * redeemPageSize.value
    return filteredRedeemCodes.value.slice(start, start + redeemPageSize.value)
  })
  watch([debouncedRedeemSearch, redeemFilterStatus, redeemPageSize], () => {
    redeemPage.value = 1
  })

  function openRedeemGenModal() {
    if (!isAdmin.value) return
    lastGeneratedCodes.value = []
    const defPlan = plans.value[0]
    redeemGenForm.value = {
      cardType: defPlan ? 'plan' : 'balance',
      count: 5,
      plan_id: defPlan?.id || 0,
      balance_yuan: 50,
      quota_gb: defPlan ? Math.round((defPlan.quota_bytes || 0) / GB) : 100,
      duration_days: defPlan ? defPlan.duration_days : 30,
      prefix: 'ZP',
      note: '',
    }
    showRedeemGenModal.value = true
  }

  function onRedeemGenPlanChange() {
    const p = plans.value.find((x) => x.id === Number(redeemGenForm.value.plan_id))
    if (p) {
      redeemGenForm.value.quota_gb = Math.round((p.quota_bytes || 0) / GB)
      redeemGenForm.value.duration_days = p.duration_days
    }
  }

  async function submitGenerateRedeemCodes() {
    if (!isAdmin.value) return
    const f = redeemGenForm.value
    const payload: {
      count: number
      plan_id?: number
      balance_cents?: number
      quota_gb?: number
      duration_days?: number
      prefix?: string
      note?: string
    } = {
      count: Math.min(100, Math.max(1, Number(f.count) || 5)),
      prefix: (f.prefix || 'ZP').trim(),
      note: (f.note || '').trim(),
    }

    if (f.cardType === 'plan') {
      payload.plan_id = Number(f.plan_id) || 0
      payload.quota_gb = Math.max(0, Number(f.quota_gb) || 0)
      payload.duration_days = Math.max(0, Number(f.duration_days) || 0)
    } else if (f.cardType === 'balance') {
      payload.balance_cents = Math.round(Math.max(0.01, Number(f.balance_yuan) || 0) * 100)
      payload.quota_gb = 0
      payload.duration_days = 0
    } else {
      payload.quota_gb = Math.max(1, Number(f.quota_gb) || 100)
      payload.duration_days = Math.max(0, Number(f.duration_days) || 30)
    }

    try {
      const created = await api.adminGenerateRedeemCodes(payload)
      lastGeneratedCodes.value = created.map((c) => c.code)
      redeemCodesList.value = [...created, ...redeemCodesList.value]
      try {
        await navigator.clipboard.writeText(lastGeneratedCodes.value.join('\n'))
        showToast(`已生成 ${created.length} 张卡密并自动复制到剪贴板`)
      } catch {
        showToast(`已生成 ${created.length} 张卡密`)
      }
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function copyAllUnusedRedeemCodes() {
    const unused = filteredRedeemCodes.value
      .filter((rc) => rc.used_by === 0)
      .map((rc) => sanitizeExportField(rc.code, 64))
      .filter(Boolean)
    if (unused.length === 0) {
      showToast('当前列表没有未使用的卡密')
      return
    }
    await copyConnectAddr(unused.join('\n'))
    showToast(`已安全复制 ${unused.length} 张未使用卡密`)
  }

  async function deleteRedeemCodeItem(rc: RedeemCodeItem) {
    if (!isAdmin.value) return
    try {
      await api.adminDeleteRedeemCode(rc.id)
      redeemCodesList.value = redeemCodesList.value.filter((x) => x.id !== rc.id)
      showToast(`已删除卡密 ${rc.code}`)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function clearUsedRedeemCodes() {
    if (!isAdmin.value) return
    const usedCount = redeemCodesList.value.filter((x) => x.used_by > 0).length
    if (usedCount === 0) {
      showToast('当前没有已核销的卡密')
      return
    }
    if (!window.confirm(`确定一键清理全部 ${usedCount} 条已核销卡密记录吗？`)) {
      return
    }
    try {
      const res = await api.adminBatchDeleteRedeemCodes({ mode: 'used' })
      redeemCodesList.value = redeemCodesList.value.filter((x) => x.used_by === 0)
      showToast(`已清理 ${res.deleted} 条已核销卡密`)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  // --- 在线充值与账单明细 ---
  const showRechargeModal = ref(false)
  const lastCreatedOrder = ref<BillingOrder | null>(null)
  const safeCreatedOrderPayUrl = computed(() => safeExternalUrl(lastCreatedOrder.value?.pay_url))
  const orderSearchQuery = ref('')
  const debouncedOrderSearch = useDebouncedRef(orderSearchQuery, 220)
  const orderFilterStatus = ref<'all' | 'paid' | 'pending' | 'cancelled'>('all')
  const ordersPage = ref(1)
  const ordersPageSize = ref(20)

  const filteredOrders = computed(() => {
    const q = debouncedOrderSearch.value.trim().toLowerCase()
    return ordersList.value.filter((ord) => {
      if (orderFilterStatus.value !== 'all' && ord.status !== orderFilterStatus.value) return false
      if (q) {
        const hay = `${ord.order_no} ${ord.user_email || ''} ${ord.plan_name || ''} ${ord.trade_no || ''}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  })

  const ordersTotalPages = computed(() => Math.max(1, Math.ceil(filteredOrders.value.length / ordersPageSize.value)))
  const pagedOrders = computed(() => {
    const p = Math.min(ordersPage.value, ordersTotalPages.value)
    const start = (p - 1) * ordersPageSize.value
    return filteredOrders.value.slice(start, start + ordersPageSize.value)
  })
  watch([debouncedOrderSearch, orderFilterStatus, ordersPageSize], () => {
    ordersPage.value = 1
  })

  const rechargeForm = ref({
    amount_yuan: 50,
    gateway: 'epay' as 'epay' | 'usdt' | 'manual',
    pay_type: 'alipay' as 'alipay' | 'wxpay' | 'qqpay' | 'usdt',
  })

  function openRechargeModal() {
    lastCreatedOrder.value = null
    const epayReady = !!siteConfig.value.epay_enabled || !!(siteConfig.value.payment_enabled && siteConfig.value.epay_url)
    rechargeForm.value = {
      amount_yuan: 50,
      gateway: epayReady ? 'epay' : siteConfig.value.usdt_address ? 'usdt' : 'manual',
      pay_type: 'alipay',
    }
    showRechargeModal.value = true
  }

  async function submitRechargeOrder() {
    const cents = Math.round(Math.max(1, Number(rechargeForm.value.amount_yuan) || 0) * 100)
    try {
      const order = await api.createRechargeOrder({
        amount_cents: cents,
        gateway: rechargeForm.value.gateway,
        pay_type: rechargeForm.value.pay_type,
      })
      lastCreatedOrder.value = order
      ordersList.value = [order, ...ordersList.value]
      const safeUrl = safeExternalUrl(order.pay_url)
      if (safeUrl) {
        window.open(safeUrl, '_blank', 'noopener,noreferrer')
        showToast('已生成充值订单并打开支付页面')
      } else if (order.pay_url) {
        showToast('支付跳转链接协议不安全，已拦截外部跳转')
      } else {
        showToast(`充值订单 ${order.order_no} 已创建，请按说明完成支付`)
      }
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function confirmOrderAdmin(ord: BillingOrder) {
    if (!isAdmin.value) return
    if (
      !window.confirm(
        `确定确认订单 ${ord.order_no} (${ord.user_email} 充值 ¥${(ord.amount_cents / 100).toFixed(2)}) 已收款并入账吗？`,
      )
    ) {
      return
    }
    try {
      const res = await api.adminConfirmOrder(ord.id)
      showToast(res.message)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  function formatDateTimeDisplay(iso?: string): string {
    if (!iso || iso.startsWith('0001-')) return '-'
    const d = new Date(iso)
    if (Number.isNaN(d.getTime())) return '-'
    const yyyy = d.getFullYear()
    const mm = String(d.getMonth() + 1).padStart(2, '0')
    const dd = String(d.getDate()).padStart(2, '0')
    const hh = String(d.getHours()).padStart(2, '0')
    const mi = String(d.getMinutes()).padStart(2, '0')
    return `${yyyy}-${mm}-${dd} ${hh}:${mi}`
  }

  function orderTypeLabel(tp: string): string {
    switch (tp) {
      case 'recharge':
        return '余额充值'
      case 'plan_purchase':
        return '套餐购买'
      case 'plan_reset':
        return '重置周期'
      case 'redeem':
        return '卡密核销'
      case 'affiliate_transfer':
        return '佣金转余额'
      default:
        return tp
    }
  }

  // --- 商业增长闭环 1：套餐结算台 + 优惠券实时试算抵扣 & 管理员优惠券管理 ---
  const showCheckoutModal = ref(false)
  const checkoutScene = ref<'plan_purchase' | 'plan_reset'>('plan_purchase')
  const checkoutPlan = ref<Plan | null>(null)
  const checkoutCouponInput = ref('')
  const checkoutCouponPreview = ref<CouponPreviewResp | null>(null)
  const checkoutCouponError = ref('')
  const checkoutPreviewLoading = ref(false)
  const checkoutSubmitting = ref(false)

  watch(checkoutCouponInput, (val) => {
    const norm = val.trim().toUpperCase()
    if (checkoutCouponPreview.value && checkoutCouponPreview.value.coupon_code !== norm) {
      checkoutCouponPreview.value = null
    }
    if (checkoutCouponError.value) {
      checkoutCouponError.value = ''
    }
  })

  const checkoutPayableCents = computed(() => {
    if (checkoutCouponPreview.value) return checkoutCouponPreview.value.payable_cents
    return checkoutPlan.value?.price_cents || 0
  })

  function openCheckoutModal(scene: 'plan_purchase' | 'plan_reset', plan: Plan) {
    checkoutScene.value = scene
    checkoutPlan.value = plan
    checkoutCouponInput.value = ''
    checkoutCouponPreview.value = null
    checkoutCouponError.value = ''
    checkoutPreviewLoading.value = false
    checkoutSubmitting.value = false
    showCheckoutModal.value = true
  }

  function clearCheckoutCoupon() {
    checkoutCouponInput.value = ''
    checkoutCouponPreview.value = null
    checkoutCouponError.value = ''
  }

  async function handlePreviewCheckoutCoupon() {
    if (!checkoutPlan.value) return
    const code = checkoutCouponInput.value.trim()
    if (!code) {
      checkoutCouponPreview.value = null
      checkoutCouponError.value = '请输入优惠券码后再点击试算'
      return
    }
    checkoutPreviewLoading.value = true
    checkoutCouponError.value = ''
    try {
      const res = await api.previewCoupon({
        code,
        plan_id: checkoutPlan.value.id,
        scene: checkoutScene.value,
      })
      checkoutCouponPreview.value = res
      checkoutCouponInput.value = res.coupon_code
    } catch (e: any) {
      checkoutCouponPreview.value = null
      checkoutCouponError.value = e.message || '优惠券试算失败'
    } finally {
      checkoutPreviewLoading.value = false
    }
  }

  async function confirmCheckoutPayment() {
    const plan = checkoutPlan.value
    if (!plan || checkoutSubmitting.value) return
    const typedCode = checkoutCouponInput.value.trim()
    if (typedCode && !checkoutCouponPreview.value) {
      await handlePreviewCheckoutCoupon()
      if (!checkoutCouponPreview.value) {
        return
      }
    }
    const appliedCode = checkoutCouponPreview.value?.coupon_code || undefined
    checkoutSubmitting.value = true
    try {
      const res =
        checkoutScene.value === 'plan_reset'
          ? await api.resetSubscription(appliedCode)
          : await api.purchasePlan(plan.id, appliedCode)
      user.value = res.user
      showCheckoutModal.value = false
      showToast(res.message)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    } finally {
      checkoutSubmitting.value = false
    }
  }

  async function handleBuyPlan(planId: number) {
    const plan = plans.value.find((p) => p.id === planId)
    if (!plan) return
    if (plan.price_cents > 0) {
      openCheckoutModal('plan_purchase', plan)
      return
    }
    try {
      const res = await api.purchasePlan(planId)
      showToast(res.message)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  const couponSearchQuery = ref('')
  const debouncedCouponSearch = useDebouncedRef(couponSearchQuery, 220)
  const couponsPage = ref(1)
  const couponsPageSize = ref(20)

  const filteredCoupons = computed(() => {
    const q = debouncedCouponSearch.value.trim().toLowerCase()
    if (!q) return couponsList.value
    return couponsList.value.filter((cp) => `${cp.code} ${cp.name}`.toLowerCase().includes(q))
  })
  const couponsTotalPages = computed(() => Math.max(1, Math.ceil(filteredCoupons.value.length / couponsPageSize.value)))
  const pagedCoupons = computed(() => {
    const p = Math.min(couponsPage.value, couponsTotalPages.value)
    const start = (p - 1) * couponsPageSize.value
    return filteredCoupons.value.slice(start, start + couponsPageSize.value)
  })
  watch([debouncedCouponSearch, couponsPageSize], () => {
    couponsPage.value = 1
  })

  const showCouponModal = ref(false)
  const editingCouponId = ref<number | null>(null)
  const couponForm = ref({
    code: '',
    name: '',
    type: 'percent' as 'percent' | 'fixed',
    percent_value: 20,
    fixed_yuan: 10,
    min_spend_yuan: 0,
    max_discount_yuan: 0,
    allowedPlanIds: [] as number[],
    starts_at: '',
    ends_at: '',
    max_uses: 0,
    per_user_limit: 1,
    active: true,
  })

  function openCreateCouponModal() {
    if (!isAdmin.value) return
    editingCouponId.value = null
    couponForm.value = {
      code: '',
      name: '',
      type: 'percent',
      percent_value: 20,
      fixed_yuan: 10,
      min_spend_yuan: 0,
      max_discount_yuan: 0,
      allowedPlanIds: [],
      starts_at: '',
      ends_at: '',
      max_uses: 0,
      per_user_limit: 1,
      active: true,
    }
    showCouponModal.value = true
  }

  function openEditCouponModal(cp: CouponItem) {
    if (!isAdmin.value) return
    editingCouponId.value = cp.id
    couponForm.value = {
      code: cp.code,
      name: cp.name,
      type: cp.type,
      percent_value: cp.type === 'percent' ? cp.value : 20,
      fixed_yuan: cp.type === 'fixed' ? Number((cp.value / 100).toFixed(2)) : 10,
      min_spend_yuan: Number(((cp.min_spend_cents || 0) / 100).toFixed(2)),
      max_discount_yuan: Number(((cp.max_discount_cents || 0) / 100).toFixed(2)),
      allowedPlanIds: parseAllowedIds(cp.allowed_plan_ids),
      starts_at: formatDateInput(cp.starts_at),
      ends_at: formatDateInput(cp.ends_at),
      max_uses: cp.max_uses || 0,
      per_user_limit: cp.per_user_limit ?? 1,
      active: cp.active,
    }
    showCouponModal.value = true
  }

  async function submitCouponForm() {
    if (!isAdmin.value) return
    const f = couponForm.value
    if (!f.name.trim()) {
      showToast('请输入优惠券名称')
      return
    }
    const value =
      f.type === 'percent'
        ? Math.round(Number(f.percent_value) || 0)
        : Math.round(Math.max(0, Number(f.fixed_yuan) || 0) * 100)
    const payload = {
      code: f.code.trim() || undefined,
      name: f.name.trim(),
      type: f.type,
      value,
      min_spend_cents: Math.round(Math.max(0, Number(f.min_spend_yuan) || 0) * 100),
      max_discount_cents:
        f.type === 'percent' ? Math.round(Math.max(0, Number(f.max_discount_yuan) || 0) * 100) : 0,
      allowed_plan_ids: f.allowedPlanIds.join(','),
      starts_at: f.starts_at ? f.starts_at.trim() : '',
      ends_at: f.ends_at ? f.ends_at.trim() : '',
      max_uses: Math.max(0, Math.round(Number(f.max_uses) || 0)),
      per_user_limit: Math.max(0, Math.round(Number(f.per_user_limit) || 0)),
      active: Boolean(f.active),
    }
    try {
      if (editingCouponId.value) {
        await api.adminUpdateCoupon(editingCouponId.value, payload)
        showToast('优惠券配置已更新')
      } else {
        const created = await api.adminCreateCoupon(payload)
        showToast(`优惠券 ${created.code} 已创建`)
      }
      showCouponModal.value = false
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function toggleCouponActive(cp: CouponItem) {
    if (!isAdmin.value) return
    try {
      const updated = await api.adminUpdateCoupon(cp.id, {
        name: cp.name,
        type: cp.type,
        value: cp.value,
        min_spend_cents: cp.min_spend_cents,
        max_discount_cents: cp.max_discount_cents,
        allowed_plan_ids: cp.allowed_plan_ids,
        starts_at: cp.starts_at || '',
        ends_at: cp.ends_at || '',
        max_uses: cp.max_uses,
        per_user_limit: cp.per_user_limit,
        active: !cp.active,
      })
      cp.active = updated.active
      showToast(updated.active ? `优惠券 ${cp.code} 已启用` : `优惠券 ${cp.code} 已停用`)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function deleteCouponItem(cp: CouponItem) {
    if (!isAdmin.value) return
    if (!window.confirm(`确定删除优惠券「${cp.name}」(${cp.code}) 吗？`)) return
    try {
      await api.adminDeleteCoupon(cp.id)
      couponsList.value = couponsList.value.filter((x) => x.id !== cp.id)
      showToast(`已删除优惠券 ${cp.code}`)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  // --- 商业增长闭环 2：邀请返利 / 推广分销中心 ---
  function affiliateSceneLabel(scene: string): string {
    switch (scene) {
      case 'recharge':
        return '受邀人充值'
      case 'plan_purchase':
        return '购买套餐'
      case 'plan_reset':
        return '周期重置'
      default:
        return scene
    }
  }

  function withdrawMethodLabel(method: string): string {
    switch (method) {
      case 'usdt':
        return 'USDT-TRC20'
      case 'alipay':
        return '支付宝'
      case 'wechat':
        return '微信收款'
      case 'bank':
        return '银行卡'
      default:
        return method.toUpperCase()
    }
  }

  async function handleTransferCommission() {
    const avail = affiliateOverview.value?.commission_balance_cents ?? user.value?.commission_balance_cents ?? 0
    if (avail <= 0) {
      showToast('当前暂无可划转的推广佣金')
      return
    }
    if (!window.confirm(`确定将全部可用推广佣金 ¥${(avail / 100).toFixed(2)} 一键划转至账户余额吗？`)) {
      return
    }
    try {
      const res = await api.transferAffiliateCommission(0)
      user.value = res.user
      showToast(res.message)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  const showWithdrawModal = ref(false)
  const withdrawForm = ref({
    amount_yuan: 50,
    method: 'usdt' as 'usdt' | 'alipay' | 'wechat' | 'bank',
    account: '',
    real_name: '',
  })

  function openWithdrawModal() {
    const avail = affiliateOverview.value?.commission_balance_cents ?? user.value?.commission_balance_cents ?? 0
    const minCents = affiliateOverview.value?.min_withdraw_cents ?? siteConfig.value.affiliate_min_withdraw_cents ?? 1000
    withdrawForm.value = {
      amount_yuan: Number((Math.max(minCents, avail) / 100).toFixed(2)),
      method: 'usdt',
      account: '',
      real_name: '',
    }
    showWithdrawModal.value = true
  }

  async function submitWithdrawRequest() {
    const amountCents = Math.round(Math.max(0, Number(withdrawForm.value.amount_yuan) || 0) * 100)
    if (amountCents <= 0) {
      showToast('请输入有效的提现金额')
      return
    }
    if (!withdrawForm.value.account.trim()) {
      showToast('请填写收款钱包地址或收款账号')
      return
    }
    try {
      const res = await api.requestAffiliateWithdraw({
        amount_cents: amountCents,
        method: withdrawForm.value.method,
        account: withdrawForm.value.account.trim(),
        real_name: withdrawForm.value.real_name.trim() || undefined,
      })
      user.value = res.user
      showWithdrawModal.value = false
      showToast(res.message)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  const withdrawFilterStatus = ref<'all' | 'pending' | 'approved' | 'rejected'>('all')
  const withdrawSearchQuery = ref('')
  const debouncedWithdrawSearch = useDebouncedRef(withdrawSearchQuery, 220)

  const filteredAdminWithdrawals = computed(() => {
    const q = debouncedWithdrawSearch.value.trim().toLowerCase()
    return adminWithdrawalsList.value.filter((wd) => {
      if (withdrawFilterStatus.value !== 'all' && wd.status !== withdrawFilterStatus.value) return false
      if (q) {
        const hay = `${wd.withdraw_no} ${wd.user_email} ${wd.account} ${wd.real_name || ''}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  })

  async function reviewWithdrawalAdmin(wd: AffiliateWithdrawalItem, action: 'approve' | 'reject') {
    if (!isAdmin.value) return
    const label = action === 'approve' ? '确认已打款并通过审核' : '驳回申请并将冻结佣金原路退回用户佣金余额'
    const remark = window.prompt(`提现单 ${wd.withdraw_no} (¥${(wd.amount_cents / 100).toFixed(2)}) — ${label}\n请输入审核备注（可留空）：`, '')
    if (remark === null) return
    try {
      const res = await api.adminReviewWithdrawal(wd.id, { action, remark: remark.trim() })
      showToast(res.message)
      await refreshAll()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  // --- 商业增长闭环 3：工单客服中心 (Ticket) ---
  const ticketFilterStatus = ref<'all' | 'open' | 'answered' | 'customer_reply' | 'closed'>('all')
  const ticketFilterCategory = ref<'all' | 'network' | 'rule' | 'billing' | 'account' | 'general'>('all')
  const ticketSearchQuery = ref('')
  const debouncedTicketSearch = useDebouncedRef(ticketSearchQuery, 220)
  const ticketsPage = ref(1)
  const ticketsPageSize = ref(20)

  const filteredTickets = computed(() => {
    const q = debouncedTicketSearch.value.trim().toLowerCase()
    return ticketsList.value.filter((tk) => {
      if (ticketFilterStatus.value !== 'all' && tk.status !== ticketFilterStatus.value) return false
      if (ticketFilterCategory.value !== 'all' && tk.category !== ticketFilterCategory.value) return false
      if (q) {
        const hay = `${tk.ticket_no} ${tk.subject} ${tk.user_email || ''} ${tk.rule_name || ''}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  })

  const ticketsTotalPages = computed(() => Math.max(1, Math.ceil(filteredTickets.value.length / ticketsPageSize.value)))
  const pagedTickets = computed(() => {
    const p = Math.min(ticketsPage.value, ticketsTotalPages.value)
    const start = (p - 1) * ticketsPageSize.value
    return filteredTickets.value.slice(start, start + ticketsPageSize.value)
  })
  watch([debouncedTicketSearch, ticketFilterStatus, ticketFilterCategory, ticketsPageSize], () => {
    ticketsPage.value = 1
  })

  const pendingTicketCount = computed(() => {
    if (isAdmin.value) {
      return ticketsList.value.filter((t) => t.status === 'open' || t.status === 'customer_reply').length
    }
    return ticketsList.value.filter((t) => t.status === 'answered').length
  })

  function ticketCategoryText(cat: string): string {
    switch (cat) {
      case 'network':
        return '线路与网络'
      case 'rule':
        return '转发规则'
      case 'billing':
        return '账单与支付'
      case 'account':
        return '账号与权限'
      default:
        return '综合咨询'
    }
  }

  function ticketPriorityText(prio: string): string {
    switch (prio) {
      case 'urgent':
        return '紧急'
      case 'high':
        return '高优'
      case 'low':
        return '低优'
      default:
        return '常规'
    }
  }

  function ticketPriorityBadge(prio: string): string {
    switch (prio) {
      case 'urgent':
        return 'badge-danger'
      case 'high':
        return 'badge-warning'
      case 'low':
        return 'badge-neutral'
      default:
        return 'badge-info'
    }
  }

  function ticketStatusText(st: string): string {
    switch (st) {
      case 'open':
        return '待受理'
      case 'answered':
        return '客服已回复'
      case 'customer_reply':
        return '用户追问中'
      case 'closed':
        return '已结单'
      default:
        return st
    }
  }

  function ticketStatusBadge(st: string): string {
    switch (st) {
      case 'open':
        return 'badge-warning'
      case 'answered':
        return 'badge-success'
      case 'customer_reply':
        return 'badge-primary'
      case 'closed':
        return 'badge-neutral'
      default:
        return 'badge-neutral'
    }
  }

  const showCreateTicketModal = ref(false)
  const ticketCreateForm = ref({
    subject: '',
    category: 'network' as 'network' | 'rule' | 'billing' | 'account' | 'general',
    priority: 'normal' as 'low' | 'normal' | 'high' | 'urgent',
    rule_id: 0,
    message: '',
  })

  function openCreateTicketModal() {
    ticketCreateForm.value = {
      subject: '',
      category: 'network',
      priority: 'normal',
      rule_id: 0,
      message: '',
    }
    showCreateTicketModal.value = true
  }

  async function submitCreateTicket() {
    const f = ticketCreateForm.value
    if (!f.subject.trim() || !f.message.trim()) {
      showToast('请填写工单标题与详细问题描述')
      return
    }
    try {
      const res = await api.createTicket({
        subject: f.subject.trim(),
        category: f.category,
        priority: f.priority,
        rule_id: Number(f.rule_id) > 0 ? Number(f.rule_id) : undefined,
        message: f.message.trim(),
      })
      showCreateTicketModal.value = false
      ticketsList.value = [res.ticket, ...ticketsList.value]
      showToast(`工单 ${res.ticket.ticket_no} 已提交，客服将尽快响应`)
      activeTicket.value = res.ticket
      activeTicketMessages.value = res.messages || []
      ticketReplyInput.value = ''
      showTicketDetailModal.value = true
    } catch (e: any) {
      showToast(e.message)
    }
  }

  const showTicketDetailModal = ref(false)
  const activeTicket = ref<SupportTicketItem | null>(null)
  const activeTicketMessages = ref<TicketMessageItem[]>([])
  const ticketReplyInput = ref('')
  const ticketThreadRef = ref<HTMLElement | null>(null)

  function scrollTicketThreadToBottom() {
    nextTick(() => {
      if (ticketThreadRef.value) {
        ticketThreadRef.value.scrollTop = ticketThreadRef.value.scrollHeight
      }
    })
  }

  async function openTicketDetail(tk: SupportTicketItem) {
    try {
      const res = await api.getTicketDetail(tk.id)
      activeTicket.value = res.ticket
      activeTicketMessages.value = res.messages || []
      ticketReplyInput.value = ''
      showTicketDetailModal.value = true
      scrollTicketThreadToBottom()
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function submitTicketReply() {
    if (!activeTicket.value) return
    const msg = ticketReplyInput.value.trim()
    if (!msg) {
      showToast('请输入回复内容')
      return
    }
    try {
      const res = await api.replyTicket(activeTicket.value.id, msg)
      activeTicket.value = res.ticket
      activeTicketMessages.value = [...activeTicketMessages.value, res.message]
      ticketReplyInput.value = ''
      const idx = ticketsList.value.findIndex((x) => x.id === res.ticket.id)
      if (idx >= 0) {
        ticketsList.value[idx] = res.ticket
      }
      scrollTicketThreadToBottom()
      showToast('回复已发送')
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function handleCloseActiveTicket(target?: SupportTicketItem) {
    const tk = target || activeTicket.value
    if (!tk) return
    if (!window.confirm(`确定关闭工单「${tk.subject}」(${tk.ticket_no}) 吗？`)) return
    try {
      const res = await api.closeTicket(tk.id)
      if (activeTicket.value?.id === tk.id) {
        activeTicket.value = res.ticket
      }
      const idx = ticketsList.value.findIndex((x) => x.id === tk.id)
      if (idx >= 0) {
        ticketsList.value[idx] = res.ticket
      }
      showToast(res.message || '工单已结单')
    } catch (e: any) {
      showToast(e.message)
    }
  }

  async function handleAdminTicketStatusChange(status: string, priority?: string) {
    if (!isAdmin.value || !activeTicket.value) return
    try {
      const res = await api.adminUpdateTicketStatus(activeTicket.value.id, { status, priority })
      activeTicket.value = res.ticket
      const idx = ticketsList.value.findIndex((x) => x.id === res.ticket.id)
      if (idx >= 0) {
        ticketsList.value[idx] = res.ticket
      }
      showToast(res.message)
    } catch (e: any) {
      showToast(e.message)
    }
  }

  function getTunnelById(id: number): TunnelLine | undefined {
    return lineMap.value.get(id)
  }

  // 规则实际运行引擎与配置引擎不同（限速规则从 gost/realm 回退到 native）
  function ruleEngineFallback(rule: ForwardRule): boolean {
    return !!rule.effective_engine && rule.effective_engine !== (rule.engine || 'native')
  }

  function nodeNameById(id: number): string {
    return nodeMap.value.get(id)?.name || `#${id}`
  }

  function nodeConnectIPById(id: number): string {
    const n = nodeMap.value.get(id)
    return n ? n.connect_ip || n.public_host || n.server_ip : '127.0.0.1'
  }

  function userEmailById(uid: number): string {
    return userMap.value.get(uid)?.email || `#${uid}`
  }

  const targetsCache: Record<string, TargetEndpoint[]> = {}
  function parseTargets(jsonStr: string): TargetEndpoint[] {
    if (targetsCache[jsonStr]) return targetsCache[jsonStr]
    try {
      const parsed = JSON.parse(jsonStr) || []
      targetsCache[jsonStr] = parsed
      return parsed
    } catch {
      return []
    }
  }

  // --- 全局 Ctrl / Cmd + K 快速检索与跳转面板 + Esc 快捷键关闭 ---
  interface CommandItem {
    id: string
    category: string
    badgeClass?: string
    title: string
    subtitle?: string
    keywords: string
    run: () => void
  }

  const showCommandPalette = ref(false)
  const cmdkQuery = ref('')
  const cmdkActiveIndex = ref(0)
  const cmdkInputRef = ref<HTMLInputElement | null>(null)

  function openCommandPalette() {
    if (!token.value) return
    showCommandPalette.value = true
    cmdkQuery.value = ''
    cmdkActiveIndex.value = 0
    nextTick(() => {
      cmdkInputRef.value?.focus()
    })
  }

  const commandItems = computed<CommandItem[]>(() => {
    if (!token.value) return []
    const items: CommandItem[] = [
      {
        id: 'nav-dashboard',
        category: '导航',
        badgeClass: 'badge-primary',
        title: '前往 概览仪表盘',
        subtitle: '查看流量趋势、订阅链接与配额使用率',
        keywords: 'dashboard 概览 首页 监控 趋势 订阅',
        run: () => switchTab('dashboard'),
      },
      {
        id: 'nav-rules',
        category: '导航',
        badgeClass: 'badge-primary',
        title: '前往 转发管理',
        subtitle: `管理当前 ${visibleRules.value.length} 条端口与专线转发规则`,
        keywords: 'rules 转发 规则 端口 测速 导入 导出',
        run: () => switchTab('rules'),
      },
      {
        id: 'nav-store',
        category: '导航',
        badgeClass: 'badge-primary',
        title: '前往 套餐与账单中心',
        subtitle: '购买套餐、优惠券抵扣、充值余额、核销卡密与账单',
        keywords: 'store coupon 套餐 商城 优惠券 折扣码 充值 账单 订单 卡密 兑换码',
        run: () => switchTab('store'),
      },
      {
        id: 'nav-affiliate',
        category: '导航',
        badgeClass: 'badge-primary',
        title: '前往 推广返利中心',
        subtitle: '复制专属推广链接、查看返佣明细、一键划转余额或申请提现',
        keywords: 'affiliate invite referral 推广 邀请 返利 分销 佣金 提现',
        run: () => switchTab('affiliate'),
      },
      {
        id: 'nav-tickets',
        category: '导航',
        badgeClass: 'badge-primary',
        title: '前往 工单客服中心',
        subtitle: `提交技术与账单工单、对话追问（当前 ${ticketsList.value.length} 张工单）`,
        keywords: 'tickets support 工单 客服 售后 咨询 故障',
        run: () => switchTab('tickets'),
      },
      {
        id: 'act-create-rule',
        category: '操作',
        badgeClass: 'badge-success',
        title: '+ 新增转发规则',
        subtitle: '快速创建 TCP / UDP / 加密隧道转发规则',
        keywords: 'create add rule 新增 创建 转发 规则',
        run: () => {
          switchTab('rules')
          openCreateRuleModal()
        },
      },
      {
        id: 'act-batch-rule',
        category: '操作',
        badgeClass: 'badge-info',
        title: '批量导入转发规则',
        subtitle: '支持多行文本、CSV 或 JSON 批量创建规则',
        keywords: 'batch import 批量 导入 规则',
        run: () => {
          switchTab('rules')
          openBatchModal()
        },
      },
      {
        id: 'act-create-ticket',
        category: '操作',
        badgeClass: 'badge-info',
        title: '+ 提交客服工单',
        subtitle: '关联转发规则发起网络、账单或账号技术支持工单',
        keywords: 'ticket support create 提交 新建 工单 客服',
        run: () => {
          switchTab('tickets')
          openCreateTicketModal()
        },
      },
      {
        id: 'act-recharge',
        category: '操作',
        badgeClass: 'badge-success',
        title: '在线充值账户余额',
        subtitle: '支持易支付收银台 / USDT-TRC20 / 人工充值',
        keywords: 'recharge pay topup 充值 余额 支付 usdt epay',
        run: () => openRechargeModal(),
      },
      {
        id: 'act-security',
        category: '安全',
        badgeClass: 'badge-warning',
        title: '修改密码 / 配置双因素认证 (2FA)',
        subtitle: user.value?.totp_enabled ? '当前 2FA 已启用' : '绑定 Google / Microsoft Authenticator',
        keywords: 'password totp 2fa 安全 密码 双因素 认证',
        run: () => openPasswordModal(),
      },
      {
        id: 'act-theme',
        category: '界面',
        badgeClass: 'badge-neutral',
        title: isDark.value ? '切换至 浅色主题 (Light)' : '切换至 深色主题 (Dark)',
        subtitle: '即时切换并记住您的深浅色偏好',
        keywords: 'theme dark light 深色 浅色 夜间 主题 外观',
        run: () => toggleTheme(),
      },
    ]

    if (isAdmin.value) {
      items.push(
        {
          id: 'nav-lines',
          category: '管理',
          badgeClass: 'badge-purple',
          title: '前往 隧道管理',
          subtitle: `共 ${lines.value.length} 条端口直转与加密对接隧道`,
          keywords: 'lines tunnels 隧道 专线 线路',
          run: () => switchTab('lines'),
        },
        {
          id: 'nav-nodes',
          category: '管理',
          badgeClass: 'badge-purple',
          title: '前往 节点管理',
          subtitle: `共 ${nodes.value.length} 台转发节点服务器`,
          keywords: 'nodes servers 节点 服务器 探针 升级 对接',
          run: () => switchTab('nodes'),
        },
        {
          id: 'nav-roles',
          category: '管理',
          badgeClass: 'badge-purple',
          title: '前往 角色管理',
          subtitle: '配置角色权限组与授权可用隧道',
          keywords: 'roles groups 角色 权限组',
          run: () => switchTab('roles'),
        },
        {
          id: 'nav-users',
          category: '管理',
          badgeClass: 'badge-purple',
          title: '前往 用户管理',
          subtitle: `共 ${usersList.value.length} 位注册用户`,
          keywords: 'users tenants 用户 账号 配额 封禁',
          run: () => switchTab('users'),
        },
        {
          id: 'nav-settings',
          category: '管理',
          badgeClass: 'badge-purple',
          title: '前往 系统设置与审计日志',
          subtitle: '支付网关、分销返佣、告警通知、API Key、SQLite 热备与审计',
          keywords: 'settings audit backup 设置 分销 告警 支付 审计 备份 api key',
          run: () => switchTab('settings'),
        },
        {
          id: 'act-add-coupon',
          category: '操作',
          badgeClass: 'badge-success',
          title: '+ 新增优惠券 / 折扣码',
          subtitle: '创建百分比折扣券或固定满减券并限定适用套餐',
          keywords: 'coupon discount 优惠券 折扣码 满减 新增',
          run: () => {
            switchTab('store')
            openCreateCouponModal()
          },
        },
        {
          id: 'act-add-node',
          category: '操作',
          badgeClass: 'badge-success',
          title: '+ 新增转发节点',
          subtitle: '注册新节点并生成 Agent 对接脚本',
          keywords: 'add create node 新增 节点 服务器',
          run: () => {
            switchTab('nodes')
            openCreateNodeModal()
          },
        },
        {
          id: 'act-add-failover',
          category: '容灾',
          badgeClass: 'badge-info',
          title: '+ 新增多入口 DNS 自动容灾组',
          subtitle: '监控主备入口节点在线状态并自动切换 Cloudflare / DNSPod / Webhook 解析',
          keywords: 'dns failover ha cloudflare dnspod 容灾 主备 多入口 切换 解析',
          run: () => {
            switchTab('nodes')
            openCreateFailoverModal()
          },
        },
        {
          id: 'act-backup-db',
          category: '运维',
          badgeClass: 'badge-info',
          title: '一键导出 SQLite 热备快照 (.db)',
          subtitle: '在线一致性导出主控数据库文件',
          keywords: 'sqlite backup db 热备 备份 导出 数据库',
          run: () => downloadSQLiteBackup(),
        },
      )
    }

    for (const r of visibleRules.value.slice(0, 50)) {
      const addr = `${nodeConnectIPById(r.ingress_node_id)}:${r.listen_port}`
      items.push({
        id: `rule-${r.id}`,
        category: '规则',
        badgeClass: ruleStatusBadge(r),
        title: `${r.name} (${addr})`,
        subtitle: `${r.protocol.toUpperCase()} · ${getTunnelById(r.tunnel_line_id)?.name || '直连'}${r.match_domains ? ' · SNI:' + r.match_domains : ''}`,
        keywords: `${r.name} ${r.listen_port} ${r.targets_json} ${r.match_domains || ''} ${r.outbound_ip || ''} ${addr}`,
        run: () => {
          switchTab('rules')
          ruleSearchQuery.value = String(r.listen_port || r.name)
        },
      })
    }

    for (const tk of ticketsList.value.slice(0, 20)) {
      items.push({
        id: `ticket-${tk.id}`,
        category: '工单',
        badgeClass: ticketStatusBadge(tk.status),
        title: `${tk.ticket_no} · ${tk.subject}`,
        subtitle: `${ticketStatusText(tk.status)} · ${tk.user_email}`,
        keywords: `${tk.ticket_no} ${tk.subject} ${tk.user_email}`,
        run: () => {
          switchTab('tickets')
          openTicketDetail(tk)
        },
      })
    }

    if (isAdmin.value) {
      for (const fg of dnsFailoverList.value.slice(0, 20)) {
        items.push({
          id: `failover-${fg.id}`,
          category: '容灾',
          badgeClass: fg.enabled ? 'badge-success' : 'badge-neutral',
          title: `${fg.name} (${fg.domain})`,
          subtitle: `${fg.provider.toUpperCase()} · 当前生效: ${fg.active_node_id ? nodeNameById(fg.active_node_id) : '待同步'}`,
          keywords: `dns failover ${fg.name} ${fg.domain} ${fg.provider} 容灾`,
          run: () => {
            switchTab('nodes')
            openEditFailoverModal(fg)
          },
        })
      }
      for (const n of nodes.value.slice(0, 30)) {
        items.push({
          id: `node-${n.id}`,
          category: '节点',
          badgeClass: n.status === 'online' ? 'badge-success' : n.status === 'maintenance' ? 'badge-warning' : 'badge-danger',
          title: n.name,
          subtitle: `${n.connect_ip || n.server_ip} · ${n.status === 'online' ? '在线' : n.status === 'maintenance' ? '维护中' : '离线'}`,
          keywords: `${n.name} ${n.connect_ip} ${n.server_ip}`,
          run: () => {
            switchTab('nodes')
            openEditNodeModal(n)
          },
        })
      }
      for (const u of usersList.value.slice(0, 40)) {
        items.push({
          id: `user-${u.id}`,
          category: '用户',
          badgeClass: 'badge-info',
          title: u.email,
          subtitle: `#${u.id} · ${planNameById(u.plan_id)}`,
          keywords: `${u.email} ${u.id}`,
          run: () => {
            switchTab('users')
            userSearchQuery.value = u.email
          },
        })
      }
    }

    return items
  })

  const filteredCommandItems = computed(() => {
    const q = cmdkQuery.value.trim().toLowerCase()
    if (!q) {
      return commandItems.value.slice(0, 14)
    }
    const tokens = q.split(/\s+/).filter(Boolean)
    return commandItems.value
      .filter((item) => {
        const hay = `${item.category} ${item.title} ${item.subtitle || ''} ${item.keywords}`.toLowerCase()
        return tokens.every((tk) => hay.includes(tk))
      })
      .slice(0, 20)
  })

  watch(cmdkQuery, () => {
    cmdkActiveIndex.value = 0
  })

  function moveCmdkSelection(delta: number) {
    const len = filteredCommandItems.value.length
    if (len === 0) return
    cmdkActiveIndex.value = (cmdkActiveIndex.value + delta + len) % len
  }

  function runCommandItem(item: CommandItem) {
    showCommandPalette.value = false
    item.run()
  }

  function executeCmdkSelection() {
    const item = filteredCommandItems.value[cmdkActiveIndex.value]
    if (item) {
      runCommandItem(item)
    }
  }

  function isAnyModalOpen(): boolean {
    return (
      showCommandPalette.value ||
      showFailoverModal.value ||
      showTicketDetailModal.value ||
      showCreateTicketModal.value ||
      showWithdrawModal.value ||
      showCouponModal.value ||
      showCheckoutModal.value ||
      showRuleModal.value ||
      showLineModal.value ||
      showNodeModal.value ||
      showInstallModal.value ||
      showBatchModal.value ||
      showRoleModal.value ||
      showPlanModal.value ||
      showUserModal.value ||
      showPasswordModal.value ||
      showAdminResetPwdModal.value ||
      showRedeemGenModal.value ||
      showRechargeModal.value
    )
  }

  function closeTopModal(): boolean {
    if (showCommandPalette.value) {
      showCommandPalette.value = false
      return true
    }
    if (showFailoverModal.value) {
      showFailoverModal.value = false
      return true
    }
    if (showTicketDetailModal.value) {
      showTicketDetailModal.value = false
      return true
    }
    if (showCreateTicketModal.value) {
      showCreateTicketModal.value = false
      return true
    }
    if (showWithdrawModal.value) {
      showWithdrawModal.value = false
      return true
    }
    if (showCouponModal.value) {
      showCouponModal.value = false
      return true
    }
    if (showCheckoutModal.value) {
      showCheckoutModal.value = false
      return true
    }
    if (showRechargeModal.value) {
      showRechargeModal.value = false
      return true
    }
    if (showRedeemGenModal.value) {
      showRedeemGenModal.value = false
      return true
    }
    if (showAdminResetPwdModal.value) {
      showAdminResetPwdModal.value = false
      return true
    }
    if (showPasswordModal.value) {
      showPasswordModal.value = false
      return true
    }
    if (showUserModal.value) {
      showUserModal.value = false
      return true
    }
    if (showPlanModal.value) {
      showPlanModal.value = false
      return true
    }
    if (showRoleModal.value) {
      showRoleModal.value = false
      return true
    }
    if (showBatchModal.value) {
      showBatchModal.value = false
      return true
    }
    if (showInstallModal.value) {
      showInstallModal.value = false
      return true
    }
    if (showNodeModal.value) {
      showNodeModal.value = false
      return true
    }
    if (showLineModal.value) {
      showLineModal.value = false
      return true
    }
    if (showRuleModal.value) {
      showRuleModal.value = false
      return true
    }
    if (showMobileNav.value) {
      showMobileNav.value = false
      return true
    }
    return false
  }

  function handleGlobalKeydown(e: KeyboardEvent) {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      if (token.value) {
        e.preventDefault()
        if (showCommandPalette.value) {
          showCommandPalette.value = false
        } else {
          openCommandPalette()
        }
      }
      return
    }
    if (e.key === 'Escape') {
      if (closeTopModal()) {
        e.preventDefault()
      }
    }
  }

  const isPageVisible = ref(typeof document === 'undefined' ? true : !document.hidden)
  let telemetryInFlight = false
  async function pollTelemetryRealtime() {
    if (!autoRefresh.value || !token.value || document.hidden || isAnyModalOpen() || telemetryInFlight) {
      return
    }
    telemetryInFlight = true
    try {
      const t = await api.getTelemetry()
      if (user.value && t.user) {
        user.value.used_bytes = t.user.used_bytes
        user.value.quota_bytes = t.user.quota_bytes
        user.value.status = t.user.status
        if (t.user.balance_cents !== undefined) user.value.balance_cents = t.user.balance_cents
        if (t.user.commission_balance_cents !== undefined) {
          user.value.commission_balance_cents = t.user.commission_balance_cents
        }
        if (t.user.expire_at !== undefined) user.value.expire_at = t.user.expire_at
        if (t.user.max_rules !== undefined) user.value.max_rules = t.user.max_rules
        if (t.user.speed_mbps !== undefined) user.value.speed_mbps = t.user.speed_mbps
        if (t.user.plan_id !== undefined) user.value.plan_id = t.user.plan_id
        if (t.user.role_group_id !== undefined) user.value.role_group_id = t.user.role_group_id
        if (t.user.allowed_tunnels !== undefined) user.value.allowed_tunnels = t.user.allowed_tunnels
      }
      if (Array.isArray(t.nodes)) {
        const nMap = nodeMap.value
        for (const nd of t.nodes) {
          if (!nd.id) continue
          const target = nMap.get(nd.id)
          if (target) {
            Object.assign(target, nd)
          }
        }
      }
      if (Array.isArray(t.rules)) {
        const rMap = new Map(rules.value.map((r) => [r.id, r]))
        for (const rd of t.rules) {
          const target = rMap.get(rd.id)
          if (target) {
            target.upload_bytes = rd.upload_bytes
            target.down_bytes = rd.down_bytes
            target.billed_bytes = rd.billed_bytes
            if (rd.daily_used_bytes !== undefined) target.daily_used_bytes = rd.daily_used_bytes
            if (rd.daily_reset_date !== undefined) target.daily_reset_date = rd.daily_reset_date
            if (rd.rule_quota_bytes !== undefined) target.rule_quota_bytes = rd.rule_quota_bytes
            if (rd.daily_quota_bytes !== undefined) target.daily_quota_bytes = rd.daily_quota_bytes
            target.enabled = rd.enabled
            target.status = rd.status
          }
        }
      }
    } catch {
      // 忽略瞬时网络抖动，不弹窗打扰用户
    } finally {
      telemetryInFlight = false
    }
  }

  let telemetryTimer: ReturnType<typeof setInterval> | null = null
  function handleVisibilityChange() {
    isPageVisible.value = !document.hidden
    if (!document.hidden && autoRefresh.value && token.value) {
      pollTelemetryRealtime()
    }
  }

  function handleUnauthorized() {
    logout()
    showToast('登录已失效，请重新登录')
  }

  onMounted(() => {
    try {
      const params = new URLSearchParams(window.location.search)
      const refCode = (params.get('ref') || params.get('invite') || params.get('aff') || '').trim()
      if (refCode) {
        inviteCodeInput.value = refCode.slice(0, 32).toUpperCase()
      }
    } catch {
      // ignore URL parse errors
    }
    window.addEventListener('nexus-unauthorized', handleUnauthorized)
    window.addEventListener('keydown', handleGlobalKeydown)
    refreshAll()
    telemetryTimer = setInterval(pollTelemetryRealtime, 3000)
    document.addEventListener('visibilitychange', handleVisibilityChange)
  })

  onUnmounted(() => {
    window.removeEventListener('nexus-unauthorized', handleUnauthorized)
    window.removeEventListener('keydown', handleGlobalKeydown)
    if (telemetryTimer) clearInterval(telemetryTimer)
    document.removeEventListener('visibilitychange', handleVisibilityChange)
  })

  return {
    isDark, toggleTheme, useDebouncedRef, autoRefresh, showMobileNav, token, isRegisterMode, emailInput, passwordInput, inviteCodeInput,
    authError, activeTab, tabTitleMap, currentTabTitle, switchTab, siteConfig, user, usersList, rolesList, nodes,
    lines, rules, plans, redeemCodesList, ordersList, auditLogsList, couponsList, affiliateOverview, adminWithdrawalsList, ticketsList,
    dnsFailoverList, isAdmin, roleMap, planMap, nodeMap, lineMap, userMap, lineRuleCountMap, rolePlanCountMap, roleUserCountMap,
    parseAllowedIds, getRoleById, roleNameById, planNameById, allowedTunnelIdsForUser, userHasTunnel, authorizedLines, visibleRules, ruleSearchQuery, debouncedRuleSearch,
    ruleFilterTunnelId, ruleFilterProtocol, ruleFilterStatus, rulesPage, rulesPageSize, filteredRules, rulesTotalPages, pagedRules, userSearchQuery, debouncedUserSearch,
    userFilterPlanId, userFilterRoleId, userFilterStatus, usersPage, usersPageSize, filteredUsersList, usersTotalPages, pagedUsersList, toastMsg, toastTimer,
    showToast, copyConnectAddr, loadBalanceLabel, parseTargetLine, formatTargetLine, ruleStatusLabel, ruleStatusBadge, effectiveRuleProxyProto, GB, showRuleModal,
    editingRuleId, ruleForm, selectedRuleFormLine, ruleFormPortHint, ruleFormAllowedOutboundIPs, openCreateRuleModal, openEditRuleModal, quickCreateRuleForTunnel, showLineModal, editingLineId,
    hopPickerNodeId, egressPoolPickerNodeId, egressPoolPickerWeight, egressPoolPickerBackup, lineForm, lineHopIds, addHopToLineForm, removeHopFromLineForm, moveHopInLineForm, addMemberToEgressPool,
    parseLineEgressCount, openCreateLineModal, openEditLineModal, showNodeModal, editingNodeId, nodeForm, openCreateNodeModal, openEditNodeModal, showFailoverModal, editingFailoverId,
    failoverBackupPickerId, reconcilingFailoverId, failoverForm, failoverBackupIds, addFailoverBackupNode, removeFailoverBackupNode, openCreateFailoverModal, openEditFailoverModal, submitFailoverForm, reconcileFailoverGroup,
    deleteFailoverGroup, probeResults, probingRuleId, showInstallModal, installMode, installInfo, redeemInput, nodeTrafficPercent, formatUptime, showBatchModal,
    batchFileInput, batchForm, selectedRuleIds, validSelectedRuleIds, allVisibleSelected, toggleSelectAllRules, handleBatchDeleteRules, openBatchModal, parseBatchRuleItems, handleBatchFileSelect,
    submitBatchRules, downloadSafeCSV, exportRulesToClipboard, exportRulesToCSV, showRoleModal, editingRoleId, roleForm, openCreateRoleModal, openEditRoleModal, submitRoleForm,
    deleteRoleGroup, showPlanModal, editingPlanId, planForm, openCreatePlanModal, openEditPlanModal, submitPlanForm, deletePlanItem, showUserModal, editingUserId,
    userForm, formatDateInput, formatDateDisplay, isUserExpired, onUserPlanChange, openCreateUserModal, openEditUserModal, submitUserEdit, resetUserTraffic, resetUserSubscriptionAdmin,
    resetUserSubTokenAdmin, showAdminResetPwdModal, adminResetPwdTarget, adminResetPwdInput, adminResetPwdResult, adminResetPwdError, openAdminResetPwdModal, submitAdminResetPwd, toggleUserBan, deleteUserAccount,
    settingsForm, syncSettingsForm, saveSystemSettings, sendTestNotify, auditFilterAction, auditSearchQuery, debouncedAuditSearch, auditPage, auditPageSize, filteredAuditLogs,
    auditTotalPages, pagedAuditLogs, refreshAuditLogs, downloadSQLiteBackup, quotaPercent, showPasswordModal, pwdForm, pwdError, totpInput, totpRequired,
    totpSetupData, totpVerifyInput, totpDisableInput, generatedAdminAPIKey, openPasswordModal, handleStartTOTPSetup, handleConfirmEnableTOTP, handleConfirmDisableTOTP, generateAdminAPIKey, revokeAdminAPIKey,
    submitChangePassword, handleAuth, logout, hourlyStats, globalHourlyStats, chartViewScope, topUsers, topNodes, activeHourlySeries, maxHourlyBilled,
    total24hBilled, refreshAll, submitRule, handleToggleRule, handleProbeRule, handleDeleteRule, submitLine, deleteLine, submitNode, resyncNodeRules,
    resetNodeTraffic, deleteNode, openInstallCmd, upgradeNodeRemote, batchUpgradeOnlineNodes, currentBoundPlan, subscriptionUrlForToken, currentSubscriptionUrl, handleResetSubToken, handleResetSubscription,
    handleRedeem, showRedeemGenModal, redeemFilterStatus, redeemSearchKeyword, debouncedRedeemSearch, redeemPage, redeemPageSize, lastGeneratedCodes, redeemGenForm, filteredRedeemCodes,
    redeemTotalPages, pagedRedeemCodes, openRedeemGenModal, onRedeemGenPlanChange, submitGenerateRedeemCodes, copyAllUnusedRedeemCodes, deleteRedeemCodeItem, clearUsedRedeemCodes, showRechargeModal, lastCreatedOrder,
    safeCreatedOrderPayUrl, orderSearchQuery, debouncedOrderSearch, orderFilterStatus, ordersPage, ordersPageSize, filteredOrders, ordersTotalPages, pagedOrders, rechargeForm,
    openRechargeModal, submitRechargeOrder, confirmOrderAdmin, formatDateTimeDisplay, orderTypeLabel, showCheckoutModal, checkoutScene, checkoutPlan, checkoutCouponInput, checkoutCouponPreview,
    checkoutCouponError, checkoutPreviewLoading, checkoutSubmitting, checkoutPayableCents, openCheckoutModal, clearCheckoutCoupon, handlePreviewCheckoutCoupon, confirmCheckoutPayment, handleBuyPlan, couponSearchQuery,
    debouncedCouponSearch, couponsPage, couponsPageSize, filteredCoupons, couponsTotalPages, pagedCoupons, showCouponModal, editingCouponId, couponForm, openCreateCouponModal,
    openEditCouponModal, submitCouponForm, toggleCouponActive, deleteCouponItem, affiliateSceneLabel, withdrawMethodLabel, handleTransferCommission, showWithdrawModal, withdrawForm, openWithdrawModal,
    submitWithdrawRequest, withdrawFilterStatus, withdrawSearchQuery, debouncedWithdrawSearch, filteredAdminWithdrawals, reviewWithdrawalAdmin, ticketFilterStatus, ticketFilterCategory, ticketSearchQuery, debouncedTicketSearch,
    ticketsPage, ticketsPageSize, filteredTickets, ticketsTotalPages, pagedTickets, pendingTicketCount, ticketCategoryText, ticketPriorityText, ticketPriorityBadge, ticketStatusText,
    ticketStatusBadge, showCreateTicketModal, ticketCreateForm, openCreateTicketModal, submitCreateTicket, showTicketDetailModal, activeTicket, activeTicketMessages, ticketReplyInput, ticketThreadRef,
    scrollTicketThreadToBottom, openTicketDetail, submitTicketReply, handleCloseActiveTicket, handleAdminTicketStatusChange, getTunnelById, ruleEngineFallback, nodeNameById, nodeConnectIPById, userEmailById,
    targetsCache, parseTargets, showCommandPalette, cmdkQuery, cmdkActiveIndex, cmdkInputRef, openCommandPalette, commandItems, filteredCommandItems, moveCmdkSelection,
    runCommandItem, executeCmdkSelection, isAnyModalOpen, closeTopModal, handleGlobalKeydown, isPageVisible, telemetryInFlight, pollTelemetryRealtime, telemetryTimer, handleVisibilityChange,
    handleUnauthorized, api, formatBytes, safeExternalUrl, sanitizeExportField, sanitizeCSVCell, sanitizeDownloadFilename,
  }
}
