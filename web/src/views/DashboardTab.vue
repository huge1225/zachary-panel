<script setup lang="ts">
import { inject } from 'vue'
import { PANEL_KEY } from '../composables/usePanel'

const panel = inject(PANEL_KEY)!
const { activeHourlySeries, activeTab, authorizedLines, chartViewScope, copyConnectAddr, currentBoundPlan, currentSubscriptionUrl, formatBytes } = panel
const { formatDateDisplay, formatUptime, handleResetSubToken, handleResetSubscription, isAdmin, isUserExpired, maxHourlyBilled, nodeConnectIPById } = panel
const { nodeTrafficPercent, nodes, planNameById, quickCreateRuleForTunnel, quotaPercent, siteConfig, subscriptionUrlForToken, topNodes } = panel
const { topUsers, total24hBilled, user, visibleRules } = panel
</script>

<template>
          <!-- 概览 -->
          <div v-if="activeTab === 'dashboard'" style="display: flex; flex-direction: column; gap: 16px;">
            <div
              v-if="siteConfig.announcement"
              class="card"
              style="padding: 12px 16px; display: flex; align-items: center; gap: 10px; background: var(--primary-soft); border-color: transparent;"
            >
              <span class="badge badge-primary">公告</span>
              <span style="font-size: 13px; color: var(--text-main);">{{ siteConfig.announcement }}</span>
            </div>

            <div
              v-if="siteConfig.offpeak_enabled"
              class="card"
              style="padding: 10px 16px; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; background: var(--bg-soft);"
            >
              <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 12.5px;">
                <span class="badge badge-success">闲时优惠已开启</span>
                <span>
                  每日 <strong class="mono">{{ siteConfig.offpeak_start || '00:00' }} ~ {{ siteConfig.offpeak_end || '08:00' }}</strong>
                  ({{ siteConfig.offpeak_timezone || 'Asia/Shanghai' }}) 转发流量自动按
                  <strong class="mono">×{{ siteConfig.offpeak_multiplier ?? 0.5 }}</strong> 折算计费
                </span>
              </div>
            </div>

            <div class="grid-4">
              <div class="card">
                <div class="metric-label">已用流量</div>
                <div class="metric-value" style="font-size: 18px; margin-top: 6px;">
                  {{ formatBytes(user?.used_bytes || 0) }}
                  <span style="font-size: 13px; font-weight: 400; color: var(--text-muted);">
                    / {{ formatBytes(user?.quota_bytes || 0) }}
                  </span>
                </div>
                <div class="progress-track">
                  <div class="progress-fill" :style="{ width: quotaPercent + '%' }"></div>
                </div>
              </div>
              <div class="card">
                <div class="metric-label">转发规则</div>
                <div class="metric-value">
                  {{ visibleRules.filter((r) => r.enabled).length }} / {{ user?.max_rules || 0 }}
                </div>
              </div>
              <div class="card">
                <div class="metric-label">{{ isAdmin ? '隧道数量' : '可用隧道' }}</div>
                <div class="metric-value">{{ authorizedLines.length }}</div>
              </div>
              <div class="card">
                <div class="metric-label">{{ isAdmin ? '在线节点' : '带宽限速' }}</div>
                <div v-if="isAdmin" class="metric-value">
                  {{ nodes.filter((n) => n.status === 'online').length }} / {{ nodes.length }}
                </div>
                <div v-else class="metric-value">{{ user?.speed_mbps || 100 }} Mbps</div>
              </div>
            </div>

            <!-- 个人订阅信息与快捷订阅链接 -->
            <div class="card" style="display: flex; flex-direction: column; gap: 12px;">
              <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
                <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap;">
                  <span style="font-weight: 600; font-size: 14px;">我的订阅与链接</span>
                  <span class="badge badge-primary">{{ isAdmin ? '管理员账号' : planNameById(user?.plan_id) }}</span>
                  <span v-if="!isAdmin" class="badge" :class="isUserExpired(user) ? 'badge-danger' : 'badge-neutral'">
                    到期：{{ formatDateDisplay(user?.expire_at) }}{{ isUserExpired(user) ? '（已过期）' : '' }}
                  </span>
                  <span class="badge badge-neutral">
                    余额：¥{{ ((user?.balance_cents || 0) / 100).toFixed(2) }}
                  </span>
                </div>
                <div style="display: flex; gap: 8px; flex-wrap: wrap;">
                  <button
                    v-if="currentBoundPlan && currentBoundPlan.price_cents > 0"
                    @click="handleResetSubscription"
                    class="btn btn-soft btn-sm"
                  >
                    付费重置流量周期 (¥{{ (currentBoundPlan.price_cents / 100).toFixed(2) }})
                  </button>
                  <button @click="handleResetSubToken" class="btn btn-outline btn-sm">重置订阅链接</button>
                </div>
              </div>
              <div
                v-if="currentSubscriptionUrl"
                style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;"
              >
                <input
                  :value="currentSubscriptionUrl"
                  readonly
                  class="input"
                  style="flex: 1; min-width: 240px; font-family: monospace; font-size: 12px;"
                  @focus="($event.target as HTMLInputElement)?.select()"
                />
                <button @click="copyConnectAddr(currentSubscriptionUrl)" class="btn btn-primary btn-sm">
                  复制订阅链接
                </button>
                <button
                  @click="copyConnectAddr(subscriptionUrlForToken(user?.sub_token, '?format=json'))"
                  class="btn btn-outline btn-sm"
                >
                  复制 JSON 订阅
                </button>
              </div>
            </div>

            <!-- 24 小时流量趋势图 -->
            <div class="card" style="display: flex; flex-direction: column; gap: 12px;">
              <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
                <div style="display: flex; align-items: center; gap: 10px;">
                  <span style="font-weight: 600; font-size: 14px;">近 24 小时流量趋势</span>
                  <span class="badge badge-primary">24h 合计计费：{{ formatBytes(total24hBilled) }}</span>
                </div>
                <div v-if="isAdmin" style="display: flex; gap: 6px;">
                  <button
                    class="btn btn-sm"
                    :class="chartViewScope === 'global' ? 'btn-primary' : 'btn-soft'"
                    @click="chartViewScope = 'global'"
                  >
                    全站总流量
                  </button>
                  <button
                    class="btn btn-sm"
                    :class="chartViewScope === 'personal' ? 'btn-primary' : 'btn-soft'"
                    @click="chartViewScope = 'personal'"
                  >
                    仅我个人
                  </button>
                </div>
              </div>

              <div
                style="display: grid; grid-template-columns: repeat(24, minmax(0, 1fr)); align-items: end; gap: 4px; height: 110px; padding: 10px 6px 4px; background: var(--bg-soft); border-radius: var(--radius-md); border: 1px solid var(--border-color);"
              >
                <div
                  v-for="pt in activeHourlySeries"
                  :key="pt.hour_bucket"
                  :title="`${pt.hour_bucket}\n上行: ${formatBytes(pt.upload_bytes)}\n下行: ${formatBytes(pt.down_bytes)}\n计费: ${formatBytes(pt.billed_bytes)}`"
                  style="display: flex; flex-direction: column; align-items: center; justify-content: flex-end; height: 100%; gap: 4px;"
                >
                  <div
                    style="width: 100%; max-width: 18px; border-radius: 3px 3px 0 0; background: var(--primary); transition: height 0.25s ease;"
                    :style="{
                      height: Math.max(4, Math.round(((pt.billed_bytes || 0) / maxHourlyBilled) * 76)) + 'px',
                      opacity: pt.billed_bytes > 0 ? 0.92 : 0.22,
                    }"
                  ></div>
                  <span style="font-size: 9.5px; color: var(--text-muted); white-space: nowrap;">
                    {{ pt.hour_bucket.slice(11, 13) }}
                  </span>
                </div>
              </div>
            </div>

            <!-- 管理员可见：流量消耗 Top 5 用户与节点排行 -->
            <div v-if="isAdmin" class="grid-2">
              <div class="card" style="display: flex; flex-direction: column; gap: 10px;">
                <div style="font-weight: 600; font-size: 14px;">用户累计流量 Top 5</div>
                <div
                  v-for="(tu, idx) in topUsers"
                  :key="tu.id"
                  style="display: flex; justify-content: space-between; align-items: center; font-size: 12.5px; padding: 6px 8px; border-radius: var(--radius-sm); background: var(--bg-soft);"
                >
                  <div style="display: flex; align-items: center; gap: 8px;">
                    <span class="badge badge-neutral">#{{ idx + 1 }}</span>
                    <span style="font-weight: 500;">{{ tu.email }}</span>
                  </div>
                  <span style="font-family: monospace; color: var(--text-secondary);">
                    {{ formatBytes(tu.used_bytes) }} / {{ formatBytes(tu.quota_bytes) }}
                  </span>
                </div>
              </div>

              <div class="card" style="display: flex; flex-direction: column; gap: 10px;">
                <div style="font-weight: 600; font-size: 14px;">节点累计流量 Top 5</div>
                <div
                  v-for="(tn, idx) in topNodes"
                  :key="tn.id"
                  style="display: flex; justify-content: space-between; align-items: center; font-size: 12.5px; padding: 6px 8px; border-radius: var(--radius-sm); background: var(--bg-soft);"
                >
                  <div style="display: flex; align-items: center; gap: 8px;">
                    <span class="badge badge-neutral">#{{ idx + 1 }}</span>
                    <span style="font-weight: 500;">{{ tn.name }}</span>
                  </div>
                  <span style="font-family: monospace; color: var(--text-secondary);">
                    {{ formatBytes(tn.used_bytes) }} / {{ tn.quota_bytes > 0 ? formatBytes(tn.quota_bytes) : '不限' }}
                  </span>
                </div>
              </div>
            </div>

            <!-- 管理员可见：服务器硬件与流量探针 -->
            <div v-if="isAdmin" class="grid-3">
              <div
                v-for="node in nodes"
                :key="node.id"
                class="card probe-card"
                style="display: flex; flex-direction: column; gap: 12px;"
              >
                <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px;">
                  <span style="font-weight: 600; font-size: 14px;">{{ node.name }}</span>
                  <span
                    class="badge"
                    :class="node.status === 'online' ? 'badge-success' : node.status === 'maintenance' ? 'badge-warning' : 'badge-danger'"
                  >
                    <span class="dot"></span>
                    {{ node.status === 'online' ? '在线' : node.status === 'maintenance' ? '维护中' : '离线' }}
                  </span>
                </div>

                <div>
                  <div style="display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 4px;">
                    <span style="color: var(--text-secondary);">
                      CPU ({{ node.cpu_cores || 4 }}核) · 负载 {{ (node.load_1 || 0).toFixed(2) }}
                    </span>
                    <span style="font-weight: 600;">{{ (node.cpu_usage || 0).toFixed(1) }}%</span>
                  </div>
                  <div class="progress-track" style="margin-top: 0;">
                    <div class="progress-fill" :style="{ width: Math.min(100, node.cpu_usage || 0) + '%' }"></div>
                  </div>
                </div>

                <div>
                  <div style="display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 4px;">
                    <span style="color: var(--text-secondary);">
                      内存 {{ formatBytes(node.mem_used_bytes) }} / {{ formatBytes(node.mem_total_bytes) }}
                    </span>
                    <span style="font-weight: 600;">{{ (node.mem_usage || 0).toFixed(1) }}%</span>
                  </div>
                  <div class="progress-track" style="margin-top: 0;">
                    <div class="progress-fill" :style="{ width: Math.min(100, node.mem_usage || 0) + '%' }"></div>
                  </div>
                </div>

                <div>
                  <div style="display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 4px;">
                    <span style="color: var(--text-secondary);">
                      硬盘 {{ formatBytes(node.disk_used_bytes) }} / {{ formatBytes(node.disk_total_bytes) }}
                    </span>
                    <span style="font-weight: 600;">{{ (node.disk_usage || 0).toFixed(1) }}%</span>
                  </div>
                  <div class="progress-track" style="margin-top: 0;">
                    <div class="progress-fill" :style="{ width: Math.min(100, node.disk_usage || 0) + '%' }"></div>
                  </div>
                </div>

                <div>
                  <div style="display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 4px;">
                    <span style="color: var(--text-secondary);">
                      流量 {{ formatBytes(node.used_bytes) }} /
                      {{ node.quota_bytes > 0 ? formatBytes(node.quota_bytes) : '不限' }}
                    </span>
                    <span style="font-weight: 600;">{{ nodeTrafficPercent(node) }}%</span>
                  </div>
                  <div class="progress-track" style="margin-top: 0;">
                    <div class="progress-fill" :style="{ width: nodeTrafficPercent(node) + '%', background: '#10b981' }"></div>
                  </div>
                </div>

                <div
                  style="display: flex; justify-content: space-between; align-items: center; padding-top: 8px; border-top: 1px solid var(--border-color); font-size: 11.5px; color: var(--text-muted);"
                >
                  <span>连接 {{ node.active_conns || 0 }}</span>
                  <span>{{ formatUptime(node.uptime_seconds) }}</span>
                </div>
              </div>
            </div>

            <!-- 普通用户可见：已授权隧道列表 -->
            <div v-else class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>授权隧道</th>
                    <th>类型与增强能力</th>
                    <th>转发方式</th>
                    <th>入口地址</th>
                    <th>计费</th>
                    <th style="text-align: right;">操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="line in authorizedLines" :key="line.id">
                    <td style="font-weight: 500;">{{ line.name }}</td>
                    <td>
                      <div style="display: flex; align-items: center; gap: 4px; flex-wrap: wrap;">
                        <span class="badge" :class="line.type === 'encrypt' ? 'badge-purple' : 'badge-primary'">
                          {{ line.type === 'encrypt' ? '隧道转发' : '端口转发' }}
                        </span>
                        <span v-if="line.enable_mux" class="badge badge-info">Mux复用</span>
                        <span v-if="line.enable_bonding" class="badge badge-success">聚合×{{ line.bond_links || 4 }}</span>
                        <span v-if="line.proxy_protocol" class="badge badge-neutral">PROXY v{{ line.proxy_protocol }}</span>
                      </div>
                    </td>
                    <td><span class="badge badge-neutral">{{ line.engine }}</span></td>
                    <td>{{ nodeConnectIPById(line.ingress_node_id) }}</td>
                    <td>
                      {{ line.billing_mode === 'one_way' ? '单向' : '双向' }} · {{ line.rate_multiplier }}x
                      <span
                        v-if="siteConfig.offpeak_enabled && (line.offpeak_multiplier || 0) > 0"
                        class="badge badge-success"
                        style="margin-left: 4px;"
                      >
                        闲时×{{ line.offpeak_multiplier }}
                      </span>
                    </td>
                    <td style="text-align: right;">
                      <button @click="quickCreateRuleForTunnel(line)" class="btn btn-soft btn-sm">创建转发</button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

</template>
