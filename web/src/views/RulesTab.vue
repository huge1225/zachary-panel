<script setup lang="ts">
import { inject } from 'vue'
import { PANEL_KEY } from '../composables/usePanel'

const panel = inject(PANEL_KEY)!
const { activeTab, allVisibleSelected, authorizedLines, copyConnectAddr, effectiveRuleProxyProto, exportRulesToCSV, exportRulesToClipboard, filteredRules } = panel
const { formatBytes, getTunnelById, handleBatchDeleteRules, handleDeleteRule, handleProbeRule, handleToggleRule, isAdmin, loadBalanceLabel } = panel
const { nodeConnectIPById, openBatchModal, openCreateRuleModal, openEditRuleModal, pagedRules, parseTargets, probeResults, probingRuleId } = panel
const { ruleEngineFallback, ruleFilterProtocol, ruleFilterStatus, ruleFilterTunnelId, ruleSearchQuery, ruleStatusBadge, ruleStatusLabel, rules } = panel
const { rulesPage, rulesPageSize, rulesTotalPages, selectedRuleIds, toggleSelectAllRules, userEmailById, validSelectedRuleIds, visibleRules } = panel
</script>

<template>
          <!-- 转发管理 -->
          <div v-if="activeTab === 'rules'" style="display: flex; flex-direction: column; gap: 14px;">
            <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
              <div style="font-size: 12.5px; color: var(--text-secondary);">
                可用隧道：
                <span
                  v-for="l in authorizedLines"
                  :key="l.id"
                  class="badge badge-neutral"
                  style="margin-right: 4px;"
                >
                  {{ l.name }}
                </span>
                <span v-if="authorizedLines.length === 0" style="color: var(--danger-text);">无可用隧道权限</span>
              </div>
              <div style="display: flex; gap: 8px; flex-wrap: wrap;">
                <button
                  v-if="validSelectedRuleIds.length > 0"
                  @click="handleBatchDeleteRules"
                  class="btn btn-danger"
                >
                  批量删除 ({{ validSelectedRuleIds.length }})
                </button>
                <button @click="exportRulesToClipboard" class="btn btn-outline">
                  {{ validSelectedRuleIds.length > 0 ? `导出已选 (${validSelectedRuleIds.length})` : '导出规则' }}
                </button>
                <button @click="exportRulesToCSV" class="btn btn-outline">导出 CSV</button>
                <button @click="openBatchModal" class="btn btn-soft">批量导入</button>
                <button @click="openCreateRuleModal" class="btn btn-primary">+ 新增转发</button>
              </div>
            </div>

            <!-- 规则搜索与多维筛选栏 -->
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
              <input
                v-model="ruleSearchQuery"
                class="input"
                style="width: 260px;"
                :placeholder="isAdmin ? '搜索名称 / 端口 / SNI域名 / 目标 / 邮箱' : '搜索名称 / 端口 / SNI域名 / 目标地址'"
              />
              <select v-model="ruleFilterTunnelId" class="select" style="width: 150px;">
                <option :value="0">全部隧道</option>
                <option v-for="l in authorizedLines" :key="l.id" :value="l.id">{{ l.name }}</option>
              </select>
              <select v-model="ruleFilterProtocol" class="select" style="width: 120px;">
                <option value="all">全部协议</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="both">TCP+UDP</option>
              </select>
              <select v-model="ruleFilterStatus" class="select" style="width: 135px;">
                <option value="all">全部状态</option>
                <option value="running">正常运行</option>
                <option value="paused">已暂停</option>
                <option value="quota_exceeded">限额耗尽</option>
              </select>
              <span style="font-size: 12px; color: var(--text-muted); margin-left: auto;">
                共 {{ filteredRules.length }} / {{ visibleRules.length }} 条规则
              </span>
            </div>

            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th style="width: 36px; text-align: center;">
                      <input
                        type="checkbox"
                        :checked="allVisibleSelected"
                        :disabled="pagedRules.length === 0"
                        @change="toggleSelectAllRules"
                        title="全选 / 取消全选当前页"
                        style="cursor: pointer;"
                      />
                    </th>
                    <th>名称 / 路由增强</th>
                    <th v-if="isAdmin">所属用户</th>
                    <th>隧道</th>
                    <th>转发方式</th>
                    <th>连接地址</th>
                    <th>目标地址与分段诊断</th>
                    <th>流量 / 限额</th>
                    <th>状态</th>
                    <th style="text-align: right;">操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="rule in pagedRules" :key="rule.id">
                    <td style="text-align: center;">
                      <input
                        type="checkbox"
                        :value="rule.id"
                        v-model="selectedRuleIds"
                        style="cursor: pointer;"
                      />
                    </td>
                    <td>
                      <div style="font-weight: 500;">{{ rule.name }}</div>
                      <div style="display: flex; align-items: center; gap: 4px; flex-wrap: wrap; margin-top: 3px;">
                        <span style="font-size: 11.5px; color: var(--text-muted);">{{ rule.protocol.toUpperCase() }}</span>
                        <span
                          v-if="parseTargets(rule.targets_json).length > 1"
                          class="badge badge-neutral"
                          style="font-size: 10.5px;"
                        >
                          {{ loadBalanceLabel(rule.load_balance) }}
                        </span>
                        <span
                          v-if="effectiveRuleProxyProto(rule) > 0"
                          class="badge badge-info"
                          style="font-size: 10.5px;"
                          title="向下游注入真实客户端源 IP"
                        >
                          PROXY v{{ effectiveRuleProxyProto(rule) }}
                        </span>
                        <span
                          v-if="rule.outbound_ip"
                          class="badge badge-neutral mono"
                          style="font-size: 10.5px;"
                          title="绑定指定出口网卡源 IP"
                        >
                          源:{{ rule.outbound_ip }}
                        </span>
                      </div>
                      <div v-if="rule.match_domains" style="margin-top: 3px;">
                        <span
                          class="badge badge-primary mono"
                          style="font-size: 10.5px;"
                          title="TLS SNI / HTTP Host 共享端口路由域名"
                        >
                          SNI: {{ rule.match_domains }}
                        </span>
                      </div>
                    </td>
                    <td v-if="isAdmin" style="font-size: 12.5px; color: var(--text-secondary);">
                      {{ userEmailById(rule.user_id) }}
                    </td>
                    <td>
                      <span
                        class="badge"
                        :class="getTunnelById(rule.tunnel_line_id)?.type === 'encrypt' ? 'badge-purple' : 'badge-primary'"
                      >
                        {{ getTunnelById(rule.tunnel_line_id)?.name || '-' }}
                      </span>
                    </td>
                    <td>
                      <span
                        class="badge badge-neutral"
                        :title="ruleEngineFallback(rule) ? '已开启限速或高级隧道特性，实际以 native 引擎运行' : ''"
                      >
                        {{ rule.effective_engine || getTunnelById(rule.tunnel_line_id)?.engine || rule.engine }}
                        <template v-if="ruleEngineFallback(rule)">（自动切换）</template>
                      </span>
                    </td>
                    <td>
                      <button
                        class="copy-pill"
                        title="点击复制"
                        @click="copyConnectAddr(nodeConnectIPById(rule.ingress_node_id) + ':' + rule.listen_port)"
                      >
                        {{ nodeConnectIPById(rule.ingress_node_id) }}:{{ rule.listen_port }}
                      </button>
                    </td>
                    <td>
                      <div
                        v-if="probeResults[rule.id]?.legs && probeResults[rule.id].legs!.length > 0"
                        style="display: flex; flex-wrap: wrap; gap: 4px; margin-bottom: 4px;"
                      >
                        <span
                          v-for="(leg, lIdx) in probeResults[rule.id].legs"
                          :key="lIdx"
                          class="badge"
                          :class="leg.latency_ms > 0 ? 'badge-info' : 'badge-danger'"
                          style="font-size: 10.5px;"
                        >
                          {{ leg.from_name }}→{{ leg.to_name }}:
                          {{ leg.latency_ms > 0 ? leg.latency_ms + 'ms' : '超时' }}
                        </span>
                      </div>
                      <div
                        v-for="(t, idx) in parseTargets(rule.targets_json)"
                        :key="idx"
                        style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap;"
                      >
                        <span class="mono" style="font-size: 12.5px;">{{ t.address }}</span>
                        <span v-if="t.weight && t.weight !== 100" class="badge badge-neutral" style="font-size: 10px;">
                          w={{ t.weight }}
                        </span>
                        <span v-if="t.backup" class="badge badge-warning" style="font-size: 10px;">备</span>
                        <span
                          v-if="probeResults[rule.id]?.latencies?.[t.address] !== undefined"
                          class="badge"
                          :class="probeResults[rule.id].latencies[t.address] > 0 ? 'badge-success' : 'badge-danger'"
                        >
                          <template v-if="probeResults[rule.id].latencies[t.address] > 0">
                            {{
                              (probeResults[rule.id].tunnel_ms || 0) > 0
                                ? `链路 ${probeResults[rule.id].tunnel_ms}ms + 落地 ${probeResults[rule.id].latencies[t.address]}ms`
                                : `${probeResults[rule.id].latencies[t.address]}ms`
                            }}
                          </template>
                          <template v-else>超时</template>
                        </span>
                      </div>
                    </td>
                    <td>
                      <div class="mono">
                        {{ formatBytes(rule.billed_bytes) }}
                        <span v-if="(rule.rule_quota_bytes || 0) > 0" style="font-size: 11.5px; color: var(--text-muted);">
                          / {{ formatBytes(rule.rule_quota_bytes || 0) }}
                        </span>
                      </div>
                      <div
                        v-if="(rule.daily_quota_bytes || 0) > 0"
                        class="mono"
                        style="font-size: 11px; color: var(--text-muted); margin-top: 2px;"
                      >
                        今日: {{ formatBytes(rule.daily_used_bytes || 0) }} / {{ formatBytes(rule.daily_quota_bytes || 0) }}
                      </div>
                    </td>
                    <td>
                      <span
                        class="badge"
                        :class="ruleStatusBadge(rule)"
                        :title="rule.last_error || ''"
                      >
                        <span class="dot"></span> {{ ruleStatusLabel(rule) }}
                      </span>
                    </td>
                    <td style="text-align: right; white-space: nowrap;">
                      <button @click="openEditRuleModal(rule)" class="btn btn-soft btn-sm" style="margin-right: 4px;">
                        编辑
                      </button>
                      <button @click="handleProbeRule(rule)" class="btn btn-outline btn-sm" style="margin-right: 4px;">
                        {{ probingRuleId === rule.id ? '...' : '测速' }}
                      </button>
                      <button @click="handleToggleRule(rule)" class="btn btn-outline btn-sm" style="margin-right: 4px;">
                        {{ rule.enabled ? '暂停' : '启用' }}
                      </button>
                      <button @click="handleDeleteRule(rule.id)" class="btn btn-danger btn-sm">删除</button>
                    </td>
                  </tr>
                  <tr v-if="filteredRules.length === 0">
                    <td :colspan="isAdmin ? 10 : 9" style="padding: 0;">
                      <div class="empty-state">
                        <div class="empty-state-icon">
                          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                            <polyline points="16 3 21 3 21 8"></polyline>
                            <line x1="4" y1="20" x2="21" y2="3"></line>
                            <polyline points="21 16 21 21 16 21"></polyline>
                            <line x1="15" y1="15" x2="21" y2="21"></line>
                            <line x1="4" y1="4" x2="9" y2="9"></line>
                          </svg>
                        </div>
                        <div class="empty-state-title">
                          {{ visibleRules.length === 0 ? '暂无转发规则' : '没有匹配筛选条件的规则' }}
                        </div>
                        <div class="empty-state-desc">
                          {{
                            visibleRules.length === 0
                              ? '点击右上角「+ 新增转发」或「批量导入」立即创建第一条转发规则'
                              : '请调整关键词、隧道或状态筛选条件后重试'
                          }}
                        </div>
                      </div>
                    </td>
                  </tr>
                </tbody>
              </table>
              <div v-if="filteredRules.length > 0" class="pagination-bar">
                <span>第 {{ rulesPage }} / {{ rulesTotalPages }} 页 · 共 {{ filteredRules.length }} 条规则</span>
                <div class="pagination-controls">
                  <select v-model.number="rulesPageSize" class="select pagination-select">
                    <option :value="20">20 条/页</option>
                    <option :value="50">50 条/页</option>
                    <option :value="100">100 条/页</option>
                  </select>
                  <button class="btn btn-outline btn-sm" :disabled="rulesPage <= 1" @click="rulesPage--">上一页</button>
                  <button class="btn btn-outline btn-sm" :disabled="rulesPage >= rulesTotalPages" @click="rulesPage++">下一页</button>
                </div>
              </div>
            </div>
          </div>

</template>
