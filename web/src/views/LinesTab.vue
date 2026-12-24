<script setup lang="ts">
import { inject } from 'vue'
import { PANEL_KEY } from '../composables/usePanel'

const panel = inject(PANEL_KEY)!
const { activeTab, deleteLine, isAdmin, lineRuleCountMap, lines, loadBalanceLabel, nodeNameById, openCreateLineModal } = panel
const { openEditLineModal, parseAllowedIds, parseLineEgressCount, quickCreateRuleForTunnel } = panel
</script>

<template>
          <!-- 隧道管理 (仅管理员) -->
          <div v-if="activeTab === 'lines' && isAdmin" style="display: flex; flex-direction: column; gap: 14px;">
            <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
              <span style="font-size: 12.5px; color: var(--text-secondary);">
                支持单跳直连、3+ 跳链式转发、多出口带宽聚合池、连接复用池 (Mux)、单流多通道条带化聚合 (Bonding) 与 PROXY Protocol v1/v2。
              </span>
              <button @click="openCreateLineModal" class="btn btn-primary">+ 新增隧道</button>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>名称 / 增强特性</th>
                    <th>类型</th>
                    <th>转发方式</th>
                    <th>链路拓扑 (入口 → 跳点 → 出口池)</th>
                    <th>计费 / 闲时</th>
                    <th>规则数</th>
                    <th style="text-align: right;">操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="line in lines" :key="line.id">
                    <td>
                      <div style="font-weight: 500;">{{ line.name }}</div>
                      <div style="display: flex; gap: 4px; flex-wrap: wrap; margin-top: 3px;">
                        <span v-if="line.enable_mux" class="badge badge-info" style="font-size: 10.5px;">Mux复用池</span>
                        <span v-if="line.enable_bonding" class="badge badge-success" style="font-size: 10.5px;">
                          Bond×{{ line.bond_links || 4 }}聚合
                        </span>
                        <span v-if="line.proxy_protocol" class="badge badge-neutral" style="font-size: 10.5px;">
                          PROXY v{{ line.proxy_protocol }}
                        </span>
                        <span
                          v-if="line.type === 'encrypt' && parseLineEgressCount(line) > 1"
                          class="badge badge-primary"
                          style="font-size: 10.5px;"
                        >
                          {{ loadBalanceLabel(line.load_balance) }}
                        </span>
                      </div>
                    </td>
                    <td>
                      <span class="badge" :class="line.type === 'encrypt' ? 'badge-purple' : 'badge-primary'">
                        {{ line.type === 'encrypt' ? '隧道转发' : '端口转发' }}
                      </span>
                    </td>
                    <td><span class="badge badge-neutral">{{ line.engine }}</span></td>
                    <td>
                      <div v-if="line.type === 'direct'" style="font-size: 12.5px;">
                        {{ nodeNameById(line.ingress_node_id) }} <span style="color: var(--text-muted);">(单节点直转)</span>
                      </div>
                      <div v-else style="display: flex; align-items: center; gap: 4px; flex-wrap: wrap; font-size: 12.5px;">
                        <span class="badge badge-primary">{{ nodeNameById(line.ingress_node_id) }}</span>
                        <template v-for="hid in parseAllowedIds(line.hop_node_ids)" :key="'h-' + hid">
                          <span style="color: var(--text-muted);">→</span>
                          <span class="badge badge-info">跳:{{ nodeNameById(hid) }}</span>
                        </template>
                        <span style="color: var(--text-muted);">→</span>
                        <span v-if="parseLineEgressCount(line) <= 1" class="badge badge-purple">
                          {{ nodeNameById(line.egress_node_id) }} ({{ line.transport.toUpperCase() }})
                        </span>
                        <span
                          v-else
                          class="badge badge-purple"
                          :title="line.egress_node_ids"
                        >
                          多出口池×{{ parseLineEgressCount(line) }} ({{ line.transport.toUpperCase() }})
                        </span>
                      </div>
                    </td>
                    <td>
                      <div>{{ line.billing_mode === 'one_way' ? '单向' : '双向' }} · {{ line.rate_multiplier }}x</div>
                      <div v-if="(line.offpeak_multiplier || 0) > 0" style="font-size: 11px; color: var(--success-text);">
                        专属闲时 ×{{ line.offpeak_multiplier }}
                      </div>
                    </td>
                    <td>
                      {{ lineRuleCountMap.get(line.id) || 0 }} / {{ line.max_port_count || 50 }}
                      <div v-if="line.port_range" style="font-size: 12px; color: var(--text-muted);">端口 {{ line.port_range }}</div>
                    </td>
                    <td style="text-align: right; white-space: nowrap;">
                      <button
                        @click="quickCreateRuleForTunnel(line)"
                        class="btn btn-soft btn-sm"
                        style="margin-right: 4px;"
                      >
                        添加转发
                      </button>
                      <button @click="openEditLineModal(line)" class="btn btn-outline btn-sm" style="margin-right: 4px;">
                        编辑
                      </button>
                      <button @click="deleteLine(line.id)" class="btn btn-danger btn-sm">删除</button>
                    </td>
                  </tr>
                  <tr v-if="lines.length === 0">
                    <td colspan="7" style="padding: 0;">
                      <div class="empty-state">
                        <div class="empty-state-title">暂无隧道线路</div>
                        <div class="empty-state-desc">点击右上角「+ 新增隧道」配置端口转发、多跳链式或带宽聚合隧道</div>
                      </div>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

</template>
