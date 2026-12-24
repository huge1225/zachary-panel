<script setup lang="ts">
import { inject } from 'vue'
import { PANEL_KEY } from '../composables/usePanel'

const panel = inject(PANEL_KEY)!
const { activeTab, batchUpgradeOnlineNodes, copyConnectAddr, deleteFailoverGroup, deleteNode, dnsFailoverList, formatBytes, isAdmin } = panel
const { nodeNameById, nodes, openCreateFailoverModal, openCreateNodeModal, openEditFailoverModal, openEditNodeModal, openInstallCmd, parseAllowedIds } = panel
const { reconcileFailoverGroup, reconcilingFailoverId, resetNodeTraffic, resyncNodeRules, upgradeNodeRemote } = panel
</script>

<template>
          <!-- 节点管理与多入口 DNS 容灾 (仅管理员) -->
          <div v-if="activeTab === 'nodes' && isAdmin" style="display: flex; flex-direction: column; gap: 16px;">
            <div style="display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap;">
              <button @click="openCreateFailoverModal" class="btn btn-outline">+ 新增 DNS 自动容灾组</button>
              <button @click="batchUpgradeOnlineNodes" class="btn btn-soft">一键升级在线节点</button>
              <button @click="openCreateNodeModal" class="btn btn-primary">+ 新增节点</button>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>名称 / 版本</th>
                    <th>连接地址</th>
                    <th>节点 IP / 出站源 IP</th>
                    <th>端口范围</th>
                    <th>倍率</th>
                    <th>流量</th>
                    <th>状态</th>
                    <th style="text-align: right;">操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="node in nodes" :key="node.id">
                    <td style="font-weight: 500;">
                      <div>{{ node.name }}</div>
                      <div style="font-size: 11px; color: var(--text-muted); margin-top: 2px;">
                        Agent v{{ node.agent_version || '1.1.0-sec' }}
                      </div>
                    </td>
                    <td>
                      <button class="copy-pill" @click="copyConnectAddr(node.connect_ip || node.public_host)">
                        {{ node.connect_ip || node.public_host }}
                      </button>
                    </td>
                    <td>
                      <div class="mono" style="color: var(--text-secondary);">{{ node.server_ip }}</div>
                      <div v-if="node.outbound_ip" style="font-size: 11px; color: var(--text-muted); margin-top: 2px;">
                        默认出站: <span class="mono">{{ node.outbound_ip }}</span>
                      </div>
                      <div v-if="node.allowed_outbound_ips" style="font-size: 11px; color: var(--primary-text); margin-top: 1px;">
                        授权池: <span class="mono">{{ node.allowed_outbound_ips }}</span>
                      </div>
                    </td>
                    <td class="mono" style="color: var(--text-secondary);">{{ node.port_range }}</td>
                    <td>{{ node.traffic_rate || 1 }}x</td>
                    <td>
                      <div>
                        {{ formatBytes(node.used_bytes) }} /
                        {{ node.quota_bytes > 0 ? formatBytes(node.quota_bytes) : '不限' }}
                      </div>
                      <div v-if="node.reset_day && node.reset_day > 0" style="font-size: 11.5px; color: var(--text-muted);">
                        每月 {{ node.reset_day }} 号自动重置
                      </div>
                    </td>
                    <td>
                      <span
                        class="badge"
                        :class="node.status === 'online' ? 'badge-success' : node.status === 'maintenance' ? 'badge-warning' : 'badge-danger'"
                      >
                        <span class="dot"></span>
                        {{ node.status === 'online' ? '在线' : node.status === 'maintenance' ? '维护中' : '离线' }}
                      </span>
                    </td>
                    <td style="text-align: right; white-space: nowrap;">
                      <button @click="openInstallCmd(node.id)" class="btn btn-soft btn-sm" style="margin-right: 4px;">
                        对接
                      </button>
                      <button @click="upgradeNodeRemote(node)" class="btn btn-outline btn-sm" style="margin-right: 4px;">
                        升级
                      </button>
                      <button @click="resyncNodeRules(node)" class="btn btn-outline btn-sm" style="margin-right: 4px;">
                        同步
                      </button>
                      <button @click="resetNodeTraffic(node)" class="btn btn-outline btn-sm" style="margin-right: 4px;">
                        重置流量
                      </button>
                      <button @click="openEditNodeModal(node)" class="btn btn-outline btn-sm" style="margin-right: 4px;">
                        编辑
                      </button>
                      <button @click="deleteNode(node.id)" class="btn btn-danger btn-sm">删除</button>
                    </td>
                  </tr>
                  <tr v-if="nodes.length === 0">
                    <td colspan="8" style="padding: 0;">
                      <div class="empty-state">
                        <div class="empty-state-title">暂无转发节点</div>
                        <div class="empty-state-desc">点击右上角「+ 新增节点」添加转发服务器并获取一键对接命令</div>
                      </div>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            <!-- 多入口高可用与 DNS 自动容灾切换 -->
            <div class="card" style="display: flex; flex-direction: column; gap: 12px;">
              <div style="display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;">
                <div>
                  <div style="font-weight: 600; font-size: 14px;">多入口高可用与 DNS 自动容灾切换 (DNS Failover)</div>
                  <div style="font-size: 12px; color: var(--text-muted); margin-top: 2px;">
                    实时巡检主入口与备用入口队列，节点掉线或进入维护模式超阈值后自动切换 Cloudflare / DNSPod / Webhook A/AAAA 解析并支持防抖回切
                  </div>
                </div>
                <button @click="openCreateFailoverModal" class="btn btn-primary btn-sm">+ 新增 DNS 容灾组</button>
              </div>

              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>容灾组 / 域名</th>
                      <th>服务商</th>
                      <th>主入口 → 备用入口队列</th>
                      <th>当前解析节点 / IP</th>
                      <th>阈值 / 冷却</th>
                      <th>状态</th>
                      <th style="text-align: right;">操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="fg in dnsFailoverList" :key="fg.id">
                      <td>
                        <div style="font-weight: 600;">{{ fg.name }}</div>
                        <div class="mono" style="font-size: 12px; color: var(--text-secondary);">
                          {{ fg.domain }} ({{ fg.record_type }} · TTL {{ fg.ttl }}s)
                        </div>
                      </td>
                      <td>
                        <span class="badge badge-info">{{ fg.provider.toUpperCase() }}</span>
                      </td>
                      <td style="font-size: 12px;">
                        <span class="badge badge-primary">主: {{ nodeNameById(fg.primary_node_id) }}</span>
                        <span
                          v-for="bid in parseAllowedIds(fg.backup_node_ids)"
                          :key="'fb-' + bid"
                          class="badge badge-neutral"
                          style="margin-left: 4px;"
                        >
                          备: {{ nodeNameById(bid) }}
                        </span>
                      </td>
                      <td>
                        <div v-if="fg.active_node_id" style="font-size: 12.5px; font-weight: 600;">
                          {{ nodeNameById(fg.active_node_id) }}
                          <span
                            v-if="fg.active_node_id !== fg.primary_node_id"
                            class="badge badge-warning"
                            style="margin-left: 4px;"
                          >
                            容灾接管中
                          </span>
                        </div>
                        <div class="mono" style="font-size: 11.5px; color: var(--text-muted);">
                          {{ fg.active_ip || '等待首次巡检同步' }} · 切换 {{ fg.switch_count || 0 }} 次
                        </div>
                        <div v-if="fg.last_error" style="font-size: 11px; color: var(--danger-text); margin-top: 2px;">
                          {{ fg.last_error }}
                        </div>
                      </td>
                      <td class="mono" style="font-size: 12px; color: var(--text-secondary);">
                        <div>离线 {{ fg.offline_threshold_sec }}s 切换</div>
                        <div style="font-size: 11px; color: var(--text-muted);">
                          冷却 {{ fg.cooldown_sec }}s · {{ fg.auto_failback ? '自动回切' : '保持接管' }}
                        </div>
                      </td>
                      <td>
                        <span class="badge" :class="fg.enabled ? 'badge-success' : 'badge-neutral'">
                          {{ fg.enabled ? '巡检中' : '已停用' }}
                        </span>
                      </td>
                      <td style="text-align: right; white-space: nowrap;">
                        <button
                          @click="reconcileFailoverGroup(fg)"
                          class="btn btn-soft btn-sm"
                          style="margin-right: 4px;"
                          :disabled="reconcilingFailoverId === fg.id"
                        >
                          {{ reconcilingFailoverId === fg.id ? '同步中...' : '立即巡检切换' }}
                        </button>
                        <button @click="openEditFailoverModal(fg)" class="btn btn-outline btn-sm" style="margin-right: 4px;">
                          编辑
                        </button>
                        <button @click="deleteFailoverGroup(fg)" class="btn btn-danger btn-sm">删除</button>
                      </td>
                    </tr>
                    <tr v-if="dnsFailoverList.length === 0">
                      <td colspan="7" style="padding: 0;">
                        <div class="empty-state" style="padding: 24px 16px;">
                          <div class="empty-state-title">暂无多入口 DNS 自动容灾组</div>
                          <div class="empty-state-desc">
                            点击右上角「+ 新增 DNS 容灾组」绑定主备入口节点，实现故障秒级 DNS 自动切换与恢复回切
                          </div>
                        </div>
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>

</template>
