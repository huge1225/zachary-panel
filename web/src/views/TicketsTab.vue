<script setup lang="ts">
import { inject } from 'vue'
import { PANEL_KEY } from '../composables/usePanel'

const panel = inject(PANEL_KEY)!
const { activeTab, filteredTickets, formatDateTimeDisplay, handleCloseActiveTicket, isAdmin, openCreateTicketModal, openTicketDetail, pagedTickets } = panel
const { ticketCategoryText, ticketFilterCategory, ticketFilterStatus, ticketPriorityBadge, ticketPriorityText, ticketSearchQuery, ticketStatusBadge, ticketStatusText } = panel
const { ticketsPage, ticketsPageSize, ticketsTotalPages } = panel
</script>

<template>
          <!-- 工单客服中心 (支持关联转发规则、对话式追问回复、后台处理流转与 Telegram/Webhook 联动提醒) -->
          <div v-if="activeTab === 'tickets'" style="display: flex; flex-direction: column; gap: 16px;">
            <div
              class="card"
              style="display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;"
            >
              <div>
                <div style="font-weight: 600; font-size: 14.5px;">
                  {{ isAdmin ? '全站客服工单调度台' : '我的技术支持与客服工单' }}
                </div>
                <div style="font-size: 12px; color: var(--text-muted); margin-top: 2px;">
                  {{ isAdmin ? '支持查看用户关联转发规则、对话回复、调整优先级与结单关闭' : '遇到线路波动、转发规则排障或账单问题可随时提交工单跟进' }}
                </div>
              </div>

              <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                <input
                  v-model="ticketSearchQuery"
                  class="input"
                  style="width: 190px; height: 32px; font-size: 12.5px;"
                  placeholder="搜索工单号 / 标题 / 规则"
                />
                <select v-model="ticketFilterCategory" class="select" style="width: 124px; height: 32px; font-size: 12.5px;">
                  <option value="all">全部分类</option>
                  <option value="network">线路与网络</option>
                  <option value="rule">转发规则</option>
                  <option value="billing">账单与支付</option>
                  <option value="account">账号与权限</option>
                  <option value="general">综合咨询</option>
                </select>
                <select v-model="ticketFilterStatus" class="select" style="width: 122px; height: 32px; font-size: 12.5px;">
                  <option value="all">全部状态</option>
                  <option value="open">待受理</option>
                  <option value="customer_reply">用户追问中</option>
                  <option value="answered">客服已回复</option>
                  <option value="closed">已结单</option>
                </select>
                <button @click="openCreateTicketModal" class="btn btn-primary btn-sm">+ 提交新工单</button>
              </div>
            </div>

            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>工单号</th>
                    <th v-if="isAdmin">提交用户</th>
                    <th>工单标题 / 关联规则</th>
                    <th>分类</th>
                    <th>优先级</th>
                    <th>状态</th>
                    <th>最近更新</th>
                    <th style="text-align: right;">操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="tk in pagedTickets" :key="tk.id">
                    <td class="mono" style="font-size: 12px;">{{ tk.ticket_no }}</td>
                    <td v-if="isAdmin" style="font-size: 12.5px;">{{ tk.user_email }}</td>
                    <td>
                      <div style="font-weight: 600; font-size: 13px;">{{ tk.subject }}</div>
                      <div v-if="tk.rule_name" style="margin-top: 3px;">
                        <span class="badge badge-primary mono" style="font-size: 11px;">关联规则: {{ tk.rule_name }}</span>
                      </div>
                    </td>
                    <td>
                      <span class="badge badge-neutral">{{ ticketCategoryText(tk.category) }}</span>
                    </td>
                    <td>
                      <span class="badge" :class="ticketPriorityBadge(tk.priority)">{{ ticketPriorityText(tk.priority) }}</span>
                    </td>
                    <td>
                      <span class="badge" :class="ticketStatusBadge(tk.status)">{{ ticketStatusText(tk.status) }}</span>
                    </td>
                    <td class="mono" style="font-size: 12px; color: var(--text-muted);">
                      {{ formatDateTimeDisplay(tk.last_message_at || tk.created_at) }}
                    </td>
                    <td style="text-align: right; white-space: nowrap;">
                      <button @click="openTicketDetail(tk)" class="btn btn-soft btn-sm" style="margin-right: 4px;">
                        查看对话
                      </button>
                      <button
                        v-if="tk.status !== 'closed'"
                        @click="handleCloseActiveTicket(tk)"
                        class="btn btn-outline btn-sm"
                      >
                        结单
                      </button>
                    </td>
                  </tr>
                  <tr v-if="filteredTickets.length === 0">
                    <td :colspan="isAdmin ? 8 : 7" style="padding: 0;">
                      <div class="empty-state">
                        <div class="empty-state-title">暂无符合条件的客服工单</div>
                        <div class="empty-state-desc">点击右上角「+ 提交新工单」可选择问题分类并关联名下转发规则发起咨询</div>
                      </div>
                    </td>
                  </tr>
                </tbody>
              </table>
              <div v-if="filteredTickets.length > 0" class="pagination-bar">
                <span>第 {{ ticketsPage }} / {{ ticketsTotalPages }} 页 · 共 {{ filteredTickets.length }} 张工单</span>
                <div class="pagination-controls">
                  <select v-model.number="ticketsPageSize" class="select pagination-select">
                    <option :value="20">20 条/页</option>
                    <option :value="50">50 条/页</option>
                  </select>
                  <button class="btn btn-outline btn-sm" :disabled="ticketsPage <= 1" @click="ticketsPage--">上一页</button>
                  <button class="btn btn-outline btn-sm" :disabled="ticketsPage >= ticketsTotalPages" @click="ticketsPage++">下一页</button>
                </div>
              </div>
            </div>
          </div>

</template>
