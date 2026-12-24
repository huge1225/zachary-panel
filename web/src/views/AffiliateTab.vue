<script setup lang="ts">
import { inject } from 'vue'
import { PANEL_KEY } from '../composables/usePanel'

const panel = inject(PANEL_KEY)!
const { activeTab, affiliateOverview, affiliateSceneLabel, copyConnectAddr, filteredAdminWithdrawals, formatDateTimeDisplay, handleTransferCommission, isAdmin } = panel
const { openWithdrawModal, reviewWithdrawalAdmin, siteConfig, user, withdrawFilterStatus, withdrawMethodLabel, withdrawSearchQuery } = panel
</script>

<template>
          <!-- 推广返利 / 邀请分销中心 (所有用户均可生成邀请链接与管理佣金；管理员可审核全站提现) -->
          <div v-if="activeTab === 'affiliate'" style="display: flex; flex-direction: column; gap: 16px;">
            <div
              class="card"
              style="display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap;"
            >
              <div style="display: flex; flex-direction: column; gap: 6px; min-width: 240px;">
                <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                  <span style="font-weight: 700; font-size: 15px;">专属邀请码与推广链接</span>
                  <span class="badge" :class="affiliateOverview?.enabled !== false ? 'badge-success' : 'badge-neutral'">
                    {{ affiliateOverview?.enabled !== false ? '返佣计划开启中' : '返佣计划已暂停' }}
                  </span>
                </div>
                <div style="font-size: 12.5px; color: var(--text-secondary);">
                  好友通过您的推广链接或邀请码完成注册后，充值或购买套餐将自动按
                  <strong>{{ affiliateOverview?.commission_rate ?? siteConfig.affiliate_commission_rate ?? 10 }}%</strong>
                  实时结算佣金至您的推广账户。
                </div>
                <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 4px;">
                  <button
                    @click="copyConnectAddr(affiliateOverview?.invite_code || user?.invite_code || '')"
                    class="copy-pill"
                  >
                    邀请码：{{ affiliateOverview?.invite_code || user?.invite_code || '-' }}
                  </button>
                  <button
                    v-if="affiliateOverview?.invite_url"
                    @click="copyConnectAddr(affiliateOverview.invite_url)"
                    class="btn btn-soft btn-sm"
                  >
                    复制专属推广链接
                  </button>
                </div>
              </div>

              <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                <button
                  @click="handleTransferCommission"
                  class="btn btn-primary"
                  :disabled="(affiliateOverview?.commission_balance_cents || 0) <= 0"
                >
                  一键划转至账户余额
                </button>
                <button
                  @click="openWithdrawModal"
                  class="btn btn-outline"
                  :disabled="(affiliateOverview?.commission_balance_cents || 0) < (affiliateOverview?.min_withdraw_cents || 1000)"
                >
                  申请佣金提现 (满 ¥{{ ((affiliateOverview?.min_withdraw_cents || 1000) / 100).toFixed(0) }})
                </button>
              </div>
            </div>

            <div class="grid-4">
              <div class="card">
                <div class="metric-label">当前返佣比例</div>
                <div class="metric-value">{{ affiliateOverview?.commission_rate ?? siteConfig.affiliate_commission_rate ?? 10 }}%</div>
                <div style="font-size: 12px; color: var(--text-muted); margin-top: 4px;">充值与套餐消费自动结算</div>
              </div>
              <div class="card">
                <div class="metric-label">累计邀请用户</div>
                <div class="metric-value">{{ affiliateOverview?.invited_count ?? 0 }}</div>
                <div style="font-size: 12px; color: var(--text-muted); margin-top: 4px;">已绑定永久邀请返佣关系</div>
              </div>
              <div class="card">
                <div class="metric-label">累计获得佣金</div>
                <div class="metric-value">¥{{ ((affiliateOverview?.total_commission_cents || 0) / 100).toFixed(2) }}</div>
                <div style="font-size: 12px; color: var(--text-muted); margin-top: 4px;">历史结算佣金总额</div>
              </div>
              <div class="card">
                <div class="metric-label">可用佣金余额</div>
                <div class="metric-value" style="color: var(--primary-text);">
                  ¥{{ ((affiliateOverview?.commission_balance_cents || 0) / 100).toFixed(2) }}
                </div>
                <div style="font-size: 12px; color: var(--text-muted); margin-top: 4px;">
                  提现审核冻结：¥{{ ((affiliateOverview?.pending_withdraw_cents || 0) / 100).toFixed(2) }}
                </div>
              </div>
            </div>

            <!-- 管理员视角：全站佣金提现审核工作台 -->
            <div v-if="isAdmin" class="card" style="display: flex; flex-direction: column; gap: 12px;">
              <div style="display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;">
                <div>
                  <div style="font-weight: 600; font-size: 14px;">全站推广佣金提现审核台（管理员）</div>
                  <div style="font-size: 12px; color: var(--text-muted); margin-top: 2px;">
                    审核通过后标记已打款；驳回申请将自动把冻结佣金原路退回申请人可用佣金余额
                  </div>
                </div>
                <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                  <input
                    v-model="withdrawSearchQuery"
                    class="input"
                    style="width: 190px; height: 32px; font-size: 12.5px;"
                    placeholder="搜索提现单号 / 邮箱 / 收款账号"
                  />
                  <select v-model="withdrawFilterStatus" class="select" style="width: 120px; height: 32px; font-size: 12.5px;">
                    <option value="all">全部状态</option>
                    <option value="pending">待审核</option>
                    <option value="approved">已打款</option>
                    <option value="rejected">已驳回</option>
                  </select>
                </div>
              </div>

              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>提现单号</th>
                      <th>申请人</th>
                      <th>提现金额</th>
                      <th>收款方式 / 账号</th>
                      <th>状态 / 备注</th>
                      <th>申请时间</th>
                      <th style="text-align: right;">审核操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="wd in filteredAdminWithdrawals" :key="wd.id">
                      <td class="mono" style="font-size: 12px;">{{ wd.withdraw_no }}</td>
                      <td style="font-size: 12.5px;">{{ wd.user_email }}</td>
                      <td class="mono" style="font-weight: 700;">¥{{ (wd.amount_cents / 100).toFixed(2) }}</td>
                      <td style="font-size: 12px;">
                        <span class="badge badge-info" style="margin-right: 6px;">{{ withdrawMethodLabel(wd.method) }}</span>
                        <span class="mono">{{ wd.account }}</span>
                        <span v-if="wd.real_name" style="color: var(--text-muted); margin-left: 6px;">({{ wd.real_name }})</span>
                      </td>
                      <td style="font-size: 12px;">
                        <span
                          class="badge"
                          :class="wd.status === 'approved' ? 'badge-success' : wd.status === 'pending' ? 'badge-warning' : 'badge-danger'"
                        >
                          {{ wd.status === 'approved' ? '已打款' : wd.status === 'pending' ? '待审核' : '已驳回' }}
                        </span>
                        <span v-if="wd.admin_remark" style="color: var(--text-muted); margin-left: 6px;">{{ wd.admin_remark }}</span>
                      </td>
                      <td class="mono" style="font-size: 12px; color: var(--text-muted);">{{ formatDateTimeDisplay(wd.created_at) }}</td>
                      <td style="text-align: right; white-space: nowrap;">
                        <template v-if="wd.status === 'pending'">
                          <button @click="reviewWithdrawalAdmin(wd, 'approve')" class="btn btn-primary btn-sm" style="margin-right: 4px;">
                            通过打款
                          </button>
                          <button @click="reviewWithdrawalAdmin(wd, 'reject')" class="btn btn-danger btn-sm">
                            驳回退回
                          </button>
                        </template>
                        <span v-else style="font-size: 12px; color: var(--text-muted);">已处理</span>
                      </td>
                    </tr>
                    <tr v-if="filteredAdminWithdrawals.length === 0">
                      <td colspan="7" style="padding: 0;">
                        <div class="empty-state">
                          <div class="empty-state-title">暂无匹配的提现申请记录</div>
                          <div class="empty-state-desc">用户发起推广佣金提现申请后将在此处展示待审核工单</div>
                        </div>
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            <div class="grid-2">
              <!-- 返佣结算明细 -->
              <div class="card" style="display: flex; flex-direction: column; gap: 10px;">
                <div style="font-weight: 600; font-size: 14px;">我的返佣结算流水</div>
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>受邀用户</th>
                        <th>触发场景</th>
                        <th>实付基数</th>
                        <th>返佣入账</th>
                        <th>时间</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="cm in (affiliateOverview?.commissions || [])" :key="cm.id">
                        <td class="mono" style="font-size: 12px;">{{ cm.invitee_email }}</td>
                        <td>
                          <span class="badge badge-primary">{{ affiliateSceneLabel(cm.scene) }}</span>
                        </td>
                        <td class="mono">¥{{ (cm.base_amount_cents / 100).toFixed(2) }}</td>
                        <td class="mono" style="font-weight: 700; color: var(--success-text);">
                          +¥{{ (cm.commission_cents / 100).toFixed(2) }} ({{ cm.rate_percent }}%)
                        </td>
                        <td class="mono" style="font-size: 11.5px; color: var(--text-muted);">
                          {{ formatDateTimeDisplay(cm.created_at) }}
                        </td>
                      </tr>
                      <tr v-if="!(affiliateOverview?.commissions?.length)">
                        <td colspan="5" style="padding: 0;">
                          <div class="empty-state" style="padding: 24px 14px;">
                            <div class="empty-state-title">暂无返佣结算记录</div>
                            <div class="empty-state-desc">复制上方专属推广链接邀请好友注册消费后自动结算</div>
                          </div>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>

              <!-- 我的提现申请记录 -->
              <div class="card" style="display: flex; flex-direction: column; gap: 10px;">
                <div style="font-weight: 600; font-size: 14px;">我的佣金提现记录</div>
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>单号</th>
                        <th>金额</th>
                        <th>收款方式</th>
                        <th>状态 / 备注</th>
                        <th>时间</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="wd in (affiliateOverview?.withdrawals || [])" :key="wd.id">
                        <td class="mono" style="font-size: 12px;">{{ wd.withdraw_no }}</td>
                        <td class="mono" style="font-weight: 600;">¥{{ (wd.amount_cents / 100).toFixed(2) }}</td>
                        <td style="font-size: 12px;">{{ withdrawMethodLabel(wd.method) }}</td>
                        <td style="font-size: 12px;">
                          <span
                            class="badge"
                            :class="wd.status === 'approved' ? 'badge-success' : wd.status === 'pending' ? 'badge-warning' : 'badge-danger'"
                          >
                            {{ wd.status === 'approved' ? '已打款' : wd.status === 'pending' ? '审核中' : '已驳回退回' }}
                          </span>
                          <div v-if="wd.admin_remark" style="font-size: 11px; color: var(--text-muted); margin-top: 2px;">
                            {{ wd.admin_remark }}
                          </div>
                        </td>
                        <td class="mono" style="font-size: 11.5px; color: var(--text-muted);">
                          {{ formatDateTimeDisplay(wd.created_at) }}
                        </td>
                      </tr>
                      <tr v-if="!(affiliateOverview?.withdrawals?.length)">
                        <td colspan="5" style="padding: 0;">
                          <div class="empty-state" style="padding: 24px 14px;">
                            <div class="empty-state-title">暂无提现申请记录</div>
                            <div class="empty-state-desc">可将佣金一键零损耗划转至账户余额，或满额申请提现</div>
                          </div>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>

</template>
