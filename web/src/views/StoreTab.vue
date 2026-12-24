<script setup lang="ts">
import { inject } from 'vue'
import { PANEL_KEY } from '../composables/usePanel'

const panel = inject(PANEL_KEY)!
const { activeTab, clearUsedRedeemCodes, confirmOrderAdmin, copyAllUnusedRedeemCodes, copyConnectAddr, couponSearchQuery, couponsPage, couponsPageSize } = panel
const { couponsTotalPages, currentBoundPlan, deleteCouponItem, deletePlanItem, deleteRedeemCodeItem, filteredCoupons, filteredOrders, filteredRedeemCodes } = panel
const { formatBytes, formatDateDisplay, getRoleById, getTunnelById, handleBuyPlan, handleRedeem, handleResetSubToken, handleResetSubscription } = panel
const { isAdmin, openCreateCouponModal, openCreatePlanModal, openEditCouponModal, openEditPlanModal, openRechargeModal, openRedeemGenModal, orderFilterStatus } = panel
const { orderSearchQuery, orderTypeLabel, ordersPage, ordersPageSize, ordersTotalPages, pagedCoupons, pagedOrders, pagedRedeemCodes } = panel
const { parseAllowedIds, planNameById, plans, redeemFilterStatus, redeemInput, redeemPage, redeemPageSize, redeemSearchKeyword } = panel
const { redeemTotalPages, roleNameById, toggleCouponActive, user } = panel
</script>

<template>
          <!-- 套餐管理 (管理员可配置套餐并绑定角色；普通用户可购买升级套餐与角色) -->
          <div v-if="activeTab === 'store'" style="display: flex; flex-direction: column; gap: 16px;">
            <div
              class="card"
              style="display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;"
            >
              <div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap; font-size: 13px;">
                <span>
                  当前套餐：<strong>{{ isAdmin ? '管理员账号' : planNameById(user?.plan_id) }}</strong>
                </span>
                <span style="color: var(--text-secondary);">
                  已用流量：{{ formatBytes(user?.used_bytes || 0) }} / {{ formatBytes(user?.quota_bytes || 0) }}
                </span>
                <span v-if="!isAdmin" style="color: var(--text-secondary);">
                  到期时间：{{ formatDateDisplay(user?.expire_at) }}
                </span>
                <span style="color: var(--text-secondary);">
                  账户余额：<strong>¥{{ ((user?.balance_cents || 0) / 100).toFixed(2) }}</strong>
                </span>
              </div>
              <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                <button @click="openRechargeModal" class="btn btn-primary btn-sm">+ 在线充值余额</button>
                <button
                  v-if="currentBoundPlan && currentBoundPlan.price_cents > 0"
                  @click="handleResetSubscription"
                  class="btn btn-soft btn-sm"
                >
                  提前重置当月流量 / 周期 (¥{{ (currentBoundPlan.price_cents / 100).toFixed(2) }})
                </button>
                <button @click="handleResetSubToken" class="btn btn-outline btn-sm">重置订阅链接</button>
              </div>
            </div>

            <div style="display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;">
              <div style="display: flex; align-items: center; gap: 8px;">
                <input
                  v-model="redeemInput"
                  class="input"
                  style="width: 240px;"
                  placeholder="输入套餐 / 充值 / 流量兑换码"
                  @keyup.enter="handleRedeem"
                />
                <button @click="handleRedeem" class="btn btn-soft">立即核销兑换码</button>
              </div>
              <div v-if="isAdmin" style="display: flex; gap: 8px; flex-wrap: wrap;">
                <button @click="openRedeemGenModal" class="btn btn-soft">+ 批量生成卡密</button>
                <button @click="openCreatePlanModal" class="btn btn-primary">+ 新增套餐</button>
              </div>
            </div>

            <!-- 管理员视角：套餐列表与绑定角色管理表 -->
            <div v-if="isAdmin" class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>套餐名称</th>
                    <th>绑定角色</th>
                    <th>角色可用隧道</th>
                    <th>价格 / 周期</th>
                    <th>流量配额</th>
                    <th>规则数 / 限速</th>
                    <th style="text-align: right;">操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="plan in plans" :key="plan.id">
                    <td style="font-weight: 600;">{{ plan.name }}</td>
                    <td>
                      <span class="badge badge-purple">{{ roleNameById(plan.role_group_id) }}</span>
                    </td>
                    <td>
                      <span
                        v-for="tid in parseAllowedIds(getRoleById(plan.role_group_id)?.allowed_tunnels || plan.allowed_tunnels)"
                        :key="tid"
                        class="badge badge-primary"
                        style="margin-right: 4px;"
                      >
                        {{ getTunnelById(tid)?.name || '#' + tid }}
                      </span>
                    </td>
                    <td>¥{{ (plan.price_cents / 100).toFixed(2) }} / {{ plan.duration_days }}天</td>
                    <td>{{ formatBytes(plan.quota_bytes) }}</td>
                    <td>{{ plan.max_rules }} 条 · {{ plan.speed_mbps }} Mbps</td>
                    <td style="text-align: right; white-space: nowrap;">
                      <button @click="openEditPlanModal(plan)" class="btn btn-soft btn-sm" style="margin-right: 4px;">
                        编辑套餐
                      </button>
                      <button @click="deletePlanItem(plan)" class="btn btn-danger btn-sm">删除</button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            <!-- 管理员视角：兑换码 / 卡密管理中心 -->
            <div v-if="isAdmin" class="card" style="display: flex; flex-direction: column; gap: 12px;">
              <div style="display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;">
                <div>
                  <div style="font-weight: 600; font-size: 14px;">兑换码 / 卡密管理中心</div>
                  <div style="font-size: 12px; color: var(--text-muted); margin-top: 2px;">
                    支持生成套餐激活卡、余额充值卡与流量时长叠加卡，核销后自动发放权益
                  </div>
                </div>
                <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                  <input
                    v-model="redeemSearchKeyword"
                    class="input"
                    style="width: 190px; height: 32px; font-size: 12.5px;"
                    placeholder="搜索卡密 / 备注 / 核销邮箱"
                  />
                  <select v-model="redeemFilterStatus" class="select" style="width: 120px; height: 32px; font-size: 12.5px;">
                    <option value="all">全部状态</option>
                    <option value="unused">未使用</option>
                    <option value="used">已核销</option>
                  </select>
                  <button @click="copyAllUnusedRedeemCodes" class="btn btn-soft btn-sm">复制未用卡密</button>
                  <button @click="clearUsedRedeemCodes" class="btn btn-outline btn-sm">清理已核销</button>
                  <button @click="openRedeemGenModal" class="btn btn-primary btn-sm">+ 生成卡密</button>
                </div>
              </div>

              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>卡密 (点击复制)</th>
                      <th>卡密类型 / 权益内容</th>
                      <th>备注</th>
                      <th>状态 / 核销人</th>
                      <th style="text-align: right;">操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="rc in pagedRedeemCodes" :key="rc.id">
                      <td>
                        <button
                          @click="copyConnectAddr(rc.code)"
                          class="btn btn-soft btn-sm mono"
                          style="font-weight: 600;"
                        >
                          {{ rc.code }}
                        </button>
                      </td>
                      <td style="font-size: 12.5px;">
                        <span v-if="rc.plan_id > 0" class="badge badge-purple" style="margin-right: 6px;">
                          套餐: {{ rc.plan_name || planNameById(rc.plan_id) }}
                        </span>
                        <span v-if="rc.balance_cents > 0" class="badge badge-success" style="margin-right: 6px;">
                          余额 +¥{{ (rc.balance_cents / 100).toFixed(2) }}
                        </span>
                        <span v-if="rc.quota_bytes > 0" style="margin-right: 6px;">
                          流量 +{{ formatBytes(rc.quota_bytes) }}
                        </span>
                        <span v-if="rc.duration_days > 0" style="color: var(--text-secondary);">
                          时长 +{{ rc.duration_days }}天
                        </span>
                      </td>
                      <td style="font-size: 12.5px; color: var(--text-secondary);">{{ rc.note || '-' }}</td>
                      <td style="font-size: 12.5px;">
                        <span v-if="rc.used_by === 0" class="badge badge-success">未使用</span>
                        <div v-else style="display: flex; flex-direction: column; gap: 2px;">
                          <span class="badge badge-neutral">已核销</span>
                          <span style="font-size: 11.5px; color: var(--text-muted);">
                            {{ rc.used_by_email || '#' + rc.used_by }} ({{ formatDateDisplay(rc.used_at) }})
                          </span>
                        </div>
                      </td>
                      <td style="text-align: right;">
                        <button @click="deleteRedeemCodeItem(rc)" class="btn btn-danger btn-sm">删除</button>
                      </td>
                    </tr>
                    <tr v-if="filteredRedeemCodes.length === 0">
                      <td colspan="5" style="padding: 0;">
                        <div class="empty-state">
                          <div class="empty-state-title">暂无符合条件的兑换码记录</div>
                          <div class="empty-state-desc">可点击右上角「+ 生成卡密」批量创建套餐卡、充值卡或流量卡</div>
                        </div>
                      </td>
                    </tr>
                  </tbody>
                </table>
                <div v-if="filteredRedeemCodes.length > 0" class="pagination-bar">
                  <span>第 {{ redeemPage }} / {{ redeemTotalPages }} 页 · 共 {{ filteredRedeemCodes.length }} 条卡密</span>
                  <div class="pagination-controls">
                    <select v-model.number="redeemPageSize" class="select pagination-select">
                      <option :value="20">20 条/页</option>
                      <option :value="50">50 条/页</option>
                      <option :value="100">100 条/页</option>
                    </select>
                    <button class="btn btn-outline btn-sm" :disabled="redeemPage <= 1" @click="redeemPage--">上一页</button>
                    <button class="btn btn-outline btn-sm" :disabled="redeemPage >= redeemTotalPages" @click="redeemPage++">下一页</button>
                  </div>
                </div>
              </div>
            </div>

            <!-- 管理员视角：优惠券 / 折扣码管理中心 -->
            <div v-if="isAdmin" class="card" style="display: flex; flex-direction: column; gap: 12px;">
              <div style="display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;">
                <div>
                  <div style="font-weight: 600; font-size: 14px;">优惠券 / 折扣码管理中心</div>
                  <div style="font-size: 12px; color: var(--text-muted); margin-top: 2px;">
                    支持百分比折扣券与固定满减券、限定套餐、有效期、总次数与单用户限用次数，结账时实时试算抵扣
                  </div>
                </div>
                <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                  <input
                    v-model="couponSearchQuery"
                    class="input"
                    style="width: 190px; height: 32px; font-size: 12.5px;"
                    placeholder="搜索优惠券码 / 名称"
                  />
                  <button @click="openCreateCouponModal" class="btn btn-primary btn-sm">+ 新增优惠券</button>
                </div>
              </div>

              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>优惠券码 (点击复制)</th>
                      <th>名称 / 抵扣规则</th>
                      <th>适用套餐</th>
                      <th>有效期</th>
                      <th>已用 / 限额</th>
                      <th>状态</th>
                      <th style="text-align: right;">操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="cp in pagedCoupons" :key="cp.id">
                      <td>
                        <button
                          @click="copyConnectAddr(cp.code)"
                          class="btn btn-soft btn-sm mono"
                          style="font-weight: 600;"
                        >
                          {{ cp.code }}
                        </button>
                      </td>
                      <td style="font-size: 12.5px;">
                        <div style="font-weight: 600;">{{ cp.name }}</div>
                        <div style="color: var(--text-secondary); margin-top: 2px;">
                          <span v-if="cp.type === 'percent'" class="badge badge-info" style="margin-right: 6px;">
                            减免 {{ cp.value }}% ({{ ((100 - cp.value) / 10).toFixed(1).replace(/\.0$/, '') }}折)
                          </span>
                          <span v-else class="badge badge-success" style="margin-right: 6px;">
                            立减 ¥{{ (cp.value / 100).toFixed(2) }}
                          </span>
                          <span v-if="cp.min_spend_cents > 0" style="font-size: 11.5px;">
                            满 ¥{{ (cp.min_spend_cents / 100).toFixed(2) }} 可用
                          </span>
                          <span v-if="cp.type === 'percent' && cp.max_discount_cents > 0" style="font-size: 11.5px; margin-left: 6px;">
                            封顶 ¥{{ (cp.max_discount_cents / 100).toFixed(2) }}
                          </span>
                        </div>
                      </td>
                      <td style="font-size: 12px;">
                        <span v-if="!cp.allowed_plan_ids" class="badge badge-neutral">全场套餐通用</span>
                        <span
                          v-for="pid in parseAllowedIds(cp.allowed_plan_ids)"
                          :key="pid"
                          class="badge badge-purple"
                          style="margin-right: 4px;"
                        >
                          {{ planNameById(pid) }}
                        </span>
                      </td>
                      <td class="mono" style="font-size: 11.5px; color: var(--text-secondary);">
                        <div v-if="cp.starts_at || cp.ends_at">
                          {{ formatDateDisplay(cp.starts_at) }} ~ {{ formatDateDisplay(cp.ends_at) }}
                        </div>
                        <span v-else>长期有效</span>
                      </td>
                      <td class="mono" style="font-size: 12px;">
                        <div>{{ cp.used_count }} / {{ cp.max_uses > 0 ? cp.max_uses : '∞' }}</div>
                        <div style="font-size: 11px; color: var(--text-muted);">
                          每人限 {{ cp.per_user_limit > 0 ? cp.per_user_limit + ' 次' : '不限' }}
                        </div>
                      </td>
                      <td>
                        <span class="badge" :class="cp.active ? 'badge-success' : 'badge-neutral'">
                          {{ cp.active ? '生效中' : '已停用' }}
                        </span>
                      </td>
                      <td style="text-align: right; white-space: nowrap;">
                        <button @click="toggleCouponActive(cp)" class="btn btn-outline btn-sm" style="margin-right: 4px;">
                          {{ cp.active ? '停用' : '启用' }}
                        </button>
                        <button @click="openEditCouponModal(cp)" class="btn btn-soft btn-sm" style="margin-right: 4px;">
                          编辑
                        </button>
                        <button @click="deleteCouponItem(cp)" class="btn btn-danger btn-sm">删除</button>
                      </td>
                    </tr>
                    <tr v-if="filteredCoupons.length === 0">
                      <td colspan="7" style="padding: 0;">
                        <div class="empty-state">
                          <div class="empty-state-title">暂无优惠券与折扣码配置</div>
                          <div class="empty-state-desc">点击右上角「+ 新增优惠券」可发放百分比折扣券或满减促销码</div>
                        </div>
                      </td>
                    </tr>
                  </tbody>
                </table>
                <div v-if="filteredCoupons.length > 0" class="pagination-bar">
                  <span>第 {{ couponsPage }} / {{ couponsTotalPages }} 页 · 共 {{ filteredCoupons.length }} 张优惠券</span>
                  <div class="pagination-controls">
                    <select v-model.number="couponsPageSize" class="select pagination-select">
                      <option :value="20">20 条/页</option>
                      <option :value="50">50 条/页</option>
                    </select>
                    <button class="btn btn-outline btn-sm" :disabled="couponsPage <= 1" @click="couponsPage--">上一页</button>
                    <button class="btn btn-outline btn-sm" :disabled="couponsPage >= couponsTotalPages" @click="couponsPage++">下一页</button>
                  </div>
                </div>
              </div>
            </div>

            <!-- 套餐商城卡片展示 -->
            <div class="grid-2">
              <div
                v-for="plan in plans"
                :key="plan.id"
                class="card"
                style="display: flex; flex-direction: column; justify-content: space-between; gap: 14px;"
              >
                <div>
                  <div style="display: flex; justify-content: space-between; align-items: center;">
                    <div style="display: flex; align-items: center; gap: 8px;">
                      <span style="font-weight: 600; font-size: 15px;">{{ plan.name }}</span>
                      <span class="badge badge-purple">{{ roleNameById(plan.role_group_id) }}</span>
                    </div>
                    <span style="font-weight: 600; color: var(--primary-text);">
                      ¥{{ (plan.price_cents / 100).toFixed(2) }} / {{ plan.duration_days }}天
                    </span>
                  </div>
                  <div
                    style="margin-top: 10px; font-size: 13px; color: var(--text-secondary); display: flex; gap: 16px;"
                  >
                    <span>流量 {{ formatBytes(plan.quota_bytes) }}</span>
                    <span>规则 {{ plan.max_rules }} 条</span>
                    <span>限速 {{ plan.speed_mbps }} Mbps</span>
                  </div>
                  <div style="margin-top: 10px; display: flex; align-items: center; flex-wrap: wrap; gap: 6px; font-size: 12px;">
                    <span style="color: var(--text-muted);">可用隧道：</span>
                    <span
                      v-for="tid in parseAllowedIds(getRoleById(plan.role_group_id)?.allowed_tunnels || plan.allowed_tunnels)"
                      :key="tid"
                      class="badge badge-primary"
                    >
                      {{ getTunnelById(tid)?.name || '#' + tid }}
                    </span>
                  </div>
                </div>
                <button @click="handleBuyPlan(plan.id)" class="btn btn-primary" style="width: 100%;">
                  {{ user?.plan_id === plan.id ? '续费 / 重新激活该套餐（支持优惠券）' : '购买并激活套餐（支持优惠券）' }}
                </button>
              </div>
            </div>

            <!-- 账单与订单明细 -->
            <div class="card" style="display: flex; flex-direction: column; gap: 12px;">
              <div style="display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;">
                <div>
                  <div style="font-weight: 600; font-size: 14px;">{{ isAdmin ? '全站账单与充值订单明细' : '我的账单与充值记录' }}</div>
                  <div style="font-size: 12px; color: var(--text-muted); margin-top: 2px;">
                    自动记录在线充值、套餐购买、周期重置、优惠券抵扣与佣金划转流水（超时未支付订单自动关闭）
                  </div>
                </div>
                <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                  <input
                    v-model="orderSearchQuery"
                    class="input"
                    style="width: 190px; height: 32px; font-size: 12.5px;"
                    placeholder="搜索订单号 / 邮箱 / 套餐"
                  />
                  <select v-model="orderFilterStatus" class="select" style="width: 116px; height: 32px; font-size: 12.5px;">
                    <option value="all">全部状态</option>
                    <option value="paid">已入账</option>
                    <option value="pending">待支付</option>
                    <option value="cancelled">已取消</option>
                  </select>
                  <button @click="openRechargeModal" class="btn btn-soft btn-sm">+ 创建充值订单</button>
                </div>
              </div>

              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>订单号</th>
                      <th v-if="isAdmin">用户</th>
                      <th>类型</th>
                      <th>说明 / 套餐</th>
                      <th>金额</th>
                      <th>通道</th>
                      <th>状态</th>
                      <th>时间</th>
                      <th v-if="isAdmin" style="text-align: right;">操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="ord in pagedOrders" :key="ord.id">
                      <td class="mono" style="font-size: 12px;">{{ ord.order_no }}</td>
                      <td v-if="isAdmin" style="font-size: 12.5px;">{{ ord.user_email || '#' + ord.user_id }}</td>
                      <td>
                        <span class="badge badge-neutral">{{ orderTypeLabel(ord.type) }}</span>
                      </td>
                      <td style="font-size: 12.5px;">
                        <span>{{ ord.plan_name || '-' }}</span>
                        <span
                          v-if="ord.coupon_code && (ord.discount_cents || 0) > 0"
                          class="badge badge-success mono"
                          style="margin-left: 6px;"
                        >
                          {{ ord.coupon_code }} -¥{{ ((ord.discount_cents || 0) / 100).toFixed(2) }}
                        </span>
                      </td>
                      <td class="mono" style="font-weight: 600;">¥{{ ((ord.amount_cents || 0) / 100).toFixed(2) }}</td>
                      <td style="font-size: 12px; color: var(--text-secondary);">{{ ord.gateway.toUpperCase() }}</td>
                      <td>
                        <span
                          class="badge"
                          :class="ord.status === 'paid' ? 'badge-success' : ord.status === 'pending' ? 'badge-warning' : 'badge-neutral'"
                        >
                          {{ ord.status === 'paid' ? '已入账' : ord.status === 'pending' ? '待支付' : '已关闭' }}
                        </span>
                      </td>
                      <td class="mono" style="font-size: 12px; color: var(--text-muted);">{{ formatDateDisplay(ord.created_at) }}</td>
                      <td v-if="isAdmin" style="text-align: right;">
                        <button
                          v-if="ord.type === 'recharge' && ord.status === 'pending'"
                          @click="confirmOrderAdmin(ord)"
                          class="btn btn-primary btn-sm"
                        >
                          确认入账
                        </button>
                        <span v-else style="color: var(--text-muted); font-size: 12px;">-</span>
                      </td>
                    </tr>
                    <tr v-if="filteredOrders.length === 0">
                      <td :colspan="isAdmin ? 9 : 8" style="padding: 0;">
                        <div class="empty-state">
                          <div class="empty-state-title">暂无匹配的账单与订单记录</div>
                          <div class="empty-state-desc">购买套餐、在线充值或核销兑换码后会自动生成账单流水</div>
                        </div>
                      </td>
                    </tr>
                  </tbody>
                </table>
                <div v-if="filteredOrders.length > 0" class="pagination-bar">
                  <span>第 {{ ordersPage }} / {{ ordersTotalPages }} 页 · 共 {{ filteredOrders.length }} 笔订单</span>
                  <div class="pagination-controls">
                    <select v-model.number="ordersPageSize" class="select pagination-select">
                      <option :value="20">20 条/页</option>
                      <option :value="50">50 条/页</option>
                      <option :value="100">100 条/页</option>
                    </select>
                    <button class="btn btn-outline btn-sm" :disabled="ordersPage <= 1" @click="ordersPage--">上一页</button>
                    <button class="btn btn-outline btn-sm" :disabled="ordersPage >= ordersTotalPages" @click="ordersPage++">下一页</button>
                  </div>
                </div>
              </div>
            </div>
          </div>

</template>
