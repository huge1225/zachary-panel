<script setup lang="ts">
import { inject } from 'vue'
import { PANEL_KEY } from '../composables/usePanel'

const panel = inject(PANEL_KEY)!
const { activeTab, allowedTunnelIdsForUser, deleteUserAccount, filteredUsersList, formatBytes, formatDateDisplay, getTunnelById, isAdmin } = panel
const { isUserExpired, openAdminResetPwdModal, openCreateUserModal, openEditUserModal, pagedUsersList, planNameById, plans, resetUserSubTokenAdmin } = panel
const { resetUserSubscriptionAdmin, resetUserTraffic, roleNameById, rolesList, toggleUserBan, userFilterPlanId, userFilterRoleId, userFilterStatus } = panel
const { userSearchQuery, usersList, usersPage, usersPageSize, usersTotalPages } = panel
</script>

<template>
          <!-- 用户管理 (仅管理员，分配套餐和角色) -->
          <div v-if="activeTab === 'users' && isAdmin" style="display: flex; flex-direction: column; gap: 14px;">
            <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
              <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                <input
                  v-model="userSearchQuery"
                  class="input"
                  style="width: 220px;"
                  placeholder="搜索用户邮箱 / ID"
                />
                <select v-model="userFilterPlanId" class="select" style="width: 145px;">
                  <option :value="-1">全部套餐</option>
                  <option :value="0">未绑定套餐</option>
                  <option v-for="p in plans" :key="p.id" :value="p.id">{{ p.name }}</option>
                </select>
                <select v-model="userFilterRoleId" class="select" style="width: 145px;">
                  <option :value="-1">全部角色</option>
                  <option v-for="rg in rolesList" :key="rg.id" :value="rg.id">{{ rg.name }}</option>
                </select>
                <select v-model="userFilterStatus" class="select" style="width: 135px;">
                  <option value="all">全部状态</option>
                  <option value="active">正常可用</option>
                  <option value="expired">套餐已过期</option>
                  <option value="over_quota">流量超额</option>
                  <option value="banned">已封禁</option>
                </select>
                <span style="font-size: 12px; color: var(--text-muted);">
                  共 {{ filteredUsersList.length }} / {{ usersList.length }} 人
                </span>
              </div>
              <button @click="openCreateUserModal" class="btn btn-primary">+ 新增用户</button>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>用户</th>
                    <th>账号类型</th>
                    <th>绑定套餐</th>
                    <th>所属角色</th>
                    <th>角色可用隧道</th>
                    <th>流量</th>
                    <th>规则 / 限速</th>
                    <th>到期时间</th>
                    <th>状态</th>
                    <th style="text-align: right;">操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="u in pagedUsersList" :key="u.id">
                    <td style="font-weight: 500;">{{ u.email }}</td>
                    <td>
                      <span class="badge" :class="u.role === 'admin' ? 'badge-purple' : 'badge-neutral'">
                        {{ u.role === 'admin' ? '管理员' : '普通用户' }}
                      </span>
                    </td>
                    <td>
                      <span v-if="u.role === 'admin'" style="color: var(--text-muted);">-</span>
                      <span v-else class="badge badge-neutral">{{ planNameById(u.plan_id) }}</span>
                    </td>
                    <td>
                      <span v-if="u.role === 'admin'" class="badge badge-purple">全权限管理员</span>
                      <span v-else class="badge badge-primary">{{ roleNameById(u.role_group_id) }}</span>
                    </td>
                    <td>
                      <span v-if="u.role === 'admin' || u.allowed_tunnels === '*'" class="badge badge-purple">
                        全部隧道
                      </span>
                      <template v-else>
                        <span
                          v-for="tid in allowedTunnelIdsForUser(u)"
                          :key="tid"
                          class="badge badge-neutral"
                          style="margin-right: 4px;"
                        >
                          {{ getTunnelById(tid)?.name || '#' + tid }}
                        </span>
                        <span v-if="allowedTunnelIdsForUser(u).length === 0" style="color: var(--text-muted);">
                          未分配
                        </span>
                      </template>
                    </td>
                    <td>{{ formatBytes(u.used_bytes) }} / {{ formatBytes(u.quota_bytes) }}</td>
                    <td>{{ u.max_rules }} 条 · {{ u.speed_mbps }} Mbps</td>
                    <td style="white-space: nowrap;">
                      <span v-if="u.role === 'admin'" style="color: var(--text-muted);">永久</span>
                      <span v-else :style="{ color: isUserExpired(u) ? 'var(--danger-text)' : 'inherit' }">
                        {{ formatDateDisplay(u.expire_at) }}{{ isUserExpired(u) ? ' (已过期)' : '' }}
                      </span>
                    </td>
                    <td>
                      <span class="badge" :class="u.status === 'active' ? 'badge-success' : 'badge-danger'">
                        <span class="dot"></span> {{ u.status === 'active' ? '正常' : '已封禁' }}
                      </span>
                    </td>
                    <td style="text-align: right; white-space: nowrap;">
                      <button @click="openEditUserModal(u)" class="btn btn-soft btn-sm" style="margin-right: 4px;">
                        分配套餐/角色
                      </button>
                      <button
                        @click="resetUserSubscriptionAdmin(u)"
                        class="btn btn-outline btn-sm"
                        style="margin-right: 4px;"
                        title="按绑定套餐刷新到期时间、清零已用流量并恢复超额暂停规则"
                      >
                        重置订阅
                      </button>
                      <button @click="resetUserTraffic(u)" class="btn btn-outline btn-sm" style="margin-right: 4px;">
                        重置流量
                      </button>
                      <button
                        @click="openAdminResetPwdModal(u)"
                        class="btn btn-outline btn-sm"
                        style="margin-right: 4px;"
                      >
                        重置密码
                      </button>
                      <button
                        @click="resetUserSubTokenAdmin(u)"
                        class="btn btn-outline btn-sm"
                        style="margin-right: 4px;"
                        title="重新生成订阅 Token，使旧订阅链接失效"
                      >
                        重置订阅链接
                      </button>
                      <button
                        v-if="u.role !== 'admin'"
                        @click="toggleUserBan(u)"
                        class="btn btn-sm"
                        :class="u.status === 'active' ? 'btn-danger' : 'btn-outline'"
                        style="margin-right: 4px;"
                      >
                        {{ u.status === 'active' ? '封禁' : '解封' }}
                      </button>
                      <button
                        v-if="u.role !== 'admin'"
                        @click="deleteUserAccount(u)"
                        class="btn btn-danger btn-sm"
                      >
                        删除
                      </button>
                    </td>
                  </tr>
                  <tr v-if="filteredUsersList.length === 0">
                    <td colspan="10" style="padding: 0;">
                      <div class="empty-state">
                        <div class="empty-state-title">未找到符合条件的用户</div>
                        <div class="empty-state-desc">请尝试清空筛选条件，或点击右上角「+ 新增用户」创建账号</div>
                      </div>
                    </td>
                  </tr>
                </tbody>
              </table>
              <div v-if="filteredUsersList.length > 0" class="pagination-bar">
                <span>第 {{ usersPage }} / {{ usersTotalPages }} 页 · 共 {{ filteredUsersList.length }} 位用户</span>
                <div class="pagination-controls">
                  <select v-model.number="usersPageSize" class="select pagination-select">
                    <option :value="20">20 条/页</option>
                    <option :value="50">50 条/页</option>
                    <option :value="100">100 条/页</option>
                  </select>
                  <button class="btn btn-outline btn-sm" :disabled="usersPage <= 1" @click="usersPage--">上一页</button>
                  <button class="btn btn-outline btn-sm" :disabled="usersPage >= usersTotalPages" @click="usersPage++">下一页</button>
                </div>
              </div>
            </div>
          </div>

</template>
