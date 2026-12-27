<script setup lang="ts">
import { provide } from 'vue'
import { usePanel, PANEL_KEY } from './composables/usePanel'
import DashboardTab from './views/DashboardTab.vue'
import RulesTab from './views/RulesTab.vue'
import LinesTab from './views/LinesTab.vue'
import NodesTab from './views/NodesTab.vue'
import RolesTab from './views/RolesTab.vue'
import UsersTab from './views/UsersTab.vue'
import StoreTab from './views/StoreTab.vue'
import AffiliateTab from './views/AffiliateTab.vue'
import TicketsTab from './views/TicketsTab.vue'
import SettingsTab from './views/SettingsTab.vue'

const panel = usePanel()
provide(PANEL_KEY, panel)
const {
  isDark, toggleTheme, useDebouncedRef, autoRefresh, showMobileNav, token, isRegisterMode, emailInput,
  passwordInput, inviteCodeInput, authError, activeTab, tabTitleMap, currentTabTitle, switchTab, siteConfig,
  user, usersList, rolesList, nodes, lines, rules, plans, redeemCodesList,
  ordersList, auditLogsList, couponsList, affiliateOverview, adminWithdrawalsList, ticketsList, dnsFailoverList, isAdmin,
  roleMap, planMap, nodeMap, lineMap, userMap, lineRuleCountMap, rolePlanCountMap, roleUserCountMap,
  parseAllowedIds, getRoleById, roleNameById, planNameById, allowedTunnelIdsForUser, userHasTunnel, authorizedLines, visibleRules,
  ruleSearchQuery, debouncedRuleSearch, ruleFilterTunnelId, ruleFilterProtocol, ruleFilterStatus, rulesPage, rulesPageSize, filteredRules,
  rulesTotalPages, pagedRules, userSearchQuery, debouncedUserSearch, userFilterPlanId, userFilterRoleId, userFilterStatus, usersPage,
  usersPageSize, filteredUsersList, usersTotalPages, pagedUsersList, toastMsg, toastTimer, showToast, copyConnectAddr,
  loadBalanceLabel, parseTargetLine, formatTargetLine, ruleStatusLabel, ruleStatusBadge, effectiveRuleProxyProto, GB, showRuleModal,
  editingRuleId, ruleForm, selectedRuleFormLine, ruleFormPortHint, ruleFormAllowedOutboundIPs, openCreateRuleModal, openEditRuleModal, quickCreateRuleForTunnel,
  showLineModal, editingLineId, hopPickerNodeId, egressPoolPickerNodeId, egressPoolPickerWeight, egressPoolPickerBackup, lineForm, lineHopIds,
  addHopToLineForm, removeHopFromLineForm, moveHopInLineForm, addMemberToEgressPool, parseLineEgressCount, openCreateLineModal, openEditLineModal, showNodeModal,
  editingNodeId, nodeForm, openCreateNodeModal, openEditNodeModal, showFailoverModal, editingFailoverId, failoverBackupPickerId, reconcilingFailoverId,
  failoverForm, failoverBackupIds, addFailoverBackupNode, removeFailoverBackupNode, openCreateFailoverModal, openEditFailoverModal, submitFailoverForm, reconcileFailoverGroup,
  deleteFailoverGroup, probeResults, probingRuleId, showInstallModal, installMode, installInfo, redeemInput, nodeTrafficPercent,
  formatUptime, showBatchModal, batchFileInput, batchForm, selectedRuleIds, validSelectedRuleIds, allVisibleSelected, toggleSelectAllRules,
  handleBatchDeleteRules, openBatchModal, parseBatchRuleItems, handleBatchFileSelect, submitBatchRules, downloadSafeCSV, exportRulesToClipboard, exportRulesToCSV,
  showRoleModal, editingRoleId, roleForm, openCreateRoleModal, openEditRoleModal, submitRoleForm, deleteRoleGroup, showPlanModal,
  editingPlanId, planForm, openCreatePlanModal, openEditPlanModal, submitPlanForm, deletePlanItem, showUserModal, editingUserId,
  userForm, formatDateInput, formatDateDisplay, isUserExpired, onUserPlanChange, openCreateUserModal, openEditUserModal, submitUserEdit,
  resetUserTraffic, resetUserSubscriptionAdmin, resetUserSubTokenAdmin, showAdminResetPwdModal, adminResetPwdTarget, adminResetPwdInput, adminResetPwdResult, adminResetPwdError,
  openAdminResetPwdModal, submitAdminResetPwd, toggleUserBan, deleteUserAccount, settingsForm, syncSettingsForm, saveSystemSettings, sendTestNotify,
  auditFilterAction, auditSearchQuery, debouncedAuditSearch, auditPage, auditPageSize, filteredAuditLogs, auditTotalPages, pagedAuditLogs,
  refreshAuditLogs, downloadSQLiteBackup, quotaPercent, showPasswordModal, pwdForm, pwdError, totpInput, totpRequired,
  totpSetupData, totpVerifyInput, totpDisableInput, generatedAdminAPIKey, openPasswordModal, handleStartTOTPSetup, handleConfirmEnableTOTP, handleConfirmDisableTOTP,
  generateAdminAPIKey, revokeAdminAPIKey, submitChangePassword, handleAuth, logout, hourlyStats, globalHourlyStats, chartViewScope,
  topUsers, topNodes, activeHourlySeries, maxHourlyBilled, total24hBilled, refreshAll, submitRule, handleToggleRule,
  handleProbeRule, handleDeleteRule, submitLine, deleteLine, submitNode, resyncNodeRules, resetNodeTraffic, deleteNode,
  openInstallCmd, upgradeNodeRemote, batchUpgradeOnlineNodes, currentBoundPlan, subscriptionUrlForToken, currentSubscriptionUrl, handleResetSubToken, handleResetSubscription,
  handleRedeem, showRedeemGenModal, redeemFilterStatus, redeemSearchKeyword, debouncedRedeemSearch, redeemPage, redeemPageSize, lastGeneratedCodes,
  redeemGenForm, filteredRedeemCodes, redeemTotalPages, pagedRedeemCodes, openRedeemGenModal, onRedeemGenPlanChange, submitGenerateRedeemCodes, copyAllUnusedRedeemCodes,
  deleteRedeemCodeItem, clearUsedRedeemCodes, showRechargeModal, lastCreatedOrder, safeCreatedOrderPayUrl, orderSearchQuery, debouncedOrderSearch, orderFilterStatus,
  ordersPage, ordersPageSize, filteredOrders, ordersTotalPages, pagedOrders, rechargeForm, openRechargeModal, submitRechargeOrder,
  confirmOrderAdmin, formatDateTimeDisplay, orderTypeLabel, showCheckoutModal, checkoutScene, checkoutPlan, checkoutCouponInput, checkoutCouponPreview,
  checkoutCouponError, checkoutPreviewLoading, checkoutSubmitting, checkoutPayableCents, openCheckoutModal, clearCheckoutCoupon, handlePreviewCheckoutCoupon, confirmCheckoutPayment,
  handleBuyPlan, couponSearchQuery, debouncedCouponSearch, couponsPage, couponsPageSize, filteredCoupons, couponsTotalPages, pagedCoupons,
  showCouponModal, editingCouponId, couponForm, openCreateCouponModal, openEditCouponModal, submitCouponForm, toggleCouponActive, deleteCouponItem,
  affiliateSceneLabel, withdrawMethodLabel, handleTransferCommission, showWithdrawModal, withdrawForm, openWithdrawModal, submitWithdrawRequest, withdrawFilterStatus,
  withdrawSearchQuery, debouncedWithdrawSearch, filteredAdminWithdrawals, reviewWithdrawalAdmin, ticketFilterStatus, ticketFilterCategory, ticketSearchQuery, debouncedTicketSearch,
  ticketsPage, ticketsPageSize, filteredTickets, ticketsTotalPages, pagedTickets, pendingTicketCount, ticketCategoryText, ticketPriorityText,
  ticketPriorityBadge, ticketStatusText, ticketStatusBadge, showCreateTicketModal, ticketCreateForm, openCreateTicketModal, submitCreateTicket, showTicketDetailModal,
  activeTicket, activeTicketMessages, ticketReplyInput, ticketThreadRef, scrollTicketThreadToBottom, openTicketDetail, submitTicketReply, handleCloseActiveTicket,
  handleAdminTicketStatusChange, getTunnelById, ruleEngineFallback, nodeNameById, nodeConnectIPById, userEmailById, targetsCache, parseTargets,
  showCommandPalette, cmdkQuery, cmdkActiveIndex, cmdkInputRef, openCommandPalette, commandItems, filteredCommandItems, moveCmdkSelection,
  runCommandItem, executeCmdkSelection, isAnyModalOpen, closeTopModal, handleGlobalKeydown, isPageVisible, telemetryInFlight, pollTelemetryRealtime,
  telemetryTimer, handleVisibilityChange, handleUnauthorized, api, formatBytes, safeExternalUrl, sanitizeExportField, sanitizeCSVCell,
  sanitizeDownloadFilename,
} = panel
</script>

<template>
  <div>
    <div v-if="toastMsg" class="toast">{{ toastMsg }}</div>

    <!-- 登录 / 注册页 -->
    <div
      v-if="!token"
      style="min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 16px;"
    >
      <div class="card" style="width: 100%; max-width: 400px; padding: 28px;">
        <div style="display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 20px;">
          <div style="display: flex; align-items: center; gap: 11px; min-width: 0;">
            <div class="brand-logo">{{ siteConfig.site_logo || 'ZP' }}</div>
            <div>
              <h1 style="font-size: 16.5px; font-weight: 700; line-height: 1.25;">{{ siteConfig.site_name || 'Zachary Panel' }}</h1>
              <div style="font-size: 11.5px; color: var(--text-muted); margin-top: 2px;">分布式多引擎流量转发控制台</div>
            </div>
          </div>
          <button type="button" @click="toggleTheme" class="btn btn-outline btn-sm" :title="isDark ? '切换浅色主题' : '切换深色主题'">
            {{ isDark ? '浅色' : '深色' }}
          </button>
        </div>

        <div v-if="siteConfig.allow_register" class="grid-2" style="margin-bottom: 14px;">
          <div
            class="mode-card"
            :class="{ active: !isRegisterMode }"
            @click="isRegisterMode = false; authError = ''"
          >
            账号登录
          </div>
          <div
            class="mode-card"
            :class="{ active: isRegisterMode }"
            @click="isRegisterMode = true; totpRequired = false; authError = ''"
          >
            新用户注册
          </div>
        </div>

        <div style="display: flex; flex-direction: column; gap: 14px;">
          <div>
            <label class="form-label">邮箱</label>
            <input v-model="emailInput" type="email" class="input" placeholder="name@example.com" autocomplete="username" />
          </div>
          <div>
            <label class="form-label">{{ isRegisterMode ? '设置密码（8-72 位）' : '密码' }}</label>
            <input
              v-model="passwordInput"
              type="password"
              class="input"
              :placeholder="isRegisterMode ? '至少 8 位字符' : '输入登录密码'"
              :autocomplete="isRegisterMode ? 'new-password' : 'current-password'"
              @keyup.enter="handleAuth"
            />
          </div>
          <div v-if="isRegisterMode">
            <label class="form-label">专属邀请码（选填）</label>
            <input
              v-model="inviteCodeInput"
              type="text"
              maxlength="32"
              class="input mono"
              placeholder="如有推荐邀请码请填写"
              @keyup.enter="handleAuth"
            />
          </div>
          <div v-if="!isRegisterMode && totpRequired">
            <label class="form-label">双因素认证 (2FA) 6 位动态验证码</label>
            <input
              v-model="totpInput"
              type="text"
              maxlength="6"
              class="input mono"
              placeholder="请输入验证器中的 6 位数字"
              autocomplete="one-time-code"
              @keyup.enter="handleAuth"
            />
          </div>
          <p v-if="authError" style="font-size: 12px; color: var(--danger-text);">{{ authError }}</p>
          <button @click="handleAuth" class="btn btn-primary" style="width: 100%; padding: 9px;">
            {{ isRegisterMode ? '注册并进入控制台' : '登录进入控制台' }}
          </button>
        </div>
      </div>
    </div>

    <div v-else class="app-shell">
      <div v-if="showMobileNav" class="sidebar-backdrop" @click="showMobileNav = false"></div>

      <aside class="sidebar" :class="{ 'mobile-open': showMobileNav }">
        <div class="sidebar-brand">
          <div class="sidebar-brand-left">
            <div class="brand-logo">{{ siteConfig.site_logo || 'ZP' }}</div>
            <div class="brand-title-wrap">
              <span class="brand-title">{{ siteConfig.site_name || 'Zachary Panel' }}</span>
              <span class="brand-subtitle">Cloud Relay OS</span>
            </div>
          </div>
          <button type="button" class="sidebar-close-btn" aria-label="关闭侧边菜单" @click="showMobileNav = false">✕</button>
        </div>

        <nav class="sidebar-nav">
          <div class="nav-group-label">业务中心</div>
          <button class="nav-item" :class="{ active: activeTab === 'dashboard' }" @click="switchTab('dashboard')">
            <span class="nav-item-left">
              <span class="nav-icon">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">
                  <rect x="3" y="3" width="7" height="7" rx="1.5"></rect>
                  <rect x="14" y="3" width="7" height="7" rx="1.5"></rect>
                  <rect x="14" y="14" width="7" height="7" rx="1.5"></rect>
                  <rect x="3" y="14" width="7" height="7" rx="1.5"></rect>
                </svg>
              </span>
              <span>概览</span>
            </span>
          </button>

          <button class="nav-item" :class="{ active: activeTab === 'rules' }" @click="switchTab('rules')">
            <span class="nav-item-left">
              <span class="nav-icon">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">
                  <polyline points="16 3 21 3 21 8"></polyline>
                  <line x1="4" y1="20" x2="21" y2="3"></line>
                  <polyline points="21 16 21 21 16 21"></polyline>
                  <line x1="15" y1="15" x2="21" y2="21"></line>
                  <line x1="4" y1="4" x2="9" y2="9"></line>
                </svg>
              </span>
              <span>转发管理</span>
            </span>
            <span class="nav-badge">{{ visibleRules.length }}</span>
          </button>

          <button class="nav-item" :class="{ active: activeTab === 'store' }" @click="switchTab('store')">
            <span class="nav-item-left">
              <span class="nav-icon">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M6 2L3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4z"></path>
                  <line x1="3" y1="6" x2="21" y2="6"></line>
                  <path d="M16 10a4 4 0 0 1-8 0"></path>
                </svg>
              </span>
              <span>套餐管理</span>
            </span>
            <span class="nav-badge">{{ plans.length }}</span>
          </button>

          <button class="nav-item" :class="{ active: activeTab === 'affiliate' }" @click="switchTab('affiliate')">
            <span class="nav-item-left">
              <span class="nav-icon">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">
                  <circle cx="18" cy="5" r="3"></circle>
                  <circle cx="6" cy="12" r="3"></circle>
                  <circle cx="18" cy="19" r="3"></circle>
                  <line x1="8.59" y1="13.51" x2="15.42" y2="17.49"></line>
                  <line x1="15.41" y1="6.51" x2="8.59" y2="10.49"></line>
                </svg>
              </span>
              <span>推广返利</span>
            </span>
            <span class="nav-badge">
              {{ (user?.commission_balance_cents || 0) > 0 ? '¥' + ((user?.commission_balance_cents || 0) / 100).toFixed(0) : (affiliateOverview?.commission_rate ?? siteConfig.affiliate_commission_rate ?? 10) + '%' }}
            </span>
          </button>

          <button class="nav-item" :class="{ active: activeTab === 'tickets' }" @click="switchTab('tickets')">
            <span class="nav-item-left">
              <span class="nav-icon">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"></path>
                </svg>
              </span>
              <span>工单客服</span>
            </span>
            <span class="nav-badge">{{ pendingTicketCount > 0 ? pendingTicketCount : ticketsList.length }}</span>
          </button>

          <template v-if="isAdmin">
            <div class="nav-group-label" style="margin-top: 8px;">基础设施</div>
            <button class="nav-item" :class="{ active: activeTab === 'lines' }" @click="switchTab('lines')">
              <span class="nav-item-left">
                <span class="nav-icon">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path>
                    <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path>
                  </svg>
                </span>
                <span>隧道管理</span>
              </span>
              <span class="nav-badge">{{ lines.length }}</span>
            </button>

            <button class="nav-item" :class="{ active: activeTab === 'nodes' }" @click="switchTab('nodes')">
              <span class="nav-item-left">
                <span class="nav-icon">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">
                    <rect x="2" y="2" width="20" height="8" rx="2" ry="2"></rect>
                    <rect x="2" y="14" width="20" height="8" rx="2" ry="2"></rect>
                    <line x1="6" y1="6" x2="6.01" y2="6"></line>
                    <line x1="6" y1="18" x2="6.01" y2="18"></line>
                  </svg>
                </span>
                <span>节点管理</span>
              </span>
              <span class="nav-badge">{{ nodes.length }}</span>
            </button>

            <div class="nav-group-label" style="margin-top: 8px;">权限与系统</div>
            <button class="nav-item" :class="{ active: activeTab === 'roles' }" @click="switchTab('roles')">
              <span class="nav-item-left">
                <span class="nav-icon">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                    <path d="m9 12 2 2 4-4"></path>
                  </svg>
                </span>
                <span>角色管理</span>
              </span>
              <span class="nav-badge">{{ rolesList.length }}</span>
            </button>

            <button class="nav-item" :class="{ active: activeTab === 'users' }" @click="switchTab('users')">
              <span class="nav-item-left">
                <span class="nav-icon">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"></path>
                    <circle cx="9" cy="7" r="4"></circle>
                    <path d="M23 21v-2a4 4 0 0 0-3-3.87"></path>
                    <path d="M16 3.13a4 4 0 0 1 0 7.75"></path>
                  </svg>
                </span>
                <span>用户管理</span>
              </span>
              <span class="nav-badge">{{ usersList.length }}</span>
            </button>

            <button class="nav-item" :class="{ active: activeTab === 'settings' }" @click="switchTab('settings')">
              <span class="nav-item-left">
                <span class="nav-icon">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">
                    <circle cx="12" cy="12" r="3"></circle>
                    <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path>
                  </svg>
                </span>
                <span>系统设置</span>
              </span>
            </button>
          </template>
        </nav>

        <div class="sidebar-footer">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
            <span style="font-weight: 600; color: #f8fafc;">{{ isAdmin ? '管理员配额' : planNameById(user?.plan_id) }}</span>
            <span style="font-weight: 700; color: #7dd3fc;">{{ quotaPercent }}%</span>
          </div>
          <div class="progress-track" style="background: rgba(255, 255, 255, 0.1); margin-top: 4px;">
            <div class="progress-fill" :style="{ width: quotaPercent + '%' }"></div>
          </div>
          <div style="display: flex; justify-content: space-between; color: #94a3b8; margin-top: 8px; font-size: 11.5px;">
            <span>{{ formatBytes(user?.used_bytes || 0) }} / {{ formatBytes(user?.quota_bytes || 0) }}</span>
            <span>{{ user?.speed_mbps || 100 }}M</span>
          </div>
        </div>
      </aside>

      <div class="main-area">
        <header class="topbar">
          <div class="topbar-title-group">
            <button type="button" class="mobile-nav-btn" aria-label="打开导航菜单" @click="showMobileNav = true">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
                <line x1="3" y1="6" x2="21" y2="6"></line>
                <line x1="3" y1="12" x2="21" y2="12"></line>
                <line x1="3" y1="18" x2="21" y2="18"></line>
              </svg>
            </button>
            <h1 class="topbar-title">{{ currentTabTitle }}</h1>
            <button
              type="button"
              class="topbar-pill"
              :class="{ paused: !autoRefresh || !isPageVisible }"
              :title="autoRefresh ? '点击可暂停 3 秒实时轮询（后台标签页自动暂停）' : '点击恢复 3 秒实时轮询'"
              style="cursor: pointer;"
              @click="autoRefresh = !autoRefresh"
            >
              <span class="pulse-dot"></span>
              <span>{{ !autoRefresh ? '轮询已暂停' : isPageVisible ? '实时同步' : '后台休眠' }}</span>
            </button>
          </div>
          <div class="topbar-actions">
            <button type="button" class="cmdk-trigger" @click="openCommandPalette" title="快速搜索与跳转 (Ctrl/Cmd + K)">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="11" cy="11" r="8"></circle>
                <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
              </svg>
              <span class="cmdk-trigger-label">快速检索</span>
              <kbd class="kbd-shortcut">⌘K</kbd>
            </button>
            <button @click="openPasswordModal" class="btn btn-soft btn-sm">安全 / 2FA</button>
            <button @click="toggleTheme" class="btn btn-outline btn-sm" :title="isDark ? '切换浅色主题' : '切换深色主题'">
              {{ isDark ? '浅色' : '深色' }}
            </button>
            <div class="user-chip">
              <span class="user-avatar">{{ (user?.email || 'U').charAt(0) }}</span>
              <span class="user-chip-email">{{ user?.email }}</span>
              <span class="badge" :class="isAdmin ? 'badge-purple' : 'badge-primary'">
                {{ isAdmin ? '管理员' : roleNameById(user?.role_group_id) }}
              </span>
            </div>
            <button @click="logout" class="btn btn-outline btn-sm">退出</button>
          </div>
        </header>

        <main class="page-container">
          <DashboardTab />
          <RulesTab />
          <LinesTab />
          <NodesTab />
          <RolesTab />
          <UsersTab />
          <StoreTab />
          <AffiliateTab />
          <TicketsTab />
          <SettingsTab />
        </main>
      </div>
    </div>

    <!-- 新增 / 编辑转发弹窗 (仅展示当前用户有权使用的隧道) -->
    <div v-if="showRuleModal" class="modal-backdrop" @click.self="showRuleModal = false">
      <div class="modal-box" style="max-width: 580px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">{{ editingRuleId ? '编辑转发规则' : '新增转发规则' }}</span>
          <button @click="showRuleModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>

        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div class="grid-2">
            <div>
              <label class="form-label">隧道线路</label>
              <select v-model="ruleForm.tunnel_line_id" class="select">
                <option v-for="l in authorizedLines" :key="l.id" :value="l.id">
                  {{ l.name }} ({{ l.engine }})
                </option>
              </select>
            </div>
            <div>
              <label class="form-label">规则名称</label>
              <input v-model="ruleForm.name" class="input" placeholder="例如：香港业务主站" />
            </div>
          </div>

          <div class="grid-3">
            <div>
              <label class="form-label">协议</label>
              <select v-model="ruleForm.protocol" class="select">
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="both">TCP+UDP</option>
              </select>
            </div>
            <div>
              <label class="form-label">监听端口</label>
              <input v-model.number="ruleForm.listen_port" type="number" class="input" :placeholder="ruleFormPortHint" />
            </div>
            <div>
              <label class="form-label">多目标调度策略</label>
              <select v-model="ruleForm.load_balance" class="select">
                <option value="round_robin">轮询 (Round Robin)</option>
                <option value="weighted">加权轮询 (Weighted)</option>
                <option value="least_rtt">最低延迟 (Least RTT)</option>
                <option value="failover">主备容灾 (Failover)</option>
                <option value="random">随机调度 (Random)</option>
              </select>
            </div>
          </div>

          <div v-if="ruleForm.protocol === 'tcp'">
            <label class="form-label">SNI / HTTP Host 共享端口路由域名（选填，不解密 TLS）</label>
            <input
              v-model="ruleForm.match_domains"
              class="input mono"
              placeholder="例如 app.example.com, *.api.example.com（配置后多条规则可复用同一入口端口）"
            />
          </div>

          <div>
            <label class="form-label">
              目标地址（每行一个 IP:端口，可选附带 <code>#weight=200</code> 或 <code>#backup</code>）
            </label>
            <textarea
              v-model="ruleForm.targetsText"
              rows="3"
              class="textarea mono"
              placeholder="1.1.1.1:443&#10;1.0.0.1:443#weight=50,backup"
            ></textarea>
          </div>

          <div class="grid-2">
            <div>
              <label class="form-label">PROXY Protocol 源 IP 透传</label>
              <select
                v-model.number="ruleForm.proxy_protocol"
                class="select"
                :disabled="ruleForm.protocol === 'udp'"
              >
                <option :value="0">跟随隧道默认配置</option>
                <option :value="1">开启 PROXY Protocol v1 (文本头)</option>
                <option :value="2">开启 PROXY Protocol v2 (二进制头)</option>
                <option :value="-1">强制关闭</option>
              </select>
            </div>
            <div>
              <label class="form-label">指定出站源 IP（多 IP 机器选填）</label>
              <input
                v-model="ruleForm.outbound_ip"
                class="input mono"
                :placeholder="
                  ruleFormAllowedOutboundIPs.length > 0
                    ? '可选授权 IP，留空使用节点默认'
                    : isAdmin
                      ? '留空使用默认出口网卡 IP'
                      : '该线路暂未开放可选出站 IP'
                "
              />
              <div
                v-if="ruleFormAllowedOutboundIPs.length > 0"
                style="display: flex; gap: 4px; flex-wrap: wrap; margin-top: 4px;"
              >
                <button
                  v-for="oip in ruleFormAllowedOutboundIPs"
                  :key="oip"
                  type="button"
                  class="btn btn-soft btn-sm mono"
                  style="padding: 1px 6px; font-size: 11px;"
                  @click="ruleForm.outbound_ip = oip"
                >
                  {{ oip }}
                </button>
              </div>
            </div>
          </div>

          <div class="grid-3">
            <div>
              <label class="form-label">单规则限速 (Mbps，0=继承)</label>
              <input v-model.number="ruleForm.speed_mbps" type="number" min="0" class="input" placeholder="0=继承套餐" />
            </div>
            <div>
              <label class="form-label">单规则总流量上限 (GB，0=不限)</label>
              <input v-model.number="ruleForm.rule_quota_gb" type="number" min="0" step="1" class="input" placeholder="0=不限" />
            </div>
            <div>
              <label class="form-label">每日流量上限 (GB，0=不限)</label>
              <input v-model.number="ruleForm.daily_quota_gb" type="number" min="0" step="1" class="input" placeholder="0=不限，次日自动恢复" />
            </div>
          </div>

          <div>
            <label class="form-label">来源 IP 访问控制 (ACL)</label>
            <select v-model="ruleForm.access_mode" class="select">
              <option value="off">关闭（允许所有来源 IP）</option>
              <option value="allow">白名单（仅允许指定 IP / CIDR）</option>
              <option value="deny">黑名单（拦截指定 IP / CIDR）</option>
            </select>
          </div>

          <div v-if="ruleForm.access_mode !== 'off'">
            <label class="form-label">
              {{ ruleForm.access_mode === 'allow' ? '允许访问的来源 IP / CIDR 列表' : '禁止访问的来源 IP / CIDR 列表' }}
            </label>
            <input
              v-model="ruleForm.access_cidrs"
              class="input"
              placeholder="多个条目用逗号分隔，例如 203.0.113.5, 198.51.100.0/24"
            />
          </div>

          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showRuleModal = false" class="btn btn-outline">取消</button>
            <button @click="submitRule" class="btn btn-primary">保存规则</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 新增 / 编辑隧道弹窗 -->
    <div v-if="showLineModal && isAdmin" class="modal-backdrop" @click.self="showLineModal = false">
      <div class="modal-box" style="max-width: 640px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">{{ editingLineId ? '编辑隧道（支持多跳链式与带宽聚合）' : '新增隧道（支持多跳链式与带宽聚合）' }}</span>
          <button @click="showLineModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>

        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div class="grid-2">
            <div class="mode-card" :class="{ selected: lineForm.type === 'direct' }" @click="lineForm.type = 'direct'">
              端口直转
            </div>
            <div class="mode-card" :class="{ selected: lineForm.type === 'encrypt' }" @click="lineForm.type = 'encrypt'">
              加密隧道 / 链式与聚合
            </div>
          </div>

          <div class="grid-2">
            <div>
              <label class="form-label">隧道名称</label>
              <input v-model="lineForm.name" class="input" placeholder="例如：沪深港三跳专线聚合" />
            </div>
            <div>
              <label class="form-label">基础转发引擎</label>
              <select v-model="lineForm.engine" class="select">
                <option value="native">native（支持全量多跳/Mux/聚合/SNI/PROXY特性）</option>
                <option value="realm">realm</option>
                <option value="gost">gost</option>
                <option value="nftables">nftables</option>
                <option value="xray">xray（VLESS + REALITY 抗审查）</option>
              </select>
            </div>
          </div>

          <div v-if="lineForm.type === 'direct'">
            <label class="form-label">入口节点</label>
            <select v-model="lineForm.ingress_node_id" class="select">
              <option v-for="n in nodes" :key="n.id" :value="n.id">{{ n.name }} ({{ n.connect_ip }})</option>
            </select>
          </div>

          <template v-else>
            <div class="grid-3">
              <div>
                <label class="form-label">入口节点 (Ingress)</label>
                <select v-model="lineForm.ingress_node_id" class="select">
                  <option v-for="n in nodes" :key="n.id" :value="n.id">{{ n.name }}</option>
                </select>
              </div>
              <div>
                <label class="form-label">主出口节点 (Primary Egress)</label>
                <select v-model="lineForm.egress_node_id" class="select">
                  <option v-for="n in nodes" :key="n.id" :value="n.id">{{ n.name }}</option>
                </select>
              </div>
              <div>
                <label class="form-label">传输协议</label>
                <select v-model="lineForm.transport" class="select">
                  <option value="tls">TLS</option>
                  <option value="wss">WSS</option>
                  <option value="ws">WS</option>
                  <option value="quic">QUIC</option>
                  <option value="custom">Custom</option>
                  <option value="reality">REALITY（借壳 TLS 1.3，抗 GFW）</option>
                </select>
              </div>
            </div>

            <div v-if="lineForm.type === 'encrypt' && lineForm.transport === 'reality'" style="margin-top: 10px; display: flex; flex-direction: column; gap: 6px;">
              <label class="form-label">REALITY 伪装目标站点域名</label>
              <input v-model="lineForm.reality_target" class="input" placeholder="例如 www.microsoft.com（需支持 TLS 1.3、同域、无跨域跳转）" />
              <span style="font-size: 11.5px; color: var(--text-muted);">出口节点会真实连接该站点的 443 端口转发未认证流量；认证密钥由规则密钥自动派生，无需手填。REALITY 支持多出口/多目标（经 Xray routing balancer 分发）与多跳，但仅支持 TCP，不支持 Mux/Bonding/PROXY。</span>
            </div>

            <!-- 链式转发：有序中间跳点构建器 -->
            <div
              style="padding: 10px 12px; border-radius: var(--radius-md); border: 1px solid var(--border-color); background: var(--bg-soft); display: flex; flex-direction: column; gap: 8px;"
            >
              <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap;">
                <span style="font-weight: 600; font-size: 12.5px;">多跳链式转发中间节点（选填，最多 8 跳，自动防环路校验）</span>
                <div style="display: flex; gap: 6px; align-items: center;">
                  <select v-model.number="hopPickerNodeId" class="select" style="width: 150px; height: 30px; font-size: 12px;">
                    <option v-for="n in nodes" :key="n.id" :value="n.id">#{{ n.id }} {{ n.name }}</option>
                  </select>
                  <button type="button" @click="addHopToLineForm" class="btn btn-soft btn-sm">+ 插入跳点</button>
                </div>
              </div>

              <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap; font-size: 12px;">
                <span class="badge badge-primary">入口: {{ nodeNameById(lineForm.ingress_node_id) }}</span>
                <template v-for="(hid, hIdx) in lineHopIds" :key="'edit-hop-' + hid">
                  <span style="color: var(--text-muted);">→</span>
                  <span
                    class="badge badge-info"
                    style="display: inline-flex; align-items: center; gap: 4px; padding-right: 4px;"
                  >
                    <span>跳{{ hIdx + 1 }}: {{ nodeNameById(hid) }}</span>
                    <button
                      v-if="hIdx > 0"
                      type="button"
                      style="border: none; background: transparent; cursor: pointer; font-size: 11px; color: inherit;"
                      title="前移"
                      @click="moveHopInLineForm(hIdx, -1)"
                    >
                      ◀
                    </button>
                    <button
                      v-if="hIdx < lineHopIds.length - 1"
                      type="button"
                      style="border: none; background: transparent; cursor: pointer; font-size: 11px; color: inherit;"
                      title="后移"
                      @click="moveHopInLineForm(hIdx, 1)"
                    >
                      ▶
                    </button>
                    <button
                      type="button"
                      style="border: none; background: transparent; cursor: pointer; font-size: 11px; color: inherit;"
                      title="移除该跳"
                      @click="removeHopFromLineForm(hIdx)"
                    >
                      ✕
                    </button>
                  </span>
                </template>
                <span style="color: var(--text-muted);">→</span>
                <span class="badge badge-purple">
                  {{ lineForm.egress_node_ids.trim() ? '多出口聚合池' : '出口: ' + nodeNameById(lineForm.egress_node_id) }}
                </span>
              </div>
            </div>

            <!-- 带宽聚合：多出口节点池与吞吐加速 -->
            <div
              style="padding: 10px 12px; border-radius: var(--radius-md); border: 1px solid var(--border-color); background: var(--bg-soft); display: flex; flex-direction: column; gap: 8px;"
            >
              <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap;">
                <span style="font-weight: 600; font-size: 12.5px;">多出口带宽聚合池（选填，留空则使用上方单主出口）</span>
                <div style="display: flex; gap: 6px; align-items: center; flex-wrap: wrap;">
                  <select v-model.number="egressPoolPickerNodeId" class="select" style="width: 135px; height: 30px; font-size: 12px;">
                    <option v-for="n in nodes" :key="n.id" :value="n.id">#{{ n.id }} {{ n.name }}</option>
                  </select>
                  <input
                    v-model.number="egressPoolPickerWeight"
                    type="number"
                    min="1"
                    max="10000"
                    class="input"
                    style="width: 74px; height: 30px; font-size: 12px;"
                    title="节点权重"
                    placeholder="权重"
                  />
                  <label style="display: inline-flex; align-items: center; gap: 4px; font-size: 12px; cursor: pointer;">
                    <input type="checkbox" v-model="egressPoolPickerBackup" />
                    <span>备用</span>
                  </label>
                  <button type="button" @click="addMemberToEgressPool" class="btn btn-soft btn-sm">+ 加入出口池</button>
                </div>
              </div>

              <div class="grid-2">
                <div>
                  <label class="form-label">出口池配置串（节点ID:权重[:backup]）</label>
                  <input
                    v-model="lineForm.egress_node_ids"
                    class="input mono"
                    placeholder="例如 2:200,3:100,4:100:backup"
                  />
                </div>
                <div>
                  <label class="form-label">多出口池调度策略</label>
                  <select v-model="lineForm.load_balance" class="select">
                    <option value="round_robin">轮询分流 (Round Robin)</option>
                    <option value="weighted">按带宽权重聚合 (Weighted)</option>
                    <option value="least_rtt">最低 RTT 优先 (Least RTT)</option>
                    <option value="failover">主备自动容灾 (Failover)</option>
                    <option value="random">随机分流 (Random)</option>
                  </select>
                </div>
              </div>

              <div class="grid-2">
                <div>
                  <label class="form-label">隧道吞吐加速 / 单流带宽聚合模式</label>
                  <select v-model="lineForm.accel_mode" class="select">
                    <option value="none">标准独立连接</option>
                    <option value="mux">Mux 长连接多路复用池（零握手延迟 + 流控背压）</option>
                    <option value="bonding">Bonding 单流多通道条带化聚合（突破单 TCP 窗口瓶颈）</option>
                  </select>
                </div>
                <div v-if="lineForm.accel_mode === 'bonding'">
                  <label class="form-label">单流并行聚合通道数 (2 - 8 条)</label>
                  <input v-model.number="lineForm.bond_links" type="number" min="2" max="8" class="input" />
                </div>
              </div>
            </div>
          </template>

          <div class="grid-2">
            <div>
              <label class="form-label">默认 PROXY Protocol 源 IP 透传</label>
              <select v-model.number="lineForm.proxy_protocol" class="select">
                <option :value="0">默认关闭（规则可单独开启）</option>
                <option :value="1">默认开启 PROXY Protocol v1</option>
                <option :value="2">默认开启 PROXY Protocol v2</option>
              </select>
            </div>
            <div>
              <label class="form-label">隧道专属闲时倍率（0 = 继承全局闲时设置）</label>
              <input
                v-model.number="lineForm.offpeak_multiplier"
                type="number"
                min="0"
                step="0.1"
                class="input"
                placeholder="0 为继承全局闲时倍率"
              />
            </div>
          </div>

          <div class="grid-3">
            <div>
              <label class="form-label">计费方式</label>
              <select v-model="lineForm.billing_mode" class="select">
                <option value="one_way">单向计费</option>
                <option value="two_way">双向计费</option>
              </select>
            </div>
            <div>
              <label class="form-label">流量倍率</label>
              <input v-model.number="lineForm.rate_multiplier" type="number" step="0.1" class="input" />
            </div>
            <div>
              <label class="form-label">端口配额</label>
              <input v-model.number="lineForm.max_port_count" type="number" class="input" />
            </div>
          </div>

          <div>
            <label class="form-label">端口范围（选填）</label>
            <input
              v-model.trim="lineForm.port_range"
              class="input"
              :placeholder="'留空使用入口节点端口范围 ' + (nodes.find((n) => n.id === lineForm.ingress_node_id)?.port_range || '')"
            />
            <div style="font-size: 12px; color: var(--text-muted); margin-top: 4px;">
              该隧道的转发规则只在此范围内分配监听端口，格式如 20000-20999，需在入口节点端口范围之内。
            </div>
          </div>

          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showLineModal = false" class="btn btn-outline">取消</button>
            <button @click="submitLine" class="btn btn-primary">保存隧道</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 新增 / 编辑节点弹窗 -->
    <div v-if="showNodeModal && isAdmin" class="modal-backdrop" @click.self="showNodeModal = false">
      <div class="modal-box" style="max-width: 540px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">{{ editingNodeId ? '编辑节点' : '新增节点' }}</span>
          <button @click="showNodeModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>
        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div>
            <label class="form-label">名称</label>
            <input v-model="nodeForm.name" class="input" placeholder="节点名称" />
          </div>
          <div class="grid-2">
            <div>
              <label class="form-label">连接地址 (客户端接入域名 / IP)</label>
              <input v-model="nodeForm.connect_ip" class="input" placeholder="IP 或域名" />
            </div>
            <div>
              <label class="form-label">节点服务器 IP (内部对接 IP)</label>
              <input v-model="nodeForm.server_ip" class="input" placeholder="留空默认同连接地址" />
            </div>
          </div>
          <div class="grid-2">
            <div>
              <label class="form-label">默认出站源 IP（多网卡选填）</label>
              <input v-model="nodeForm.outbound_ip" class="input mono" placeholder="留空由内核路由自动选源" />
            </div>
            <div>
              <label class="form-label">授权租户选用的出站 IP 列表（逗号分隔）</label>
              <input v-model="nodeForm.allowed_outbound_ips" class="input mono" placeholder="例如 203.0.113.10,203.0.113.11" />
            </div>
          </div>
          <div class="grid-2">
            <div>
              <label class="form-label">端口范围</label>
              <input v-model="nodeForm.port_range" class="input" placeholder="10000-50000" />
            </div>
            <div>
              <label class="form-label">流量倍率</label>
              <input v-model.number="nodeForm.traffic_rate" type="number" step="0.1" class="input" />
            </div>
          </div>
          <div class="grid-3">
            <div>
              <label class="form-label">流量限额 (GB)</label>
              <input v-model.number="nodeForm.quota_gb" type="number" step="1" class="input" placeholder="0 为不限" />
            </div>
            <div>
              <label class="form-label">已用流量 (GB)</label>
              <input v-model.number="nodeForm.used_gb" type="number" step="0.1" class="input" />
            </div>
            <div>
              <label class="form-label">月重置日 (0=关闭, 1-28)</label>
              <input v-model.number="nodeForm.reset_day" type="number" min="0" max="28" class="input" placeholder="0 为不自动重置" />
            </div>
          </div>
          <label
            v-if="editingNodeId"
            style="display: flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer;"
          >
            <input type="checkbox" v-model="nodeForm.maintenance" />
            <span>设为维护模式（自动触发关联的多入口 DNS 容灾组平滑切走解析流量）</span>
          </label>
          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showNodeModal = false" class="btn btn-outline">取消</button>
            <button @click="submitNode" class="btn btn-primary">保存</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 新增 / 编辑多入口 DNS 自动容灾组弹窗 -->
    <div v-if="showFailoverModal && isAdmin" class="modal-backdrop" @click.self="showFailoverModal = false">
      <div class="modal-box" style="max-width: 580px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">
            {{ editingFailoverId ? '编辑多入口 DNS 自动容灾组' : '新增多入口 DNS 自动容灾组' }}
          </span>
          <button @click="showFailoverModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>

        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div class="grid-2">
            <div>
              <label class="form-label">容灾组名称</label>
              <input v-model="failoverForm.name" class="input" placeholder="例如：华南电信双入口高可用" />
            </div>
            <div>
              <label class="form-label">接入解析完整域名 (FQDN)</label>
              <input v-model="failoverForm.domain" class="input mono" placeholder="entry.example.com" />
            </div>
          </div>

          <div class="grid-3">
            <div>
              <label class="form-label">DNS 服务商</label>
              <select v-model="failoverForm.provider" class="select">
                <option value="cloudflare">Cloudflare API v4</option>
                <option value="dnspod">腾讯云 DNSPod API</option>
                <option value="webhook">自定义 HMAC Webhook</option>
              </select>
            </div>
            <div>
              <label class="form-label">记录类型</label>
              <select v-model="failoverForm.record_type" class="select">
                <option value="A">A (IPv4)</option>
                <option value="AAAA">AAAA (IPv6)</option>
              </select>
            </div>
            <div>
              <label class="form-label">DNS TTL (秒)</label>
              <input v-model.number="failoverForm.ttl" type="number" min="1" max="86400" class="input" />
            </div>
          </div>

          <div class="grid-2">
            <div>
              <label class="form-label">主入口节点 (Primary Ingress)</label>
              <select v-model.number="failoverForm.primary_node_id" class="select">
                <option v-for="n in nodes" :key="n.id" :value="n.id">
                  #{{ n.id }} {{ n.name }} ({{ n.connect_ip || n.server_ip }})
                </option>
              </select>
            </div>
            <div>
              <label class="form-label">添加备用入口节点 (按优先级顺序接管)</label>
              <div style="display: flex; gap: 6px;">
                <select v-model.number="failoverBackupPickerId" class="select" style="flex: 1;">
                  <option v-for="n in nodes" :key="n.id" :value="n.id">#{{ n.id }} {{ n.name }}</option>
                </select>
                <button type="button" @click="addFailoverBackupNode" class="btn btn-soft btn-sm">+ 添加</button>
              </div>
            </div>
          </div>

          <div
            style="padding: 8px 12px; border-radius: var(--radius-md); background: var(--bg-soft); border: 1px solid var(--border-color); display: flex; align-items: center; gap: 6px; flex-wrap: wrap; font-size: 12px;"
          >
            <span style="color: var(--text-muted);">接管顺序：</span>
            <span class="badge badge-primary">主: {{ nodeNameById(failoverForm.primary_node_id) }}</span>
            <template v-for="(bid, bIdx) in failoverBackupIds" :key="'fb-form-' + bid">
              <span style="color: var(--text-muted);">→</span>
              <span class="badge badge-neutral" style="display: inline-flex; align-items: center; gap: 4px;">
                <span>备{{ bIdx + 1 }}: {{ nodeNameById(bid) }}</span>
                <button
                  type="button"
                  style="border: none; background: transparent; cursor: pointer; font-size: 11px; color: inherit;"
                  @click="removeFailoverBackupNode(bIdx)"
                >
                  ✕
                </button>
              </span>
            </template>
          </div>

          <template v-if="failoverForm.provider === 'cloudflare'">
            <div class="grid-2">
              <div>
                <label class="form-label">Cloudflare Zone ID</label>
                <input v-model="failoverForm.zone_id" class="input mono" placeholder="32 位 Zone ID" />
              </div>
              <div>
                <label class="form-label">Record ID（留空自动查询匹配）</label>
                <input v-model="failoverForm.record_id" class="input mono" placeholder="留空自动发现并缓存" />
              </div>
            </div>
            <div>
              <label class="form-label">
                Cloudflare API Token (需 Zone.DNS 编辑权限){{ failoverForm.has_api_token ? ' — 留空保持原密钥不变' : '' }}
              </label>
              <input
                v-model="failoverForm.api_token"
                type="password"
                class="input mono"
                :placeholder="failoverForm.has_api_token ? '已保存密钥，留空不修改' : '输入 Bearer API Token'"
              />
            </div>
            <label style="display: flex; align-items: center; gap: 8px; font-size: 12.5px; cursor: pointer;">
              <input type="checkbox" v-model="failoverForm.proxied" />
              <span>开启 Cloudflare 橙云代理（非标准端口 TCP/UDP 转发建议保持关闭）</span>
            </label>
          </template>

          <template v-else-if="failoverForm.provider === 'dnspod'">
            <div class="grid-3">
              <div>
                <label class="form-label">主域名（如 example.com）</label>
                <input v-model="failoverForm.zone_id" class="input mono" placeholder="留空自动从 FQDN 推导" />
              </div>
              <div>
                <label class="form-label">主机记录（如 entry）</label>
                <input v-model="failoverForm.sub_domain" class="input mono" placeholder="留空自动推导" />
              </div>
              <div>
                <label class="form-label">Record ID（选填）</label>
                <input v-model="failoverForm.record_id" class="input mono" placeholder="留空自动查询" />
              </div>
            </div>
            <div>
              <label class="form-label">
                DNSPod Token（格式: ID,Token）{{ failoverForm.has_api_token ? ' — 留空保持原密钥不变' : '' }}
              </label>
              <input
                v-model="failoverForm.api_token"
                type="password"
                class="input mono"
                :placeholder="failoverForm.has_api_token ? '已保存密钥，留空不修改' : '例如 123456,abcdef0123456789...'"
              />
            </div>
          </template>

          <template v-else>
            <div>
              <label class="form-label">自定义 DNS 切换 Webhook URL (POST JSON)</label>
              <input v-model="failoverForm.webhook_url" class="input mono" placeholder="https://dns-hook.example.com/switch" />
            </div>
            <div>
              <label class="form-label">
                HMAC-SHA256 签名密钥（请求头 X-Zachary-Signature，选填）{{ failoverForm.has_api_token ? ' — 留空保持原密钥不变' : '' }}
              </label>
              <input
                v-model="failoverForm.api_token"
                type="password"
                class="input mono"
                :placeholder="failoverForm.has_api_token ? '已保存签名密钥，留空不修改' : '用于验签防伪造'"
              />
            </div>
          </template>

          <div class="grid-2">
            <div>
              <label class="form-label">节点离线判定阈值 (秒)</label>
              <input v-model.number="failoverForm.offline_threshold_sec" type="number" min="0" max="3600" class="input" />
            </div>
            <div>
              <label class="form-label">切换防抖冷却时间 (秒)</label>
              <input v-model.number="failoverForm.cooldown_sec" type="number" min="0" max="86400" class="input" />
            </div>
          </div>

          <div style="display: flex; gap: 18px; flex-wrap: wrap;">
            <label style="display: flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer;">
              <input type="checkbox" v-model="failoverForm.auto_failback" />
              <span>主入口恢复在线后自动回切 (Auto-Failback)</span>
            </label>
            <label style="display: flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer;">
              <input type="checkbox" v-model="failoverForm.enabled" />
              <span>启用自动巡检容灾</span>
            </label>
          </div>

          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showFailoverModal = false" class="btn btn-outline">取消</button>
            <button @click="submitFailoverForm" class="btn btn-primary">保存容灾组</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 修改密码与双因素认证 (2FA) 弹窗 -->
    <div v-if="showPasswordModal" class="modal-backdrop" @click.self="showPasswordModal = false">
      <div class="modal-box" style="max-width: 480px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">安全中心：修改密码与双因素认证 (2FA)</span>
          <button @click="showPasswordModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>
        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div>
            <label class="form-label">原密码</label>
            <input v-model="pwdForm.old" type="password" class="input" autocomplete="current-password" />
          </div>
          <div>
            <label class="form-label">新密码（8-72 位）</label>
            <input v-model="pwdForm.next" type="password" class="input" autocomplete="new-password" />
          </div>
          <div>
            <label class="form-label">确认新密码</label>
            <input v-model="pwdForm.confirm" type="password" class="input" autocomplete="new-password" @keyup.enter="submitChangePassword" />
          </div>
          <p v-if="pwdError" style="font-size: 12px; color: var(--danger-text);">{{ pwdError }}</p>
          <p style="font-size: 12px; color: var(--text-secondary);">修改后其他设备上的登录会立即失效。</p>
          <button @click="submitChangePassword" class="btn btn-primary" style="width: 100%;">确认修改密码</button>

          <hr style="border: none; border-top: 1px solid var(--border-color); margin: 6px 0;" />

          <div style="display: flex; flex-direction: column; gap: 10px;">
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <span style="font-weight: 600; font-size: 13.5px;">TOTP 双因素认证 (Google / Microsoft Authenticator)</span>
              <span class="badge" :class="user?.totp_enabled ? 'badge-success' : 'badge-neutral'">
                {{ user?.totp_enabled ? '已开启' : '未开启' }}
              </span>
            </div>

            <div v-if="!user?.totp_enabled">
              <div v-if="!totpSetupData">
                <button @click="handleStartTOTPSetup" class="btn btn-soft" style="width: 100%;">
                  生成 2FA 绑定密钥
                </button>
              </div>
              <div v-else style="display: flex; flex-direction: column; gap: 8px; font-size: 12.5px;">
                <div>
                  1. 在身份验证器中添加账号并填入 Base32 密钥：
                  <div style="display: flex; align-items: center; gap: 6px; margin-top: 4px;">
                    <code class="mono" style="padding: 4px 8px; background: var(--bg-soft); border-radius: 4px; flex: 1; word-break: break-all;">
                      {{ totpSetupData.secret }}
                    </code>
                    <button @click="copyConnectAddr(totpSetupData.secret)" class="btn btn-outline btn-sm">复制密钥</button>
                    <button @click="copyConnectAddr(totpSetupData.otpauth_url)" class="btn btn-outline btn-sm">复制 URI</button>
                  </div>
                </div>
                <div>
                  <label class="form-label">2. 输入验证器显示的 6 位动态验证码完成激活</label>
                  <div style="display: flex; gap: 8px;">
                    <input
                      v-model="totpVerifyInput"
                      maxlength="6"
                      class="input mono"
                      placeholder="6 位数字验证码"
                      @keyup.enter="handleConfirmEnableTOTP"
                    />
                    <button @click="handleConfirmEnableTOTP" class="btn btn-primary">验证并启用</button>
                  </div>
                </div>
              </div>
            </div>

            <div v-else style="display: flex; flex-direction: column; gap: 8px;">
              <label class="form-label">输入当前密码或 6 位动态验证码以关闭 2FA</label>
              <div style="display: flex; gap: 8px;">
                <input
                  v-model="totpDisableInput"
                  type="password"
                  class="input"
                  placeholder="当前密码 或 6 位验证码"
                  @keyup.enter="handleConfirmDisableTOTP"
                />
                <button @click="handleConfirmDisableTOTP" class="btn btn-danger">关闭 2FA</button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- 节点对接弹窗 -->
    <div v-if="showInstallModal && installInfo && isAdmin" class="modal-backdrop" @click.self="showInstallModal = false">
      <div class="modal-box" style="max-width: 600px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
          <span style="font-weight: 600;">节点对接</span>
          <button @click="showInstallModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>
        <div style="display: flex; flex-direction: column; gap: 12px; font-size: 12.5px;">
          <div
            v-for="(w, wi) in (installInfo.warnings || [])"
            :key="wi"
            style="padding: 8px 10px; border-radius: var(--radius-md); background: var(--danger-bg, rgba(248,113,113,0.12)); color: var(--danger-text);"
          >
            {{ w }}
          </div>
          <div class="grid-2">
            <div
              class="mode-card"
              :class="{ selected: installMode === 'systemd' }"
              @click="installMode = 'systemd'"
            >
              Systemd 服务
            </div>
            <div
              class="mode-card"
              :class="{ selected: installMode === 'docker' }"
              @click="installMode = 'docker'"
            >
              Docker 容器
            </div>
          </div>

          <div>
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
              <span style="font-weight: 600;">安装命令</span>
              <button
                @click="copyConnectAddr(installMode === 'systemd' ? installInfo.systemd_install : installInfo.docker_install)"
                class="btn btn-primary btn-sm"
              >
                复制
              </button>
            </div>
            <pre
              style="background: var(--bg-code); color: #34d399; padding: 12px; border-radius: var(--radius-md); overflow-x: auto; white-space: pre-wrap; word-break: break-all;"
            >{{ installMode === 'systemd' ? installInfo.systemd_install : installInfo.docker_install }}</pre>
          </div>

          <div>
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
              <span style="font-weight: 600; color: var(--danger-text);">卸载命令</span>
              <button
                @click="copyConnectAddr(installMode === 'systemd' ? installInfo.systemd_uninstall : installInfo.docker_uninstall)"
                class="btn btn-danger btn-sm"
              >
                复制
              </button>
            </div>
            <pre
              style="background: var(--bg-code); color: #f87171; padding: 10px 12px; border-radius: var(--radius-md); overflow-x: auto; white-space: pre-wrap; word-break: break-all;"
            >{{ installMode === 'systemd' ? installInfo.systemd_uninstall : installInfo.docker_uninstall }}</pre>
          </div>
        </div>
      </div>
    </div>

    <!-- 批量导入转发弹窗 (仅显示已授权隧道) -->
    <div v-if="showBatchModal" class="modal-backdrop" @click.self="showBatchModal = false">
      <div class="modal-box">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">批量导入</span>
          <button @click="showBatchModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>
        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div class="grid-2">
            <div>
              <label class="form-label">隧道</label>
              <select v-model="batchForm.tunnel_line_id" class="select">
                <option v-for="l in authorizedLines" :key="l.id" :value="l.id">{{ l.name }} ({{ l.engine }})</option>
              </select>
            </div>
            <div>
              <label class="form-label">协议</label>
              <select v-model="batchForm.protocol" class="select">
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="both">TCP+UDP</option>
              </select>
            </div>
          </div>
          <div>
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
              <label class="form-label" style="margin-bottom: 0;">规则列表（最多 50 条）</label>
              <div>
                <input
                  ref="batchFileInput"
                  type="file"
                  accept=".txt,.csv,.json"
                  style="display: none;"
                  @change="handleBatchFileSelect"
                />
                <button type="button" @click="batchFileInput?.click()" class="btn btn-outline btn-sm">
                  从文件导入 (.txt/.csv/.json)
                </button>
              </div>
            </div>
            <textarea
              v-model="batchForm.rawText"
              rows="6"
              class="textarea"
              placeholder="每行一条：名称|监听端口|目标IP:端口(|协议)&#10;例如：业务节点A|0|1.1.1.1:443|tcp&#10;多目标用分号分隔：业务节点B|0|1.1.1.1:443;1.0.0.1:443"
            ></textarea>
            <div style="font-size: 12px; color: var(--text-muted); margin-top: 4px;">
              支持格式：<code>名称|监听端口|目标地址(|协议)</code>（监听端口填 0 自动分配，多目标用 <code>;</code> 分隔），或 JSON 数组。
            </div>
          </div>
          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showBatchModal = false" class="btn btn-outline">取消</button>
            <button @click="submitBatchRules" class="btn btn-primary">导入</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 新增 / 编辑角色弹窗 (角色决定可用隧道) -->
    <div v-if="showRoleModal && isAdmin" class="modal-backdrop" @click.self="showRoleModal = false">
      <div class="modal-box">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">{{ editingRoleId ? '编辑角色与可用隧道' : '新增角色' }}</span>
          <button @click="showRoleModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>
        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div>
            <label class="form-label">角色名称</label>
            <input v-model="roleForm.name" class="input" placeholder="例如：标准角色 / VIP 专线角色" />
          </div>
          <div>
            <label class="form-label">角色说明</label>
            <input v-model="roleForm.description" class="input" placeholder="描述该角色适用的套餐与线路等级" />
          </div>
          <div>
            <label class="form-label">该角色允许使用的隧道</label>
            <div
              style="display: flex; flex-direction: column; gap: 8px; padding: 10px 12px; border: 1px solid var(--border-color); border-radius: var(--radius-md); background: var(--bg-soft);"
            >
              <label
                v-for="l in lines"
                :key="l.id"
                style="display: flex; align-items: center; justify-content: space-between; font-size: 13px; cursor: pointer;"
              >
                <span style="display: flex; align-items: center; gap: 8px;">
                  <input type="checkbox" :value="l.id" v-model="roleForm.tunnelIds" />
                  <span style="font-weight: 500;">{{ l.name }}</span>
                </span>
                <span class="badge" :class="l.type === 'encrypt' ? 'badge-purple' : 'badge-primary'">
                  {{ l.type === 'encrypt' ? '隧道转发' : '端口转发' }} · {{ l.engine }}
                </span>
              </label>
            </div>
          </div>
          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showRoleModal = false" class="btn btn-outline">取消</button>
            <button @click="submitRoleForm" class="btn btn-primary">保存角色</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 新增 / 编辑套餐弹窗 (套餐绑定角色) -->
    <div v-if="showPlanModal && isAdmin" class="modal-backdrop" @click.self="showPlanModal = false">
      <div class="modal-box">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">{{ editingPlanId ? '编辑套餐 (绑定角色)' : '新增套餐' }}</span>
          <button @click="showPlanModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>
        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div class="grid-2">
            <div>
              <label class="form-label">套餐名称</label>
              <input v-model="planForm.name" class="input" placeholder="例如：IEPL 专线旗舰版" />
            </div>
            <div>
              <label class="form-label">绑定角色 (决定可用隧道)</label>
              <select v-model.number="planForm.role_group_id" class="select">
                <option v-for="rg in rolesList" :key="rg.id" :value="rg.id">{{ rg.name }}</option>
              </select>
            </div>
          </div>

          <div
            style="padding: 8px 12px; border-radius: var(--radius-md); background: var(--bg-soft); font-size: 12px; color: var(--text-secondary);"
          >
            当前绑定角色可用隧道：
            <span
              v-for="tid in parseAllowedIds(getRoleById(planForm.role_group_id)?.allowed_tunnels)"
              :key="tid"
              class="badge badge-primary"
              style="margin-right: 4px;"
            >
              {{ getTunnelById(tid)?.name || '#' + tid }}
            </span>
            <span v-if="parseAllowedIds(getRoleById(planForm.role_group_id)?.allowed_tunnels).length === 0">无</span>
          </div>

          <div class="grid-2">
            <div>
              <label class="form-label">价格 (元)</label>
              <input v-model.number="planForm.price_yuan" type="number" step="0.1" class="input" />
            </div>
            <div>
              <label class="form-label">周期 (天)</label>
              <input v-model.number="planForm.duration_days" type="number" class="input" />
            </div>
          </div>

          <div class="grid-3">
            <div>
              <label class="form-label">流量配额 (GB)</label>
              <input v-model.number="planForm.quota_gb" type="number" class="input" />
            </div>
            <div>
              <label class="form-label">最大规则数</label>
              <input v-model.number="planForm.max_rules" type="number" class="input" />
            </div>
            <div>
              <label class="form-label">带宽限速 (Mbps)</label>
              <input v-model.number="planForm.speed_mbps" type="number" class="input" />
            </div>
          </div>

          <label style="display: flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer;">
            <input type="checkbox" v-model="planForm.monthly_reset" />
            <span>按月自动重置已用流量（每满 30 天清零，适合季付 / 年付长周期套餐）</span>
          </label>

          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showPlanModal = false" class="btn btn-outline">取消</button>
            <button @click="submitPlanForm" class="btn btn-primary">保存套餐</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 新增 / 编辑用户与分配套餐和角色弹窗 -->
    <div v-if="showUserModal && isAdmin" class="modal-backdrop" @click.self="showUserModal = false">
      <div class="modal-box">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">{{ editingUserId ? '分配用户套餐与角色' : '新增用户' }}</span>
          <button @click="showUserModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>
        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div class="grid-2">
            <div>
              <label class="form-label">邮箱账号</label>
              <input v-model="userForm.email" :disabled="!!editingUserId" class="input" placeholder="user@example.com" />
            </div>
            <div>
              <label class="form-label">{{ editingUserId ? '重置密码 (留空不改)' : '登录密码' }}</label>
              <input v-model="userForm.password" type="password" class="input" placeholder="8-72 位字符" />
            </div>
          </div>

          <div v-if="userForm.role !== 'admin'" class="grid-2">
            <div>
              <label class="form-label">分配套餐 (选择后自动同步角色与配额)</label>
              <select v-model.number="userForm.plan_id" @change="onUserPlanChange" class="select">
                <option :value="0">自定义配额</option>
                <option v-for="p in plans" :key="p.id" :value="p.id">
                  {{ p.name }} ({{ roleNameById(p.role_group_id) }})
                </option>
              </select>
            </div>
            <div>
              <label class="form-label">分配角色 (决定可用隧道)</label>
              <select v-model.number="userForm.role_group_id" class="select">
                <option v-for="rg in rolesList" :key="rg.id" :value="rg.id">{{ rg.name }}</option>
              </select>
            </div>
          </div>

          <div
            v-if="userForm.role !== 'admin'"
            style="padding: 10px 12px; border: 1px solid var(--border-color); border-radius: var(--radius-md); background: var(--bg-soft); font-size: 12.5px;"
          >
            <div style="font-weight: 600; margin-bottom: 6px;">
              当前角色「{{ roleNameById(userForm.role_group_id) }}」授权可用的隧道：
            </div>
            <div style="display: flex; flex-wrap: wrap; gap: 6px;">
              <span
                v-for="tid in parseAllowedIds(getRoleById(userForm.role_group_id)?.allowed_tunnels)"
                :key="tid"
                class="badge badge-primary"
              >
                {{ getTunnelById(tid)?.name || '#' + tid }}
              </span>
              <span
                v-if="parseAllowedIds(getRoleById(userForm.role_group_id)?.allowed_tunnels).length === 0"
                style="color: var(--danger-text);"
              >
                该角色暂未关联任何隧道
              </span>
            </div>
          </div>

          <div class="grid-3">
            <div>
              <label class="form-label">流量配额 (GB)</label>
              <input v-model.number="userForm.quota_gb" type="number" class="input" />
            </div>
            <div>
              <label class="form-label">规则数量</label>
              <input v-model.number="userForm.max_rules" type="number" class="input" />
            </div>
            <div>
              <label class="form-label">限速 (Mbps)</label>
              <input v-model.number="userForm.speed_mbps" type="number" class="input" />
            </div>
          </div>

          <div class="grid-3">
            <div v-if="editingUserId">
              <label class="form-label">已用流量 (GB)</label>
              <input v-model.number="userForm.used_gb" type="number" step="0.1" class="input" />
            </div>
            <div v-if="editingUserId">
              <label class="form-label">账户余额 (元)</label>
              <input v-model.number="userForm.balance_yuan" type="number" step="0.01" class="input" />
            </div>
            <div>
              <label class="form-label">到期时间</label>
              <input v-model="userForm.expire_at" type="date" class="input" />
            </div>
          </div>

          <label style="display: flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer;">
            <input type="checkbox" v-model="userForm.monthly_reset" />
            <span>按月自动重置已用流量（每满 30 天清零并恢复超额暂停规则）</span>
          </label>

          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showUserModal = false" class="btn btn-outline">取消</button>
            <button @click="submitUserEdit" class="btn btn-primary">保存</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 管理员重置用户密码弹窗 -->
    <div v-if="showAdminResetPwdModal && isAdmin && adminResetPwdTarget" class="modal-backdrop" @click.self="showAdminResetPwdModal = false">
      <div class="modal-box" style="max-width: 440px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">重置用户密码</span>
          <button @click="showAdminResetPwdModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>
        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div style="font-size: 13px; color: var(--text-secondary);">
            目标账号：<strong style="color: var(--text-main);">{{ adminResetPwdTarget.email }}</strong>
          </div>
          <div>
            <label class="form-label">指定新密码（8-72 位，或直接点击下方随机生成）</label>
            <input
              v-model="adminResetPwdInput"
              type="text"
              class="input"
              placeholder="输入自定义新密码，或留空使用随机生成"
              @keyup.enter="submitAdminResetPwd(false)"
            />
          </div>
          <p v-if="adminResetPwdError" style="font-size: 12px; color: var(--danger-text);">{{ adminResetPwdError }}</p>
          <div
            v-if="adminResetPwdResult"
            style="padding: 10px 12px; border-radius: var(--radius-md); background: var(--bg-soft); border: 1px solid var(--border-color); display: flex; justify-content: space-between; align-items: center; gap: 8px;"
          >
            <div style="font-size: 12.5px;">
              新密码：<code style="font-weight: 700; font-size: 13.5px;">{{ adminResetPwdResult }}</code>
            </div>
            <button @click="copyConnectAddr(adminResetPwdResult)" class="btn btn-primary btn-sm">复制密码</button>
          </div>
          <p style="font-size: 12px; color: var(--text-muted);">
            重置后该用户在所有设备上的已登录会话将立即失效。
          </p>
          <div style="display: flex; justify-content: flex-end; gap: 8px;">
            <button @click="submitAdminResetPwd(true)" class="btn btn-soft">随机生成并重置</button>
            <button @click="submitAdminResetPwd(false)" class="btn btn-primary">使用自定义密码重置</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 管理员批量生成兑换码 / 卡密弹窗 -->
    <div v-if="showRedeemGenModal && isAdmin" class="modal-backdrop" @click.self="showRedeemGenModal = false">
      <div class="modal-box" style="max-width: 520px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">批量生成兑换码 / 卡密</span>
          <button @click="showRedeemGenModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>
        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div>
            <label class="form-label">卡密类型</label>
            <div class="grid-3">
              <div
                class="mode-card"
                :class="{ active: redeemGenForm.cardType === 'plan' }"
                @click="redeemGenForm.cardType = 'plan'"
              >
                <div class="mode-title">套餐激活卡</div>
                <div class="mode-desc">绑定指定套餐与角色</div>
              </div>
              <div
                class="mode-card"
                :class="{ active: redeemGenForm.cardType === 'balance' }"
                @click="redeemGenForm.cardType = 'balance'"
              >
                <div class="mode-title">余额充值卡</div>
                <div class="mode-desc">直接增加账户余额</div>
              </div>
              <div
                class="mode-card"
                :class="{ active: redeemGenForm.cardType === 'quota' }"
                @click="redeemGenForm.cardType = 'quota'"
              >
                <div class="mode-title">流量时长卡</div>
                <div class="mode-desc">叠加流量与有效天数</div>
              </div>
            </div>
          </div>

          <div v-if="redeemGenForm.cardType === 'plan'" class="grid-3">
            <div>
              <label class="form-label">绑定套餐</label>
              <select v-model.number="redeemGenForm.plan_id" @change="onRedeemGenPlanChange" class="select">
                <option v-for="p in plans" :key="p.id" :value="p.id">{{ p.name }}</option>
              </select>
            </div>
            <div>
              <label class="form-label">包含流量 (GB)</label>
              <input v-model.number="redeemGenForm.quota_gb" type="number" class="input" />
            </div>
            <div>
              <label class="form-label">延长周期 (天)</label>
              <input v-model.number="redeemGenForm.duration_days" type="number" class="input" />
            </div>
          </div>

          <div v-if="redeemGenForm.cardType === 'balance'">
            <label class="form-label">面额 / 充值金额 (元)</label>
            <input v-model.number="redeemGenForm.balance_yuan" type="number" step="0.01" class="input" placeholder="50" />
          </div>

          <div v-if="redeemGenForm.cardType === 'quota'" class="grid-2">
            <div>
              <label class="form-label">叠加流量 (GB)</label>
              <input v-model.number="redeemGenForm.quota_gb" type="number" class="input" />
            </div>
            <div>
              <label class="form-label">延长有效期 (天)</label>
              <input v-model.number="redeemGenForm.duration_days" type="number" class="input" />
            </div>
          </div>

          <div class="grid-3">
            <div>
              <label class="form-label">生成数量 (1-100)</label>
              <input v-model.number="redeemGenForm.count" type="number" min="1" max="100" class="input" />
            </div>
            <div>
              <label class="form-label">卡密前缀</label>
              <input v-model="redeemGenForm.prefix" class="input" maxlength="12" placeholder="ZP" />
            </div>
            <div>
              <label class="form-label">批次备注</label>
              <input v-model="redeemGenForm.note" class="input" placeholder="如：发卡网首批" />
            </div>
          </div>

          <div v-if="lastGeneratedCodes.length > 0" style="display: flex; flex-direction: column; gap: 6px;">
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <label class="form-label" style="margin: 0;">本次生成的 {{ lastGeneratedCodes.length }} 张卡密：</label>
              <button @click="copyConnectAddr(lastGeneratedCodes.join('\n'))" class="btn btn-soft btn-sm">一键复制全部</button>
            </div>
            <textarea
              readonly
              rows="4"
              class="textarea"
              style="font-family: monospace; font-size: 12px;"
              :value="lastGeneratedCodes.join('\n')"
            ></textarea>
          </div>

          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showRedeemGenModal = false" class="btn btn-outline">关闭</button>
            <button @click="submitGenerateRedeemCodes" class="btn btn-primary">立即生成并复制</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 在线充值弹窗 -->
    <div v-if="showRechargeModal" class="modal-backdrop" @click.self="showRechargeModal = false">
      <div class="modal-box" style="max-width: 460px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">账户余额在线充值</span>
          <button @click="showRechargeModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>

        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div
            v-if="siteConfig.recharge_notice"
            style="padding: 10px 12px; border-radius: var(--radius-md); background: var(--bg-soft); font-size: 12.5px; color: var(--text-secondary);"
          >
            {{ siteConfig.recharge_notice }}
          </div>

          <div>
            <label class="form-label">充值金额 (元)</label>
            <input v-model.number="rechargeForm.amount_yuan" type="number" min="1" step="1" class="input" />
            <div style="display: flex; gap: 6px; margin-top: 6px;">
              <button
                v-for="preset in [20, 50, 100, 200]"
                :key="preset"
                @click="rechargeForm.amount_yuan = preset"
                class="btn btn-soft btn-sm"
              >
                ¥{{ preset }}
              </button>
            </div>
          </div>

          <div class="grid-2">
            <div>
              <label class="form-label">支付网关</label>
              <select v-model="rechargeForm.gateway" class="select">
                <option value="epay">易支付在线收银台</option>
                <option value="usdt">USDT-TRC20 转账</option>
                <option value="manual">人工审核充值</option>
              </select>
            </div>
            <div v-if="rechargeForm.gateway === 'epay'">
              <label class="form-label">支付方式</label>
              <select v-model="rechargeForm.pay_type" class="select">
                <option value="alipay">支付宝 (Alipay)</option>
                <option value="wxpay">微信支付 (WeChat)</option>
                <option value="qqpay">QQ 钱包</option>
              </select>
            </div>
          </div>

          <div
            v-if="rechargeForm.gateway === 'usdt' && siteConfig.usdt_address"
            style="padding: 10px 12px; border-radius: var(--radius-md); background: var(--bg-soft); font-size: 12px;"
          >
            <div>USDT-TRC20 收款地址：</div>
            <div style="display: flex; justify-content: space-between; align-items: center; margin-top: 4px; gap: 8px;">
              <code style="word-break: break-all;">{{ siteConfig.usdt_address }}</code>
              <button @click="copyConnectAddr(siteConfig.usdt_address)" class="btn btn-soft btn-sm">复制</button>
            </div>
          </div>

          <div
            v-if="lastCreatedOrder"
            style="padding: 10px 12px; border-radius: var(--radius-md); border: 1px solid var(--border-color); font-size: 12.5px;"
          >
            <div>已创建订单：<code>{{ lastCreatedOrder.order_no }}</code></div>
            <div v-if="safeCreatedOrderPayUrl" style="margin-top: 6px;">
              <a :href="safeCreatedOrderPayUrl" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-sm">
                前往支付收银台
              </a>
            </div>
          </div>

          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showRechargeModal = false" class="btn btn-outline">关闭</button>
            <button @click="submitRechargeOrder" class="btn btn-primary">生成充值订单</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 套餐购买 / 周期重置结算台（支持优惠券实时试算抵扣） -->
    <div v-if="showCheckoutModal && checkoutPlan" class="modal-backdrop" @click.self="showCheckoutModal = false">
      <div class="modal-box" style="max-width: 480px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">
            {{ checkoutScene === 'plan_reset' ? '重置订阅周期与流量结算' : '购买套餐结算台' }}
          </span>
          <button @click="showCheckoutModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>

        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div
            style="padding: 12px 14px; border-radius: var(--radius-md); background: var(--bg-subtle); border: 1px solid var(--border-color); display: flex; flex-direction: column; gap: 6px;"
          >
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <div style="display: flex; align-items: center; gap: 8px;">
                <span style="font-weight: 700; font-size: 14.5px;">{{ checkoutPlan.name }}</span>
                <span class="badge badge-purple">{{ roleNameById(checkoutPlan.role_group_id) }}</span>
              </div>
              <span class="mono" style="font-weight: 700; color: var(--text-main);">
                ¥{{ (checkoutPlan.price_cents / 100).toFixed(2) }}
              </span>
            </div>
            <div style="font-size: 12px; color: var(--text-secondary); display: flex; gap: 14px; flex-wrap: wrap;">
              <span>周期 {{ checkoutPlan.duration_days }} 天</span>
              <span>流量 {{ formatBytes(checkoutPlan.quota_bytes) }}</span>
              <span>规则 {{ checkoutPlan.max_rules }} 条</span>
              <span>限速 {{ checkoutPlan.speed_mbps }} Mbps</span>
            </div>
            <div v-if="checkoutScene === 'plan_reset'" style="font-size: 11.5px; color: var(--text-muted);">
              支付后将立即清零已用流量、顺延 {{ checkoutPlan.duration_days }} 天有效期并自动恢复超额暂停规则。
            </div>
          </div>

          <div>
            <label class="form-label">优惠券 / 折扣码（选填，实时试算抵扣）</label>
            <div style="display: flex; gap: 8px;">
              <input
                v-model="checkoutCouponInput"
                type="text"
                maxlength="48"
                class="input mono"
                placeholder="输入优惠券码，例如 ZP88 / NEW20"
                @keyup.enter="handlePreviewCheckoutCoupon"
              />
              <button
                type="button"
                @click="handlePreviewCheckoutCoupon"
                class="btn btn-soft"
                :disabled="checkoutPreviewLoading"
              >
                {{ checkoutPreviewLoading ? '试算中...' : '试算抵扣' }}
              </button>
              <button
                v-if="checkoutCouponPreview || checkoutCouponInput"
                type="button"
                @click="clearCheckoutCoupon"
                class="btn btn-outline btn-sm"
              >
                清除
              </button>
            </div>
            <div v-if="checkoutCouponError" style="font-size: 12px; color: var(--danger-text); margin-top: 5px;">
              {{ checkoutCouponError }}
            </div>
          </div>

          <div v-if="checkoutCouponPreview" class="coupon-preview-box">
            <div>
              <div style="font-weight: 700;">
                已应用「{{ checkoutCouponPreview.name }}」({{ checkoutCouponPreview.coupon_code }})
              </div>
              <div style="font-size: 11.5px; opacity: 0.9; margin-top: 2px;">
                原价 ¥{{ (checkoutCouponPreview.original_cents / 100).toFixed(2) }} · 已减免 -¥{{ (checkoutCouponPreview.discount_cents / 100).toFixed(2) }}
              </div>
            </div>
            <span class="mono" style="font-weight: 700; font-size: 15px;">
              实付 ¥{{ (checkoutCouponPreview.payable_cents / 100).toFixed(2) }}
            </span>
          </div>

          <div
            style="padding: 10px 12px; border-radius: var(--radius-md); border: 1px solid var(--border-color); display: flex; justify-content: space-between; align-items: center; font-size: 13px;"
          >
            <span style="color: var(--text-secondary);">
              当前账户余额：<strong class="mono" style="color: var(--text-main);">¥{{ ((user?.balance_cents || 0) / 100).toFixed(2) }}</strong>
            </span>
            <span>
              应付金额：<strong class="mono" style="font-size: 16px; color: var(--primary-text);">¥{{ (checkoutPayableCents / 100).toFixed(2) }}</strong>
            </span>
          </div>

          <div
            v-if="!isAdmin && (user?.balance_cents || 0) < checkoutPayableCents"
            style="display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 8px 12px; border-radius: var(--radius-md); background: var(--warning-soft); border: 1px solid var(--warning-border); color: var(--warning-text); font-size: 12px;"
          >
            <span>当前账户余额不足以支付实付金额</span>
            <button
              type="button"
              @click="showCheckoutModal = false; openRechargeModal()"
              class="btn btn-outline btn-sm"
            >
              前往充值
            </button>
          </div>

          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showCheckoutModal = false" class="btn btn-outline">取消</button>
            <button
              @click="confirmCheckoutPayment"
              class="btn btn-primary"
              :disabled="checkoutSubmitting || (!isAdmin && (user?.balance_cents || 0) < checkoutPayableCents)"
            >
              {{ checkoutSubmitting ? '处理中...' : `确认扣款支付 ¥${(checkoutPayableCents / 100).toFixed(2)}` }}
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- 管理员新增 / 编辑优惠券弹窗 -->
    <div v-if="showCouponModal && isAdmin" class="modal-backdrop" @click.self="showCouponModal = false">
      <div class="modal-box" style="max-width: 540px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">{{ editingCouponId ? '编辑优惠券 / 折扣码' : '新增优惠券 / 折扣码' }}</span>
          <button @click="showCouponModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>

        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div class="grid-2">
            <div
              class="mode-card"
              :class="{ active: couponForm.type === 'percent' }"
              @click="couponForm.type = 'percent'"
            >
              <div class="mode-title">百分比折扣券</div>
              <div class="mode-desc">按比例减免，可设最高封顶</div>
            </div>
            <div
              class="mode-card"
              :class="{ active: couponForm.type === 'fixed' }"
              @click="couponForm.type = 'fixed'"
            >
              <div class="mode-title">固定金额满减券</div>
              <div class="mode-desc">满足门槛直接立减固定金额</div>
            </div>
          </div>

          <div class="grid-2">
            <div>
              <label class="form-label">优惠券码（留空自动生成）</label>
              <input
                v-model="couponForm.code"
                :disabled="!!editingCouponId"
                class="input mono"
                maxlength="48"
                placeholder="例如：VIP80 / SAVE10"
              />
            </div>
            <div>
              <label class="form-label">优惠券名称</label>
              <input v-model="couponForm.name" class="input" placeholder="例如：春季专线 8 折券" />
            </div>
          </div>

          <div class="grid-3">
            <div v-if="couponForm.type === 'percent'">
              <label class="form-label">减免比例 (% , 如 20=8折)</label>
              <input v-model.number="couponForm.percent_value" type="number" min="1" max="100" class="input" />
            </div>
            <div v-else>
              <label class="form-label">立减金额 (元)</label>
              <input v-model.number="couponForm.fixed_yuan" type="number" min="0.01" step="0.5" class="input" />
            </div>
            <div>
              <label class="form-label">最低消费门槛 (元, 0=无门槛)</label>
              <input v-model.number="couponForm.min_spend_yuan" type="number" min="0" step="1" class="input" />
            </div>
            <div v-if="couponForm.type === 'percent'">
              <label class="form-label">最高减免封顶 (元, 0=不封顶)</label>
              <input v-model.number="couponForm.max_discount_yuan" type="number" min="0" step="1" class="input" />
            </div>
          </div>

          <div class="grid-2">
            <div>
              <label class="form-label">生效日期（选填）</label>
              <input v-model="couponForm.starts_at" type="date" class="input" />
            </div>
            <div>
              <label class="form-label">失效日期（选填）</label>
              <input v-model="couponForm.ends_at" type="date" class="input" />
            </div>
          </div>

          <div class="grid-2">
            <div>
              <label class="form-label">总可用次数（0 = 不限总次数）</label>
              <input v-model.number="couponForm.max_uses" type="number" min="0" class="input" />
            </div>
            <div>
              <label class="form-label">单用户限用次数（0 = 不限）</label>
              <input v-model.number="couponForm.per_user_limit" type="number" min="0" class="input" />
            </div>
          </div>

          <div>
            <label class="form-label">限定适用套餐（不勾选代表全场付费套餐通用）</label>
            <div
              style="display: flex; flex-wrap: wrap; gap: 10px; padding: 10px 12px; border: 1px solid var(--border-color); border-radius: var(--radius-md); background: var(--bg-subtle);"
            >
              <label
                v-for="p in plans"
                :key="p.id"
                style="display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; cursor: pointer;"
              >
                <input type="checkbox" :value="p.id" v-model="couponForm.allowedPlanIds" />
                <span>{{ p.name }} (¥{{ (p.price_cents / 100).toFixed(2) }})</span>
              </label>
            </div>
          </div>

          <label style="display: flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer;">
            <input type="checkbox" v-model="couponForm.active" />
            <span>立即启用该优惠券</span>
          </label>

          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showCouponModal = false" class="btn btn-outline">取消</button>
            <button @click="submitCouponForm" class="btn btn-primary">保存优惠券</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 申请推广佣金提现弹窗 -->
    <div v-if="showWithdrawModal" class="modal-backdrop" @click.self="showWithdrawModal = false">
      <div class="modal-box" style="max-width: 440px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">申请推广佣金提现</span>
          <button @click="showWithdrawModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>

        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div
            style="padding: 10px 12px; border-radius: var(--radius-md); background: var(--bg-subtle); border: 1px solid var(--border-color); font-size: 12.5px; display: flex; justify-content: space-between;"
          >
            <span>可提现佣金：<strong class="mono">¥{{ ((affiliateOverview?.commission_balance_cents || 0) / 100).toFixed(2) }}</strong></span>
            <span style="color: var(--text-muted);">最低 ¥{{ ((affiliateOverview?.min_withdraw_cents || 1000) / 100).toFixed(2) }}</span>
          </div>

          <div class="grid-2">
            <div>
              <label class="form-label">提现金额 (元)</label>
              <input v-model.number="withdrawForm.amount_yuan" type="number" min="1" step="0.01" class="input" />
            </div>
            <div>
              <label class="form-label">收款方式</label>
              <select v-model="withdrawForm.method" class="select">
                <option value="usdt">USDT-TRC20 钱包</option>
                <option value="alipay">支付宝 (Alipay)</option>
                <option value="wechat">微信收款</option>
                <option value="bank">银行卡转账</option>
              </select>
            </div>
          </div>

          <div>
            <label class="form-label">收款地址 / 收款账号</label>
            <input
              v-model="withdrawForm.account"
              class="input mono"
              placeholder="请输入准确的 TRC20 地址或收款账号"
            />
          </div>

          <div>
            <label class="form-label">收款人姓名备注（选填，支付宝 / 银行卡建议填写）</label>
            <input v-model="withdrawForm.real_name" class="input" placeholder="用于财务核对收款人" />
          </div>

          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showWithdrawModal = false" class="btn btn-outline">取消</button>
            <button @click="submitWithdrawRequest" class="btn btn-primary">提交提现申请</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 提交新客服工单弹窗 -->
    <div v-if="showCreateTicketModal" class="modal-backdrop" @click.self="showCreateTicketModal = false">
      <div class="modal-box" style="max-width: 520px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
          <span style="font-weight: 600;">提交技术支持与客服工单</span>
          <button @click="showCreateTicketModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>

        <div style="display: flex; flex-direction: column; gap: 12px;">
          <div>
            <label class="form-label">工单标题</label>
            <input
              v-model="ticketCreateForm.subject"
              class="input"
              maxlength="160"
              placeholder="简要描述您遇到的问题，例如：深港专线端口连通性排查"
            />
          </div>

          <div class="grid-2">
            <div>
              <label class="form-label">问题分类</label>
              <select v-model="ticketCreateForm.category" class="select">
                <option value="network">线路与网络</option>
                <option value="rule">转发规则排障</option>
                <option value="billing">账单与支付</option>
                <option value="account">账号与权限</option>
                <option value="general">综合咨询</option>
              </select>
            </div>
            <div>
              <label class="form-label">紧急程度</label>
              <select v-model="ticketCreateForm.priority" class="select">
                <option value="low">低优（一般建议）</option>
                <option value="normal">常规</option>
                <option value="high">高优（影响业务）</option>
                <option value="urgent">紧急（线路中断）</option>
              </select>
            </div>
          </div>

          <div>
            <label class="form-label">关联名下转发规则（选填，便于技术快速定位端口与节点）</label>
            <select v-model.number="ticketCreateForm.rule_id" class="select">
              <option :value="0">不关联特定转发规则</option>
              <option v-for="r in visibleRules" :key="r.id" :value="r.id">
                #{{ r.id }} {{ r.name }} ({{ nodeConnectIPById(r.ingress_node_id) }}:{{ r.listen_port }} · {{ r.protocol.toUpperCase() }})
              </option>
            </select>
          </div>

          <div>
            <label class="form-label">详细问题描述</label>
            <textarea
              v-model="ticketCreateForm.message"
              rows="4"
              class="textarea"
              placeholder="请详细说明故障现象、测试时间、源端地区或相关订单号..."
            ></textarea>
          </div>

          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px;">
            <button @click="showCreateTicketModal = false" class="btn btn-outline">取消</button>
            <button @click="submitCreateTicket" class="btn btn-primary">提交工单</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 工单对话详情与流转处理弹窗 -->
    <div v-if="showTicketDetailModal && activeTicket" class="modal-backdrop" @click.self="showTicketDetailModal = false">
      <div class="modal-box" style="max-width: 640px;">
        <div style="display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; margin-bottom: 12px;">
          <div>
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
              <span class="mono" style="font-size: 12px; color: var(--text-muted);">{{ activeTicket.ticket_no }}</span>
              <span class="badge badge-neutral">{{ ticketCategoryText(activeTicket.category) }}</span>
              <span class="badge" :class="ticketPriorityBadge(activeTicket.priority)">
                {{ ticketPriorityText(activeTicket.priority) }}
              </span>
              <span class="badge" :class="ticketStatusBadge(activeTicket.status)">
                {{ ticketStatusText(activeTicket.status) }}
              </span>
            </div>
            <div style="font-weight: 700; font-size: 15px; margin-top: 6px;">{{ activeTicket.subject }}</div>
            <div style="font-size: 12px; color: var(--text-secondary); margin-top: 3px; display: flex; gap: 12px; flex-wrap: wrap;">
              <span v-if="isAdmin">提交人：{{ activeTicket.user_email }}</span>
              <span v-if="activeTicket.rule_name" class="mono">关联规则：{{ activeTicket.rule_name }}</span>
            </div>
          </div>
          <button @click="showTicketDetailModal = false" class="btn btn-outline btn-sm">✕</button>
        </div>

        <!-- 管理员快捷流转栏 -->
        <div
          v-if="isAdmin"
          style="display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; padding: 8px 12px; margin-bottom: 10px; border-radius: var(--radius-md); background: var(--bg-subtle); border: 1px solid var(--border-color); font-size: 12px;"
        >
          <span style="font-weight: 600; color: var(--text-secondary);">客服工单流转操作：</span>
          <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap;">
            <button
              type="button"
              @click="handleAdminTicketStatusChange('open')"
              class="btn btn-outline btn-sm"
              :disabled="activeTicket.status === 'open'"
            >
              设为待受理
            </button>
            <button
              type="button"
              @click="handleAdminTicketStatusChange('answered')"
              class="btn btn-soft btn-sm"
              :disabled="activeTicket.status === 'answered'"
            >
              标记已回复
            </button>
            <button
              type="button"
              @click="handleAdminTicketStatusChange('closed')"
              class="btn btn-danger btn-sm"
              :disabled="activeTicket.status === 'closed'"
            >
              直接结单
            </button>
          </div>
        </div>

        <div ref="ticketThreadRef" class="chat-thread">
          <div
            v-for="msg in activeTicketMessages"
            :key="msg.id"
            class="chat-msg"
            :class="(isAdmin && msg.sender_role === 'admin') || (!isAdmin && msg.sender_id === user?.id) ? 'self' : 'peer'"
          >
            <div class="chat-meta">
              <span class="badge" :class="msg.sender_role === 'admin' ? 'badge-purple' : 'badge-info'">
                {{ msg.sender_role === 'admin' ? '技术客服' : '用户' }}
              </span>
              <span>{{ msg.sender_email }}</span>
              <span class="mono">{{ formatDateTimeDisplay(msg.created_at) }}</span>
            </div>
            <div class="chat-bubble">{{ msg.content }}</div>
          </div>
        </div>

        <div v-if="activeTicket.status !== 'closed' || isAdmin" style="margin-top: 12px; display: flex; flex-direction: column; gap: 8px;">
          <textarea
            v-model="ticketReplyInput"
            rows="3"
            class="textarea"
            :placeholder="isAdmin ? '输入客服处理回复（发送后将自动标记为已回复并触发通知）...' : '继续补充说明或追问客服...'"
          ></textarea>
          <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px;">
            <button
              v-if="activeTicket.status !== 'closed'"
              type="button"
              @click="handleCloseActiveTicket()"
              class="btn btn-outline btn-sm"
            >
              已解决，关闭工单
            </button>
            <span v-else style="font-size: 12px; color: var(--text-muted);">管理员回复将自动重新激活该已关闭工单</span>
            <button type="button" @click="submitTicketReply" class="btn btn-primary">发送回复</button>
          </div>
        </div>
        <div
          v-else
          style="margin-top: 12px; padding: 10px 12px; border-radius: var(--radius-md); background: var(--bg-subtle); text-align: center; font-size: 12.5px; color: var(--text-muted);"
        >
          该工单已结单关闭，如有新的技术或账单问题请点击「+ 提交新工单」。
        </div>
      </div>
    </div>

    <!-- 全局快速检索与跳转面板 (Ctrl / Cmd + K) -->
    <div v-if="showCommandPalette && token" class="cmdk-backdrop" @click.self="showCommandPalette = false">
      <div class="cmdk-modal" role="dialog" aria-modal="true" aria-label="快速检索与跳转面板">
        <div class="cmdk-input-wrap">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="11" cy="11" r="8"></circle>
            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          </svg>
          <input
            ref="cmdkInputRef"
            v-model="cmdkQuery"
            type="text"
            class="cmdk-input"
            placeholder="输入关键字搜索页面、操作、转发规则、端口、节点或用户..."
            @keydown.down.prevent="moveCmdkSelection(1)"
            @keydown.up.prevent="moveCmdkSelection(-1)"
            @keydown.enter.prevent="executeCmdkSelection"
          />
          <button type="button" class="btn btn-outline btn-sm" @click="showCommandPalette = false">Esc</button>
        </div>

        <div class="cmdk-list">
          <button
            v-for="(item, idx) in filteredCommandItems"
            :key="item.id"
            type="button"
            class="cmdk-item"
            :class="{ active: idx === cmdkActiveIndex }"
            @mouseenter="cmdkActiveIndex = idx"
            @click="runCommandItem(item)"
          >
            <div class="cmdk-item-main">
              <span class="badge" :class="item.badgeClass || 'badge-neutral'">{{ item.category }}</span>
              <span class="cmdk-item-title">{{ item.title }}</span>
              <span v-if="item.subtitle" class="cmdk-item-sub">{{ item.subtitle }}</span>
            </div>
            <span class="kbd-shortcut">↵</span>
          </button>

          <div v-if="filteredCommandItems.length === 0" class="empty-state" style="padding: 26px 16px;">
            <div class="empty-state-title">未找到匹配的页面、规则或快捷操作</div>
            <div class="empty-state-desc">请尝试搜索端口、目标 IP、隧道名称或导航模块</div>
          </div>
        </div>

        <div class="cmdk-footer">
          <span>支持搜索：导航视图 · 快捷动作 · 转发规则 · 套餐 · 节点 · 用户</span>
          <span>↑↓ 选择 · Enter 执行 · Esc 关闭</span>
        </div>
      </div>
    </div>
  </div>
</template>
