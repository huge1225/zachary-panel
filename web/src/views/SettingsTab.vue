<script setup lang="ts">
import { inject } from 'vue'
import { PANEL_KEY } from '../composables/usePanel'

const panel = inject(PANEL_KEY)!
const { GB, activeTab, api, auditPage, auditPageSize, auditSearchQuery, auditTotalPages, copyConnectAddr } = panel
const { downloadSQLiteBackup, filteredAuditLogs, formatDateDisplay, generateAdminAPIKey, generatedAdminAPIKey, getTunnelById, isAdmin, openPasswordModal } = panel
const { pagedAuditLogs, parseAllowedIds, refreshAuditLogs, revokeAdminAPIKey, rolesList, saveSystemSettings, sendTestNotify, settingsForm } = panel
const { siteConfig, user } = panel
</script>

<template>
          <!-- 系统设置 (仅管理员) -->
          <div v-if="activeTab === 'settings' && isAdmin" style="max-width: 720px; display: flex; flex-direction: column; gap: 16px;">
            <div class="card" style="display: flex; flex-direction: column; gap: 14px;">
              <div style="font-weight: 600; font-size: 14px;">基础站点与默认权限</div>
              <div class="grid-2">
                <div>
                  <label class="form-label">面板名称</label>
                  <input v-model="settingsForm.site_name" class="input" placeholder="Zachary Panel" />
                </div>
                <div>
                  <label class="form-label">Logo 标识</label>
                  <input v-model="settingsForm.site_logo" class="input" maxlength="4" placeholder="NX" />
                </div>
              </div>

              <div>
                <label class="form-label">系统公告</label>
                <textarea
                  v-model="settingsForm.announcement"
                  rows="2"
                  class="textarea"
                  placeholder="留空则不显示顶部公告"
                ></textarea>
              </div>

              <div class="grid-3">
                <div>
                  <label class="form-label">新用户默认流量 (GB)</label>
                  <input v-model.number="settingsForm.default_quota_gb" type="number" class="input" />
                </div>
                <div>
                  <label class="form-label">新用户默认规则数</label>
                  <input v-model.number="settingsForm.default_max_rules" type="number" class="input" />
                </div>
                <div>
                  <label class="form-label">新用户默认限速 (Mbps)</label>
                  <input v-model.number="settingsForm.default_speed_mbps" type="number" class="input" />
                </div>
              </div>

              <div>
                <label class="form-label">新用户默认分配角色</label>
                <select v-model.number="settingsForm.default_role_group_id" class="select">
                  <option v-for="rg in rolesList" :key="rg.id" :value="rg.id">
                    {{ rg.name }} (可用隧道: {{ parseAllowedIds(rg.allowed_tunnels).map((id) => getTunnelById(id)?.name || '#' + id).join(', ') || '无' }})
                  </option>
                </select>
              </div>

              <div>
                <label style="display: flex; align-items: center; gap: 8px; font-size: 13px; cursor: pointer;">
                  <input type="checkbox" v-model="settingsForm.allow_register" />
                  <span>开放新用户注册（支持邀请码绑定推荐关系）</span>
                </label>
              </div>
            </div>

            <div class="card" style="display: flex; flex-direction: column; gap: 14px;">
              <div style="display: flex; justify-content: space-between; align-items: center;">
                <div>
                  <span style="font-weight: 600; font-size: 14px;">分时段闲时流量倍率 (Off-Peak Dynamic Billing)</span>
                  <div style="font-size: 12px; color: var(--text-muted); margin-top: 2px;">
                    支持跨午夜时段（如 23:00 ~ 07:00）；闲时窗口内上报流量自动乘以闲时倍率，隧道也可单独设置专属闲时倍率覆盖全局
                  </div>
                </div>
                <label style="display: flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; white-space: nowrap;">
                  <input type="checkbox" v-model="settingsForm.offpeak_enabled" />
                  <span>启用闲时倍率</span>
                </label>
              </div>

              <div class="grid-4">
                <div>
                  <label class="form-label">闲时开始 (HH:MM)</label>
                  <input v-model="settingsForm.offpeak_start" class="input mono" placeholder="00:00" />
                </div>
                <div>
                  <label class="form-label">闲时结束 (HH:MM)</label>
                  <input v-model="settingsForm.offpeak_end" class="input mono" placeholder="08:00" />
                </div>
                <div>
                  <label class="form-label">全局闲时倍率 (0=免流)</label>
                  <input
                    v-model.number="settingsForm.offpeak_multiplier"
                    type="number"
                    min="0"
                    max="10"
                    step="0.1"
                    class="input"
                    placeholder="0.5"
                  />
                </div>
                <div>
                  <label class="form-label">计费时区 (IANA)</label>
                  <input v-model="settingsForm.offpeak_timezone" class="input mono" placeholder="Asia/Shanghai" />
                </div>
              </div>
            </div>

            <div class="card" style="display: flex; flex-direction: column; gap: 14px;">
              <div style="display: flex; justify-content: space-between; align-items: center;">
                <span style="font-weight: 600; font-size: 14px;">推广返利与邀请分销设置 (Affiliate)</span>
                <label style="display: flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer;">
                  <input type="checkbox" v-model="settingsForm.affiliate_enabled" />
                  <span>启用邀请返佣自动结算</span>
                </label>
              </div>

              <div class="grid-2">
                <div>
                  <label class="form-label">返佣结算比例 (% ，0-50)</label>
                  <input
                    v-model.number="settingsForm.affiliate_commission_rate"
                    type="number"
                    min="0"
                    max="50"
                    step="0.5"
                    class="input"
                    placeholder="10"
                  />
                </div>
                <div>
                  <label class="form-label">单笔最低提现门槛 (元)</label>
                  <input
                    v-model.number="settingsForm.affiliate_min_withdraw_yuan"
                    type="number"
                    min="1"
                    step="1"
                    class="input"
                    placeholder="10"
                  />
                </div>
              </div>
            </div>

            <div class="card" style="display: flex; flex-direction: column; gap: 14px;">
              <div style="display: flex; justify-content: space-between; align-items: center;">
                <span style="font-weight: 600; font-size: 14px;">在线充值与支付网关 (易支付 EPay / USDT)</span>
                <label style="display: flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer;">
                  <input type="checkbox" v-model="settingsForm.payment_enabled" />
                  <span>启用在线充值</span>
                </label>
              </div>

              <div class="grid-3">
                <div>
                  <label class="form-label">彩虹易支付网关地址</label>
                  <input v-model="settingsForm.epay_url" class="input" placeholder="https://pay.example.com" />
                </div>
                <div>
                  <label class="form-label">商户 ID (PID)</label>
                  <input v-model="settingsForm.epay_pid" class="input" placeholder="1001" />
                </div>
                <div>
                  <label class="form-label">商户密钥 (Key)</label>
                  <input v-model="settingsForm.epay_key" type="password" class="input" placeholder="MD5 签名密钥" />
                </div>
              </div>

              <div class="grid-2">
                <div>
                  <label class="form-label">USDT-TRC20 收款地址（选填）</label>
                  <input v-model="settingsForm.usdt_address" class="input" placeholder="T..." />
                </div>
                <div>
                  <label class="form-label">USDT Webhook 回调密钥 (HMAC-SHA256)</label>
                  <input
                    v-model="settingsForm.usdt_webhook_secret"
                    type="password"
                    class="input"
                    placeholder="回调地址: /api/v1/pay/usdt/notify"
                  />
                </div>
              </div>

              <div>
                <label class="form-label">充值引导说明</label>
                <textarea
                  v-model="settingsForm.recharge_notice"
                  rows="2"
                  class="textarea"
                  placeholder="例如：支持支付宝/微信易支付自动回调到账，或转账后联系管理员确认入账"
                ></textarea>
              </div>
            </div>

            <div class="card" style="display: flex; flex-direction: column; gap: 14px;">
              <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px;">
                <span style="font-weight: 600; font-size: 14px;">运维与客服通知中心 (Telegram Bot / 通用 Webhook)</span>
                <div style="display: flex; gap: 14px; align-items: center; flex-wrap: wrap;">
                  <label style="display: flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer;">
                    <input type="checkbox" v-model="settingsForm.notify_on_node_events" />
                    <span>节点上下线告警</span>
                  </label>
                  <label style="display: flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer;">
                    <input type="checkbox" v-model="settingsForm.notify_on_quota_events" />
                    <span>流量超额 / 套餐到期告警</span>
                  </label>
                  <label style="display: flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer;">
                    <input type="checkbox" v-model="settingsForm.notify_on_ticket_events" />
                    <span>新工单 / 工单回复推送</span>
                  </label>
                </div>
              </div>

              <div class="grid-2">
                <div>
                  <label class="form-label">Telegram Bot Token</label>
                  <input
                    v-model="settingsForm.notify_telegram_bot_token"
                    type="password"
                    class="input"
                    placeholder="123456789:AAH..."
                  />
                </div>
                <div>
                  <label class="form-label">Telegram Chat ID</label>
                  <input
                    v-model="settingsForm.notify_telegram_chat_id"
                    class="input"
                    placeholder="-1001234567890 或个人 Chat ID"
                  />
                </div>
              </div>

              <div>
                <label class="form-label">通用 Webhook URL（支持飞书 / 钉钉 / 企业微信 / Slack / 自定义 JSON 接收端）</label>
                <input
                  v-model="settingsForm.notify_webhook_url"
                  class="input"
                  placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..."
                />
              </div>

              <div style="display: flex; justify-content: flex-end; gap: 10px; margin-top: 4px;">
                <button @click="sendTestNotify" class="btn btn-soft">发送测试通知</button>
                <button @click="saveSystemSettings" class="btn btn-primary">保存全部设置</button>
              </div>
            </div>

            <div class="card" style="display: flex; flex-direction: column; gap: 12px;">
              <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
                <div>
                  <span style="font-weight: 600; font-size: 14px;">外部对接管理 API Key 与管理员双因素认证 (2FA)</span>
                  <span style="font-size: 12px; color: var(--text-muted); margin-left: 8px;">
                    支持通过请求头 <code>X-API-Key: zp_live_...</code> 调用全部管理 API，并为账号绑定 TOTP 动态验证器
                  </span>
                </div>
                <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
                  <button @click="openPasswordModal" class="btn btn-outline btn-sm">
                    {{ user?.totp_enabled ? '双因素认证 (2FA)：已启用' : '配置双因素认证 (2FA)' }}
                  </button>
                  <button @click="generateAdminAPIKey" class="btn btn-primary btn-sm">
                    {{ siteConfig.admin_api_key_prefix ? '轮换生成新 API Key' : '生成管理 API Key' }}
                  </button>
                  <button
                    v-if="siteConfig.admin_api_key_prefix"
                    @click="revokeAdminAPIKey"
                    class="btn btn-danger btn-sm"
                  >
                    吊销 API Key
                  </button>
                </div>
              </div>

              <div style="display: flex; gap: 16px; align-items: center; flex-wrap: wrap; font-size: 12.5px;">
                <div>
                  当前 API Key 状态：
                  <span v-if="siteConfig.admin_api_key_prefix" class="badge badge-success mono">
                    生效中 ({{ siteConfig.admin_api_key_prefix }})
                  </span>
                  <span v-else class="badge badge-neutral">未启用</span>
                </div>
                <div v-if="generatedAdminAPIKey" style="display: flex; align-items: center; gap: 8px;">
                  <span>新生成密钥（仅显示一次）：</span>
                  <code class="mono" style="padding: 3px 8px; background: var(--bg-soft); border-radius: 4px;">
                    {{ generatedAdminAPIKey }}
                  </code>
                  <button @click="copyConnectAddr(generatedAdminAPIKey)" class="btn btn-soft btn-sm">复制</button>
                </div>
              </div>
            </div>

            <div class="card" style="display: flex; flex-direction: column; gap: 12px;">
              <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
                <div>
                  <span style="font-weight: 600; font-size: 14px;">数据安全热备与操作审计日志</span>
                  <span style="font-size: 12px; color: var(--text-muted); margin-left: 8px;">
                    记录登录、密码修改、节点/用户/卡密/设置变更与数据库快照导出
                  </span>
                </div>
                <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
                  <input
                    v-model="auditSearchQuery"
                    class="input"
                    style="width: 200px; padding: 5px 10px; font-size: 12.5px;"
                    placeholder="搜索邮箱 / 动作 / IP / 详情..."
                  />
                  <button @click="refreshAuditLogs" class="btn btn-outline btn-sm">刷新日志</button>
                  <button @click="downloadSQLiteBackup" class="btn btn-primary btn-sm">
                    一键导出 SQLite 热备快照 (.db)
                  </button>
                </div>
              </div>

              <div class="table-wrap">
                <table class="table">
                  <thead>
                    <tr>
                      <th>时间</th>
                      <th>操作者</th>
                      <th>动作</th>
                      <th>对象</th>
                      <th>详情</th>
                      <th>来源 IP</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="log in pagedAuditLogs" :key="log.id">
                      <td class="mono" style="font-size: 12px; color: var(--text-secondary);">
                        {{ formatDateDisplay(log.created_at) }}
                      </td>
                      <td style="font-size: 12.5px;">{{ log.user_email || `#${log.user_id}` }}</td>
                      <td>
                        <span class="badge badge-info">{{ log.action }}</span>
                      </td>
                      <td class="mono" style="font-size: 12px;">{{ log.target || '-' }}</td>
                      <td style="font-size: 12.5px; color: var(--text-secondary);">{{ log.detail || '-' }}</td>
                      <td class="mono" style="font-size: 12px; color: var(--text-muted);">{{ log.client_ip || log.ip || '-' }}</td>
                    </tr>
                    <tr v-if="filteredAuditLogs.length === 0">
                      <td colspan="6" style="padding: 0;">
                        <div class="empty-state">
                          <div class="empty-state-title">暂无匹配的审计日志记录</div>
                          <div class="empty-state-desc">当前筛选条件下没有安全审计事件</div>
                        </div>
                      </td>
                    </tr>
                  </tbody>
                </table>
                <div v-if="filteredAuditLogs.length > 0" class="pagination-bar">
                  <span>
                    第 {{ auditPage }} / {{ auditTotalPages }} 页 · 共 {{ filteredAuditLogs.length }} 条记录
                  </span>
                  <div class="pagination-controls">
                    <select v-model.number="auditPageSize" class="select pagination-select">
                      <option :value="20">20 条/页</option>
                      <option :value="50">50 条/页</option>
                      <option :value="100">100 条/页</option>
                    </select>
                    <button class="btn btn-outline btn-sm" :disabled="auditPage <= 1" @click="auditPage--">上一页</button>
                    <button class="btn btn-outline btn-sm" :disabled="auditPage >= auditTotalPages" @click="auditPage++">下一页</button>
                  </div>
                </div>
              </div>
            </div>
          </div>
</template>
