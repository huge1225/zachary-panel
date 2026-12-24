<script setup lang="ts">
import { inject } from 'vue'
import { PANEL_KEY } from '../composables/usePanel'

const panel = inject(PANEL_KEY)!
const { activeTab, deleteRoleGroup, getTunnelById, isAdmin, openCreateRoleModal, openEditRoleModal, parseAllowedIds, rolePlanCountMap } = panel
const { roleUserCountMap, rolesList } = panel
</script>

<template>
          <!-- 角色管理 (仅管理员：角色决定可用哪些隧道) -->
          <div v-if="activeTab === 'roles' && isAdmin" style="display: flex; flex-direction: column; gap: 14px;">
            <div style="display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;">
              <span style="font-size: 12.5px; color: var(--text-secondary);">
                角色决定了可以使用哪些隧道；套餐绑定角色后，分配了对应套餐与角色的用户即获得相应隧道的转发权限。
              </span>
              <button @click="openCreateRoleModal" class="btn btn-primary">+ 新增角色</button>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>角色名称</th>
                    <th>说明</th>
                    <th>可用隧道 (由角色决定)</th>
                    <th>绑定套餐数</th>
                    <th>关联用户数</th>
                    <th style="text-align: right;">操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="rg in rolesList" :key="rg.id">
                    <td style="font-weight: 600;">{{ rg.name }}</td>
                    <td style="color: var(--text-secondary);">{{ rg.description || '-' }}</td>
                    <td>
                      <span
                        v-for="tid in parseAllowedIds(rg.allowed_tunnels)"
                        :key="tid"
                        class="badge badge-primary"
                        style="margin-right: 4px;"
                      >
                        {{ getTunnelById(tid)?.name || '#' + tid }}
                      </span>
                      <span v-if="parseAllowedIds(rg.allowed_tunnels).length === 0" style="color: var(--text-muted);">
                        未分配隧道
                      </span>
                    </td>
                    <td>{{ rolePlanCountMap.get(rg.id) || 0 }} 个套餐</td>
                    <td>{{ roleUserCountMap.get(rg.id) || 0 }} 人</td>
                    <td style="text-align: right; white-space: nowrap;">
                      <button @click="openEditRoleModal(rg)" class="btn btn-soft btn-sm" style="margin-right: 4px;">
                        配置隧道
                      </button>
                      <button @click="deleteRoleGroup(rg)" class="btn btn-danger btn-sm">删除</button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

</template>
