import { createRouter, createWebHistory } from 'vue-router'
import { defineComponent, h } from 'vue'
import { PANEL_TABS, tabFromPath, type PanelTab } from './tabs'

export { PANEL_TABS, tabFromPath, type PanelTab }

// App.vue renders the tab views itself (v-if="activeTab === ..."), so route components stay empty:
// the router owns URL/history state, deep links and browser back/forward for the panel shell.
const BlankView = defineComponent({ name: 'PanelRouteBlank', render: () => h('span') })

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', name: 'home', component: BlankView, meta: { tab: 'dashboard' } },
    ...PANEL_TABS.map((tab) => ({ path: `/${tab}`, name: tab, component: BlankView, meta: { tab } })),
    { path: '/:pathMatch(.*)*', redirect: '/dashboard' },
  ],
})
