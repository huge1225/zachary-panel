export const PANEL_TABS = [
  'dashboard',
  'rules',
  'lines',
  'nodes',
  'roles',
  'users',
  'store',
  'affiliate',
  'tickets',
  'settings',
] as const

export type PanelTab = (typeof PANEL_TABS)[number]

/** Resolve the active tab from a location pathname; unknown/empty paths fall back to dashboard. */
export function tabFromPath(path: string): PanelTab {
  const seg = path.replace(/^\/+/, '').split(/[/?#]/)[0]
  return (PANEL_TABS as readonly string[]).includes(seg) ? (seg as PanelTab) : 'dashboard'
}
