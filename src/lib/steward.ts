import { invoke } from '@tauri-apps/api/core'

export type StewardStatus =
  | 'stopped'
  | 'connecting'
  | 'online'
  | 'reconnecting'
  | 'revoked'
  | 'error'

export type ThemeMode = 'auto' | 'light' | 'dark'
export type AppTarget = 'teachcraft' | 'secrandom' | 'corkboard'

export interface FreezeStatus {
  appdataWritable: boolean
  protectionSuspected: boolean
  detail: string
}

export interface SystemSummaryReport {
  platformVersion: string
  osName: string
  hostname: string
  uptimeSeconds: number
  cpuUsagePct: number
  memoryTotalMb: number
  memoryUsedMb: number
  appsInstalled: AppTarget[]
  boundClassId?: string | null
  freezeStatus?: FreezeStatus | null
}

export interface AppScanInfo {
  target: AppTarget
  displayName: string
  installed: boolean
  executableHint?: string | null
}

export interface CommandLogEntry {
  id: string
  cmd: string
  ok: boolean
  message: string
  atIso: string
}

export interface PowerCountdownState {
  active: boolean
  action: 'shutdown' | 'reboot' | 'sleep'
  remainingSeconds: number
  reason?: string | null
  cancelled: boolean
}

export interface BroadcastNoticeState {
  title: string
  message: string
  durationSeconds: number
}

export interface LockOverlayState {
  reason?: string | null
  durationSeconds?: number | null
  hasAdminPin: boolean
}

export interface AccountSummary {
  signedIn: boolean
  sub?: string | null
  displayName?: string | null
  email?: string | null
}

export interface StewardSnapshot {
  version: string
  status: StewardStatus
  statusDetail?: string | null
  controlEnabled: boolean
  localRemoteAllowed: boolean
  autostart: boolean
  theme: ThemeMode
  serverUrl: string
  deviceName: string
  hasAdminPin: boolean
  enrolled: boolean
  deviceId?: string | null
  siteId?: string | null
  sitePublicId?: string | null
  siteName?: string | null
  boundClassId?: string | null
  boundClassLabel?: string | null
  revoked: boolean
  revokedReason?: string | null
  pipeName: string
  account: AccountSummary
  loginPending: boolean
  loginError?: string | null
  accountSites: SiteSummary[]
  summary: SystemSummaryReport
  apps: AppScanInfo[]
  recentCommands: CommandLogEntry[]
  powerCountdown?: PowerCountdownState | null
  activeBroadcast?: BroadcastNoticeState | null
  activeLock?: LockOverlayState | null
}

export interface SiteSummary {
  id: string
  publicId: string
  name: string
  role: string
  roleText: string
  deviceCount: number
}

export interface ClassNode {
  id: string
  name: string
  floor: number
  roomCode?: string | null
}

export interface GradeNode {
  id: string
  name: string
  classes: ClassNode[]
}

export interface SiteTree {
  site?: { id: string; publicId: string; name: string } | null
  grades: GradeNode[]
  device?: { id: string; classId?: string | null; deviceName?: string | null } | null
}

export const STATUS_META: Record<StewardStatus, { label: string; tone: string }> = {
  stopped: { label: '未连接（默认关闭）', tone: 'muted' },
  connecting: { label: '正在连接…', tone: 'blue' },
  online: { label: '在线受控', tone: 'green' },
  reconnecting: { label: '断线重连中', tone: 'amber' },
  revoked: { label: '设备已被吊销', tone: 'red' },
  error: { label: '连接异常', tone: 'red' },
}

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
}

export function formatUptime(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds))
  const days = Math.floor(s / 86400)
  const hours = Math.floor((s % 86400) / 3600)
  const mins = Math.floor((s % 3600) / 60)
  if (days > 0) return `${days}d ${hours}h ${mins}m`
  if (hours > 0) return `${hours}h ${mins}m`
  return `${mins}m`
}

export function applyThemeMode(mode: ThemeMode): void {
  if (typeof document === 'undefined') return
  const prefersDark =
    typeof window !== 'undefined' &&
    window.matchMedia?.('(prefers-color-scheme: dark)').matches
  const dark = mode === 'dark' || (mode === 'auto' && Boolean(prefersDark))
  document.documentElement.classList.toggle('dark', dark)
  document.documentElement.dataset.theme = dark ? 'dark' : 'light'
}

export const demoSnapshot: StewardSnapshot = {
  version: '0.1.0',
  status: 'online',
  statusDetail: '致远楼 (SC-Z42DV8)',
  controlEnabled: true,
  localRemoteAllowed: true,
  autostart: true,
  theme: 'light',
  serverUrl: 'https://sectl.cn',
  deviceName: 'ROOM-301-Steward',
  hasAdminPin: true,
  enrolled: true,
  deviceId: 'stwd-8b104c92a7',
  siteId: 'site-1',
  sitePublicId: 'SC-Z42DV8',
  siteName: '致远楼',
  boundClassId: 'cls-301',
  boundClassLabel: '初三 · 1班 (F1)',
  revoked: false,
  revokedReason: null,
  pipeName: '\\\\.\\pipe\\sectl-steward',
  account: {
    signedIn: true,
    sub: 'user-demo-1',
    displayName: '林老师',
    email: 'lin@sectl.cn',
  },
  loginPending: false,
  loginError: null,
  accountSites: [
    {
      id: 'site-1',
      publicId: 'SC-Z42DV8',
      name: '致远楼',
      role: 'admin',
      roleText: '管理员',
      deviceCount: 12,
    },
  ],
  summary: {
    platformVersion: '0.1.0',
    osName: 'Windows 11 Pro 24H2',
    hostname: 'ROOM-301-PC',
    uptimeSeconds: 18420,
    cpuUsagePct: 14.2,
    memoryTotalMb: 16384,
    memoryUsedMb: 6120,
    appsInstalled: ['teachcraft', 'secrandom', 'corkboard'],
    boundClassId: 'cls-301',
    freezeStatus: {
      appdataWritable: true,
      protectionSuspected: false,
      detail: '本地配置区可写（已观测连续持久化 3 次）',
    },
  },
  apps: [
    {
      target: 'teachcraft',
      displayName: '知微 · TeachCraft',
      installed: true,
      executableHint: 'C:\\Program Files\\TeachCraft\\TeachCraft.Desktop.exe',
    },
    {
      target: 'secrandom',
      displayName: 'SecRandom',
      installed: true,
      executableHint: 'C:\\Program Files\\SecRandom\\SecRandom.exe',
    },
    {
      target: 'corkboard',
      displayName: 'Corkboard',
      installed: false,
      executableHint: null,
    },
  ],
  recentCommands: [
    {
      id: 'cmd-9921',
      cmd: 'system.summary',
      ok: true,
      message: '已上报系统状态摘要（无隐私字段）',
      atIso: '2026-11-25 18:40:12',
    },
    {
      id: 'cmd-9918',
      cmd: 'notice.broadcast',
      ok: true,
      message: '已展示横幅通知「考场纪律提醒」',
      atIso: '2026-11-25 18:12:04',
    },
    {
      id: 'cmd-9904',
      cmd: 'app.launch',
      ok: true,
      message: '已启动 知微 · TeachCraft',
      atIso: '2026-11-25 17:55:49',
    },
  ],
  powerCountdown: null,
  activeBroadcast: null,
  activeLock: null,
}

async function safeInvoke<T>(command: string, args?: Record<string, unknown>, fallback?: T): Promise<T> {
  if (!isTauriRuntime()) {
    if (fallback !== undefined) return fallback
    throw new Error(`Not in Tauri runtime: ${command}`)
  }
  return invoke<T>(command, args)
}

export const stewardApi = {
  getSnapshot: () => safeInvoke<StewardSnapshot>('get_snapshot', undefined, demoSnapshot),
  saveConnectionSettings: (serverUrl: string, deviceName: string) =>
    safeInvoke<StewardSnapshot>('save_connection_settings', { serverUrl, deviceName }),
  setControlEnabled: (enabled: boolean) =>
    safeInvoke<StewardSnapshot>('set_control_enabled', { enabled }),
  setLocalRemoteAllowed: (allowed: boolean) =>
    safeInvoke<StewardSnapshot>('set_local_remote_allowed', { allowed }),
  setAutostart: (enabled: boolean) =>
    safeInvoke<StewardSnapshot>('set_autostart', { enabled }),
  setTheme: (theme: ThemeMode) =>
    safeInvoke<StewardSnapshot>('set_theme', { theme }),
  startSectlLogin: () => safeInvoke<StewardSnapshot>('start_sectl_login'),
  cancelSectlLogin: () => safeInvoke<StewardSnapshot>('cancel_sectl_login'),
  logoutSectl: () => safeInvoke<StewardSnapshot>('logout_sectl'),
  enrollWithPairCode: (siteId: string, pairCode: string, serverUrl: string, deviceName: string) =>
    safeInvoke<StewardSnapshot>('enroll_with_pair_code', { siteId, pairCode, serverUrl, deviceName }),
  listMySites: (serverUrl: string) =>
    safeInvoke<SiteSummary[]>('list_my_sites', { serverUrl }),
  enrollWithAccount: (serverUrl: string, siteId: string, deviceName: string) =>
    safeInvoke<StewardSnapshot>('enroll_with_account', { serverUrl, siteId, deviceName }),
  clearEnrollment: (unenrollRemote: boolean) =>
    safeInvoke<StewardSnapshot>('clear_enrollment', { unenrollRemote }),
  fetchClassTree: () => safeInvoke<SiteTree>('fetch_class_tree'),
  bindClass: (classId: string | null, classLabel: string | null) =>
    safeInvoke<StewardSnapshot>('bind_class', { classId, classLabel }),
  launchApp: (target: AppTarget) =>
    safeInvoke<string>('launch_app_local', { target }),
  setAdminPin: (pin: string) =>
    safeInvoke<StewardSnapshot>('set_admin_pin', { pin }),
  verifyAdminPinAndUnlock: (pin: string) =>
    safeInvoke<boolean>('verify_admin_pin_and_unlock', { pin }),
  cancelPowerCountdown: () =>
    safeInvoke<boolean>('cancel_power_countdown'),
  dismissBroadcast: () =>
    safeInvoke<void>('dismiss_broadcast'),
  triggerScreenOff: () =>
    safeInvoke<void>('trigger_screen_off'),
  previewOverlay: (kind: 'broadcast' | 'lock' | 'power') =>
    safeInvoke<void>('preview_overlay', { kind }),
}
