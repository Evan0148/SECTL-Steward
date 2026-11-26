<script setup lang="ts">
import { listen } from '@tauri-apps/api/event'
import { Activity, AppWindow, Link2, ShieldCheck } from 'lucide-vue-next'
import { computed, onMounted, onUnmounted, ref } from 'vue'
import {
  applyThemeMode,
  demoSnapshot,
  isTauriRuntime,
  stewardApi,
  type StewardSnapshot,
} from '@/lib/steward'
import BroadcastOverlay from '@/overlays/BroadcastOverlay.vue'
import LockOverlay from '@/overlays/LockOverlay.vue'
import PowerCountdown from '@/overlays/PowerCountdown.vue'
import AppsView from '@/views/AppsView.vue'
import ConnectView from '@/views/ConnectView.vue'
import OverviewView from '@/views/OverviewView.vue'
import SystemView from '@/views/SystemView.vue'

type NavTab = 'overview' | 'connect' | 'apps' | 'system'

const params = new URLSearchParams(window.location.search)
const viewMode = params.get('view') || 'main'
const initialTab = (params.get('tab') as NavTab | null) || 'overview'

const activeTab = ref<NavTab>(initialTab)
const snapshot = ref<StewardSnapshot>(demoSnapshot)
const busy = ref(false)
const toast = ref<{ text: string; isError: boolean } | null>(null)

const isOverlay = computed(() => viewMode !== 'main')

function showToast(text: string, isError = false) {
  toast.value = { text, isError }
  window.setTimeout(() => {
    if (toast.value?.text === text) toast.value = null
  }, 4000)
}

function applySnapshot(next: StewardSnapshot) {
  snapshot.value = next
  const forcedTheme = params.get('theme')
  if (forcedTheme === 'dark' || forcedTheme === 'light') {
    applyThemeMode(forcedTheme)
  } else {
    applyThemeMode(next.theme)
  }
}

async function refreshSnapshot() {
  const snap = await stewardApi.getSnapshot()
  applySnapshot(snap)
}

async function handleToggleControl(enabled: boolean) {
  busy.value = true
  try {
    applySnapshot(await stewardApi.setControlEnabled(enabled))
  } catch (err) {
    showToast(String(err), true)
  } finally {
    busy.value = false
  }
}

async function handleToggleRemoteAllowed(allowed: boolean) {
  busy.value = true
  try {
    applySnapshot(await stewardApi.setLocalRemoteAllowed(allowed))
  } catch (err) {
    showToast(String(err), true)
  } finally {
    busy.value = false
  }
}

let unlistenState: (() => void) | null = null
let refreshTimer: number | null = null

onMounted(async () => {
  if (isOverlay.value) {
    document.body.classList.add('steward-overlay-body')
  }
  await refreshSnapshot()

  if (isTauriRuntime()) {
    unlistenState = await listen<StewardSnapshot>('steward://state-changed', (evt) => {
      applySnapshot(evt.payload)
    })
    if (!isOverlay.value) {
      refreshTimer = window.setInterval(refreshSnapshot, 5000)
    }
  }
})

onUnmounted(() => {
  if (unlistenState) unlistenState()
  if (refreshTimer !== null) window.clearInterval(refreshTimer)
})
</script>

<template>
  <template v-if="viewMode === 'broadcast'">
    <BroadcastOverlay
      :notice="
        snapshot.activeBroadcast || {
          title: 'SECTL 集控公告',
          message: '请任课教师关注本节课后教研安排。',
          durationSeconds: 15,
        }
      "
    />
  </template>

  <template v-else-if="viewMode === 'lock'">
    <LockOverlay
      :lock-state="
        snapshot.activeLock || {
          reason: '已启用教学锁屏保护，请输入管理员 PIN 解锁。',
          durationSeconds: 600,
          hasAdminPin: snapshot.hasAdminPin,
        }
      "
      :site-name="snapshot.siteName"
      :bound-class-label="snapshot.boundClassLabel"
    />
  </template>

  <template v-else-if="viewMode === 'power'">
    <PowerCountdown
      :countdown="
        snapshot.powerCountdown || {
          active: true,
          action: 'shutdown',
          remainingSeconds: 28,
          reason: '放学例行节能关机',
          cancelled: false,
        }
      "
    />
  </template>

  <div v-else class="steward-shell">
    <!-- Left 188px navigation rail matching sectl.cn ControlHome -->
    <aside class="steward-rail">
      <div>
        <div class="mb-5 flex items-center gap-2.5 px-1.5">
          <img src="/steward-logo.svg" alt="SECTL Steward" class="h-7 w-7 shrink-0" />
          <div class="min-w-0">
            <div class="truncate text-sm font-bold leading-tight">SECTL Steward</div>
            <div class="font-mono text-[10px] text-[hsl(var(--muted-foreground))]">
              v{{ snapshot.version }} · 集控管家
            </div>
          </div>
        </div>

        <nav class="space-y-1">
          <button
            type="button"
            class="steward-nav-btn"
            :class="{ 'is-active': activeTab === 'overview' }"
            @click="activeTab = 'overview'"
          >
            <Activity class="h-4 w-4" /> 实时总览
          </button>
          <button
            type="button"
            class="steward-nav-btn"
            :class="{ 'is-active': activeTab === 'connect' }"
            @click="activeTab = 'connect'"
          >
            <Link2 class="h-4 w-4" /> 连接配置
          </button>
          <button
            type="button"
            class="steward-nav-btn"
            :class="{ 'is-active': activeTab === 'apps' }"
            @click="activeTab = 'apps'"
          >
            <AppWindow class="h-4 w-4" /> 应用协同
          </button>
          <button
            type="button"
            class="steward-nav-btn"
            :class="{ 'is-active': activeTab === 'system' }"
            @click="activeTab = 'system'"
          >
            <ShieldCheck class="h-4 w-4" /> 系统与守护
          </button>
        </nav>
      </div>

      <div class="rounded-lg border border-[var(--home-border)] p-3 text-[11px]">
        <div class="font-mono text-[hsl(var(--muted-foreground))]">IPC PIPE</div>
        <div class="mt-0.5 truncate font-mono font-medium">{{ snapshot.pipeName }}</div>
      </div>
    </aside>

    <!-- Main workspace panel -->
    <main class="min-w-0 p-6">
      <div
        v-if="toast"
        class="mb-4 rounded-lg border px-4 py-2.5 text-xs font-medium"
        :class="
          toast.isError
            ? 'border-red-500/40 bg-red-500/10 text-red-600 dark:text-red-400'
            : 'border-blue-500/40 bg-blue-500/10 text-blue-600 dark:text-blue-400'
        "
      >
        {{ toast.text }}
      </div>

      <OverviewView
        v-if="activeTab === 'overview'"
        :snapshot="snapshot"
        :busy="busy"
        @toggle-control="handleToggleControl"
        @toggle-remote-allowed="handleToggleRemoteAllowed"
        @navigate="activeTab = $event"
      />
      <ConnectView
        v-else-if="activeTab === 'connect'"
        :snapshot="snapshot"
        @updated="applySnapshot"
        @toast="showToast"
      />
      <AppsView v-else-if="activeTab === 'apps'" :snapshot="snapshot" @toast="showToast" />
      <SystemView
        v-else-if="activeTab === 'system'"
        :snapshot="snapshot"
        @updated="applySnapshot"
        @toast="showToast"
      />
    </main>
  </div>
</template>
