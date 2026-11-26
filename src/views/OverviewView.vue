<script setup lang="ts">
import {
  Activity,
  AppWindow,
  CheckCircle2,
  Cpu,
  HardDrive,
  Link2,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-vue-next'
import { computed } from 'vue'
import { formatUptime, STATUS_META, type StewardSnapshot } from '@/lib/steward'

const props = defineProps<{
  snapshot: StewardSnapshot
  busy: boolean
}>()

const emit = defineEmits<{
  toggleControl: [enabled: boolean]
  toggleRemoteAllowed: [allowed: boolean]
  navigate: [tab: 'connect' | 'apps' | 'system']
}>()

const statusMeta = computed(() => STATUS_META[props.snapshot.status])
const memoryPct = computed(() => {
  const total = props.snapshot.summary.memoryTotalMb || 1
  return Math.round((props.snapshot.summary.memoryUsedMb / total) * 100)
})
</script>

<template>
  <div class="space-y-5">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <div class="text-xs font-mono uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
          STEWARD / 实时总览
        </div>
        <h1 class="mt-1 text-2xl font-bold tracking-tight">教室端集控运行台</h1>
      </div>

      <div class="flex items-center gap-2">
        <span
          class="inline-flex items-center gap-2 rounded-full border border-[var(--home-border)] bg-[var(--home-panel)] px-3 py-1.5 text-xs font-medium"
        >
          <span
            class="h-2 w-2 rounded-full"
            :class="{
              'bg-emerald-500': snapshot.status === 'online',
              'bg-blue-500 animate-pulse': snapshot.status === 'connecting',
              'bg-amber-500': snapshot.status === 'reconnecting',
              'bg-red-500': snapshot.status === 'revoked' || snapshot.status === 'error',
              'bg-zinc-400': snapshot.status === 'stopped',
            }"
          />
          <span>{{ statusMeta.label }}</span>
        </span>
      </div>
    </div>

    <div
      v-if="snapshot.revoked"
      class="steward-card border-red-500/40 bg-red-500/10 p-4 text-sm text-red-600 dark:text-red-400"
    >
      <div class="flex items-center gap-2 font-semibold">
        <ShieldAlert class="h-4 w-4" />
        设备凭证已被集控端吊销（已停止自动重连）
      </div>
      <p class="mt-1 text-xs opacity-90">
        {{ snapshot.revokedReason || '请前往「连接配置」清除本机凭证后重新使用配对码或账号接入。' }}
      </p>
    </div>

    <!-- 4-column metric grid matching sectl.cn ControlHome -->
    <div class="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
      <div class="steward-card p-4">
        <div class="flex items-center justify-between text-xs text-[hsl(var(--muted-foreground))]">
          <span>设备归属</span>
          <Link2 class="h-4 w-4 text-[var(--home-primary)]" />
        </div>
        <div class="mt-2 truncate text-lg font-bold">
          {{ snapshot.siteName || '未接入地点' }}
        </div>
        <div class="mt-1 font-mono text-xs text-[hsl(var(--muted-foreground))]">
          {{ snapshot.sitePublicId || '等待配对接入' }} · {{ snapshot.boundClassLabel || '未绑班级' }}
        </div>
      </div>

      <div class="steward-card p-4">
        <div class="flex items-center justify-between text-xs text-[hsl(var(--muted-foreground))]">
          <span>CPU / 运行时长</span>
          <Cpu class="h-4 w-4 text-[var(--home-primary)]" />
        </div>
        <div class="mt-2 font-mono text-lg font-bold">
          {{ snapshot.summary.cpuUsagePct.toFixed(1) }}%
        </div>
        <div class="mt-1 font-mono text-xs text-[hsl(var(--muted-foreground))]">
          在线 {{ formatUptime(snapshot.summary.uptimeSeconds) }} · {{ snapshot.summary.hostname }}
        </div>
      </div>

      <div class="steward-card p-4">
        <div class="flex items-center justify-between text-xs text-[hsl(var(--muted-foreground))]">
          <span>内存与存储探针</span>
          <HardDrive class="h-4 w-4 text-[var(--home-primary)]" />
        </div>
        <div class="mt-2 font-mono text-lg font-bold">
          {{ memoryPct }}%
        </div>
        <div class="mt-1 font-mono text-xs text-[hsl(var(--muted-foreground))]">
          {{ snapshot.summary.memoryUsedMb }} / {{ snapshot.summary.memoryTotalMb }} MB ·
          {{ snapshot.summary.freezeStatus?.appdataWritable ? '可持久化' : '受写保护' }}
        </div>
      </div>

      <div class="steward-card p-4">
        <div class="flex items-center justify-between text-xs text-[hsl(var(--muted-foreground))]">
          <span>协同联动</span>
          <AppWindow class="h-4 w-4 text-[var(--home-primary)]" />
        </div>
        <div class="mt-2 font-mono text-lg font-bold">
          {{ snapshot.summary.appsInstalled.length }} / 3
        </div>
        <div class="mt-1 truncate font-mono text-xs text-[hsl(var(--muted-foreground))]">
          {{ snapshot.pipeName }}
        </div>
      </div>
    </div>

    <!-- Primary safety & remote toggle controls -->
    <div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <div class="steward-card p-5">
        <div class="flex items-center justify-between gap-4">
          <div>
            <div class="flex items-center gap-2 text-sm font-semibold">
              <Radio class="h-4 w-4 text-[var(--home-primary)]" />
              启用 SECTL 集控长连接
            </div>
            <p class="mt-1 text-xs text-[hsl(var(--muted-foreground))]">
              默认关闭；开启并接入后保持 WebSocket 长连接以接收大屏电源、公告与锁屏指令。
            </p>
          </div>
          <button
            type="button"
            class="steward-btn shrink-0"
            :class="{ 'steward-btn-primary': snapshot.controlEnabled }"
            :disabled="busy || (!snapshot.enrolled && !snapshot.controlEnabled)"
            @click="emit('toggleControl', !snapshot.controlEnabled)"
          >
            {{ snapshot.controlEnabled ? '已开启' : '已关闭' }}
          </button>
        </div>

        <div class="mt-4 flex items-center justify-between gap-4 border-t border-[var(--home-border)] pt-4">
          <div>
            <div class="flex items-center gap-2 text-sm font-semibold">
              <ShieldCheck class="h-4 w-4 text-emerald-500" />
              本机允许执行远程控制指令
            </div>
            <p class="mt-1 text-xs text-[hsl(var(--muted-foreground))]">
              教师随手防打扰开关：关闭后保留在线状态，但所有远程动作指令一律就地拒绝。
            </p>
          </div>
          <button
            type="button"
            class="steward-btn shrink-0"
            :class="{ 'steward-btn-primary': snapshot.localRemoteAllowed }"
            :disabled="busy"
            @click="emit('toggleRemoteAllowed', !snapshot.localRemoteAllowed)"
          >
            {{ snapshot.localRemoteAllowed ? '允许中' : '已暂停' }}
          </button>
        </div>
      </div>

      <div class="steward-card p-5">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-2 text-sm font-semibold">
            <Activity class="h-4 w-4 text-[var(--home-primary)]" />
            本地安全守护摘要
          </div>
          <button type="button" class="steward-btn text-xs" @click="emit('navigate', 'system')">
            配置 PIN 与自启
          </button>
        </div>

        <dl class="mt-3 space-y-2 text-xs">
          <div class="flex items-center justify-between border-b border-[var(--home-border)] pb-2">
            <dt class="text-[hsl(var(--muted-foreground))]">设备标识</dt>
            <dd class="font-mono">{{ snapshot.deviceId || '未配对' }}</dd>
          </div>
          <div class="flex items-center justify-between border-b border-[var(--home-border)] pb-2">
            <dt class="text-[hsl(var(--muted-foreground))]">凭据保护层</dt>
            <dd class="inline-flex items-center gap-1 font-mono text-emerald-600 dark:text-emerald-400">
              <CheckCircle2 class="h-3.5 w-3.5" /> Windows DPAPI
            </dd>
          </div>
          <div class="flex items-center justify-between border-b border-[var(--home-border)] pb-2">
            <dt class="text-[hsl(var(--muted-foreground))]">应急解锁 PIN</dt>
            <dd class="font-mono">
              {{ snapshot.hasAdminPin ? '已设置 (PBKDF2)' : '未设置（建议配置）' }}
            </dd>
          </div>
          <div class="flex items-center justify-between">
            <dt class="text-[hsl(var(--muted-foreground))]">冰点 / 持久化探针</dt>
            <dd class="max-w-[260px] truncate text-right">
              {{ snapshot.summary.freezeStatus?.detail || '正常' }}
            </dd>
          </div>
        </dl>
      </div>
    </div>

    <!-- Command audit table -->
    <div class="steward-card overflow-hidden">
      <div class="flex items-center justify-between border-b border-[var(--home-border)] px-5 py-3.5">
        <div class="flex items-center gap-2 text-sm font-semibold">
          <Terminal class="h-4 w-4 text-[var(--home-primary)]" />
          最近指令执行记录
        </div>
        <span class="font-mono text-xs text-[hsl(var(--muted-foreground))]">
          LRU 512 防重放保护已启用
        </span>
      </div>

      <div v-if="snapshot.recentCommands.length === 0" class="px-5 py-8 text-center text-xs text-[hsl(var(--muted-foreground))]">
        尚无远程指令记录。所有高危操作（关机/重启）均强制附带至少 10 秒可随时取消倒计时。
      </div>

      <table v-else class="w-full text-left text-xs">
        <thead class="border-b border-[var(--home-border)] bg-[hsl(var(--muted)/0.35)] text-[hsl(var(--muted-foreground))]">
          <tr>
            <th class="px-4 py-2.5 font-medium">时间</th>
            <th class="px-4 py-2.5 font-medium">指令</th>
            <th class="px-4 py-2.5 font-medium">状态</th>
            <th class="px-4 py-2.5 font-medium">说明</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="entry in snapshot.recentCommands"
            :key="entry.id"
            class="border-b border-[var(--home-border)] last:border-b-0"
          >
            <td class="px-4 py-2.5 font-mono text-[hsl(var(--muted-foreground))]">{{ entry.atIso }}</td>
            <td class="px-4 py-2.5 font-mono font-medium">{{ entry.cmd }}</td>
            <td class="px-4 py-2.5">
              <span
                class="rounded px-2 py-0.5 font-mono text-[11px]"
                :class="entry.ok ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' : 'bg-red-500/15 text-red-600 dark:text-red-400'"
              >
                {{ entry.ok ? 'OK' : 'REJECTED' }}
              </span>
            </td>
            <td class="px-4 py-2.5">{{ entry.message }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
