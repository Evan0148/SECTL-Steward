<script setup lang="ts">
import {
  Building2,
  KeyRound,
  Link2,
  LogIn,
  LogOut,
  RefreshCw,
  Trash2,
  Unlink,
  UserCheck,
  X,
} from 'lucide-vue-next'
import { computed, onMounted, ref, watch } from 'vue'
import { stewardApi, type SiteTree, type StewardSnapshot } from '@/lib/steward'

const props = defineProps<{
  snapshot: StewardSnapshot
}>()

const emit = defineEmits<{
  updated: [next: StewardSnapshot]
  toast: [text: string, isError?: boolean]
}>()

const serverUrl = ref(props.snapshot.serverUrl)
const deviceName = ref(props.snapshot.deviceName)
const siteId = ref(props.snapshot.sitePublicId || '')
const pairCode = ref('')
const selectedSiteId = ref(props.snapshot.accountSites[0]?.id || '')
const tree = ref<SiteTree | null>(null)
const selectedGradeId = ref('')
const selectedClassId = ref(props.snapshot.boundClassId || '')
const loading = ref(false)

watch(
  () => props.snapshot,
  (snap) => {
    serverUrl.value = snap.serverUrl
    deviceName.value = snap.deviceName
    if (snap.sitePublicId && !siteId.value) siteId.value = snap.sitePublicId
    selectedClassId.value = snap.boundClassId || ''
    if (snap.accountSites.length > 0 && !snap.accountSites.some((s) => s.id === selectedSiteId.value)) {
      selectedSiteId.value = snap.accountSites[0].id
    }
  },
)

const currentGrade = computed(() =>
  tree.value?.grades.find((g) => g.id === selectedGradeId.value) ?? tree.value?.grades[0] ?? null,
)

onMounted(async () => {
  if (props.snapshot.account.signedIn && props.snapshot.accountSites.length === 0) {
    try {
      const sites = await stewardApi.listMySites(serverUrl.value)
      if (sites.length > 0) selectedSiteId.value = sites[0].id
    } catch {
      // Silently defer if network unavailable when tab opens
    }
  }
})

async function runAction<T>(fn: () => Promise<T>): Promise<T | null> {
  loading.value = true
  try {
    return await fn()
  } catch (err) {
    emit('toast', String(err), true)
    return null
  } finally {
    loading.value = false
  }
}

async function handleSaveBase() {
  const next = await runAction(() =>
    stewardApi.saveConnectionSettings(serverUrl.value, deviceName.value),
  )
  if (next) {
    emit('updated', next)
    emit('toast', '已保存服务端地址与设备名称')
  }
}

async function handlePairEnroll() {
  const next = await runAction(() =>
    stewardApi.enrollWithPairCode(siteId.value, pairCode.value, serverUrl.value, deviceName.value),
  )
  if (next) {
    pairCode.value = ''
    emit('updated', next)
    emit('toast', `已接入「${next.siteName || next.sitePublicId}」`)
  }
}

async function handleStartLogin() {
  const next = await runAction(() => stewardApi.startSectlLogin())
  if (next) {
    emit('updated', next)
    emit('toast', '已打开浏览器前往 sectl.cn 登录授权')
  }
}

async function handleCancelLogin() {
  const next = await runAction(() => stewardApi.cancelSectlLogin())
  if (next) {
    emit('updated', next)
    emit('toast', '已取消登录等待')
  }
}

async function handleLogout() {
  const next = await runAction(() => stewardApi.logoutSectl())
  if (next) {
    selectedSiteId.value = ''
    emit('updated', next)
    emit('toast', '已退出本机 SECTL 账号会话')
  }
}

async function handleLoadSites() {
  const sites = await runAction(() => stewardApi.listMySites(serverUrl.value))
  if (sites) {
    if (sites.length > 0) {
      selectedSiteId.value = sites[0].id
    }
    emit('toast', `读取到 ${sites.length} 个可管理地点`)
  }
}

async function handleAccountEnroll() {
  if (!selectedSiteId.value) return
  const next = await runAction(() =>
    stewardApi.enrollWithAccount(serverUrl.value, selectedSiteId.value, deviceName.value),
  )
  if (next) {
    emit('updated', next)
    emit('toast', `已用 SECTL 账号接入「${next.siteName || next.sitePublicId}」`)
  }
}

async function handleFetchTree() {
  const data = await runAction(() => stewardApi.fetchClassTree())
  if (data) {
    tree.value = data
    if (data.grades.length > 0) {
      const matchedGrade = data.grades.find((g) =>
        g.classes.some((c) => c.id === selectedClassId.value),
      )
      selectedGradeId.value = matchedGrade?.id ?? data.grades[0].id
    }
    emit('toast', `已同步 ${data.grades.length} 个年级结构`)
  }
}

async function handleBindClass(classId: string | null) {
  let label: string | null = null
  if (classId && tree.value) {
    for (const g of tree.value.grades) {
      const cls = g.classes.find((c) => c.id === classId)
      if (cls) {
        label = `${g.name} · ${cls.name}`
        break
      }
    }
  }
  const next = await runAction(() => stewardApi.bindClass(classId, label))
  if (next) {
    emit('updated', next)
    emit('toast', classId ? `已绑定至 ${label || classId}` : '已解除班级绑定')
  }
}

async function handleClearEnrollment() {
  const next = await runAction(() => stewardApi.clearEnrollment(true))
  if (next) {
    tree.value = null
    emit('updated', next)
    emit('toast', '已注销并清除本机集控凭证')
  }
}
</script>

<template>
  <div class="space-y-5">
    <div>
      <div class="text-xs font-mono uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
        ENROLLMENT / 接入与班级归属
      </div>
      <h1 class="mt-1 text-2xl font-bold tracking-tight">连接配置与账号接入</h1>
    </div>

    <div class="steward-card space-y-4 p-5">
      <div class="text-sm font-semibold">01 · 服务器与设备标识</div>
      <div class="grid grid-cols-1 gap-3 md:grid-cols-2">
        <label class="space-y-1 text-xs">
          <span class="text-[hsl(var(--muted-foreground))]">SECTL 集控地址</span>
          <input v-model="serverUrl" class="steward-input font-mono" placeholder="https://sectl.cn" />
        </label>
        <label class="space-y-1 text-xs">
          <span class="text-[hsl(var(--muted-foreground))]">本机展示名称</span>
          <input v-model="deviceName" class="steward-input" placeholder="ROOM-301-Steward" />
        </label>
      </div>
      <div class="flex flex-wrap items-center justify-between gap-2">
        <span class="font-mono text-xs text-[hsl(var(--muted-foreground))]">
          当前凭据: {{ snapshot.enrolled ? `${snapshot.siteName} (${snapshot.sitePublicId})` : '未接入' }}
        </span>
        <div class="flex gap-2">
          <button
            v-if="snapshot.enrolled"
            type="button"
            class="steward-btn text-red-600 dark:text-red-400"
            :disabled="loading"
            @click="handleClearEnrollment"
          >
            <Trash2 class="h-3.5 w-3.5" /> 清除本机接入
          </button>
          <button type="button" class="steward-btn steward-btn-primary" :disabled="loading" @click="handleSaveBase">
            保存基本配置
          </button>
        </div>
      </div>
    </div>

    <div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <!-- Dual factor pairing -->
      <div class="steward-card flex flex-col justify-between space-y-3 p-5">
        <div class="space-y-3">
          <div class="flex items-center gap-2 text-sm font-semibold">
            <KeyRound class="h-4 w-4 text-[var(--home-primary)]" />
            02 · 双因子配对码接入（免登录）
          </div>
          <p class="text-xs text-[hsl(var(--muted-foreground))]">
            适合教室机现场装机：在 sectl.cn 集控中心生成一个配对码，配合地点 ID 一次性完成绑定。
          </p>
          <div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <input v-model="siteId" class="steward-input font-mono uppercase" placeholder="地点 ID (如 SC-Z42DV8)" />
            <input v-model="pairCode" class="steward-input font-mono uppercase" placeholder="配对码 (如 ABCD-7KQ2)" />
          </div>
        </div>
        <button
          type="button"
          class="steward-btn steward-btn-primary w-full"
          :disabled="loading || !siteId.trim() || !pairCode.trim()"
          @click="handlePairEnroll"
        >
          <Link2 class="h-3.5 w-3.5" /> 用配对码接入
        </button>
      </div>

      <!-- SECTL Browser OAuth Account Enrollment -->
      <div class="steward-card flex flex-col justify-between space-y-3 p-5">
        <div class="space-y-3">
          <div class="flex items-center justify-between gap-2">
            <div class="flex items-center gap-2 text-sm font-semibold">
              <Building2 class="h-4 w-4 text-[var(--home-primary)]" />
              03 · SECTL 账号登录接入
            </div>
            <button
              v-if="snapshot.account.signedIn"
              type="button"
              class="steward-btn px-2.5 py-1 text-xs text-red-600 dark:text-red-400"
              :disabled="loading"
              @click="handleLogout"
            >
              <LogOut class="h-3 w-3" /> 退出账号
            </button>
          </div>

          <div
            v-if="snapshot.loginError"
            class="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-600 dark:text-red-400"
          >
            {{ snapshot.loginError }}
          </div>

          <template v-if="!snapshot.account.signedIn">
            <p class="text-xs text-[hsl(var(--muted-foreground))]">
              通过浏览器安全登录 SECTL 账号（OAuth 2.0 + PKCE），自动同步可管理地点并签发设备密钥，本机以 DPAPI 加密保存会话。
            </p>
            <div v-if="snapshot.loginPending" class="flex items-center justify-between gap-2 rounded-lg border border-[var(--home-border)] bg-[hsl(var(--background))] px-3 py-2.5 text-xs">
              <span class="animate-pulse font-medium text-[var(--home-primary)]">
                等待浏览器完成授权回调…
              </span>
              <button type="button" class="steward-btn px-2.5 py-1 text-xs" @click="handleCancelLogin">
                <X class="h-3 w-3" /> 取消
              </button>
            </div>
          </template>

          <template v-else>
            <div class="flex items-center justify-between gap-2 rounded-lg border border-[var(--home-border)] bg-[hsl(var(--background))] px-3 py-2">
              <div class="flex items-center gap-2 min-w-0">
                <UserCheck class="h-4 w-4 shrink-0 text-emerald-500" />
                <div class="min-w-0">
                  <div class="truncate text-xs font-semibold">
                    {{ snapshot.account.displayName || 'SECTL 用户' }}
                  </div>
                  <div v-if="snapshot.account.email" class="truncate font-mono text-[11px] text-[hsl(var(--muted-foreground))]">
                    {{ snapshot.account.email }}
                  </div>
                </div>
              </div>
              <button
                type="button"
                class="steward-btn shrink-0 px-2.5 py-1 text-xs"
                :disabled="loading"
                @click="handleLoadSites"
              >
                <RefreshCw class="h-3 w-3" /> 刷新地点
              </button>
            </div>

            <select v-model="selectedSiteId" class="steward-input">
              <option value="" disabled>
                {{ snapshot.accountSites.length ? '请选择地点' : '暂无地点，请点击上方「刷新地点」' }}
              </option>
              <option v-for="s in snapshot.accountSites" :key="s.id" :value="s.id">
                {{ s.name }} ({{ s.publicId }}) · {{ s.roleText }}
              </option>
            </select>
          </template>
        </div>

        <button
          v-if="!snapshot.account.signedIn"
          type="button"
          class="steward-btn steward-btn-primary w-full"
          :disabled="loading || snapshot.loginPending"
          @click="handleStartLogin"
        >
          <LogIn class="h-3.5 w-3.5" /> 在浏览器中登录 SECTL 账号
        </button>
        <button
          v-else
          type="button"
          class="steward-btn steward-btn-primary w-full"
          :disabled="loading || !selectedSiteId"
          @click="handleAccountEnroll"
        >
          <Link2 class="h-3.5 w-3.5" /> 使用账号接入选中地点
        </button>
      </div>
    </div>

    <!-- Class binding tree -->
    <div class="steward-card space-y-4 p-5">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div class="text-sm font-semibold">04 · 教室所在班级绑定</div>
          <p class="text-xs text-[hsl(var(--muted-foreground))]">
            当前绑定：{{ snapshot.boundClassLabel || '未指定班级（只受地点总控）' }}
          </p>
        </div>
        <div class="flex gap-2">
          <button
            v-if="snapshot.boundClassId"
            type="button"
            class="steward-btn"
            :disabled="loading || !snapshot.enrolled"
            @click="handleBindClass(null)"
          >
            <Unlink class="h-3.5 w-3.5" /> 解除班级
          </button>
          <button
            type="button"
            class="steward-btn steward-btn-primary"
            :disabled="loading || !snapshot.enrolled"
            @click="handleFetchTree"
          >
            <RefreshCw class="h-3.5 w-3.5" /> 获取班级树
          </button>
        </div>
      </div>

      <div v-if="tree && tree.grades.length > 0" class="space-y-3">
        <div class="flex flex-wrap gap-2">
          <button
            v-for="grade in tree.grades"
            :key="grade.id"
            type="button"
            class="steward-btn text-xs"
            :class="{ 'steward-btn-primary': currentGrade?.id === grade.id }"
            @click="selectedGradeId = grade.id"
          >
            {{ grade.name }} ({{ grade.classes.length }})
          </button>
        </div>

        <div v-if="currentGrade" class="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-5">
          <button
            v-for="cls in currentGrade.classes"
            :key="cls.id"
            type="button"
            class="steward-card flex flex-col items-start p-3 text-left transition hover:border-[var(--home-primary)]"
            :class="{
              'border-[var(--home-primary)] ring-1 ring-[var(--home-primary)]':
                snapshot.boundClassId === cls.id,
            }"
            :disabled="loading"
            @click="handleBindClass(cls.id)"
          >
            <span class="font-mono text-[11px] text-[hsl(var(--muted-foreground))]">
              F{{ cls.floor }}
            </span>
            <span class="mt-0.5 text-sm font-semibold">{{ cls.name }}</span>
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
