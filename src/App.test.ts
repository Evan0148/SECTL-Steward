// @vitest-environment happy-dom
import { mount } from '@vue/test-utils'
import { beforeEach, describe, expect, it } from 'vitest'
import App from './App.vue'
import { demoSnapshot } from './lib/steward'
import LockOverlay from './overlays/LockOverlay.vue'
import PowerCountdown from './overlays/PowerCountdown.vue'
import ConnectView from './views/ConnectView.vue'

describe('SECTL Steward console UI', () => {
  beforeEach(() => {
    window.history.replaceState({}, '', '/index.html?view=main')
  })

  it('renders main Steward dashboard with 188px rail and 4 navigation tabs', async () => {
    const wrapper = mount(App)
    expect(wrapper.text()).toContain('SECTL Steward')
    expect(wrapper.text()).toContain('实时总览')
    expect(wrapper.text()).toContain('连接配置')
    expect(wrapper.text()).toContain('应用协同')
    expect(wrapper.text()).toContain('系统与守护')
    expect(wrapper.text()).toContain('启用 SECTL 集控长连接')
  })

  it('renders OAuth account login card when signed out and site list when signed in', () => {
    const loggedOut = mount(ConnectView, {
      props: {
        snapshot: {
          ...demoSnapshot,
          account: { signedIn: false, sub: null, displayName: null, email: null },
          accountSites: [],
        },
      },
    })
    expect(loggedOut.text()).toContain('在浏览器中登录 SECTL 账号')
    expect(loggedOut.text()).not.toContain('粘贴 SECTL Access Token')

    const loggedIn = mount(ConnectView, {
      props: { snapshot: demoSnapshot },
    })
    expect(loggedIn.text()).toContain('林老师')
    expect(loggedIn.text()).toContain('致远楼 (SC-Z42DV8)')
    expect(loggedIn.text()).toContain('使用账号接入选中地点')
  })

  it('renders top power countdown cancel button and offline PIN lock curtain', () => {
    const pwr = mount(PowerCountdown, {
      props: {
        countdown: {
          active: true,
          action: 'shutdown',
          remainingSeconds: 25,
          reason: '放学计划',
          cancelled: false,
        },
      },
    })
    expect(pwr.text()).toContain('25s')
    expect(pwr.text()).toContain('立即取消')

    const lock = mount(LockOverlay, {
      props: {
        lockState: {
          reason: '锁定测试',
          durationSeconds: 300,
          hasAdminPin: true,
        },
        siteName: '致远楼',
        boundClassLabel: '初三 · 1班',
      },
    })
    expect(lock.text()).toContain('当前大屏已被管理员暂时锁定')
    expect(lock.text()).toContain('使用应急 PIN 解锁')
  })
})
