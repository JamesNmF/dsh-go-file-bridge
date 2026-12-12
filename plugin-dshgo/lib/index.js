// dsh-go-pc-file-bridge: DSH-Go native plugin entrypoint.
import { BridgeClient } from './bridge-client.js'
import { StateStore, parsePairingUri } from './config-store.js'
import { checkPythonOfficeEnv, installOfficeDeps } from './env-check.js'
import { StagingManager } from './staging.js'
import { createBridgeTools } from './tools.js'
import { panelData, panelView, stripData } from './views.js'

export const name = 'dsh-go-pc-file-bridge'
export const inject = ['tools']

let _defineTool = (spec) => spec
try {
  const mod = await import('@deepseek-ai/dsh-tools')
  if (typeof mod?.defineTool === 'function') _defineTool = mod.defineTool
} catch {
  // Allows running unit tests outside a full DSH engine install.
}

export function apply(ctx, options = {}) {
  const store = new StateStore(options.statePath)
  const staging = new StagingManager(options.stagingRoot)
  const listeners = new Set()

  const runtimeState = {
    healthStatus: store.isPaired() ? 'unknown' : 'unpaired',
    envSummary: '点击「环境自检」确认 Python Office 依赖',
    recentAudit: [],
  }

  const getSnapshot = () => {
    const st = store.get()
    return {
      paired: store.isPaired(),
      host: st.host,
      port: st.port,
      fp: st.fp,
      rootLabel: st.rootLabel,
      deviceName: st.deviceName,
      healthStatus: store.isPaired() ? runtimeState.healthStatus : 'unpaired',
      envSummary: runtimeState.envSummary,
      recentAudit: runtimeState.recentAudit,
    }
  }

  const notifyAll = () => {
    for (const fn of listeners) {
      try {
        fn()
      } catch {
        // Ignore individual subscriber errors.
      }
    }
  }

  const watch = (push) => {
    push()
    listeners.add(push)
    return () => listeners.delete(push)
  }

  // Background cleanup of expired >24h staging directories on startup.
  staging.cleanupExpired().catch(() => {})

  const tools = createBridgeTools({
    store,
    staging,
    defineTool: options.defineTool || _defineTool,
    onStateChanged: (patch) => {
      if (patch.healthStatus) runtimeState.healthStatus = patch.healthStatus
      if (patch.rootLabel) store.update({ rootLabel: patch.rootLabel })
      notifyAll()
    },
  })
  for (const tool of tools) {
    ctx.tools.register(tool)
  }

  ctx.inject(['dshGo'], (dshCtx) => {
    dshCtx.dshGo.strip('bridge-status', (_scope, emit, caps) =>
      watch(() => emit(stripData(getSnapshot(), caps?.locale))),
    )

    dshCtx.dshGo.panel('bridge', {
      view: (scope, caps) => panelView(scope, caps),
      data: (_scope, emit) => watch(() => emit(panelData(getSnapshot()))),
      actions: {
        pair: (_scope, event) => ({
          pending: { label: '正在配对电脑...', timeoutMs: 15000 },
          result: async (signal) => {
            const values = event?.value?.values || {}
            const rawUri = String(values['data.form.pairUri'] || '').trim()
            const deviceName = String(values['data.form.deviceName'] || store.get().deviceName || 'DSH-Go Mobile').trim()
            const parsed = parsePairingUri(rawUri)
            const client = new BridgeClient({ host: parsed.host, port: parsed.port, fp: parsed.fp })
            const st = store.get()
            const res = await client.pair(
              { code: parsed.code, deviceId: st.deviceId, deviceName: deviceName.slice(0, 64) },
              { signal },
            )
            store.update({
              host: parsed.host,
              port: parsed.port,
              fp: parsed.fp,
              token: res.token,
              tokenExpiresAt: res.token_expires_at || '',
              deviceName: deviceName.slice(0, 64),
              rootLabel: res.root_label || '',
              maxFileBytes: Number(res.max_file_bytes || st.maxFileBytes),
              allowedExtensions: Array.isArray(res.allowed_extensions) ? res.allowed_extensions : st.allowedExtensions,
            })
            runtimeState.healthStatus = 'ready'
            notifyAll()
            return [
              { type: 'patch', data: panelData(getSnapshot()) },
              { type: 'toast', text: `已配对电脑 (${res.root_label || parsed.host})` },
            ]
          },
        }),

        'test-health': () => ({
          pending: { label: '正在检测连通性...', timeoutMs: 12000 },
          result: async (signal) => {
            const st = store.get()
            if (!st.host || !st.fp) {
              return { toast: '请先输入配对串完成绑定' }
            }
            const client = new BridgeClient(st)
            try {
              const h = await client.health({ signal })
              runtimeState.healthStatus = h.status === 'paused' ? 'paused' : 'ready'
              if (h.root_label) store.update({ rootLabel: h.root_label })
              if (st.token) {
                try {
                  const audit = await client.recentAudit(10, { signal })
                  runtimeState.recentAudit = Array.isArray(audit.items) ? audit.items : []
                } catch {
                  // Token may be revoked/expired; health still succeeded.
                }
              }
              notifyAll()
              return [
                { type: 'patch', data: panelData(getSnapshot()) },
                { type: 'toast', text: h.status === 'paused' ? '电脑端已暂停访问' : '局域网连接正常' },
              ]
            } catch (err) {
              runtimeState.healthStatus = 'offline'
              notifyAll()
              return [
                { type: 'patch', data: panelData(getSnapshot()) },
                { type: 'toast', text: err.message.slice(0, 38) },
              ]
            }
          },
        }),

        'check-env': () => ({
          pending: { label: '正在检测 Python...', timeoutMs: 15000 },
          result: async (signal) => {
            const env = await checkPythonOfficeEnv({ signal })
            runtimeState.envSummary = env.summary
            notifyAll()
            return [
              { type: 'patch', data: panelData(getSnapshot()) },
              { type: 'toast', text: env.ok ? 'Office 依赖已就绪' : env.summary.slice(0, 38) },
            ]
          },
        }),

        'install-deps': () => ({
          pending: { label: '正在安装 Office 依赖...', timeoutMs: 60000 },
          result: async (signal) => {
            const out = await installOfficeDeps({ signal })
            runtimeState.envSummary = out.env.summary
            notifyAll()
            return [
              { type: 'patch', data: panelData(getSnapshot()) },
              { type: 'toast', text: out.env.ok ? 'Office 依赖安装完成' : '部分依赖安装失败' },
            ]
          },
        }),

        revoke: () => ({
          pending: { label: '正在解绑电脑...', timeoutMs: 10000 },
          result: async (signal) => {
            const st = store.get()
            if (st.host && st.fp && st.token) {
              try {
                const client = new BridgeClient(st)
                await client.revoke({ signal })
              } catch {
                // Clear local credentials even if PC is already offline.
              }
            }
            store.clearAuth()
            runtimeState.healthStatus = 'unpaired'
            runtimeState.recentAudit = []
            notifyAll()
            return [
              { type: 'patch', data: panelData(getSnapshot()) },
              { type: 'toast', text: '已解绑电脑' },
            ]
          },
        }),
      },
    })
  })
}
