// Pure native view builders for dsh-go tool cards, status strip, and panel (v2 with v1 fallback).

const CARD_MAX_BYTES = 8 * 1024

/**
 * Safe presentationMeta wrapper matching @dsh-go/plugin-kit's toolCard().
 */
export function toolCard(build) {
  return (args, value) => {
    try {
      const text = JSON.stringify(build(args, value))
      if (text === undefined || Buffer.byteLength(text, 'utf8') > CARD_MAX_BYTES) return {}
      return { 'dsh-go/view': JSON.parse(text) }
    } catch {
      return {}
    }
  }
}

export function formatBytes(bytes) {
  const n = Number(bytes || 0)
  if (!Number.isFinite(n) || n < 1024) return `${Math.max(0, Math.round(n))} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(2)} MB`
}

export function listFilesCard(value) {
  const items = Array.isArray(value.items) ? value.items : []
  const preview = items.slice(0, 12).map((it) => ({
    title: it.rel_path,
    subtitle: `${formatBytes(it.bytes)} · ${String(it.mtime || '').slice(0, 16).replace('T', ' ')}`,
  }))
  const title = `电脑文件 (${value.zone}) · 共 ${value.total} 个`
  const children = [
    {
      type: 'row',
      children: [
        { type: 'metric', label: '目录', value: value.root_label || '受控目录' },
        { type: 'metric', label: '文件数', value: String(value.total) },
      ],
    },
  ]
  if (preview.length > 0) {
    children.push({ type: 'list', items: preview })
  } else {
    children.push({ type: 'text', text: '当前筛选条件下暂无合规文件', tone: 'muted' })
  }
  if (items.length > preview.length) {
    children.push({ type: 'text', text: `仅展示前 ${preview.length} 条，其余已提供给助手`, tone: 'muted' })
  }
  return { type: 'stack', title, children }
}

export function pullFileCard(value) {
  return {
    type: 'stack',
    title: `已拉取 · ${value.rel_path}`,
    children: [
      {
        type: 'row',
        children: [
          { type: 'metric', label: '大小', value: formatBytes(value.bytes) },
          { type: 'metric', label: 'SHA-256', value: String(value.sha256 || '').slice(0, 12), tone: 'good' },
        ],
      },
      { type: 'text', text: `本地暂存: ${value.local_path}`, tone: 'muted' },
      { type: 'text', text: `任务 ID: ${value.task_id}（回传后自动清理）`, tone: 'muted' },
    ],
  }
}

export function pushFileCard(value) {
  const statusText = value.renamed ? '已防重名保存至 outbox' : '已独占保存至 outbox'
  return {
    type: 'stack',
    title: `已回传 · ${value.saved_path}`,
    children: [
      {
        type: 'row',
        children: [
          { type: 'metric', label: '大小', value: formatBytes(value.bytes) },
          { type: 'metric', label: '审计序号', value: `#${value.audit_seq}`, tone: 'good' },
        ],
      },
      { type: 'text', text: `${statusText} · SHA-256: ${String(value.file_sha256 || '').slice(0, 12)}`, tone: 'info' },
      {
        type: 'text',
        text: value.staging_cleaned ? '手机本地暂存副本已自动清理' : '本地暂存保留（按参数要求）',
        tone: 'muted',
      },
    ],
  }
}

export function stripData(snapshot, locale = 'zh') {
  const en = String(locale || '').toLowerCase().startsWith('en')
  if (!snapshot.paired) {
    return {
      text: en ? 'PC Bridge: Unpaired' : '电脑文件桥 · 未配对',
      icon: 'computer',
      tone: 'muted',
    }
  }
  if (snapshot.healthStatus === 'paused') {
    return {
      text: en ? 'PC Bridge: Paused' : '电脑文件桥 · 已暂停',
      icon: 'warning',
      tone: 'warn',
    }
  }
  if (snapshot.healthStatus === 'offline') {
    return {
      text: en ? 'PC Bridge: Offline' : '电脑文件桥 · 未连通',
      icon: 'warning',
      tone: 'bad',
    }
  }
  const label = (snapshot.rootLabel || 'LAN').slice(0, 12)
  return {
    text: en ? `PC: ${label}` : `已连电脑 · ${label}`,
    icon: 'computer',
    tone: 'good',
  }
}

export function panelData(snapshot) {
  return {
    statusLabel: !snapshot.paired
      ? '未配对'
      : snapshot.healthStatus === 'ready'
        ? '已连接 (仅局域网)'
        : snapshot.healthStatus === 'paused'
          ? '电脑端已暂停'
          : '离线/未探测',
    endpoint: snapshot.host ? `${snapshot.host}:${snapshot.port}` : '未配置',
    rootLabel: snapshot.rootLabel || '—',
    fpShort: snapshot.fp ? `${snapshot.fp.slice(0, 16)}...` : '—',
    envSummary: snapshot.envSummary || '点击下方按钮检测 Python Office 依赖',
    form: {
      pairUri: '',
      deviceName: snapshot.deviceName || 'DSH-Go Mobile',
    },
    recentItems: (snapshot.recentAudit || []).slice(0, 8).map((r) => ({
      title: `#${r.seq} ${r.event} (${r.status})`,
      subtitle: `${r.rel_path || r.reason || ''} · ${String(r.ts || '').slice(11, 19)}`,
    })),
  }
}

export function panelView(_scope, caps = {}) {
  const comps = Array.isArray(caps?.components) ? caps.components : []
  const supportsV2 = comps.includes('form') && comps.includes('textField')

  if (!supportsV2) {
    return {
      type: 'stack',
      title: '电脑文件桥',
      children: [
        {
          type: 'row',
          children: [
            { type: 'metric', label: '状态', value: { $: 'data.statusLabel' } },
            { type: 'metric', label: '目录', value: { $: 'data.rootLabel' } },
          ],
        },
        { type: 'text', text: { $: 'data.endpoint' }, tone: 'muted' },
        { type: 'text', text: { $: 'data.envSummary' }, tone: 'info' },
        {
          type: 'actions',
          items: [
            { label: '测试连接', action: 'test-health' },
            { label: '检测 Office 依赖', action: 'check-env' },
            { label: '安装依赖', action: 'install-deps' },
            { label: '解绑电脑', action: 'revoke' },
          ],
        },
        { type: 'list', items: { $: 'data.recentItems' } },
      ],
    }
  }

  return {
    v: 2,
    type: 'stack',
    title: '电脑文件桥',
    children: [
      {
        type: 'row',
        children: [
          { type: 'metric', label: '连接状态', value: { $: 'data.statusLabel' } },
          { type: 'metric', label: '受控目录', value: { $: 'data.rootLabel' } },
        ],
      },
      {
        type: 'row',
        children: [
          { type: 'metric', label: '局域网地址', value: { $: 'data.endpoint' } },
          { type: 'metric', label: '证书指纹', value: { $: 'data.fpShort' } },
        ],
      },
      {
        type: 'form',
        label: '首次配对 / 更换电脑',
        submit: 'pair',
        submitLabel: '验证并配对',
        children: [
          {
            type: 'textField',
            label: '电脑端配对串 (dshbridge://v1?...)',
            placeholder: '粘贴电脑桌面端复制的 dshbridge://v1?... 配对串',
            bind: 'data.form.pairUri',
            required: true,
            maxLength: 512,
          },
          {
            type: 'textField',
            label: '本机设备备注名',
            placeholder: 'DSH-Go Mobile',
            bind: 'data.form.deviceName',
            required: true,
            maxLength: 64,
          },
        ],
      },
      { type: 'divider' },
      { type: 'text', text: { $: 'data.envSummary' }, tone: 'info' },
      {
        type: 'actions',
        items: [
          { label: '测试连接与刷新日志', action: 'test-health' },
          { label: '环境自检', action: 'check-env' },
          { label: '一键安装 Office 依赖', action: 'install-deps' },
          { label: '解绑电脑', action: 'revoke' },
        ],
      },
      { type: 'divider' },
      { type: 'text', text: '近期电脑端审计回执', tone: 'muted' },
      { type: 'list', items: { $: 'data.recentItems' } },
    ],
  }
}
