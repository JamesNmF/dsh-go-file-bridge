// Persistent local state and pairing URI parser for dsh-go-pc-file-bridge.
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
const FP_RE = /^[0-9a-f]{64}$/
const CODE_RE = /^\d{6}$/

export function isAllowedLanHost(host) {
  if (typeof host !== 'string') return false
  const m = IPV4_RE.exec(host.trim())
  if (!m) return false
  const octets = m.slice(1).map((s) => Number(s))
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false
  const [a, b] = octets
  if (a === 127 && b === 0 && octets[2] === 0 && octets[3] === 1) return true
  if (a === 10) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  return false
}

/**
 * Parse `dshbridge://v1?host=...&port=...&code=...&fp=...&exp=...`.
 * Throws an Error with a clear message if any parameter violates the contract.
 */
export function parsePairingUri(rawUri) {
  if (typeof rawUri !== 'string' || !rawUri.trim()) {
    throw new Error('配对串不能为空')
  }
  let parsed
  try {
    parsed = new URL(rawUri.trim())
  } catch {
    throw new Error('配对串格式无效，应以 dshbridge://v1? 开头')
  }
  if (parsed.protocol !== 'dshbridge:' || parsed.hostname !== 'v1') {
    throw new Error('不支持的配对协议版本，仅支持 dshbridge://v1')
  }
  const host = (parsed.searchParams.get('host') || '').trim()
  const portStr = (parsed.searchParams.get('port') || '').trim()
  const code = (parsed.searchParams.get('code') || '').trim()
  const fp = (parsed.searchParams.get('fp') || '').trim().toLowerCase()
  const expStr = (parsed.searchParams.get('exp') || '').trim()

  if (!isAllowedLanHost(host)) {
    throw new Error('仅允许连接私有局域网 IP (RFC 1918) 或 127.0.0.1')
  }
  const port = Number.parseInt(portStr, 10)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('端口号无效')
  }
  if (!CODE_RE.test(code)) {
    throw new Error('配对码必须为 6 位数字')
  }
  if (!FP_RE.test(fp)) {
    throw new Error('TLS 证书指纹 fp 必须为 64 位小写十六进制')
  }
  const exp = Number.parseInt(expStr, 10)
  if (!Number.isInteger(exp) || exp <= 0) {
    throw new Error('配对过期时间戳 exp 无效')
  }
  return { host, port, code, fp, exp }
}

export function defaultStatePath() {
  const dshHome = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
  return path.join(dshHome, 'dsh-go-pc-file-bridge', 'state.json')
}

function makeDefaultState() {
  return {
    host: '',
    port: 18443,
    fp: '',
    token: '',
    tokenExpiresAt: '',
    deviceId: `dshgo-android-${crypto.randomBytes(6).toString('hex')}`,
    deviceName: 'DSH-Go Mobile',
    rootLabel: '',
    maxFileBytes: 50 * 1024 * 1024,
    allowedExtensions: ['.xlsx', '.docx', '.csv'],
    autoCleanStaging: true,
  }
}

export class StateStore {
  constructor(statePath = defaultStatePath()) {
    this.statePath = statePath
    this.state = this._load()
  }

  _load() {
    const base = makeDefaultState()
    try {
      const raw = fs.readFileSync(this.statePath, 'utf8')
      const parsed = JSON.parse(raw)
      if (parsed && typeof parsed === 'object') {
        return { ...base, ...parsed }
      }
    } catch {
      // First run or unreadable file -> start fresh.
    }
    return base
  }

  get() {
    return { ...this.state }
  }

  isPaired() {
    return Boolean(this.state.host && this.state.port && this.state.fp && this.state.token)
  }

  update(patch) {
    this.state = { ...this.state, ...patch }
    this._save()
    return this.get()
  }

  clearAuth() {
    return this.update({
      token: '',
      tokenExpiresAt: '',
      rootLabel: '',
    })
  }

  _save() {
    const dir = path.dirname(this.statePath)
    fs.mkdirSync(dir, { recursive: true })
    const tmp = `${this.statePath}.${crypto.randomBytes(6).toString('hex')}.tmp`
    fs.writeFileSync(tmp, `${JSON.stringify(this.state, null, 2)}
`, { encoding: 'utf8', mode: 0o600 })
    fs.renameSync(tmp, this.statePath)
  }
}
