// HTTP/1.1 over TLS. Node's HTTP client receives the socket only after DER pin verification.
import crypto from 'node:crypto'
import { once } from 'node:events'
import fs from 'node:fs'
import fsp from 'node:fs/promises'
import http from 'node:http'
import path from 'node:path'
import { pipeline } from 'node:stream/promises'
import tls from 'node:tls'

const FP_RE = /^[0-9a-f]{64}$/
const MAX_JSON_BYTES = 4 * 1024 * 1024
const DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024

export class BridgeClientError extends Error {
  constructor(code, message, { status = 0, retryAfterSec = null } = {}) {
    super(message)
    this.name = 'BridgeClientError'
    this.code = code
    this.status = status
    this.retryAfterSec = retryAfterSec
  }
}

function encodePathPreservingSlashes(relPath) {
  return String(relPath).split('/').map((seg) => encodeURIComponent(seg)).join('/')
}

function verifyPinnedCert(cert, expectedFp) {
  if (!cert || !Buffer.isBuffer(cert.raw)) {
    return new BridgeClientError('TLS_FINGERPRINT_MISMATCH', '对端未提供有效的 TLS 证书')
  }
  const actual = crypto.createHash('sha256').update(cert.raw).digest()
  if (!crypto.timingSafeEqual(actual, Buffer.from(expectedFp, 'hex'))) {
    return new BridgeClientError('TLS_FINGERPRINT_MISMATCH', '服务端 TLS 证书指纹不匹配，已中止连接')
  }
}

async function readResponseText(res) {
  const chunks = []
  let bytes = 0
  for await (const chunk of res) {
    bytes += chunk.length
    if (bytes > MAX_JSON_BYTES) {
      throw new BridgeClientError('INVALID_RESPONSE', '电脑文件桥返回的 JSON 响应超过大小上限')
    }
    chunks.push(chunk)
  }
  return Buffer.concat(chunks, bytes).toString('utf8')
}

function parseErrorBody(status, rawText) {
  try {
    const obj = JSON.parse(rawText)
    if (typeof obj?.error?.code === 'string') {
      return new BridgeClientError(obj.error.code, obj.error.message || obj.error.code, {
        status,
        retryAfterSec: obj.error.retry_after_sec ?? null,
      })
    }
  } catch {
    // The HTTP status is still available if the error body is not JSON.
  }
  return new BridgeClientError('HTTP_ERROR', `Bridge returned HTTP ${status}`, { status })
}

async function readJson(res) {
  const text = await readResponseText(res)
  try {
    return JSON.parse(text)
  } catch {
    throw new BridgeClientError('INVALID_RESPONSE', '电脑文件桥返回了无效的 JSON 响应')
  }
}

export class BridgeClient {
  constructor({ host, port, fp, token = '', maxFileBytes = DEFAULT_MAX_FILE_BYTES }) {
    if (!host || !port) {
      throw new BridgeClientError('NOT_CONFIGURED', '尚未配置电脑文件桥连接地址')
    }
    const normalizedFp = String(fp || '').trim().toLowerCase()
    if (!FP_RE.test(normalizedFp)) {
      throw new BridgeClientError('TLS_FINGERPRINT_INVALID', '缺少有效的 64 位 TLS 证书指纹')
    }
    this.host = host
    this.port = Number(port)
    this.fp = normalizedFp
    this.token = token || ''
    this.maxFileBytes = Number.isSafeInteger(maxFileBytes) && maxFileBytes > 0
      ? maxFileBytes : DEFAULT_MAX_FILE_BYTES
  }

  async _request({ method, reqPath, headers = {}, body, bodyPath, timeoutMs, signal, consume = readJson }) {
    const timeout = AbortSignal.timeout(timeoutMs)
    const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout
    let socket
    try {
      requestSignal.throwIfAborted()
      socket = tls.connect({
        host: this.host,
        port: this.port,
        // The self-signed leaf certificate is authenticated by its out-of-band pin.
        rejectUnauthorized: false,
        minVersion: 'TLSv1.2',
      })
      // Keep an error listener until the HTTP client takes ownership of the socket.
      const ignoreSocketError = () => {}
      socket.on('error', ignoreSocketError)
      await once(socket, 'secureConnect', { signal: requestSignal })
      const pinError = verifyPinnedCert(socket.getPeerCertificate(true), this.fp)
      if (pinError) throw pinError
      requestSignal.throwIfAborted()

      return await new Promise((resolve, reject) => {
        const reqHeaders = {
          'Connection': 'close',
          'X-Bridge-Protocol': '1',
          'X-Request-Id': `dsh-${crypto.randomBytes(6).toString('hex')}`,
          ...headers,
        }
        if (this.token) reqHeaders.Authorization = `Bearer ${this.token}`

        let responseReceived = false
        const req = http.request({
          method,
          hostname: this.host,
          port: this.port,
          path: reqPath,
          headers: reqHeaders,
          signal: requestSignal,
          // Omitting an Agent makes Node use the already-authenticated TLS socket.
          createConnection: () => socket,
        }, (res) => {
          responseReceived = true
          const handleResponse = async () => {
            if (res.statusCode < 200 || res.statusCode >= 300) {
              throw parseErrorBody(res.statusCode, await readResponseText(res))
            }
            return consume(res, requestSignal)
          }
          handleResponse().then(resolve, reject)
        })
        req.once('socket', () => socket.off('error', ignoreSocketError))
        req.on('error', (err) => {
          if (!responseReceived) reject(err)
        })
        if (bodyPath) {
          req.once('socket', () => {
            if (req.destroyed) return
            const source = fs.createReadStream(bodyPath, { end: Number(headers['Content-Length']) - 1 })
            source.once('error', (err) => req.destroy(new BridgeClientError('LOCAL_IO_ERROR', err.message)))
            req.once('close', () => source.destroy())
            source.pipe(req)
          })
        } else {
          req.end(body)
        }
      })
    } catch (err) {
      if (requestSignal.aborted) {
        if (signal?.aborted && requestSignal.reason === signal.reason) {
          throw new BridgeClientError('ABORTED', '请求已取消')
        }
        throw new BridgeClientError('TIMEOUT', '电脑文件桥请求超时')
      }
      if (err instanceof BridgeClientError) throw err
      throw new BridgeClientError('NETWORK_ERROR', `电脑文件桥请求失败: ${err.message}`)
    } finally {
      socket?.destroy()
    }
  }

  health({ signal } = {}) {
    return this._request({ method: 'GET', reqPath: '/api/v1/health', timeoutMs: 30000, signal })
  }

  pair({ code, deviceId, deviceName }, { signal } = {}) {
    const body = Buffer.from(JSON.stringify({ code, device_id: deviceId, device_name: deviceName }))
    return this._request({
      method: 'POST',
      reqPath: '/api/v1/pair',
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': String(body.length),
      },
      body,
      timeoutMs: 10000,
      signal,
    })
  }

  revoke({ signal } = {}) {
    return this._request({
      method: 'POST',
      reqPath: '/api/v1/revoke',
      headers: { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': '2' },
      body: Buffer.from('{}'),
      timeoutMs: 10000,
      signal,
    })
  }

  listFiles({ zone = 'inbox', q = '', ext = '', limit = 200, offset = 0 } = {}, { signal } = {}) {
    const params = new URLSearchParams()
    params.set('zone', zone)
    if (q) params.set('q', q)
    if (ext) params.set('ext', ext)
    params.set('limit', String(limit))
    params.set('offset', String(offset))
    return this._request({
      method: 'GET',
      reqPath: `/api/v1/files?${params.toString()}`,
      timeoutMs: 15000,
      signal,
    })
  }

  recentAudit(limit = 20, { signal } = {}) {
    return this._request({
      method: 'GET',
      reqPath: `/api/v1/audit/recent?limit=${encodeURIComponent(String(limit))}`,
      timeoutMs: 10000,
      signal,
    })
  }

  async pullFile(relPath, destPath, { signal } = {}) {
    const encoded = encodePathPreservingSlashes(relPath)
    return this._request({
      method: 'GET',
      reqPath: `/api/v1/files/pull?path=${encoded}`,
      timeoutMs: 60000,
      signal,
      consume: async (res, requestSignal) => {
        const expectedSha = String(res.headers['x-file-sha256'] || '').trim().toLowerCase()
        const length = res.headers['content-length']
        const expectedBytes = Number(length)
        if (!FP_RE.test(expectedSha) || !/^\d+$/.test(length) || !Number.isSafeInteger(expectedBytes)) {
          throw new BridgeClientError('INVALID_RESPONSE', '拉取响应缺少有效的文件长度或 SHA-256')
        }
        if (expectedBytes > this.maxFileBytes) {
          throw new BridgeClientError('FILE_TOO_LARGE', '拉取文件超过大小上限')
        }
        const returnedPath = decodeURIComponent(String(res.headers['x-file-path'] || encoded))
        await fsp.mkdir(path.dirname(destPath), { recursive: true })
        const partPath = `${destPath}.${crypto.randomBytes(6).toString('hex')}.part`
        const part = await fsp.open(partPath, 'wx')
        const hasher = crypto.createHash('sha256')
        let bytes = 0
        try {
          await pipeline(res, async function* (source) {
            for await (const chunk of source) {
              bytes += chunk.length
              hasher.update(chunk)
              yield chunk
            }
          }, part.createWriteStream(), { signal: requestSignal })
          const actualSha = hasher.digest('hex')
          if (bytes !== expectedBytes || actualSha !== expectedSha) {
            throw new BridgeClientError('CHECKSUM_MISMATCH', '拉取文件的长度或 SHA-256 不一致，已丢弃损坏副本')
          }
          requestSignal.throwIfAborted()
          await fsp.rename(partPath, destPath)
          return {
            localPath: destPath,
            relPath: returnedPath,
            bytes,
            sha256: actualSha,
            mtime: String(res.headers['x-file-mtime'] || ''),
          }
        } catch (err) {
          await part.close().catch(() => {})
          await fsp.unlink(partPath).catch(() => {})
          throw err
        }
      },
    })
  }

  async pushFile(localPath, targetName, { sourcePath = '', signal } = {}) {
    const stat = await fsp.stat(localPath)
    if (!stat.isFile() || stat.size <= 0) {
      throw new BridgeClientError('LOCAL_IO_ERROR', '回传源必须是非空的普通文件')
    }
    if (stat.size > this.maxFileBytes) {
      throw new BridgeClientError('FILE_TOO_LARGE', '回传文件超过大小上限')
    }
    const hasher = crypto.createHash('sha256')
    try {
      for await (const chunk of fs.createReadStream(localPath, { end: stat.size - 1, signal })) {
        hasher.update(chunk)
      }
    } catch (err) {
      if (signal?.aborted) throw new BridgeClientError('ABORTED', '请求已取消')
      throw new BridgeClientError('LOCAL_IO_ERROR', err.message)
    }
    const sha256 = hasher.digest('hex')
    const headers = {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(stat.size),
      'X-Target-Name': encodePathPreservingSlashes(targetName),
      'X-File-SHA256': sha256,
    }
    if (sourcePath) headers['X-Source-Path'] = encodePathPreservingSlashes(sourcePath)

    const result = await this._request({
      method: 'POST',
      reqPath: '/api/v1/files/push',
      headers,
      bodyPath: localPath,
      timeoutMs: 60000,
      signal,
    })
    if (result?.file_sha256 !== sha256 || result.bytes !== stat.size) {
      throw new BridgeClientError('CHECKSUM_MISMATCH', '电脑端回执的长度或 SHA-256 与上传文件不一致')
    }
    return result
  }
}
