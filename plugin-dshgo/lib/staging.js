// Mobile-side temporary staging directory manager (.bridge_staging/<task_id>/).
import crypto from 'node:crypto'
import fs from 'node:fs'
import fsp from 'node:fs/promises'
import path from 'node:path'

const TASK_ID_RE = /^[A-Za-z0-9_-]{4,64}$/
const DEFAULT_MAX_AGE_MS = 24 * 60 * 60 * 1000

export function defaultStagingRoot(workspaceRoot = process.cwd()) {
  return path.join(workspaceRoot, '.bridge_staging')
}

export function sanitizeTaskId(rawId) {
  if (rawId && TASK_ID_RE.test(rawId)) return rawId
  return `task_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`
}

export class StagingManager {
  constructor(stagingRoot = defaultStagingRoot()) {
    this.stagingRoot = path.resolve(stagingRoot)
  }

  async prepareTaskFile(filename, requestedTaskId) {
    const taskId = sanitizeTaskId(requestedTaskId)
    const base = path.basename(String(filename || 'document')).replace(/[<>:"|?*\x00-\x1f]/g, '_')
    const taskDir = path.resolve(this.stagingRoot, taskId)
    if (!taskDir.startsWith(this.stagingRoot + path.sep)) {
      throw new Error('Invalid staging task directory')
    }
    await fsp.mkdir(taskDir, { recursive: true })
    return {
      taskId,
      taskDir,
      filePath: path.join(taskDir, base),
    }
  }

  async cleanupTask(taskId) {
    if (!taskId || !TASK_ID_RE.test(taskId)) return false
    const taskDir = path.resolve(this.stagingRoot, taskId)
    if (!taskDir.startsWith(this.stagingRoot + path.sep)) return false
    if (!fs.existsSync(taskDir)) return false
    await fsp.rm(taskDir, { recursive: true, force: true })
    return true
  }

  async cleanupExpired(maxAgeMs = DEFAULT_MAX_AGE_MS) {
    if (!fs.existsSync(this.stagingRoot)) return 0
    let removed = 0
    const now = Date.now()
    let entries
    try {
      entries = await fsp.readdir(this.stagingRoot, { withFileTypes: true })
    } catch {
      return 0
    }
    for (const ent of entries) {
      if (!ent.isDirectory() || !TASK_ID_RE.test(ent.name)) continue
      const full = path.join(this.stagingRoot, ent.name)
      try {
        const st = await fsp.stat(full)
        if (now - st.mtimeMs >= maxAgeMs) {
          await fsp.rm(full, { recursive: true, force: true })
          removed += 1
        }
      } catch {
        // Ignore transient cleanup errors.
      }
    }
    return removed
  }
}
