// Python Office dependency probe and installer for Android dsh-go local engine.
import { execFile } from 'node:child_process'
import fs from 'node:fs'

const REQUIRED_MODULES = [
  { importName: 'openpyxl', pipName: 'openpyxl' },
  { importName: 'pandas', pipName: 'pandas' },
  { importName: 'docx', pipName: 'python-docx' },
]

export function resolvePythonBinary() {
  const candidates = ['/opt/python/bin/python3', 'python3', 'python']
  for (const bin of candidates) {
    if (bin.startsWith('/')) {
      if (fs.existsSync(bin)) return bin
    } else {
      return bin
    }
  }
  return 'python3'
}

function runExec(bin, args, { timeoutMs = 15000, signal } = {}) {
  return new Promise((resolve, reject) => {
    execFile(bin, args, { timeout: timeoutMs, signal, windowsHide: true }, (err, stdout, stderr) => {
      if (err) {
        reject(new Error(stderr?.trim() || err.message))
        return
      }
      resolve({ stdout: String(stdout || ''), stderr: String(stderr || '') })
    })
  })
}

export async function checkPythonOfficeEnv({ signal } = {}) {
  const bin = resolvePythonBinary()
  const probeCode = [
    'import importlib.util, json, sys',
    `mods = ${JSON.stringify(REQUIRED_MODULES)}`,
    'out = {"python": sys.version.split()[0], "packages": {}}',
    'for m in mods: out["packages"][m["pipName"]] = bool(importlib.util.find_spec(m["importName"]))',
    'print(json.dumps(out))',
  ].join('; ')
  try {
    const { stdout } = await runExec(bin, ['-c', probeCode], { timeoutMs: 10000, signal })
    const parsed = JSON.parse(stdout.trim())
    const missing = Object.entries(parsed.packages)
      .filter(([, ok]) => !ok)
      .map(([name]) => name)
    return {
      ok: missing.length === 0,
      pythonBin: bin,
      pythonVersion: parsed.python,
      packages: parsed.packages,
      missing,
      summary: missing.length === 0 ? `Python ${parsed.python} 就绪` : `缺少: ${missing.join(', ')}`,
    }
  } catch (err) {
    return {
      ok: false,
      pythonBin: bin,
      pythonVersion: '',
      packages: { openpyxl: false, pandas: false, 'python-docx': false },
      missing: ['openpyxl', 'pandas', 'python-docx'],
      summary: `Python 不可用: ${err.message.slice(0, 60)}`,
    }
  }
}

export async function installOfficeDeps({ signal } = {}) {
  const env = await checkPythonOfficeEnv({ signal })
  if (env.ok) return { installed: [], env }
  const toInstall = env.missing.length > 0 ? env.missing : ['openpyxl', 'pandas', 'python-docx']
  await runExec(env.pythonBin, ['-m', 'pip', 'install', '--no-input', ...toInstall], {
    timeoutMs: 55000,
    signal,
  })
  const after = await checkPythonOfficeEnv({ signal })
  return { installed: toInstall, env: after }
}
