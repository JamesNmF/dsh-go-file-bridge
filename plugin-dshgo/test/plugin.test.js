import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import crypto from 'node:crypto'
import { once } from 'node:events'
import fs from 'node:fs'
import fsp from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import tls from 'node:tls'
import { fileURLToPath } from 'node:url'

import { BridgeClient } from '../lib/bridge-client.js'
import { parsePairingUri } from '../lib/config-store.js'
import { apply } from '../lib/index.js'
import { panelView } from '../lib/views.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const PLUGIN_DIR = path.resolve(__dirname, '..')
const BRIDGE_MAIN = path.resolve(PLUGIN_DIR, '..', 'bridge-win', 'main.py')

function startPythonBridge({ rootDir, stateDir }) {
  return new Promise((resolve, reject) => {
    const child = spawn(
      'python',
      [BRIDGE_MAIN, '--headless', '--root', rootDir, '--host', '127.0.0.1', '--port', '0', '--state-dir', stateDir, '--open-pair'],
      { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true },
    )
    let stdout = ''
    let stderr = ''
    let pairUri = ''
    let ready = false
    const timer = setTimeout(() => {
      child.kill()
      reject(new Error(`Python bridge startup timeout. stdout=${stdout} stderr=${stderr}`))
    }, 15000)

    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8')
      for (const line of stdout.split(/\r?\n/)) {
        if (line.startsWith('BRIDGE_READY ')) ready = true
        if (line.startsWith('PAIR_URI ')) pairUri = line.slice('PAIR_URI '.length).trim()
      }
      if (ready && pairUri) {
        clearTimeout(timer)
        resolve({ child, pairUri })
      }
    })
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8')
    })
    child.on('exit', (code) => {
      if (!ready || !pairUri) {
        clearTimeout(timer)
        reject(new Error(`Python bridge exited early (${code}): ${stderr}`))
      }
    })
  })
}

async function assertNoHttpBytesWithWrongPin({ host, fp, key, cert }) {
  let receivedBytes = 0
  let completedHandshakes = 0
  // In TLS 1.2 the server finishes the handshake before the client checks its pin.
  const probe = tls.createServer({ key, cert, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' }, (socket) => {
    completedHandshakes += 1
    socket.on('data', (chunk) => { receivedBytes += chunk.length })
    socket.on('error', () => {})
  })
  const listening = once(probe, 'listening')
  probe.listen(0, host)
  await listening
  try {
    const client = new BridgeClient({ host, port: probe.address().port, fp, token: 'test-token' })
    await assert.rejects(
      () => client.pair({ code: '000000', deviceId: 'test-device', deviceName: 'TLS pin probe' }),
      (err) => err.code === 'TLS_FINGERPRINT_MISMATCH',
    )
  } finally {
    await new Promise((resolve, reject) => probe.close((err) => err ? reject(err) : resolve()))
  }
  assert.equal(completedHandshakes, 1)
  assert.equal(receivedBytes, 0)
}

test('package.json dshGo manifest obeys slot budgets and unique ids', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PLUGIN_DIR, 'package.json'), 'utf8'))
  assert.equal(pkg.dshGo.v, 1)
  assert.ok(Buffer.byteLength(JSON.stringify(pkg.dshGo), 'utf8') <= 16 * 1024)
  const ids = new Set()
  for (const [slot, items] of Object.entries(pkg.dshGo.contributes)) {
    assert.ok(Array.isArray(items), `${slot} must be array`)
    for (const item of items) {
      assert.match(item.id, /^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$/)
      assert.ok(!ids.has(item.id), `duplicate slot id: ${item.id}`)
      ids.add(item.id)
    }
  }
})

test('parsePairingUri validates RFC1918 host, code, and 64-hex fingerprint', () => {
  const fp = 'a'.repeat(64)
  const ok = parsePairingUri(`dshbridge://v1?host=192.168.1.50&port=18443&code=482913&fp=${fp}&exp=1890000000`)
  assert.equal(ok.host, '192.168.1.50')
  assert.equal(ok.port, 18443)
  assert.equal(ok.code, '482913')
  assert.equal(ok.fp, fp)

  assert.throws(() => parsePairingUri(`dshbridge://v1?host=8.8.8.8&port=18443&code=482913&fp=${fp}&exp=1890000000`))
  assert.throws(() => parsePairingUri(`dshbridge://v1?host=192.168.1.50&port=18443&code=12345&fp=${fp}&exp=1890000000`))
  assert.throws(() => parsePairingUri('dshbridge://v1?host=192.168.1.50&port=18443&code=123456&fp=deadbeef&exp=1890000000'))
})

test('panelView produces valid v2 form and v1 fallback within 32 KiB', () => {
  const v2 = panelView({}, { components: ['form', 'textField', 'list', 'actions'] })
  assert.equal(v2.v, 2)
  assert.ok(Buffer.byteLength(JSON.stringify(v2), 'utf8') < 32 * 1024)

  const v1 = panelView({}, { components: ['list', 'actions'] })
  assert.equal(v1.v, undefined)
  assert.ok(Buffer.byteLength(JSON.stringify(v1), 'utf8') < 32 * 1024)
})

test('end-to-end plugin <-> live Python bridge-win HTTPS pairing, pull, push, cleanup, revoke & audit', async () => {
  const tmpRoot = await fsp.mkdtemp(path.join(os.tmpdir(), 'dshgo_e2e_'))
  const rootDir = path.join(tmpRoot, 'FinanceShare')
  const stateDir = path.join(tmpRoot, 'pc_state')
  const phoneStatePath = path.join(tmpRoot, 'phone_state.json')
  const phoneStagingRoot = path.join(tmpRoot, 'phone_workspace', '.bridge_staging')
  await fsp.mkdir(path.join(rootDir, 'inbox', '2026-12'), { recursive: true })

  const srcBytes = Buffer.concat([Buffer.from('PK\x03\x04excel-content-测试数据-202612'), Buffer.from([0, 0xff, 0x80, 0xc3])])
  const srcFile = path.join(rootDir, 'inbox', '2026-12', '月度报销表.xlsx')
  await fsp.writeFile(srcFile, srcBytes)
  const srcSha = crypto.createHash('sha256').update(srcBytes).digest('hex')

  const { child, pairUri } = await startPythonBridge({ rootDir, stateDir })
  try {
    const parsed = parsePairingUri(pairUri)

    // 1. Check the pairing pin against the actual certificate and verify the HTTP byte boundary.
    const [key, cert] = await Promise.all([
      fsp.readFile(path.join(stateDir, 'tls', 'server.key')),
      fsp.readFile(path.join(stateDir, 'tls', 'server.crt')),
    ])
    const der = new crypto.X509Certificate(cert).raw
    assert.equal(parsed.fp, crypto.createHash('sha256').update(der).digest('hex'))
    await assertNoHttpBytesWithWrongPin({ host: parsed.host, fp: '0'.repeat(64), key, cert })
    const health = await new BridgeClient(parsed).health()
    assert.equal(health.protocol_version, 1)

    // 2. Mount plugin on mock Cordis + dshGo host
    const registeredTools = new Map()
    let registeredPanel = null
    let lastStrip = null
    const ctx = {
      tools: { register: (t) => registeredTools.set(t.name, t) },
      inject: (_deps, fn) => {
        fn({
          dshGo: {
            strip: (_id, dataFn) => dataFn({}, (d) => { lastStrip = d }, { locale: 'zh' }),
            panel: (_id, def) => { registeredPanel = def },
          },
        })
      },
    }
    apply(ctx, { statePath: phoneStatePath, stagingRoot: phoneStagingRoot })
    assert.equal(lastStrip.tone, 'muted')
    assert.ok(registeredTools.has('pc_bridge_list'))
    assert.ok(registeredTools.has('pc_bridge_pull'))
    assert.ok(registeredTools.has('pc_bridge_push'))

    // 3. Pair via native panel form action
    const pairPending = registeredPanel.actions.pair({}, {
      value: { values: { 'data.form.pairUri': pairUri, 'data.form.deviceName': 'Pixel-9-Test' } },
    })
    assert.ok(pairPending.pending)
    const pairEffects = await pairPending.result(new AbortController().signal)
    assert.ok(Array.isArray(pairEffects))
    assert.equal(lastStrip.tone, 'good')
    assert.match(lastStrip.text, /FinanceShare/)

    // 4. pc_bridge_list
    const listTool = registeredTools.get('pc_bridge_list')
    const listRes = await listTool.execute({ zone: 'inbox' }, { signal: new AbortController().signal })
    assert.equal(listRes.total, 1)
    assert.equal(listRes.items[0].rel_path, '2026-12/月度报销表.xlsx')
    const listMeta = listTool.output.presentationMeta({}, listRes)
    assert.ok(listMeta['dsh-go/view'])

    // 5. pc_bridge_pull
    const pullTool = registeredTools.get('pc_bridge_pull')
    const pullRes = await pullTool.execute({ path: '2026-12/月度报销表.xlsx' }, { signal: new AbortController().signal })
    assert.equal(pullRes.sha256, srcSha)
    assert.deepEqual(await fsp.readFile(pullRes.local_path), srcBytes)
    assert.ok(pullTool.output.presentationMeta({}, pullRes)['dsh-go/view'])

    // 6. Edit locally in staging and pc_bridge_push (auto-cleans staging)
    const editedPath = path.join(path.dirname(pullRes.local_path), '月度报销表_已汇总.xlsx')
    const editedBytes = Buffer.concat([Buffer.from('PK\x03\x04edited-summary-v1'), Buffer.from([0, 0xfe, 0x80])])
    await fsp.writeFile(editedPath, editedBytes)

    const pushTool = registeredTools.get('pc_bridge_push')
    const pushRes1 = await pushTool.execute(
      {
        local_path: editedPath,
        target_name: '2026-12/月度报销表_已汇总.xlsx',
        source_path: '2026-12/月度报销表.xlsx',
        task_id: pullRes.task_id,
      },
      { signal: new AbortController().signal },
    )
    assert.equal(pushRes1.renamed, false)
    assert.equal(pushRes1.saved_path, '2026-12/月度报销表_已汇总.xlsx')
    assert.equal(pushRes1.staging_cleaned, true)
    assert.equal(fs.existsSync(path.dirname(pullRes.local_path)), false)
    assert.deepEqual(await fsp.readFile(path.join(rootDir, 'outbox', '2026-12', '月度报销表_已汇总.xlsx')), editedBytes)
    assert.ok(pushTool.output.presentationMeta({}, pushRes1)['dsh-go/view'])

    // 7. Push again with same target_name -> auto-renamed, original untouched
    const secondLocal = path.join(tmpRoot, 'v2.xlsx')
    const secondBytes = Buffer.from('PK\x03\x04edited-summary-v2', 'utf8')
    await fsp.writeFile(secondLocal, secondBytes)
    const pushRes2 = await pushTool.execute(
      { local_path: secondLocal, target_name: '2026-12/月度报销表_已汇总.xlsx' },
      { signal: new AbortController().signal },
    )
    assert.equal(pushRes2.renamed, true)
    assert.notEqual(pushRes2.saved_path, '2026-12/月度报销表_已汇总.xlsx')
    assert.deepEqual(await fsp.readFile(path.join(rootDir, 'outbox', '2026-12', '月度报销表_已汇总.xlsx')), editedBytes)
    assert.deepEqual(await fsp.readFile(path.join(rootDir, 'outbox', pushRes2.saved_path)), secondBytes)

    // 8. Revoke via panel action -> subsequent tool calls must fail
    const revokePending = registeredPanel.actions.revoke({}, {})
    await revokePending.result(new AbortController().signal)
    assert.equal(lastStrip.tone, 'muted')
    await assert.rejects(() => listTool.execute({}, {}), (err) => err.code === 'NOT_PAIRED')

    // 9. Verify original inbox file untouched
    assert.equal(crypto.createHash('sha256').update(await fsp.readFile(srcFile)).digest('hex'), srcSha)
  } finally {
    child.kill()
    await new Promise((r) => child.once('exit', r))
  }

  // 10. Offline verify audit hash chain produced during E2E session
  const auditLog = path.join(rootDir, 'logs', 'audit.jsonl')
  const verify = spawnSync('python', [BRIDGE_MAIN, '--verify-audit', auditLog], { encoding: 'utf8', windowsHide: true })
  assert.equal(verify.status, 0, `audit verification failed: ${verify.stdout} ${verify.stderr}`)

  await fsp.rm(tmpRoot, { recursive: true, force: true })
})
