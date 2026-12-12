// Agent tool definitions: pc_bridge_list, pc_bridge_pull, pc_bridge_push.
import path from 'node:path'
import { BridgeClient, BridgeClientError } from './bridge-client.js'
import { formatBytes, listFilesCard, pullFileCard, pushFileCard, toolCard } from './views.js'

function requireClient(store) {
  const st = store.get()
  if (!st.host || !st.port || !st.fp || !st.token) {
    throw new BridgeClientError(
      'NOT_PAIRED',
      '尚未配对电脑文件桥。请先在「电脑文件桥」面板中粘贴电脑端生成的 dshbridge://v1 配对串完成绑定。',
    )
  }
  return new BridgeClient(st)
}

export function createBridgeTools({ store, staging, onStateChanged, defineTool = (t) => t }) {
  const listTool = defineTool({
    name: 'pc_bridge_list',
    description:
      'List or search Office files (.xlsx, .docx, .csv, etc.) inside the paired PC controlled folder (inbox or outbox) over LAN HTTPS. ' +
      'Use this first when the user asks to inspect, summarize, reconcile, or edit documents on their PC.',
    parameters: {
      zone: {
        type: 'string',
        enum: ['inbox', 'outbox', 'all'],
        description: 'Which controlled zone to list. Default inbox (read-only source files).',
      },
      q: {
        type: 'string',
        description: 'Optional case-insensitive filename/path substring filter.',
      },
      ext: {
        type: 'string',
        description: 'Optional extension filter, e.g. ".xlsx" or ".docx".',
      },
      limit: {
        type: 'integer',
        description: 'Max items to return (1-200). Default 50.',
      },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          zone: { type: 'string', required: true },
          root_label: { type: 'string', required: true },
          total: { type: 'integer', required: true },
          items: {
            type: 'array',
            required: true,
            items: {
              type: 'object',
              additionalProperties: false,
              properties: {
                zone: { type: 'string', required: true },
                rel_path: { type: 'string', required: true },
                name: { type: 'string', required: true },
                ext: { type: 'string', required: true },
                bytes: { type: 'integer', required: true },
                mtime: { type: 'string', required: true },
              },
            },
          },
        },
      },
      render: (_args, value) => {
        const lines = [`PC controlled folder (${value.root_label}, zone=${value.zone}): ${value.total} file(s).`]
        for (const it of value.items) {
          lines.push(`- [${it.zone}] ${it.rel_path} (${formatBytes(it.bytes)}, mtime=${it.mtime})`)
        }
        return [{ type: 'text', text: lines.join('\n') }]
      },
      presentationMeta: toolCard((_args, value) => listFilesCard(value)),
    },
    timeoutMs: 20000,
    isConcurrencySafe: () => true,
    execute: async (args, exec = {}) => {
      const client = requireClient(store)
      const limit = Math.min(200, Math.max(1, Number(args.limit || 50)))
      const res = await client.listFiles(
        { zone: args.zone || 'inbox', q: args.q || '', ext: args.ext || '', limit, offset: 0 },
        { signal: exec.signal },
      )
      onStateChanged?.({ healthStatus: 'ready', rootLabel: res.root_label })
      return {
        zone: res.zone,
        root_label: res.root_label,
        total: res.total,
        items: res.items,
      }
    },
  })

  const pullTool = defineTool({
    name: 'pc_bridge_pull',
    description:
      'Pull a read-only file from the paired PC inbox/ directory into the local workspace staging folder with SHA-256 verification. ' +
      'After pulling, use the built-in office-xlsx, office-docx, or office-recalculate skills to read, analyze, or edit the local file, then call pc_bridge_push to save the new result back to PC outbox/.',
    parameters: {
      path: {
        type: 'string',
        required: true,
        description: 'Relative path inside PC inbox/, e.g. "2026-11/部门报销汇总.xlsx".',
      },
      task_id: {
        type: 'string',
        description: 'Optional staging task ID to group multiple pulled files in the same folder.',
      },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          rel_path: { type: 'string', required: true },
          local_path: { type: 'string', required: true },
          task_id: { type: 'string', required: true },
          bytes: { type: 'integer', required: true },
          sha256: { type: 'string', required: true },
          mtime: { type: 'string', required: true },
        },
      },
      render: (_args, value) => [
        {
          type: 'text',
          text:
            `Pulled PC inbox/${value.rel_path} (${formatBytes(value.bytes)}, sha256=${value.sha256})\n` +
            `Local staging path: ${value.local_path}\n` +
            `task_id: ${value.task_id} (pass this task_id to pc_bridge_push so staging is cleaned up automatically after upload).`,
        },
      ],
      presentationMeta: toolCard((_args, value) => pullFileCard(value)),
    },
    timeoutMs: 65000,
    isConcurrencySafe: () => true,
    execute: async (args, exec = {}) => {
      await staging.cleanupExpired()
      const client = requireClient(store)
      const basename = path.posix.basename(String(args.path || '').replaceAll('\\', '/'))
      const prep = await staging.prepareTaskFile(basename, args.task_id)
      const pulled = await client.pullFile(args.path, prep.filePath, { signal: exec.signal })
      onStateChanged?.({ healthStatus: 'ready' })
      return {
        rel_path: pulled.relPath,
        local_path: pulled.localPath,
        task_id: prep.taskId,
        bytes: pulled.bytes,
        sha256: pulled.sha256,
        mtime: pulled.mtime,
      }
    },
  })

  const pushTool = defineTool({
    name: 'pc_bridge_push',
    description:
      'Push a newly generated or edited local file back to the paired PC outbox/ directory with SHA-256 verification. ' +
      'The PC bridge never overwrites existing files (auto-renames with timestamp on collision). ' +
      'By default, cleans up the local staging task_id folder once the PC confirms the SHA-256 receipt.',
    parameters: {
      local_path: {
        type: 'string',
        required: true,
        description: 'Absolute path to the newly created/edited local file in the phone workspace.',
      },
      target_name: {
        type: 'string',
        required: true,
        description: 'Target relative path inside PC outbox/, e.g. "2026-11/报销汇总_已统计.xlsx".',
      },
      source_path: {
        type: 'string',
        description: 'Optional original PC inbox/ relative path recorded in the audit log for traceability.',
      },
      task_id: {
        type: 'string',
        description: 'Optional staging task_id from pc_bridge_pull to auto-clean after successful upload.',
      },
      keep_staging: {
        type: 'boolean',
        description: 'Set true to keep local staging files after push. Default false (auto-clean).',
      },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          zone: { type: 'string', required: true },
          requested_path: { type: 'string', required: true },
          saved_path: { type: 'string', required: true },
          renamed: { type: 'boolean', required: true },
          bytes: { type: 'integer', required: true },
          file_sha256: { type: 'string', required: true },
          audit_seq: { type: 'integer', required: true },
          saved_at: { type: 'string', required: true },
          staging_cleaned: { type: 'boolean', required: true },
        },
      },
      render: (_args, value) => [
        {
          type: 'text',
          text:
            `Pushed to PC outbox/${value.saved_path} (${formatBytes(value.bytes)}, renamed=${value.renamed}, ` +
            `audit_seq=#${value.audit_seq}, sha256=${value.file_sha256}, staging_cleaned=${value.staging_cleaned}).`,
        },
      ],
      presentationMeta: toolCard((_args, value) => pushFileCard(value)),
    },
    timeoutMs: 65000,
    isConcurrencySafe: () => false,
    execute: async (args, exec = {}) => {
      const client = requireClient(store)
      const res = await client.pushFile(args.local_path, args.target_name, {
        sourcePath: args.source_path || '',
        signal: exec.signal,
      })
      let stagingCleaned = false
      const shouldClean = !args.keep_staging && store.get().autoCleanStaging !== false
      if (shouldClean && args.task_id) {
        stagingCleaned = await staging.cleanupTask(args.task_id)
      }
      onStateChanged?.({ healthStatus: 'ready' })
      return {
        zone: res.zone,
        requested_path: res.requested_path,
        saved_path: res.saved_path,
        renamed: Boolean(res.renamed),
        bytes: Number(res.bytes),
        file_sha256: res.file_sha256,
        audit_seq: Number(res.audit_seq),
        saved_at: res.saved_at,
        staging_cleaned: stagingCleaned,
      }
    },
  })

  return [listTool, pullTool, pushTool]
}
