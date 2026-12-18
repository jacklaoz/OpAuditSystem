import React, { useCallback, useEffect, useRef, useState } from 'react'
import {
  ArrowUp,
  Download,
  Edit3,
  File,
  Folder,
  FolderPlus,
  Home,
  RefreshCw,
  Trash2,
  Upload,
  X,
} from 'lucide-react'
import { api } from '../api'
import type { SFTPFileEntry } from '../types'
import { formatBytes, formatDateTime } from '../utils/format'

interface Props {
  sessionUid: string
  hostLabel: string
  onClose: () => void
}

export function SFTPDrawer({ sessionUid, hostLabel, onClose }: Props) {
  const fileInputRef = useRef<HTMLInputElement | null>(null)
  const [cwd, setCwd] = useState('')
  const [pathInput, setPathInput] = useState('')
  const [items, setItems] = useState<SFTPFileEntry[]>([])
  const [loading, setLoading] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [dragOver, setDragOver] = useState(false)
  const [notice, setNotice] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null)

  const flash = (type: 'ok' | 'err', msg: string) => {
    setNotice({ type, msg })
    window.setTimeout(() => {
      setNotice((cur) => (cur?.msg === msg ? null : cur))
    }, 4000)
  }

  const loadDir = useCallback(
    async (targetPath?: string) => {
      setLoading(true)
      try {
        const res = await api.sftpList(sessionUid, targetPath)
        setCwd(res.path)
        setPathInput(res.path)
        setItems(res.items || [])
      } catch (err) {
        flash('err', err instanceof Error ? err.message : '读取远程目录失败')
      } finally {
        setLoading(false)
      }
    },
    [sessionUid]
  )

  useEffect(() => {
    loadDir('')
  }, [loadDir])

  const goParent = () => {
    if (!cwd || cwd === '/') return
    const parts = cwd.replace(/\/+$/, '').split('/')
    parts.pop()
    const parent = parts.length <= 1 ? '/' : parts.join('/')
    loadDir(parent)
  }

  const handleJumpPath = (e: React.FormEvent) => {
    e.preventDefault()
    loadDir(pathInput.trim() || '/')
  }

  const uploadFiles = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return
    setUploading(true)
    try {
      let okCount = 0
      for (let i = 0; i < fileList.length; i++) {
        const f = fileList[i]
        await api.sftpUpload(sessionUid, cwd || '/', f)
        okCount++
      }
      flash('ok', `已上传 ${okCount} 个文件并记录 SFTP 审计日志`)
      await loadDir(cwd)
    } catch (err) {
      flash('err', err instanceof Error ? err.message : '文件上传失败')
    } finally {
      setUploading(false)
      if (fileInputRef.current) fileInputRef.current.value = ''
    }
  }

  const handleMkdir = async () => {
    const name = window.prompt('请输入新建目录名称：')
    if (!name || !name.trim()) return
    const full = (cwd === '/' ? '' : cwd) + '/' + name.trim().replace(/^\/+/, '')
    try {
      await api.sftpMkdir(sessionUid, full)
      flash('ok', `已创建目录 ${name.trim()}`)
      await loadDir(cwd)
    } catch (err) {
      flash('err', err instanceof Error ? err.message : '创建目录失败')
    }
  }

  const handleRename = async (entry: SFTPFileEntry) => {
    const nextName = window.prompt(`重命名 "${entry.name}" 为：`, entry.name)
    if (!nextName || !nextName.trim() || nextName.trim() === entry.name) return
    const newPath = (cwd === '/' ? '' : cwd) + '/' + nextName.trim().replace(/^\/+/, '')
    try {
      await api.sftpRename(sessionUid, entry.path, newPath)
      flash('ok', `已重命名为 ${nextName.trim()}`)
      await loadDir(cwd)
    } catch (err) {
      flash('err', err instanceof Error ? err.message : '重命名失败')
    }
  }

  const handleDelete = async (entry: SFTPFileEntry) => {
    if (!window.confirm(`确认删除远程${entry.is_dir ? '空目录' : '文件'} "${entry.path}"？`)) return
    try {
      await api.sftpRemove(sessionUid, entry.path)
      flash('ok', `已删除 ${entry.name}`)
      await loadDir(cwd)
    } catch (err) {
      flash('err', err instanceof Error ? err.message : '删除失败')
    }
  }

  const handleDownload = async (entry: SFTPFileEntry) => {
    try {
      await api.sftpDownload(sessionUid, entry.path, entry.name)
      flash('ok', `已开始下载 ${entry.name}（已记录审计日志）`)
    } catch (err) {
      flash('err', err instanceof Error ? err.message : '下载失败')
    }
  }

  return (
    <aside
      className="w-[410px] max-w-[92vw] shrink-0 bg-slate-900 border-l border-slate-700/90 text-slate-200 flex flex-col min-h-0"
      onDragOver={(e) => {
        e.preventDefault()
        setDragOver(true)
      }}
      onDragLeave={() => setDragOver(false)}
      onDrop={(e) => {
        e.preventDefault()
        setDragOver(false)
        uploadFiles(e.dataTransfer.files)
      }}
    >
      {/* 头部 */}
      <div className="px-3.5 py-2.5 bg-slate-950/90 border-b border-slate-800 flex items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="text-xs font-semibold text-white flex items-center gap-1.5">
            <Folder className="h-3.5 w-3.5 text-amber-400" />
            SFTP 文件管理器
            <span className="px-1.5 py-0.5 rounded bg-indigo-500/20 text-indigo-300 text-[10px]">
              全传输审计
            </span>
          </div>
          <div className="text-[11px] font-mono text-slate-400 truncate mt-0.5">{hostLabel}</div>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800"
          title="关闭 SFTP 面板"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* 路径导航 + 快捷按钮 */}
      <div className="p-2.5 border-b border-slate-800 space-y-2">
        <form onSubmit={handleJumpPath} className="flex items-center gap-1">
          <button
            type="button"
            onClick={() => loadDir('')}
            title="主目录"
            className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300"
          >
            <Home className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={goParent}
            title="上一级目录"
            disabled={!cwd || cwd === '/'}
            className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 disabled:opacity-35"
          >
            <ArrowUp className="h-3.5 w-3.5" />
          </button>
          <input
            value={pathInput}
            onChange={(e) => setPathInput(e.target.value)}
            placeholder="/path/to/dir"
            className="flex-1 min-w-0 px-2.5 py-1 rounded bg-slate-950 border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-indigo-500"
          />
          <button
            type="button"
            onClick={() => loadDir(cwd)}
            title="刷新目录"
            className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </form>

        <div className="flex items-center gap-1.5">
          <input
            ref={fileInputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => uploadFiles(e.target.files)}
          />
          <button
            type="button"
            disabled={uploading}
            onClick={() => fileInputRef.current?.click()}
            className="flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-indigo-600 hover:bg-indigo-500 text-white disabled:opacity-50"
          >
            <Upload className="h-3.5 w-3.5" />
            {uploading ? '正在上传...' : '上传文件（支持拖拽）'}
          </button>
          <button
            type="button"
            onClick={handleMkdir}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
          >
            <FolderPlus className="h-3.5 w-3.5 text-amber-400" />
            新建目录
          </button>
        </div>
      </div>

      {/* 状态提示 */}
      {notice && (
        <div
          className={`mx-2.5 mt-2 px-2.5 py-1.5 rounded-lg text-xs border flex items-center justify-between gap-2 ${
            notice.type === 'ok'
              ? 'bg-emerald-950/80 border-emerald-700 text-emerald-200'
              : 'bg-rose-950/80 border-rose-700 text-rose-200'
          }`}
        >
          <span className="break-all">{notice.msg}</span>
          <button type="button" onClick={() => setNotice(null)} className="shrink-0 opacity-75 hover:opacity-100">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* 文件列表（支持拖拽上传） */}
      <div
        className={`flex-1 overflow-y-auto p-2 space-y-0.5 relative ${
          dragOver ? 'ring-2 ring-inset ring-indigo-500 bg-indigo-950/30' : ''
        }`}
      >
        {dragOver && (
          <div className="sticky top-0 z-10 mb-2 py-2 px-3 rounded-lg bg-indigo-600/90 text-white text-xs text-center font-medium">
            松开鼠标即可上传到当前目录 ({cwd || '/'})
          </div>
        )}

        {loading && items.length === 0 ? (
          <div className="py-12 text-center text-xs text-slate-500">正在加载远程目录...</div>
        ) : items.length === 0 ? (
          <div className="py-12 text-center text-xs text-slate-500">当前目录为空，可拖入文件直接上传</div>
        ) : (
          items.map((entry) => (
            <div
              key={entry.path}
              className="group flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg hover:bg-slate-800/80 transition-colors"
            >
              <button
                type="button"
                onClick={() => (entry.is_dir ? loadDir(entry.path) : handleDownload(entry))}
                className="flex items-center gap-2 min-w-0 flex-1 text-left"
              >
                {entry.is_dir ? (
                  <Folder className="h-4 w-4 text-amber-400 shrink-0" />
                ) : (
                  <File className="h-4 w-4 text-sky-400 shrink-0" />
                )}
                <div className="min-w-0">
                  <div className="text-xs text-slate-100 truncate font-mono">{entry.name}</div>
                  <div className="text-[10px] text-slate-500 font-mono flex items-center gap-2">
                    <span>{entry.mode}</span>
                    {!entry.is_dir && <span>{formatBytes(entry.size)}</span>}
                    <span className="hidden sm:inline">{formatDateTime(entry.mod_time)}</span>
                  </div>
                </div>
              </button>

              <div className="flex items-center gap-0.5 opacity-80 group-hover:opacity-100 shrink-0">
                {!entry.is_dir && (
                  <button
                    type="button"
                    title="下载文件"
                    onClick={() => handleDownload(entry)}
                    className="p-1 rounded text-slate-400 hover:text-sky-300 hover:bg-slate-700"
                  >
                    <Download className="h-3.5 w-3.5" />
                  </button>
                )}
                <button
                  type="button"
                  title="重命名"
                  onClick={() => handleRename(entry)}
                  className="p-1 rounded text-slate-400 hover:text-amber-300 hover:bg-slate-700"
                >
                  <Edit3 className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  title="删除"
                  onClick={() => handleDelete(entry)}
                  className="p-1 rounded text-slate-400 hover:text-rose-400 hover:bg-slate-700"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))
        )}
      </div>
    </aside>
  )
}
