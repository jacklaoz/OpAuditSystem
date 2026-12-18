import React, { createContext, useContext, useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import {
  Activity,
  FileCode2,
  Film,
  History,
  KeyRound,
  Layers,
  LogOut,
  Menu,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Users,
  X,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { api } from '../api'
import { useI18n } from '../i18n/I18nContext'
import { LanguageSwitcher } from './LanguageSwitcher'
import { ProfileSecurityModal } from './ProfileSecurityModal'

interface LayoutContextValue {
  sidebarCollapsed: boolean
  setSidebarCollapsed: (v: boolean) => void
  toggleSidebar: () => void
  fullBleed: boolean
  setFullBleed: (v: boolean) => void
}

const LayoutContext = createContext<LayoutContextValue>({
  sidebarCollapsed: false,
  setSidebarCollapsed: () => {},
  toggleSidebar: () => {},
  fullBleed: false,
  setFullBleed: () => {},
})

export function useLayout() {
  return useContext(LayoutContext)
}

export function Layout() {
  const { user, engine, isAdmin, logout } = useAuth()
  const { t } = useI18n()
  const navigate = useNavigate()
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [fullBleed, setFullBleed] = useState(false)
  const [pwdOpen, setPwdOpen] = useState(false)
  const [secOpen, setSecOpen] = useState(false)
  const [oldPwd, setOldPwd] = useState('')
  const [newPwd, setNewPwd] = useState('')
  const [pwdErr, setPwdErr] = useState('')
  const [pwdOk, setPwdOk] = useState('')
  const [savingPwd, setSavingPwd] = useState(false)
  const [quickQ, setQuickQ] = useState('')

  const toggleSidebar = () => setSidebarCollapsed((v) => !v)

  const navItems = [
    { to: '/', label: t('nav.dashboard'), icon: Activity, end: true, adminOnly: false },
    { to: '/search', label: t('nav.search'), icon: Search, end: false, adminOnly: false },
    { to: '/agents', label: t('nav.agents'), icon: Server, end: false, adminOnly: false },
    { to: '/ssh', label: t('nav.ssh'), icon: Terminal, end: false, adminOnly: false },
    { to: '/protocols', label: t('nav.protocols'), icon: Layers, end: false, adminOnly: false },
    { to: '/vpn', label: t('nav.vpn'), icon: Network, end: false, adminOnly: false },
    { to: '/sessions', label: t('nav.sessions'), icon: Film, end: false, adminOnly: false },
    { to: '/events', label: t('nav.events'), icon: ShieldAlert, end: false, adminOnly: false },
    { to: '/rules', label: t('nav.rules'), icon: FileCode2, end: false, adminOnly: false },
    { to: '/users', label: t('nav.users'), icon: Users, end: false, adminOnly: true },
    { to: '/oplogs', label: t('nav.oplogs'), icon: History, end: false, adminOnly: false },
  ].filter((item) => !item.adminOnly || isAdmin)

  const handleLogout = async () => {
    await logout()
    navigate('/login', { replace: true })
  }

  const handleChangePwd = async (e: React.FormEvent) => {
    e.preventDefault()
    setPwdErr('')
    setPwdOk('')
    setSavingPwd(true)
    try {
      await api.changePassword(oldPwd, newPwd)
      setPwdOk(t('pwd.updated'))
      setOldPwd('')
      setNewPwd('')
      setTimeout(() => {
        setPwdOpen(false)
        setPwdOk('')
      }, 900)
    } catch (err) {
      setPwdErr(err instanceof Error ? err.message : t('pwd.failed'))
    } finally {
      setSavingPwd(false)
    }
  }

  const engineBadge = () => {
    if (!engine) return null
    if (engine.web_only) {
      const os = (engine.server_os || '').toLowerCase()
      const isBSD = os === 'freebsd' || os === 'openbsd' || os === 'netbsd'
      if (isBSD) {
        return (
          <span className="inline-flex items-center gap-1.5 rounded-full bg-sky-50 px-2.5 py-1 text-xs font-medium text-sky-700 border border-sky-200">
            <span className="h-2 w-2 rounded-full bg-sky-500" />
            {t('header.bsdServerBadge')} ({os.toUpperCase()} · {engine.firewall_backend || 'pf(4)'})
          </span>
        )
      }
      return (
        <span className="inline-flex items-center gap-1.5 rounded-full bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-600 border border-slate-200">
          <span className="h-2 w-2 rounded-full bg-slate-400" />
          {t('header.standaloneBadge')} ({os ? `${os} · ` : ''}{engine.firewall_backend || 'Web-Only'})
        </span>
      )
    }
    if (engine.lsm_exec_active) {
      return (
        <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-50 px-2.5 py-1 text-xs font-medium text-emerald-700 border border-emerald-200">
          <span className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
          {t('header.lsmActiveBadge')}
        </span>
      )
    }
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-50 px-2.5 py-1 text-xs font-medium text-amber-700 border border-amber-200">
        <span className="h-2 w-2 rounded-full bg-amber-500" />
        {t('header.tracepointBadge')}
      </span>
    )
  }

  return (
    <LayoutContext.Provider
      value={{ sidebarCollapsed, setSidebarCollapsed, toggleSidebar, fullBleed, setFullBleed }}
    >
      <div className={`${fullBleed ? 'h-screen overflow-hidden' : 'min-h-screen'} flex bg-slate-50`}>
        {/* Mobile backdrop */}
        {sidebarOpen && (
          <div
            className="fixed inset-0 z-30 bg-slate-900/50 lg:hidden"
            onClick={() => setSidebarOpen(false)}
          />
        )}

        {/* Sidebar（桌面端支持一键隐藏，移动端支持抽屉展开） */}
        <aside
          className={`fixed inset-y-0 left-0 z-40 w-64 bg-slate-950 text-slate-200 flex flex-col shrink-0 transition-transform duration-200 ${
            sidebarOpen ? 'translate-x-0' : '-translate-x-full'
          } ${sidebarCollapsed ? 'lg:hidden' : 'lg:static lg:translate-x-0'}`}
        >
          <div className="h-16 px-5 flex items-center justify-between border-b border-slate-800/80">
            <div className="flex items-center gap-2.5">
              <div className="h-9 w-9 rounded-lg bg-indigo-600 flex items-center justify-center shadow-lg shadow-indigo-900/40">
                <Shield className="h-5 w-5 text-white" />
              </div>
              <div>
                <div className="text-sm font-semibold text-white tracking-tight">OpAudit</div>
                <div className="text-[11px] text-slate-400">{t('app.brandSubtitle')}</div>
              </div>
            </div>
            <button
              className="lg:hidden text-slate-400 hover:text-white"
              onClick={() => setSidebarOpen(false)}
            >
              <X className="h-5 w-5" />
            </button>
          </div>

          <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
            {navItems.map((item) => {
              const Icon = item.icon
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  onClick={() => setSidebarOpen(false)}
                  className={({ isActive }) =>
                    `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                      isActive
                        ? 'bg-indigo-600 text-white shadow-sm'
                        : 'text-slate-300 hover:bg-slate-800/80 hover:text-white'
                    }`
                  }
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span>{item.label}</span>
                </NavLink>
              )
            })}
          </nav>

          <div className="p-4 border-t border-slate-800/80 bg-slate-900/60">
            <div className="flex items-center justify-between mb-2">
              <div className="min-w-0">
                <div className="text-sm font-medium text-white truncate">
                  {user?.display_name || user?.username}
                </div>
                <div className="text-xs text-slate-400 truncate">@{user?.username}</div>
              </div>
              <span
                className={`px-2 py-0.5 rounded text-[11px] font-semibold ${
                  isAdmin
                    ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                    : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                }`}
              >
                {isAdmin ? t('header.roleAdmin') : t('header.roleViewer')}
              </span>
            </div>
            <div className="flex items-center gap-1.5 mt-3">
              <button
                onClick={() => setSecOpen(true)}
                title={t('header.securityTitle')}
                className="flex-1 inline-flex items-center justify-center gap-1 px-2 py-1.5 rounded-md text-xs font-medium bg-indigo-600/80 hover:bg-indigo-600 text-white transition-colors"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                {t('header.security')}
              </button>
              <button
                onClick={() => {
                  setPwdErr('')
                  setPwdOk('')
                  setPwdOpen(true)
                }}
                className="flex-1 inline-flex items-center justify-center gap-1 px-2 py-1.5 rounded-md text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 transition-colors"
              >
                <KeyRound className="h-3.5 w-3.5" />
                {t('header.changePwd')}
              </button>
              <button
                onClick={handleLogout}
                className="inline-flex items-center justify-center px-2 py-1.5 rounded-md text-xs font-medium bg-slate-800 hover:bg-rose-600/90 text-slate-200 hover:text-white transition-colors"
                title={t('header.logout')}
              >
                <LogOut className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </aside>

        {/* Main Content */}
        <div className="flex-1 flex flex-col min-w-0 min-h-0">
          {!fullBleed && (
            <header className="h-14 bg-white border-b border-slate-200 px-4 sm:px-6 flex items-center justify-between sticky top-0 z-20 shrink-0">
              <div className="flex items-center gap-2.5">
                <button
                  className="lg:hidden p-2 -ml-2 rounded-lg text-slate-600 hover:bg-slate-100"
                  onClick={() => setSidebarOpen(true)}
                  title="打开导航菜单"
                >
                  <Menu className="h-5 w-5" />
                </button>
                <button
                  className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1.5 -ml-1 rounded-lg text-xs font-medium text-slate-600 hover:text-slate-900 hover:bg-slate-100 border border-slate-200"
                  onClick={toggleSidebar}
                  title={sidebarCollapsed ? t('header.expandMenu') : t('header.collapseMenu')}
                >
                  {sidebarCollapsed ? (
                    <>
                      <PanelLeftOpen className="h-4 w-4" />
                      <span>{t('header.expandMenu')}</span>
                    </>
                  ) : (
                    <>
                      <PanelLeftClose className="h-4 w-4" />
                      <span>{t('header.collapseMenu')}</span>
                    </>
                  )}
                </button>
                <div className="text-xs text-slate-500 hidden sm:block ml-1">
                  {t('header.host')}
                  <span className="font-mono font-medium text-slate-700">{engine?.hostname || '-'}</span>
                </div>
              </div>
              <div className="flex items-center gap-2.5">
                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    const q = quickQ.trim()
                    if (q) {
                      navigate(`/search?q=${encodeURIComponent(q)}`)
                    } else {
                      navigate('/search')
                    }
                  }}
                  className="hidden md:flex items-center relative"
                >
                  <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 pointer-events-none" />
                  <input
                    type="text"
                    value={quickQ}
                    onChange={(e) => setQuickQ(e.target.value)}
                    placeholder={t('header.quickSearch')}
                    className="w-52 lg:w-64 pl-8 pr-3 py-1.5 rounded-lg border border-slate-200 bg-slate-50 focus:bg-white text-xs text-slate-700 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500/40 focus:border-indigo-400 transition-all"
                  />
                </form>
                <LanguageSwitcher variant="light" />
                {engineBadge()}
              </div>
            </header>
          )}

          <main
            className={
              fullBleed
                ? 'flex-1 w-full max-w-none p-0 m-0 min-h-0 flex flex-col overflow-hidden bg-slate-950'
                : 'flex-1 p-4 sm:p-6 max-w-[1600px] w-full mx-auto'
            }
          >
            <Outlet />
          </main>
        </div>

        {/* Change Password Modal */}
        {pwdOpen && (
          <div className="fixed inset-0 z-50 bg-slate-900/60 flex items-center justify-center p-4">
            <div className="bg-white rounded-xl shadow-2xl w-full max-w-md border border-slate-200 overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
                <h3 className="text-base font-semibold text-slate-900">{t('pwd.title')}</h3>
                <button onClick={() => setPwdOpen(false)} className="text-slate-400 hover:text-slate-600">
                  <X className="h-5 w-5" />
                </button>
              </div>
              <form onSubmit={handleChangePwd} className="p-5 space-y-4">
                {pwdErr && (
                  <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-sm text-rose-700">
                    {pwdErr}
                  </div>
                )}
                {pwdOk && (
                  <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-sm text-emerald-700">
                    {pwdOk}
                  </div>
                )}
                <div>
                  <label className="block text-sm font-medium text-slate-700 mb-1">{t('pwd.old')}</label>
                  <input
                    type="password"
                    required
                    value={oldPwd}
                    onChange={(e) => setOldPwd(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-slate-700 mb-1">
                    {t('pwd.new')} ({t('pwd.newPlaceholder')})
                  </label>
                  <input
                    type="password"
                    required
                    minLength={6}
                    value={newPwd}
                    onChange={(e) => setNewPwd(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setPwdOpen(false)}
                    className="px-4 py-2 rounded-lg text-sm font-medium text-slate-700 hover:bg-slate-100"
                  >
                    {t('pwd.cancel')}
                  </button>
                  <button
                    type="submit"
                    disabled={savingPwd}
                    className="px-4 py-2 rounded-lg text-sm font-medium bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
                  >
                    {savingPwd ? t('pwd.submitting') : t('pwd.submit')}
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}
        {secOpen && <ProfileSecurityModal onClose={() => setSecOpen(false)} />}
      </div>
    </LayoutContext.Provider>
  )
}
