import React from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { Layout } from './components/Layout'
import { AuthProvider, useAuth } from './context/AuthContext'
import { I18nProvider, useI18n } from './i18n/I18nContext'
import { AgentsPage } from './pages/AgentsPage'
import { DashboardPage } from './pages/DashboardPage'
import { EventsPage } from './pages/EventsPage'
import { GlobalSearchPage } from './pages/GlobalSearchPage'
import { LoginPage } from './pages/LoginPage'
import { OpLogsPage } from './pages/OpLogsPage'
import { ProtocolsOpsPage } from './pages/ProtocolsOpsPage'
import { RulesPage } from './pages/RulesPage'
import { SessionsPage } from './pages/SessionsPage'
import { SSHConsolePage } from './pages/SSHConsolePage'
import { UsersPage } from './pages/UsersPage'
import { WireGuardPage } from './pages/WireGuardPage'

function RequireAuth({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth()
  const { t } = useI18n()
  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 text-sm text-slate-500">
        {t('app.verifyingAuth')}
      </div>
    )
  }
  if (!user) {
    return <Navigate to="/login" replace />
  }
  return <>{children}</>
}

function RequireAdmin({ children }: { children: React.ReactNode }) {
  const { isAdmin } = useAuth()
  if (!isAdmin) {
    return <Navigate to="/" replace />
  }
  return <>{children}</>
}

export default function App() {
  return (
    <I18nProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route
              path="/"
              element={
                <RequireAuth>
                  <Layout />
                </RequireAuth>
              }
            >
              <Route index element={<DashboardPage />} />
              <Route path="agents" element={<AgentsPage />} />
              <Route path="ssh" element={<SSHConsolePage />} />
              <Route path="protocols" element={<ProtocolsOpsPage />} />
              <Route path="vpn" element={<WireGuardPage />} />
              <Route path="search" element={<GlobalSearchPage />} />
              <Route path="sessions" element={<SessionsPage />} />
              <Route path="events" element={<EventsPage />} />
              <Route path="rules" element={<RulesPage />} />
              <Route
                path="users"
                element={
                  <RequireAdmin>
                    <UsersPage />
                  </RequireAdmin>
                }
              />
              <Route path="oplogs" element={<OpLogsPage />} />
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </I18nProvider>
  )
}
