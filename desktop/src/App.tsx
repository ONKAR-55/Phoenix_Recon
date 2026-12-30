import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  FolderKanban,
  LayoutDashboard,
  FolderOpen,
  Globe,
  GitBranch,
  FolderTree,
  Code2,
  Route,
  GitFork,
  ShieldAlert,
  Package,
  Bot,
  FileText,
  Settings,
  PanelLeftClose,
  PanelLeftOpen,
  Shield,
  Sun,
  Moon,
  type LucideIcon,
} from 'lucide-react';
import { PhoenixApiClient } from './services/apiClient';
import type {
  BackgroundTaskDTO,
  ProjectSummary,
  ProjectVersion,
} from './types/api';
import { OriginBadge, Badge } from './components/Badges';
import { TaskMonitor } from './components/TaskMonitor';
import { ToastHost, type ToastItem } from './components/Loaders';
import { ProjectsLauncherView } from './views/ProjectsLauncherView';
import { DashboardView } from './views/DashboardView';
import { AcquisitionView } from './views/AcquisitionView';
import { ProjectExplorerView } from './views/ProjectExplorerView';
import { SymbolsView } from './views/SymbolsView';
import { EndpointsView } from './views/EndpointsView';
import { CallGraphView } from './views/CallGraphView';
import { AuditWorkspaceView } from './views/AuditWorkspaceView';
import { DependenciesView } from './views/DependenciesView';
import { AgentInspectorView } from './views/AgentInspectorView';
import { ReportsView } from './views/ReportsView';
import { SettingsView } from './views/SettingsView';

type ViewId =
  | 'projects'
  | 'dashboard'
  | 'acquire-local'
  | 'acquire-live'
  | 'acquire-github'
  | 'explorer'
  | 'symbols'
  | 'endpoints'
  | 'callgraph'
  | 'audit'
  | 'dependencies'
  | 'agent'
  | 'reports'
  | 'settings';

type ThemeMode = 'dark' | 'light';

interface NavGroup {
  label: string;
  items: Array<{ id: ViewId; label: string; icon: LucideIcon }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Workspace',
    items: [
      { id: 'projects', label: 'Projects', icon: FolderKanban },
      { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
    ],
  },
  {
    label: 'Code Acquisition',
    items: [
      { id: 'acquire-local', label: 'Local Project', icon: FolderOpen },
      { id: 'acquire-live', label: 'Live Application', icon: Globe },
      { id: 'acquire-github', label: 'GitHub Repo', icon: GitBranch },
    ],
  },
  {
    label: 'Inspection',
    items: [
      { id: 'explorer', label: 'Project Explorer', icon: FolderTree },
      { id: 'symbols', label: 'Functions & Symbols', icon: Code2 },
      { id: 'endpoints', label: 'Endpoints & Auth Diff', icon: Route },
      { id: 'callgraph', label: 'Call Graph', icon: GitFork },
      { id: 'audit', label: 'Security Audit', icon: ShieldAlert },
      { id: 'dependencies', label: 'Dependencies', icon: Package },
      { id: 'agent', label: 'AI Agent / MCP', icon: Bot },
      { id: 'reports', label: 'Reports', icon: FileText },
      { id: 'settings', label: 'Settings', icon: Settings },
    ],
  },
];

const THEME_STORAGE_KEY = 'phoenix-recon-theme';

function loadInitialTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    return saved === 'light' ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

export const App: React.FC = () => {
  const [activeView, setActiveView] = useState<ViewId>('projects');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [theme, setTheme] = useState<ThemeMode>(loadInitialTheme);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage errors
    }
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  }, []);

  const api = useMemo(
    () =>
      new PhoenixApiClient({
        baseUrl: import.meta.env.VITE_PHOENIX_API_URL || '',
        token: import.meta.env.VITE_PHOENIX_API_TOKEN || '',
      }),
    [],
  );

  const [connectionReady, setConnectionReady] = useState(Boolean(api.getBaseUrl()));
  const [connectionMode, setConnectionMode] = useState<'managed-python' | 'external-env' | 'browser-dev'>(
    window.phoenixBridge ? 'managed-python' : 'browser-dev',
  );
  const [platform, setPlatform] = useState<string>('browser');
  const [healthStatus, setHealthStatus] = useState<{ status: string; version: string } | null>(null);

  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [loadingProjects, setLoadingProjects] = useState(false);
  const [selectedProjectId, setSelectedProjectId] = useState<string>('');
  const [versions, setVersions] = useState<ProjectVersion[]>([]);
  const [selectedVersionId, setSelectedVersionId] = useState<string>('');
  const [tasks, setTasks] = useState<BackgroundTaskDTO[]>([]);
  const [jumpTarget, setJumpTarget] = useState<{ path: string; line?: number | null } | null>(
    null,
  );
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const pushToast = useCallback((tone: ToastItem['tone'], message: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-3), { id, tone, message }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4200);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const checkHealth = useCallback(async () => {
    if (!api.getBaseUrl() && !window.phoenixBridge?.apiRequest) {
      setHealthStatus(null);
      return;
    }
    try {
      const res = await api.health();
      setHealthStatus(res);
    } catch {
      setHealthStatus(null);
    }
  }, [api]);

  const refreshProjects = useCallback(async () => {
    if ((!api.getBaseUrl() && !window.phoenixBridge?.apiRequest) || !api.hasToken()) return;
    setLoadingProjects(true);
    try {
      const res = await api.listProjects();
      setProjects(res.projects);
      setSelectedProjectId((prev) => {
        if (prev && res.projects.some((p) => p.id === prev)) return prev;
        return '';
      });
    } catch {
      // Handled by individual views
    } finally {
      setLoadingProjects(false);
    }
  }, [api]);

  const refreshTasks = useCallback(async () => {
    if ((!api.getBaseUrl() && !window.phoenixBridge?.apiRequest) || !api.hasToken()) return;
    try {
      const res = await api.listTasks();
      setTasks(res.tasks);
    } catch {
      // Ignore transient polling errors
    }
  }, [api]);

  const refreshProjectVersions = useCallback(
    async (projectId: string) => {
      if (!projectId || (!api.getBaseUrl() && !window.phoenixBridge?.apiRequest) || !api.hasToken()) {
        setVersions([]);
        setSelectedVersionId('');
        return;
      }
      try {
        const res = await api.getProject(projectId);
        setVersions(res.versions);
        if (res.versions.length > 0) {
          const preferred =
            res.project.default_version_id &&
            res.versions.some((v) => v.id === res.project.default_version_id)
              ? res.project.default_version_id
              : res.versions[0].id;
          setSelectedVersionId((prev) =>
            prev && res.versions.some((v) => v.id === prev) ? prev : preferred,
          );
        } else {
          setSelectedVersionId('');
        }
      } catch {
        setVersions([]);
      }
    },
    [api],
  );

  useEffect(() => {
    const initBridge = async () => {
      if (window.phoenixBridge) {
        try {
          const info = await window.phoenixBridge.getConnectionInfo();
          api.updateConnection(
            info.apiUrl,
            info.token || '',
            Boolean(info.hasToken || info.token),
          );
          setConnectionMode(info.mode);
          setPlatform(info.platform);
        } catch {
          // Ignore bridge init failure
        }
      }
      setConnectionReady(true);
    };
    void initBridge();
  }, [api]);

  useEffect(() => {
    if (!connectionReady) return;
    void checkHealth();
    void refreshProjects();
    void refreshTasks();
  }, [connectionReady, checkHealth, refreshProjects, refreshTasks]);

  useEffect(() => {
    void refreshProjectVersions(selectedProjectId);
  }, [selectedProjectId, refreshProjectVersions]);

  // Poll active tasks every 1.8s for smoother progress bars
  useEffect(() => {
    const hasActive = tasks.some(
      (t) => t.status === 'queued' || t.status === 'running' || t.status === 'cancelling',
    );
    if (!hasActive) return;
    const timer = setInterval(() => {
      void refreshTasks();
      if (selectedProjectId) {
        void refreshProjectVersions(selectedProjectId);
      }
    }, 1800);
    return () => clearInterval(timer);
  }, [tasks, refreshTasks, selectedProjectId, refreshProjectVersions]);

  const selectedProject = useMemo(
    () => projects.find((p) => p.id === selectedProjectId) ?? null,
    [projects, selectedProjectId],
  );

  const selectedVersion = useMemo(
    () => versions.find((v) => v.id === selectedVersionId) ?? null,
    [versions, selectedVersionId],
  );

  const handleJumpToSource = (path: string, line?: number) => {
    setJumpTarget({ path, line: line ?? 1 });
    setActiveView('explorer');
  };

  const handleCancelTask = async (taskId: string) => {
    try {
      await api.cancelTask(taskId);
      pushToast('info', 'Cancellation requested.');
      await refreshTasks();
    } catch {
      pushToast('danger', 'Failed to cancel task.');
    }
  };

  const handleRefreshAll = () => {
    void checkHealth();
    void refreshProjects();
    void refreshTasks();
    if (selectedProjectId) {
      void refreshProjectVersions(selectedProjectId);
    }
  };

  const originToAcquireView = (origin: ProjectSummary['origin_type']): ViewId => {
    if (origin === 'live_web') return 'acquire-live';
    if (origin === 'git') return 'acquire-github';
    return 'acquire-local';
  };

  const isLauncher = activeView === 'projects';
  const acquireTabForView: 'local' | 'live' | 'github' | null =
    activeView === 'acquire-local'
      ? 'local'
      : activeView === 'acquire-live'
        ? 'live'
        : activeView === 'acquire-github'
          ? 'github'
          : null;

  return (
    <div
      className={`app-shell ${isLauncher ? 'launcher-mode' : sidebarCollapsed ? 'sidebar-collapsed' : ''}`}
    >
      {/* Clean topbar: NO app version, NO project selector dropdown */}
      <header className="topbar">
        <div className="topbar-left">
          {!isLauncher && (
            <button
              type="button"
              className="btn btn-sm"
              aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              onClick={() => setSidebarCollapsed((prev) => !prev)}
            >
              {sidebarCollapsed ? <PanelLeftOpen size={15} /> : <PanelLeftClose size={15} />}
            </button>
          )}

          <button
            type="button"
            className="brand-btn"
            onClick={() => setActiveView('projects')}
            title="Go to Projects starting page"
          >
            <span className="brand-icon-wrap">
              <Shield size={16} />
            </span>
            <span className="brand">
              Phoenix <span className="brand-accent">Recon</span>
            </span>
          </button>

          {!isLauncher && selectedProject && (
            <span
              style={{
                color: 'var(--text-secondary)',
                fontSize: 12,
                paddingLeft: 10,
                borderLeft: '1px solid var(--border-subtle)',
                whiteSpace: 'nowrap',
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                maxWidth: 280,
              }}
              title={selectedProject.name}
            >
              {selectedProject.name}
            </span>
          )}
        </div>

        <div className="topbar-right">
          {!isLauncher && selectedProject && <OriginBadge origin={selectedProject.origin_type} />}
          {!isLauncher && selectedVersion && (
            <Badge
              tone={
                selectedVersion.completeness_status === 'complete'
                  ? 'success'
                  : selectedVersion.completeness_status === 'partial'
                    ? 'warning'
                    : 'danger'
              }
            >
              {selectedVersion.completeness_status}
            </Badge>
          )}

          <button
            type="button"
            className="theme-toggle"
            onClick={toggleTheme}
            aria-label={`Switch to ${theme === 'dark' ? 'day' : 'night'} theme`}
            title={`Switch to ${theme === 'dark' ? 'Day' : 'Night'} theme`}
          >
            {theme === 'dark' ? <Sun size={14} /> : <Moon size={14} />}
            <span>{theme === 'dark' ? 'Day' : 'Night'}</span>
          </button>

          <Badge tone={healthStatus ? 'success' : 'muted'}>
            <span className={`status-dot ${healthStatus ? 'online' : 'offline'}`} />
            {healthStatus ? 'Backend Ready' : 'Offline'}
          </Badge>
        </div>
      </header>

      {!isLauncher && (
        <nav className="sidebar" aria-label="Workspace navigation">
          {NAV_GROUPS.map((group, gIdx) => (
            <React.Fragment key={group.label}>
              {gIdx > 0 && <div className="sidebar-divider" />}
              {!sidebarCollapsed && (
                <div className="sidebar-section-label">{group.label}</div>
              )}
              {group.items.map((item) => {
                const Icon = item.icon;
                const isActive = activeView === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`nav-item ${isActive ? 'active' : ''}`}
                    title={item.label}
                    onClick={() => setActiveView(item.id)}
                  >
                    <Icon size={16} />
                    {!sidebarCollapsed && <span>{item.label}</span>}
                  </button>
                );
              })}
            </React.Fragment>
          ))}
        </nav>
      )}

      <main className="main-workspace">
        {!isLauncher && selectedProject?.origin_type === 'live_web' && (
          <div className="provenance-banner">
            <span>
              <strong>Live Web Reconstruction:</strong> Organized artifacts reflect publicly exposed client-side resources (HTML, JS, CSS, assets, valid source maps) and observed requests only — browser-generated scripts are separated under <span className="mono">source/browser-generated/</span> and private server source code is not reconstructed.
            </span>
          </div>
        )}

        <div className="view-scroll">
          <div key={activeView} className="view-enter">
            {activeView === 'projects' && (
              <ProjectsLauncherView
                api={api}
                projects={projects}
                selectedProjectId={selectedProjectId}
                loading={loadingProjects}
                appVersion={healthStatus?.version ?? '1.0.0'}
                backendOnline={Boolean(healthStatus)}
                theme={theme}
                onToggleTheme={toggleTheme}
                onRefresh={() => void refreshProjects()}
                onSelectProject={(proj, dest = 'dashboard') => {
                  setSelectedProjectId(proj.id);
                  setActiveView(dest);
                }}
                onProjectCreated={(created, openAcquire) => {
                  setProjects((prev) => [created, ...prev]);
                  setSelectedProjectId(created.id);
                  setActiveView(openAcquire ? originToAcquireView(created.origin_type) : 'dashboard');
                }}
                onProjectDeleted={(deletedId) => {
                  setProjects((prev) => prev.filter((p) => p.id !== deletedId));
                  if (selectedProjectId === deletedId) {
                    setSelectedProjectId('');
                    setVersions([]);
                    setSelectedVersionId('');
                  }
                }}
                onNotify={pushToast}
              />
            )}
            {activeView === 'dashboard' && (
              <DashboardView
                api={api}
                projects={projects}
                selectedProject={selectedProject}
                versions={versions}
                selectedVersion={selectedVersion}
                onSelectVersion={setSelectedVersionId}
                tasks={tasks}
                onRefreshAll={handleRefreshAll}
                onNavigate={(view) => setActiveView(view as ViewId)}
              />
            )}
            {acquireTabForView !== null && (
              <AcquisitionView
                api={api}
                projects={projects}
                selectedProject={selectedProject}
                initialTab={acquireTabForView}
                activeTasks={tasks}
                onProjectCreated={(created) => {
                  setProjects((prev) => [created, ...prev]);
                  setSelectedProjectId(created.id);
                  pushToast('success', `Created project "${created.name}".`);
                }}
                onTaskStarted={() => {
                  pushToast('info', 'Acquisition task queued — track progress below.');
                  void refreshTasks();
                  void refreshProjects();
                  if (selectedProjectId) {
                    void refreshProjectVersions(selectedProjectId);
                  }
                }}
              />
            )}
            {activeView === 'explorer' && (
              <ProjectExplorerView
                api={api}
                project={selectedProject}
                version={selectedVersion}
                initialJumpTarget={jumpTarget}
                onJumpConsumed={() => setJumpTarget(null)}
              />
            )}
            {activeView === 'symbols' && (
              <SymbolsView
                api={api}
                project={selectedProject}
                version={selectedVersion}
                onJumpToSource={handleJumpToSource}
              />
            )}
            {activeView === 'endpoints' && (
              <EndpointsView
                api={api}
                project={selectedProject}
                version={selectedVersion}
              />
            )}
            {activeView === 'callgraph' && (
              <CallGraphView
                api={api}
                project={selectedProject}
                version={selectedVersion}
                onJumpToSource={handleJumpToSource}
              />
            )}
            {activeView === 'audit' && (
              <AuditWorkspaceView
                api={api}
                project={selectedProject}
                version={selectedVersion}
                onJumpToSource={handleJumpToSource}
              />
            )}
            {activeView === 'dependencies' && (
              <DependenciesView
                api={api}
                project={selectedProject}
                version={selectedVersion}
              />
            )}
            {activeView === 'agent' && (
              <AgentInspectorView
                api={api}
                project={selectedProject}
                version={selectedVersion}
                onJumpToSource={handleJumpToSource}
              />
            )}
            {activeView === 'reports' && (
              <ReportsView
                api={api}
                project={selectedProject}
                version={selectedVersion}
              />
            )}
            {activeView === 'settings' && (
              <SettingsView
                api={api}
                connectionMode={connectionMode}
                platform={platform}
                healthStatus={healthStatus}
                theme={theme}
                onToggleTheme={toggleTheme}
                onUpdateConnection={(url, token) => {
                  api.updateConnection(url, token);
                  handleRefreshAll();
                }}
                onCheckHealth={() => void checkHealth()}
              />
            )}
          </div>
        </div>
      </main>

      <TaskMonitor
        tasks={tasks}
        onRefresh={() => void refreshTasks()}
        onCancelTask={(id) => void handleCancelTask(id)}
      />

      <ToastHost toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
};
