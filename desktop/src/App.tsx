import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  LayoutDashboard,
  Download,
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
  | 'dashboard'
  | 'acquisition'
  | 'explorer'
  | 'symbols'
  | 'endpoints'
  | 'callgraph'
  | 'audit'
  | 'dependencies'
  | 'agent'
  | 'reports'
  | 'settings';

const NAV_ITEMS: Array<{ id: ViewId; label: string; icon: LucideIcon }> = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'acquisition', label: 'Acquisition', icon: Download },
  { id: 'explorer', label: 'Project Explorer', icon: FolderTree },
  { id: 'symbols', label: 'Functions & Symbols', icon: Code2 },
  { id: 'endpoints', label: 'Endpoints & Auth Diff', icon: Route },
  { id: 'callgraph', label: 'Call Graph', icon: GitFork },
  { id: 'audit', label: 'Security Audit', icon: ShieldAlert },
  { id: 'dependencies', label: 'Dependencies', icon: Package },
  { id: 'agent', label: 'AI Agent / MCP', icon: Bot },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export const App: React.FC = () => {
  const [activeView, setActiveView] = useState<ViewId>('dashboard');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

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
  const [selectedProjectId, setSelectedProjectId] = useState<string>('');
  const [versions, setVersions] = useState<ProjectVersion[]>([]);
  const [selectedVersionId, setSelectedVersionId] = useState<string>('');
  const [tasks, setTasks] = useState<BackgroundTaskDTO[]>([]);
  const [jumpTarget, setJumpTarget] = useState<{ path: string; line?: number | null } | null>(
    null,
  );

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
    try {
      const res = await api.listProjects();
      setProjects(res.projects);
      if (res.projects.length > 0 && !selectedProjectId) {
        setSelectedProjectId(res.projects[0].id);
      }
    } catch {
      // Handled by individual views
    }
  }, [api, selectedProjectId]);

  const refreshTasks = useCallback(async () => {
    if ((!api.getBaseUrl() && !window.phoenixBridge?.apiRequest) || !api.hasToken()) return;
    try {
      const res = await api.listTasks();
      setTasks(res.tasks);
    } catch {
      // Ignore transient polling errors
    }
  }, [api]);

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
    if (!selectedProjectId || (!api.getBaseUrl() && !window.phoenixBridge?.apiRequest) || !api.hasToken()) {
      setVersions([]);
      setSelectedVersionId('');
      return;
    }
    void api
      .getProject(selectedProjectId)
      .then((res) => {
        setVersions(res.versions);
        if (res.versions.length > 0) {
          const preferred =
            res.project.default_version_id &&
            res.versions.some((v) => v.id === res.project.default_version_id)
              ? res.project.default_version_id
              : res.versions[0].id;
          setSelectedVersionId(preferred);
        } else {
          setSelectedVersionId('');
        }
      })
      .catch(() => {
        setVersions([]);
      });
  }, [api, selectedProjectId]);

  // Poll active tasks gently every 2.5s
  useEffect(() => {
    const hasActive = tasks.some(
      (t) => t.status === 'queued' || t.status === 'running' || t.status === 'cancelling',
    );
    if (!hasActive) return;
    const timer = setInterval(() => {
      void refreshTasks();
    }, 2500);
    return () => clearInterval(timer);
  }, [tasks, refreshTasks]);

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
      await refreshTasks();
    } catch {
      // Ignore cancel errors
    }
  };

  const handleRefreshAll = () => {
    void checkHealth();
    void refreshProjects();
    void refreshTasks();
  };

  return (
    <div className={`app-shell ${sidebarCollapsed ? 'sidebar-collapsed' : ''}`}>
      <header className="topbar">
        <div className="topbar-left">
          <button
            type="button"
            className="btn btn-sm"
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            onClick={() => setSidebarCollapsed((prev) => !prev)}
          >
            {sidebarCollapsed ? <PanelLeftOpen size={15} /> : <PanelLeftClose size={15} />}
          </button>

          <div className="brand">
            <Shield size={18} color="#22d3ee" />
            <span>
              Phoenix <span className="brand-accent">Recon</span>
            </span>
          </div>

          <select
            aria-label="Active project"
            className="select"
            style={{ width: 210 }}
            value={selectedProjectId}
            onChange={(e) => setSelectedProjectId(e.target.value)}
          >
            <option value="">-- Select Project --</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>

          <select
            aria-label="Active version"
            className="select"
            style={{ width: 170 }}
            value={selectedVersionId}
            onChange={(e) => setSelectedVersionId(e.target.value)}
            disabled={versions.length === 0}
          >
            <option value="">-- Version --</option>
            {versions.map((v) => (
              <option key={v.id} value={v.id}>
                v{v.version_number} {v.label ? `(${v.label})` : ''}
              </option>
            ))}
          </select>
        </div>

        <div className="topbar-right">
          {selectedProject && <OriginBadge origin={selectedProject.origin_type} />}
          {selectedVersion && (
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
          <Badge tone={healthStatus ? 'success' : 'muted'}>
            {healthStatus ? 'Backend Ready' : 'Offline'}
          </Badge>
        </div>
      </header>

      <nav className="sidebar" aria-label="Workspace navigation">
        {NAV_ITEMS.map((item) => {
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
      </nav>

      <main className="main-workspace">
        {selectedProject?.origin_type === 'live_web' && (
          <div className="provenance-banner">
            <span>
              <strong>Live Web Reconstruction:</strong> Organized artifacts reflect publicly exposed client-side resources (HTML, JS, CSS, assets, valid source maps) and observed requests only — private server source code is not reconstructed.
            </span>
          </div>
        )}

        <div className="view-scroll">
          {activeView === 'dashboard' && (
            <DashboardView
              api={api}
              projects={projects}
              selectedProject={selectedProject}
              versions={versions}
              selectedVersion={selectedVersion}
              tasks={tasks}
              onRefreshAll={handleRefreshAll}
              onNavigate={(view) => setActiveView(view as ViewId)}
            />
          )}
          {activeView === 'acquisition' && (
            <AcquisitionView
              api={api}
              projects={projects}
              selectedProject={selectedProject}
              onProjectCreated={(created) => {
                setProjects((prev) => [created, ...prev]);
                setSelectedProjectId(created.id);
              }}
              onTaskStarted={() => {
                void refreshTasks();
                void refreshProjects();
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
              onUpdateConnection={(url, token) => {
                api.updateConnection(url, token);
                handleRefreshAll();
              }}
              onCheckHealth={() => void checkHealth()}
            />
          )}
        </div>
      </main>

      <TaskMonitor
        tasks={tasks}
        onRefresh={() => void refreshTasks()}
        onCancelTask={(id) => void handleCancelTask(id)}
      />
    </div>
  );
};
