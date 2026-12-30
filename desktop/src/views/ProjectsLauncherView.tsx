import React, { useMemo, useState } from 'react';
import {
  Plus,
  Trash2,
  FolderOpen,
  Globe,
  GitBranch,
  FileArchive,
  Search,
  Shield,
  ArrowRight,
  Download,
  RefreshCw,
  AlertTriangle,
  Sun,
  Moon,
  Clock,
  type LucideIcon,
} from 'lucide-react';
import type { PhoenixApiClient } from '../services/apiClient';
import type { OriginType, ProjectSummary } from '../types/api';
import { Badge, OriginBadge } from '../components/Badges';
import { SkeletonCard, Spinner } from '../components/Loaders';

interface ProjectsLauncherViewProps {
  api: PhoenixApiClient;
  projects: ProjectSummary[];
  selectedProjectId: string;
  loading: boolean;
  appVersion: string;
  backendOnline: boolean;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onRefresh: () => void;
  onSelectProject: (project: ProjectSummary, destination?: 'dashboard' | 'acquire-local' | 'acquire-live' | 'acquire-github') => void;
  onProjectCreated: (project: ProjectSummary, openAcquire?: boolean) => void;
  onProjectDeleted: (projectId: string) => void;
  onNotify: (tone: 'info' | 'success' | 'danger', message: string) => void;
}

const ORIGIN_META: Record<
  OriginType,
  { label: string; icon: LucideIcon; acquireView: 'acquire-local' | 'acquire-live' | 'acquire-github'; hint: string }
> = {
  local_directory: {
    label: 'Local Project',
    icon: FolderOpen,
    acquireView: 'acquire-local',
    hint: 'Import source code from a local folder',
  },
  zip: {
    label: 'ZIP Archive',
    icon: FileArchive,
    acquireView: 'acquire-local',
    hint: 'Safely extract an authorized ZIP bundle',
  },
  live_web: {
    label: 'Live Application',
    icon: Globe,
    acquireView: 'acquire-live',
    hint: 'Reconstruct exposed frontend assets & APIs',
  },
  git: {
    label: 'GitHub / Git Repo',
    icon: GitBranch,
    acquireView: 'acquire-github',
    hint: 'Clone an authorized GitHub or Git repository',
  },
};

function formatDate(iso: string): string {
  try {
    return new Date(iso).toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });
  } catch {
    return iso;
  }
}

export const ProjectsLauncherView: React.FC<ProjectsLauncherViewProps> = ({
  api,
  projects,
  selectedProjectId,
  loading,
  appVersion,
  backendOnline,
  theme,
  onToggleTheme,
  onRefresh,
  onSelectProject,
  onProjectCreated,
  onProjectDeleted,
  onNotify,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [originFilter, setOriginFilter] = useState<'all' | OriginType>('all');

  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newOrigin, setNewOrigin] = useState<OriginType>('live_web');
  const [openAcquireAfter, setOpenAcquireAfter] = useState(true);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<ProjectSummary | null>(null);
  const [deleting, setDeleting] = useState(false);

  const filteredProjects = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return projects.filter((p) => {
      if (originFilter !== 'all' && p.origin_type !== originFilter) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        (p.description ?? '').toLowerCase().includes(q) ||
        (p.primary_target ?? '').toLowerCase().includes(q)
      );
    });
  }, [projects, originFilter, searchQuery]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) {
      setCreateError('Please enter a project name.');
      return;
    }
    setCreateError(null);
    setCreating(true);
    try {
      const created = await api.createProject({
        name: newName.trim(),
        description: newDesc.trim() || null,
        origin_type: newOrigin,
      });
      setNewName('');
      setNewDesc('');
      setCreateOpen(false);
      onNotify('success', `Project "${created.name}" created.`);
      onProjectCreated(created, openAcquireAfter);
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : 'Failed to create project.');
    } finally {
      setCreating(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.deleteProject(deleteTarget.id);
      const deletedName = deleteTarget.name;
      const deletedId = deleteTarget.id;
      setDeleteTarget(null);
      onProjectDeleted(deletedId);
      onNotify('info', `Deleted project "${deletedName}".`);
    } catch (err) {
      onNotify('danger', err instanceof Error ? err.message : 'Failed to delete project.');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="launcher-container view-enter">
      <div className="launcher-hero">
        <div className="row-flex" style={{ gap: 14 }}>
          <div className="brand-icon-wrap" style={{ width: 46, height: 46, borderRadius: 11 }}>
            <Shield size={24} />
          </div>
          <div>
            <div className="row-flex" style={{ gap: 10 }}>
              <h1 className="launcher-hero-title">
                Phoenix <span className="brand-accent">Recon</span>
              </h1>
              <Badge tone="info">v{appVersion}</Badge>
              <Badge tone={backendOnline ? 'success' : 'muted'}>
                <span className={`status-dot ${backendOnline ? 'online' : 'offline'}`} />
                {backendOnline ? 'Ready' : 'Offline'}
              </Badge>
            </div>
            <p className="view-subtitle" style={{ marginTop: 6 }}>
              Select a workspace to continue auditing, manage existing engagements, or create a new security recon project.
            </p>
          </div>
        </div>

        <div className="row-flex">
          <button
            type="button"
            className="theme-toggle"
            onClick={onToggleTheme}
            aria-label={`Switch to ${theme === 'dark' ? 'day' : 'night'} theme`}
          >
            {theme === 'dark' ? <Sun size={14} /> : <Moon size={14} />}
            <span>{theme === 'dark' ? 'Day Theme' : 'Night Theme'}</span>
          </button>
          <button type="button" className="btn" onClick={onRefresh} disabled={loading}>
            <RefreshCw size={14} /> Refresh
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              setCreateError(null);
              setCreateOpen(true);
            }}
          >
            <Plus size={15} /> New Project
          </button>
        </div>
      </div>

      {/* Quick Acquisition Shortcuts */}
      <div className="acq-mode-grid" style={{ marginBottom: 20 }}>
        {(['local_directory', 'live_web', 'git'] as OriginType[]).map((origin) => {
          const meta = ORIGIN_META[origin];
          const Icon = meta.icon;
          return (
            <button
              key={origin}
              type="button"
              className="acq-mode-card"
              onClick={() => {
                setNewOrigin(origin);
                setOpenAcquireAfter(true);
                setCreateError(null);
                setCreateOpen(true);
              }}
            >
              <div className="acq-mode-icon">
                <Icon size={18} />
              </div>
              <div>
                <div style={{ fontWeight: 700, fontSize: 13 }}>New {meta.label}</div>
                <div style={{ color: 'var(--text-secondary)', fontSize: 12, marginTop: 2 }}>
                  {meta.hint}
                </div>
              </div>
            </button>
          );
        })}
      </div>

      {/* Search & Filter Toolbar */}
      <div className="space-between" style={{ marginBottom: 14, flexWrap: 'wrap', gap: 10 }}>
        <div className="row-flex" style={{ gap: 6 }}>
          <strong style={{ fontSize: 14, marginRight: 6 }}>
            Your Projects ({filteredProjects.length})
          </strong>
          {(['all', 'live_web', 'local_directory', 'git', 'zip'] as const).map((f) => (
            <button
              key={f}
              type="button"
              className={`tab-btn ${originFilter === f ? 'active' : ''}`}
              style={{ padding: '4px 10px', fontSize: 12 }}
              onClick={() => setOriginFilter(f)}
            >
              {f === 'all' ? 'All' : ORIGIN_META[f].label}
            </button>
          ))}
        </div>

        <div className="row-flex" style={{ position: 'relative', width: 270 }}>
          <Search
            size={14}
            style={{
              position: 'absolute',
              left: 10,
              color: 'var(--text-muted)',
              pointerEvents: 'none',
            }}
          />
          <input
            aria-label="Filter projects"
            className="input"
            style={{ paddingLeft: 30 }}
            placeholder="Search projects or targets..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>
      </div>

      {/* Project Cards */}
      {loading && projects.length === 0 ? (
        <div className="launcher-grid">
          <SkeletonCard lines={4} />
          <SkeletonCard lines={4} />
          <SkeletonCard lines={4} />
        </div>
      ) : filteredProjects.length === 0 ? (
        <div className="card" style={{ textAlign: 'center', padding: '42px 20px' }}>
          <div className="brand-icon-wrap" style={{ margin: '0 auto 12px', width: 42, height: 42 }}>
            <FolderOpen size={20} />
          </div>
          <h2 className="card-title" style={{ fontSize: 15 }}>
            {projects.length === 0 ? 'No projects yet' : 'No matching projects'}
          </h2>
          <p style={{ color: 'var(--text-secondary)', margin: '4px 0 16px' }}>
            {projects.length === 0
              ? 'Create your first project to capture a live app, clone a GitHub repository, or import a local codebase.'
              : 'Try clearing your search or switching the origin filter.'}
          </p>
          {projects.length === 0 && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => setCreateOpen(true)}
            >
              <Plus size={14} /> Create Your First Project
            </button>
          )}
        </div>
      ) : (
        <div className="launcher-grid">
          {filteredProjects.map((project) => {
            const meta = ORIGIN_META[project.origin_type];
            const isSelected = project.id === selectedProjectId;
            return (
              <div
                key={project.id}
                className={`project-card ${isSelected ? 'selected' : ''}`}
              >
                <div className="space-between" style={{ alignItems: 'flex-start' }}>
                  <div style={{ minWidth: 0 }}>
                    <h3 className="project-card-title" style={{ wordBreak: 'break-word' }}>
                      {project.name}
                    </h3>
                    <div className="row-flex" style={{ marginTop: 5, gap: 6 }}>
                      <OriginBadge origin={project.origin_type} />
                      {isSelected && <Badge tone="success">Active</Badge>}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    aria-label={`Delete project ${project.name}`}
                    title="Delete project"
                    onClick={() => setDeleteTarget(project)}
                  >
                    <Trash2 size={13} />
                  </button>
                </div>

                {project.description && (
                  <div style={{ color: 'var(--text-secondary)', fontSize: 12 }}>
                    {project.description}
                  </div>
                )}

                {project.primary_target && (
                  <div
                    className="mono"
                    style={{
                      fontSize: 11,
                      color: 'var(--text-muted)',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                    title={project.primary_target}
                  >
                    {project.primary_target}
                  </div>
                )}

                <div
                  className="row-flex"
                  style={{
                    fontSize: 11,
                    color: 'var(--text-muted)',
                    marginTop: 'auto',
                    paddingTop: 4,
                  }}
                >
                  <Clock size={12} />
                  <span>Updated {formatDate(project.updated_at)}</span>
                </div>

                <div className="row-flex" style={{ marginTop: 4 }}>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    style={{ flex: 1 }}
                    onClick={() => onSelectProject(project, 'dashboard')}
                  >
                    Open Workspace <ArrowRight size={13} />
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onSelectProject(project, meta.acquireView)}
                  >
                    <Download size={13} /> Acquire
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Create Project Modal */}
      {createOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="create-project-title"
          onClick={() => !creating && setCreateOpen(false)}
        >
          <form
            className="modal-card"
            onClick={(e) => e.stopPropagation()}
            onSubmit={handleCreate}
          >
            <h2 id="create-project-title" className="card-title" style={{ fontSize: 16 }}>
              Create New Project
            </h2>
            {createError && <div className="alert alert-danger">{createError}</div>}

            <div className="form-field">
              <label className="form-label" htmlFor="launcher-new-name">Project Name</label>
              <input
                id="launcher-new-name"
                className="input"
                autoFocus
                placeholder="e.g. Acme Customer Portal"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
              />
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="launcher-new-origin">Source Type</label>
              <select
                id="launcher-new-origin"
                className="select"
                value={newOrigin}
                onChange={(e) => setNewOrigin(e.target.value as OriginType)}
              >
                <option value="live_web">Live Application (URL Capture)</option>
                <option value="local_directory">Local Project (Directory)</option>
                <option value="git">GitHub / Git Repository</option>
                <option value="zip">ZIP Archive</option>
              </select>
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="launcher-new-desc">Description (Optional)</label>
              <textarea
                id="launcher-new-desc"
                className="textarea"
                rows={2}
                placeholder="Scope notes, engagement target, or team details..."
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
              />
            </div>

            <label className="checkbox-row" style={{ marginBottom: 14 }}>
              <input
                type="checkbox"
                checked={openAcquireAfter}
                onChange={(e) => setOpenAcquireAfter(e.target.checked)}
              />
              <span>Open the matching acquisition screen immediately after creating</span>
            </label>

            <div className="row-flex" style={{ justifyContent: 'flex-end' }}>
              <button
                type="button"
                className="btn"
                disabled={creating}
                onClick={() => setCreateOpen(false)}
              >
                Cancel
              </button>
              <button type="submit" className="btn btn-primary" disabled={creating}>
                {creating ? <Spinner size="sm" label="Creating project" /> : <Plus size={14} />}
                {creating ? 'Creating…' : 'Create Project'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Confirm Delete Modal */}
      {deleteTarget && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-project-title"
          onClick={() => !deleting && setDeleteTarget(null)}
        >
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="row-flex" style={{ marginBottom: 10 }}>
              <AlertTriangle size={20} color="var(--tone-danger)" />
              <h2 id="delete-project-title" className="card-title" style={{ margin: 0, fontSize: 16 }}>
                Delete Project
              </h2>
            </div>
            <p style={{ color: 'var(--text-secondary)', margin: '0 0 16px' }}>
              Permanently delete <strong>{deleteTarget.name}</strong> and all of its versions,
              captured artifacts, symbols, and audit findings? This cannot be undone.
            </p>
            <div className="row-flex" style={{ justifyContent: 'flex-end' }}>
              <button
                type="button"
                className="btn"
                disabled={deleting}
                onClick={() => setDeleteTarget(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger"
                disabled={deleting}
                onClick={() => void handleConfirmDelete()}
              >
                {deleting ? <Spinner size="sm" label="Deleting" /> : <Trash2 size={14} />}
                {deleting ? 'Deleting…' : 'Delete Permanently'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
