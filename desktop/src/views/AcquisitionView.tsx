import React, { useEffect, useState } from 'react';
import {
  FolderOpen,
  FileArchive,
  Globe,
  GitBranch,
  ShieldCheck,
  AlertTriangle,
  Plus,
  Layers,
} from 'lucide-react';
import type { PhoenixApiClient } from '../services/apiClient';
import type {
  BackgroundTaskDTO,
  CaptureEngine,
  OriginType,
  ProjectSummary,
} from '../types/api';
import { ProgressBar, Spinner } from '../components/Loaders';
import { TaskStatusBadge } from '../components/Badges';

export type AcquisitionTab = 'local' | 'live' | 'github';

interface AcquisitionViewProps {
  api: PhoenixApiClient;
  projects: ProjectSummary[];
  selectedProject: ProjectSummary | null;
  initialTab?: AcquisitionTab;
  activeTasks?: BackgroundTaskDTO[];
  onProjectCreated: (project: ProjectSummary) => void;
  onTaskStarted: (taskId: string) => void;
}

const TAB_DEFAULT_ORIGIN: Record<AcquisitionTab, OriginType> = {
  local: 'local_directory',
  live: 'live_web',
  github: 'git',
};

export const AcquisitionView: React.FC<AcquisitionViewProps> = ({
  api,
  projects,
  selectedProject,
  initialTab = 'local',
  activeTasks = [],
  onProjectCreated,
  onTaskStarted,
}) => {
  const [activeTab, setActiveTab] = useState<AcquisitionTab>(initialTab);
  const [targetProjectId, setTargetProjectId] = useState<string>(selectedProject?.id ?? '');
  const [showQuickCreate, setShowQuickCreate] = useState(false);
  const [newProjectName, setNewProjectName] = useState('');
  const [newProjectDesc, setNewProjectDesc] = useState('');

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (selectedProject?.id) {
      setTargetProjectId(selectedProject.id);
    }
  }, [selectedProject?.id]);

  // Local Project state (directory or ZIP)
  const [localKind, setLocalKind] = useState<'local_directory' | 'zip'>('local_directory');
  const [localPath, setLocalPath] = useState('');
  const [localLabel, setLocalLabel] = useState('');

  // GitHub / Git Repo state
  const [repoUrl, setRepoUrl] = useState('https://github.com/');
  const [gitBranch, setGitBranch] = useState('');
  const [gitLabel, setGitLabel] = useState('');
  const [cloneSubmodules, setCloneSubmodules] = useState(false);
  const [fetchLfs, setFetchLfs] = useState(false);

  // Live Application Capture state
  const [rootUrl, setRootUrl] = useState('https://');
  const [allowedHosts, setAllowedHosts] = useState('');
  const [hostsManuallyEdited, setHostsManuallyEdited] = useState(false);
  const [allowedPaths, setAllowedPaths] = useState('/*');
  const [excludedPaths, setExcludedPaths] = useState('/logout, /auth/logout');
  const [maxDepth, setMaxDepth] = useState(3);
  const [maxPages, setMaxPages] = useState(50);
  const [maxRequests, setMaxRequests] = useState(300);
  const [maxDuration, setMaxDuration] = useState(120);
  const [maxResponseBytes, setMaxResponseBytes] = useState(5 * 1024 * 1024);
  const [ratePerSecond, setRatePerSecond] = useState(5);
  const [includeSubdomains, setIncludeSubdomains] = useState(false);
  const [followRedirects, setFollowRedirects] = useState(true);
  const [allowLocalTargets, setAllowLocalTargets] = useState(false);
  const [captureBodies, setCaptureBodies] = useState(false);
  const [engine, setEngine] = useState<CaptureEngine>('auto');
  const [liveLabel, setLiveLabel] = useState('');
  const [authNote, setAuthNote] = useState('');
  const [authorizationConfirmed, setAuthorizationConfirmed] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const effectiveProjectId = targetProjectId || selectedProject?.id || '';

  const runningAcqTasks = activeTasks.filter(
    (t) =>
      (t.status === 'queued' || t.status === 'running' || t.status === 'cancelling') &&
      (t.task_type === 'source_acquisition' || t.task_type === 'live_capture'),
  );

  const handleRootUrlChange = (val: string) => {
    setRootUrl(val);
    if (hostsManuallyEdited) return;
    try {
      const parsed = new URL(val);
      if (parsed.hostname) {
        setAllowedHosts(parsed.hostname);
      }
    } catch {
      // Ignore partial URL input
    }
  };

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newProjectName.trim()) {
      setError('Project name is required.');
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      const originType: OriginType =
        activeTab === 'local' ? localKind : TAB_DEFAULT_ORIGIN[activeTab];
      const created = await api.createProject({
        name: newProjectName.trim(),
        description: newProjectDesc.trim() || null,
        origin_type: originType,
      });
      onProjectCreated(created);
      setTargetProjectId(created.id);
      setNewProjectName('');
      setNewProjectDesc('');
      setShowQuickCreate(false);
      setStatusMessage(`Created project "${created.name}".`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create project.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleBrowseLocal = async () => {
    const bridge = window.phoenixBridge;
    if (!bridge) {
      setError('Native file dialog is available inside the Electron desktop shell.');
      return;
    }
    if (localKind === 'local_directory') {
      const dir = await bridge.selectDirectory();
      if (dir) setLocalPath(dir);
    } else {
      const zip = await bridge.selectZipFile();
      if (zip) setLocalPath(zip);
    }
  };

  const handleSubmitLocal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!effectiveProjectId) {
      setError('Select or create a project before importing local files.');
      return;
    }
    if (!localPath.trim()) {
      setError(localKind === 'zip' ? 'ZIP archive path is required.' : 'Local directory path is required.');
      return;
    }
    setError(null);
    setStatusMessage(null);
    setSubmitting(true);
    try {
      const res = await api.acquireSource(effectiveProjectId, {
        mode: localKind,
        source_ref: localPath.trim(),
        label: localLabel.trim() || null,
      });
      setStatusMessage(
        `Local import queued (task ${res.task_id.slice(0, 8)}, version ${res.project_version_id.slice(0, 8)}).`,
      );
      onTaskStarted(res.task_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start local import.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmitGithub = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!effectiveProjectId) {
      setError('Select or create a project before cloning a repository.');
      return;
    }
    const cleanedUrl = repoUrl.trim();
    if (!cleanedUrl || cleanedUrl === 'https://github.com/') {
      setError('Enter a valid GitHub or Git repository URL.');
      return;
    }
    setError(null);
    setStatusMessage(null);
    setSubmitting(true);
    try {
      const res = await api.acquireSource(effectiveProjectId, {
        mode: 'git',
        source_ref: cleanedUrl,
        label: gitLabel.trim() || null,
        options: {
          branch: gitBranch.trim() || undefined,
          clone_submodules: cloneSubmodules,
          fetch_lfs: fetchLfs,
        },
      });
      setStatusMessage(
        `Repository clone queued (task ${res.task_id.slice(0, 8)}, version ${res.project_version_id.slice(0, 8)}).`,
      );
      onTaskStarted(res.task_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start repository clone.');
    } finally {
      setSubmitting(false);
    }
  };

  const splitPatterns = (value: string): string[] =>
    value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

  const handleSubmitLive = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!effectiveProjectId) {
      setError('Select or create a project before starting live capture.');
      return;
    }
    if (!authorizationConfirmed) {
      setError('Explicit authorization confirmation is required before starting live capture.');
      return;
    }
    const hosts = splitPatterns(allowedHosts);
    if (hosts.length === 0) {
      setError('At least one allowed host is required.');
      return;
    }

    setError(null);
    setStatusMessage(null);
    setSubmitting(true);
    try {
      const res = await api.acquireLive(effectiveProjectId, {
        scope: {
          root_url: rootUrl.trim(),
          allowed_hosts: hosts,
          allowed_path_patterns: splitPatterns(allowedPaths),
          excluded_path_patterns: splitPatterns(excludedPaths),
          max_depth: maxDepth,
          max_pages: maxPages,
          max_requests: maxRequests,
          max_duration_seconds: maxDuration,
          max_response_bytes: maxResponseBytes,
          request_rate_per_second: ratePerSecond,
          include_subdomains: includeSubdomains,
          follow_redirects: followRedirects,
          authorization_confirmed: true,
          authorization_note: authNote.trim() || null,
        },
        allow_local_targets: allowLocalTargets,
        capture_bodies: captureBodies,
        engine,
        label: liveLabel.trim() || null,
      });
      setStatusMessage(
        `Live reconstruction capture queued (task ${res.task_id.slice(0, 8)}, version ${res.project_version_id.slice(0, 8)}).`,
      );
      onTaskStarted(res.task_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start live capture.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div>
      <div className="view-header">
        <div>
          <h1 className="view-title">
            {activeTab === 'local'
              ? 'Local Project Acquisition'
              : activeTab === 'live'
                ? 'Live Application Capture'
                : 'GitHub Repository Acquisition'}
          </h1>
          <p className="view-subtitle">
            {activeTab === 'local'
              ? 'Import source code from a local folder or ZIP archive without altering the original files.'
              : activeTab === 'live'
                ? 'Run an authorized, scoped browser reconstruction — browser-generated scripts are automatically separated from app code.'
                : 'Clone an authorized GitHub or Git repository into an immutable project version for auditing.'}
          </p>
        </div>
      </div>

      {/* Separated 3-way acquisition mode cards */}
      <div className="acq-mode-grid" role="tablist" aria-label="Acquisition mode">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'local'}
          className={`acq-mode-card ${activeTab === 'local' ? 'active' : ''}`}
          onClick={() => {
            setActiveTab('local');
            setError(null);
            setStatusMessage(null);
          }}
        >
          <div className="acq-mode-icon">
            <FolderOpen size={18} />
          </div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 13 }}>Local Project</div>
            <div style={{ color: 'var(--text-secondary)', fontSize: 12, marginTop: 2 }}>
              Directory or ZIP archive import
            </div>
          </div>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'live'}
          className={`acq-mode-card ${activeTab === 'live' ? 'active' : ''}`}
          onClick={() => {
            setActiveTab('live');
            setError(null);
            setStatusMessage(null);
          }}
        >
          <div className="acq-mode-icon">
            <Globe size={18} />
          </div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 13 }}>Live Application</div>
            <div style={{ color: 'var(--text-secondary)', fontSize: 12, marginTop: 2 }}>
              Scoped URL capture & reconstruction
            </div>
          </div>
        </button>

        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'github'}
          className={`acq-mode-card ${activeTab === 'github' ? 'active' : ''}`}
          onClick={() => {
            setActiveTab('github');
            setError(null);
            setStatusMessage(null);
          }}
        >
          <div className="acq-mode-icon">
            <GitBranch size={18} />
          </div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 13 }}>GitHub Repo</div>
            <div style={{ color: 'var(--text-secondary)', fontSize: 12, marginTop: 2 }}>
              Clone Git / GitHub repository
            </div>
          </div>
        </button>
      </div>

      {error && <div className="alert alert-danger" role="alert">{error}</div>}
      {statusMessage && <div className="alert alert-success">{statusMessage}</div>}

      {/* Inline live progress banner when an acquisition task is running */}
      {runningAcqTasks.length > 0 && (
        <div className="card" style={{ marginBottom: 14, borderColor: 'var(--accent-border)' }}>
          <div className="space-between" style={{ marginBottom: 8 }}>
            <div className="row-flex">
              <Spinner size="sm" label="Acquisition running" />
              <strong>Active Acquisition ({runningAcqTasks.length})</strong>
            </div>
          </div>
          {runningAcqTasks.map((t) => (
            <div key={t.id} style={{ marginBottom: 8 }}>
              <div className="space-between" style={{ fontSize: 12, marginBottom: 4 }}>
                <span className="row-flex">
                  <TaskStatusBadge status={t.status} />
                  <span>{t.message || t.task_type}</span>
                </span>
                <span className="mono">{t.progress_percent}%</span>
              </div>
              <ProgressBar
                value={t.progress_percent}
                indeterminate={t.status === 'queued' || t.progress_percent === 0}
                animated={t.status === 'running'}
                label={`Task ${t.id} progress`}
              />
            </div>
          ))}
        </div>
      )}

      {/* Target project selector + quick create */}
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="space-between" style={{ flexWrap: 'wrap', gap: 12 }}>
          <div style={{ flex: 1, minWidth: 260 }}>
            <label className="form-label" htmlFor="acq-project-select">
              Target Project Workspace
            </label>
            <select
              id="acq-project-select"
              className="select"
              style={{ marginTop: 4 }}
              value={effectiveProjectId}
              onChange={(e) => setTargetProjectId(e.target.value)}
            >
              <option value="">-- Choose a project --</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.origin_type})
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            className="btn"
            style={{ alignSelf: 'flex-end' }}
            onClick={() => setShowQuickCreate((prev) => !prev)}
          >
            <Plus size={14} /> {showQuickCreate ? 'Hide New Project Form' : 'Quick Create Project'}
          </button>
        </div>

        {showQuickCreate && (
          <form
            onSubmit={handleCreateProject}
            style={{
              marginTop: 12,
              paddingTop: 12,
              borderTop: '1px solid var(--border-subtle)',
            }}
          >
            <div className="grid-2">
              <div className="form-field">
                <label className="form-label" htmlFor="acq-new-proj-name">New Project Name</label>
                <input
                  id="acq-new-proj-name"
                  className="input"
                  placeholder="Project name"
                  value={newProjectName}
                  onChange={(e) => setNewProjectName(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="acq-new-proj-desc">Description (Optional)</label>
                <input
                  id="acq-new-proj-desc"
                  className="input"
                  placeholder="Engagement notes"
                  value={newProjectDesc}
                  onChange={(e) => setNewProjectDesc(e.target.value)}
                />
              </div>
            </div>
            <button type="submit" className="btn btn-primary btn-sm" disabled={submitting}>
              {submitting ? <Spinner size="sm" /> : <Plus size={13} />} Create Project
            </button>
          </form>
        )}
      </div>

      {/* PANEL 1: LOCAL PROJECT */}
      {activeTab === 'local' && (
        <form className="card view-enter" onSubmit={handleSubmitLocal}>
          <div className="alert alert-info">
            <Layers size={14} style={{ verticalAlign: 'text-bottom', marginRight: 6 }} />
            <strong>Local Import:</strong> Preserves your original files unmodified inside an immutable project version. ZIP archives are safely validated against path traversal and archive bombs.
          </div>

          <div className="tabs" style={{ marginBottom: 14 }}>
            <button
              type="button"
              className={`tab-btn ${localKind === 'local_directory' ? 'active' : ''}`}
              onClick={() => {
                setLocalKind('local_directory');
                setLocalPath('');
              }}
            >
              <FolderOpen size={14} /> Local Directory
            </button>
            <button
              type="button"
              className={`tab-btn ${localKind === 'zip' ? 'active' : ''}`}
              onClick={() => {
                setLocalKind('zip');
                setLocalPath('');
              }}
            >
              <FileArchive size={14} /> ZIP Archive
            </button>
          </div>

          <div className="form-field">
            <label className="form-label" htmlFor="local-source-ref">
              {localKind === 'zip' ? 'ZIP Archive File Path' : 'Local Project Directory Path'}
            </label>
            <div className="row-flex">
              <input
                id="local-source-ref"
                className="input"
                style={{ flex: 1 }}
                placeholder={
                  localKind === 'zip'
                    ? 'E:\\samples\\target-app.zip'
                    : 'E:\\projects\\target-app'
                }
                value={localPath}
                onChange={(e) => setLocalPath(e.target.value)}
              />
              <button type="button" className="btn" onClick={handleBrowseLocal}>
                {localKind === 'zip' ? <FileArchive size={14} /> : <FolderOpen size={14} />}
                Browse
              </button>
            </div>
          </div>

          <div className="form-field" style={{ maxWidth: 360 }}>
            <label className="form-label" htmlFor="local-label">Version Label (Optional)</label>
            <input
              id="local-label"
              className="input"
              placeholder="e.g. local-baseline-v1"
              value={localLabel}
              onChange={(e) => setLocalLabel(e.target.value)}
            />
          </div>

          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {submitting ? <Spinner size="sm" /> : localKind === 'zip' ? <FileArchive size={14} /> : <FolderOpen size={14} />}
            {submitting ? 'Starting Import…' : localKind === 'zip' ? 'Import ZIP Archive' : 'Import Local Directory'}
          </button>
        </form>
      )}

      {/* PANEL 2: LIVE APPLICATION */}
      {activeTab === 'live' && (
        <form className="card view-enter" onSubmit={handleSubmitLive}>
          <div className="grid-2">
            <div className="form-field">
              <label className="form-label" htmlFor="live-root-url">Root Target URL</label>
              <input
                id="live-root-url"
                className="input"
                placeholder="https://app.example.com/"
                value={rootUrl}
                onChange={(e) => handleRootUrlChange(e.target.value)}
              />
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="live-allowed-hosts">
                Allowed Hosts (comma-separated)
              </label>
              <input
                id="live-allowed-hosts"
                className="input"
                placeholder="app.example.com"
                value={allowedHosts}
                onChange={(e) => {
                  setHostsManuallyEdited(e.target.value.trim().length > 0);
                  setAllowedHosts(e.target.value);
                }}
              />
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="live-allowed-paths">
                Allowed Path Patterns (comma-separated)
              </label>
              <input
                id="live-allowed-paths"
                className="input"
                value={allowedPaths}
                onChange={(e) => setAllowedPaths(e.target.value)}
              />
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="live-excluded-paths">
                Excluded Path Patterns (comma-separated)
              </label>
              <input
                id="live-excluded-paths"
                className="input"
                value={excludedPaths}
                onChange={(e) => setExcludedPaths(e.target.value)}
              />
            </div>
          </div>

          <div className="grid-cards" style={{ marginBottom: 12 }}>
            <div className="form-field">
              <label className="form-label" htmlFor="live-depth">Max Depth</label>
              <input
                id="live-depth"
                type="number"
                min={1}
                max={20}
                className="input"
                value={maxDepth}
                onChange={(e) => setMaxDepth(Number(e.target.value))}
              />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="live-pages">Max Pages</label>
              <input
                id="live-pages"
                type="number"
                min={1}
                max={1000}
                className="input"
                value={maxPages}
                onChange={(e) => setMaxPages(Number(e.target.value))}
              />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="live-requests">Max Requests</label>
              <input
                id="live-requests"
                type="number"
                min={1}
                max={5000}
                className="input"
                value={maxRequests}
                onChange={(e) => setMaxRequests(Number(e.target.value))}
              />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="live-duration">Max Duration (s)</label>
              <input
                id="live-duration"
                type="number"
                min={5}
                max={3600}
                className="input"
                value={maxDuration}
                onChange={(e) => setMaxDuration(Number(e.target.value))}
              />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="live-rate">Rate Limit (req/s)</label>
              <input
                id="live-rate"
                type="number"
                min={0.5}
                max={50}
                step={0.5}
                className="input"
                value={ratePerSecond}
                onChange={(e) => setRatePerSecond(Number(e.target.value))}
              />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="live-max-bytes">Max Response Bytes</label>
              <input
                id="live-max-bytes"
                type="number"
                min={1024}
                className="input"
                value={maxResponseBytes}
                onChange={(e) => setMaxResponseBytes(Number(e.target.value))}
              />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="live-engine">Capture Engine</label>
              <select
                id="live-engine"
                className="select"
                value={engine}
                onChange={(e) => setEngine(e.target.value as CaptureEngine)}
              >
                <option value="auto">Auto (Playwright + HTTP fallback)</option>
                <option value="playwright">Playwright Chromium</option>
                <option value="http">HTTP Reconstruction Engine</option>
              </select>
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="live-label">Version Label</label>
              <input
                id="live-label"
                className="input"
                placeholder="live-recon-v1"
                value={liveLabel}
                onChange={(e) => setLiveLabel(e.target.value)}
              />
            </div>
          </div>

          <div className="grid-2" style={{ marginBottom: 12 }}>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={includeSubdomains}
                onChange={(e) => setIncludeSubdomains(e.target.checked)}
              />
              <span>Include subdomains of allowed hosts</span>
            </label>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={followRedirects}
                onChange={(e) => setFollowRedirects(e.target.checked)}
              />
              <span>Follow in-scope redirects (re-validated per hop)</span>
            </label>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={allowLocalTargets}
                onChange={(e) => setAllowLocalTargets(e.target.checked)}
              />
              <span>Allow loopback/local test targets (metadata IP 169.254.0.0/16 stays blocked)</span>
            </label>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={captureBodies}
                onChange={(e) => setCaptureBodies(e.target.checked)}
              />
              <span>Capture response bodies (opt-in, secret-redacted before storage)</span>
            </label>
          </div>

          {captureBodies && (
            <div className="alert alert-warning">
              <AlertTriangle size={14} style={{ verticalAlign: 'text-bottom', marginRight: 6 }} />
              <strong>Opt-In Body Capture Enabled:</strong> Response bodies may contain sensitive user or session data. Secrets and credentials are redacted prior to disk/SQLite persistence, but avoid capturing production PII outside authorized scope.
            </div>
          )}

          <div className="form-field">
            <label className="form-label" htmlFor="live-auth-note">
              Authorization Reference / Engagement Note (Optional)
            </label>
            <input
              id="live-auth-note"
              className="input"
              placeholder="e.g. Bug bounty program scope ID or authorized pentest ticket"
              value={authNote}
              onChange={(e) => setAuthNote(e.target.value)}
            />
          </div>

          <div className="alert alert-warning" style={{ marginBottom: 12 }}>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={authorizationConfirmed}
                onChange={(e) => setAuthorizationConfirmed(e.target.checked)}
              />
              <span>
                <ShieldCheck size={14} style={{ verticalAlign: 'text-bottom', marginRight: 4 }} />
                <strong>Explicit Authorization Confirmation:</strong> I confirm I have explicit authorization to capture and reconstruct resources from this target strictly within the configured hosts, paths, and rate limits.
              </span>
            </label>
          </div>

          <button
            type="submit"
            className="btn btn-primary"
            disabled={submitting || !authorizationConfirmed}
          >
            {submitting ? <Spinner size="sm" /> : <Globe size={14} />}
            {submitting ? 'Starting Capture…' : 'Start Live Capture'}
          </button>
        </form>
      )}

      {/* PANEL 3: GITHUB / GIT REPO */}
      {activeTab === 'github' && (
        <form className="card view-enter" onSubmit={handleSubmitGithub}>
          <div className="alert alert-info">
            <GitBranch size={14} style={{ verticalAlign: 'text-bottom', marginRight: 6 }} />
            <strong>GitHub / Git Clone:</strong> Clones repositories safely with shell execution disabled and never executes project scripts or lifecycle hooks.
          </div>

          <div className="form-field">
            <label className="form-label" htmlFor="git-repo-url">
              GitHub / Git Repository URL
            </label>
            <input
              id="git-repo-url"
              className="input mono"
              placeholder="https://github.com/org/repository.git"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
            />
          </div>

          <div className="grid-2">
            <div className="form-field">
              <label className="form-label" htmlFor="git-branch">Branch / Tag (Optional)</label>
              <input
                id="git-branch"
                className="input"
                placeholder="main"
                value={gitBranch}
                onChange={(e) => setGitBranch(e.target.value)}
              />
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="git-label">Version Label (Optional)</label>
              <input
                id="git-label"
                className="input"
                placeholder="e.g. main-audit-v1"
                value={gitLabel}
                onChange={(e) => setGitLabel(e.target.value)}
              />
            </div>
          </div>

          <div className="grid-2" style={{ marginBottom: 14 }}>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={cloneSubmodules}
                onChange={(e) => setCloneSubmodules(e.target.checked)}
              />
              <span>Clone Git submodules</span>
            </label>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={fetchLfs}
                onChange={(e) => setFetchLfs(e.target.checked)}
              />
              <span>Fetch Git LFS objects (if available)</span>
            </label>
          </div>

          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {submitting ? <Spinner size="sm" /> : <GitBranch size={14} />}
            {submitting ? 'Cloning Repository…' : 'Clone & Acquire Repository'}
          </button>
        </form>
      )}
    </div>
  );
};
