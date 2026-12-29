import React, { useState } from 'react';
import { FolderOpen, FileArchive, Globe, ShieldCheck, AlertTriangle } from 'lucide-react';
import type { PhoenixApiClient } from '../services/apiClient';
import type { CaptureEngine, OriginType, ProjectSummary } from '../types/api';

interface AcquisitionViewProps {
  api: PhoenixApiClient;
  projects: ProjectSummary[];
  selectedProject: ProjectSummary | null;
  onProjectCreated: (project: ProjectSummary) => void;
  onTaskStarted: (taskId: string) => void;
}

export const AcquisitionView: React.FC<AcquisitionViewProps> = ({
  api,
  projects,
  selectedProject,
  onProjectCreated,
  onTaskStarted,
}) => {
  const [activeTab, setActiveTab] = useState<'source' | 'live'>('source');
  const [targetProjectId, setTargetProjectId] = useState<string>(selectedProject?.id ?? '');
  const [newProjectName, setNewProjectName] = useState('');
  const [newProjectDesc, setNewProjectDesc] = useState('');
  const [newProjectOrigin, setNewProjectOrigin] = useState<OriginType>('local_directory');

  // Mode 1 state
  const [sourceMode, setSourceMode] = useState<'local_directory' | 'zip' | 'git'>('local_directory');
  const [sourceRef, setSourceRef] = useState('');
  const [sourceLabel, setSourceLabel] = useState('');
  const [gitBranch, setGitBranch] = useState('');
  const [cloneSubmodules, setCloneSubmodules] = useState(false);

  // Mode 2 state (Live Capture Wizard)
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

  const handleRootUrlChange = (val: string) => {
    setRootUrl(val);
    if (hostsManuallyEdited) {
      return;
    }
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
      const created = await api.createProject({
        name: newProjectName.trim(),
        description: newProjectDesc.trim() || null,
        origin_type: newProjectOrigin,
      });
      onProjectCreated(created);
      setTargetProjectId(created.id);
      setNewProjectName('');
      setNewProjectDesc('');
      setStatusMessage(`Created project "${created.name}" (${created.id}).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create project.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleBrowseSource = async () => {
    const bridge = window.phoenixBridge;
    if (!bridge) {
      setError('Native file dialog is available inside the Electron desktop shell.');
      return;
    }
    if (sourceMode === 'local_directory') {
      const dir = await bridge.selectDirectory();
      if (dir) setSourceRef(dir);
    } else if (sourceMode === 'zip') {
      const zip = await bridge.selectZipFile();
      if (zip) setSourceRef(zip);
    }
  };

  const handleSubmitSource = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!effectiveProjectId) {
      setError('Select or create a project before starting acquisition.');
      return;
    }
    if (!sourceRef.trim()) {
      setError('Source path or repository URL is required.');
      return;
    }
    setError(null);
    setStatusMessage(null);
    setSubmitting(true);
    try {
      const res = await api.acquireSource(effectiveProjectId, {
        mode: sourceMode,
        source_ref: sourceRef.trim(),
        label: sourceLabel.trim() || null,
        options:
          sourceMode === 'git'
            ? {
                branch: gitBranch.trim() || undefined,
                clone_submodules: cloneSubmodules,
              }
            : undefined,
      });
      setStatusMessage(
        `Source acquisition queued (task ${res.task_id}, version ${res.project_version_id}).`,
      );
      onTaskStarted(res.task_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start source acquisition.');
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
        `Live reconstruction capture queued (task ${res.task_id}, version ${res.project_version_id}).`,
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
          <h1 className="view-title">Acquisition</h1>
          <p className="view-subtitle">
            Import source artifacts (Mode 1) or run a scoped, authorized live web reconstruction (Mode 2).
          </p>
        </div>
      </div>

      {error && <div className="alert alert-danger" role="alert">{error}</div>}
      {statusMessage && <div className="alert alert-info">{statusMessage}</div>}

      <div className="card" style={{ marginBottom: 14 }}>
        <div className="grid-2">
          <div>
            <h2 className="card-title">Target Project</h2>
            <div className="form-field">
              <label className="form-label" htmlFor="acq-project-select">
                Select Existing Project
              </label>
              <select
                id="acq-project-select"
                className="select"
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
          </div>

          <form onSubmit={handleCreateProject}>
            <h2 className="card-title">Or Create New Project</h2>
            <div className="row-flex" style={{ marginBottom: 8 }}>
              <input
                aria-label="New project name"
                className="input"
                style={{ flex: 1 }}
                placeholder="Project name"
                value={newProjectName}
                onChange={(e) => setNewProjectName(e.target.value)}
              />
              <select
                aria-label="New project origin"
                className="select"
                style={{ width: 165 }}
                value={newProjectOrigin}
                onChange={(e) => setNewProjectOrigin(e.target.value as OriginType)}
              >
                <option value="local_directory">Local Directory</option>
                <option value="zip">ZIP Archive</option>
                <option value="git">Git Repository</option>
                <option value="live_web">Live Web Reconstruction</option>
              </select>
            </div>
            <div className="row-flex">
              <input
                aria-label="New project description"
                className="input"
                style={{ flex: 1 }}
                placeholder="Optional description"
                value={newProjectDesc}
                onChange={(e) => setNewProjectDesc(e.target.value)}
              />
              <button type="submit" className="btn btn-primary" disabled={submitting}>
                Create Project
              </button>
            </div>
          </form>
        </div>
      </div>

      <div className="tabs">
        <button
          type="button"
          className={`tab-btn ${activeTab === 'source' ? 'active' : ''}`}
          onClick={() => setActiveTab('source')}
        >
          Mode 1: Git / ZIP / Local Directory
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === 'live' ? 'active' : ''}`}
          onClick={() => setActiveTab('live')}
        >
          Mode 2: Live URL Capture Wizard
        </button>
      </div>

      {activeTab === 'source' ? (
        <form className="card" onSubmit={handleSubmitSource}>
          <div className="alert alert-info">
            Mode 1 marks acquired artifacts as <strong>imported</strong> supplied source material and preserves original files unmodified.
          </div>

          <div className="grid-2">
            <div className="form-field">
              <label className="form-label" htmlFor="source-mode">Acquisition Source Type</label>
              <select
                id="source-mode"
                className="select"
                value={sourceMode}
                onChange={(e) => setSourceMode(e.target.value as 'local_directory' | 'zip' | 'git')}
              >
                <option value="local_directory">Local Directory</option>
                <option value="zip">ZIP Archive</option>
                <option value="git">Git Repository</option>
              </select>
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="source-label">Version Label (Optional)</label>
              <input
                id="source-label"
                className="input"
                placeholder="e.g. baseline-v1"
                value={sourceLabel}
                onChange={(e) => setSourceLabel(e.target.value)}
              />
            </div>
          </div>

          <div className="form-field">
            <label className="form-label" htmlFor="source-ref">
              {sourceMode === 'git'
                ? 'Repository URL / Local Git Path'
                : sourceMode === 'zip'
                  ? 'ZIP File Path'
                  : 'Directory Path'}
            </label>
            <div className="row-flex">
              <input
                id="source-ref"
                className="input"
                style={{ flex: 1 }}
                placeholder={
                  sourceMode === 'git' ? 'https://example.org/repo.git' : 'C:\\path\\to\\source'
                }
                value={sourceRef}
                onChange={(e) => setSourceRef(e.target.value)}
              />
              {sourceMode !== 'git' && (
                <button type="button" className="btn" onClick={handleBrowseSource}>
                  {sourceMode === 'zip' ? <FileArchive size={14} /> : <FolderOpen size={14} />}
                  Browse
                </button>
              )}
            </div>
          </div>

          {sourceMode === 'git' && (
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
              <div className="form-field" style={{ justifyContent: 'flex-end' }}>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={cloneSubmodules}
                    onChange={(e) => setCloneSubmodules(e.target.checked)}
                  />
                  <span>Clone Git submodules</span>
                </label>
              </div>
            </div>
          )}

          <button type="submit" className="btn btn-primary" disabled={submitting}>
            Start Source Acquisition
          </button>
        </form>
      ) : (
        <form className="card" onSubmit={handleSubmitLive}>
          <div className="alert alert-info">
            <Globe size={14} style={{ verticalAlign: 'text-bottom', marginRight: 6 }} />
            <strong>Live Web Reconstruction Notice:</strong> Live capture collects publicly exposed client-side HTML, JS, CSS, assets, source maps, and observed traffic metadata only. It does not recover private server-side source code.
          </div>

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
            Start Live Capture
          </button>
        </form>
      )}
    </div>
  );
};
