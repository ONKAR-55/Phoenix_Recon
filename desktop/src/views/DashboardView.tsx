import React, { useEffect, useState } from 'react';
import { RefreshCw, ShieldAlert, Play, FolderKanban } from 'lucide-react';
import type { PhoenixApiClient } from '../services/apiClient';
import type {
  AdvisoryFreshness,
  AnalysisStage,
  BackgroundTaskDTO,
  FindingDTO,
  ProjectSummary,
  ProjectVersion,
  TreeNodeDTO,
} from '../types/api';
import { OriginBadge, TaskStatusBadge } from '../components/Badges';
import { ProgressBar, SkeletonCard, Spinner } from '../components/Loaders';
import { flattenFileNodes } from '../utils/syntax';

interface DashboardViewProps {
  api: PhoenixApiClient;
  projects: ProjectSummary[];
  selectedProject: ProjectSummary | null;
  versions: ProjectVersion[];
  selectedVersion: ProjectVersion | null;
  onSelectVersion?: (versionId: string) => void;
  tasks: BackgroundTaskDTO[];
  onRefreshAll: () => void;
  onNavigate: (view: string) => void;
}

interface DashboardMetrics {
  artifactCount: number;
  symbolCount: number;
  frontendRouteCount: number;
  apiEndpointCount: number;
  observedRequestCount: number;
  candidateFindings: number;
  confirmedFindings: number;
  advisoryFreshness: AdvisoryFreshness;
  advisoryCount: number;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  api,
  projects,
  selectedProject,
  versions,
  selectedVersion,
  onSelectVersion,
  tasks,
  onRefreshAll,
  onNavigate,
}) => {
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [analysisMessage, setAnalysisMessage] = useState<string | null>(null);

  const loadMetrics = async () => {
    if (!selectedProject || !selectedVersion) {
      setMetrics(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const [treeRes, symRes, epRes, findRes, depRes] = await Promise.all([
        api.getTree(selectedProject.id, selectedVersion.id),
        api.getSymbols(selectedProject.id, selectedVersion.id),
        api.getEndpoints(selectedProject.id, selectedVersion.id),
        api.getFindings(selectedProject.id, selectedVersion.id),
        api.getDependencies(selectedProject.id, selectedVersion.id),
      ]);
      const files = flattenFileNodes(treeRes.tree as TreeNodeDTO[]);
      const findings: FindingDTO[] = findRes.findings;
      const confirmed = findings.filter((f) => f.status === 'confirmed').length;
      const candidates = findings.filter(
        (f) => f.status === 'new' || f.status === 'under_investigation',
      ).length;

      setMetrics({
        artifactCount: files.length,
        symbolCount: symRes.symbols.length,
        frontendRouteCount: epRes.frontend_routes.length,
        apiEndpointCount: epRes.api_endpoints.length,
        observedRequestCount: epRes.observed_requests.length,
        candidateFindings: candidates,
        confirmedFindings: confirmed,
        advisoryFreshness: depRes.freshness,
        advisoryCount: depRes.advisories.length,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard metrics.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadMetrics();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedProject?.id, selectedVersion?.id]);

  const handleRunFullAnalysis = async () => {
    if (!selectedProject || !selectedVersion) return;
    setAnalysisMessage(null);
    try {
      const stages: AnalysisStage[] = ['code', 'endpoints', 'security', 'dependencies'];
      const res = await api.analyzeVersion(selectedProject.id, selectedVersion.id, stages);
      setAnalysisMessage(`Analysis task queued: ${res.task_id}`);
      onRefreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start analysis.');
    }
  };

  return (
    <div>
      <div className="view-header">
        <div>
          <h1 className="view-title">Dashboard</h1>
          <p className="view-subtitle">
            Workspace summary across projects, reconstructed/imported artifacts, endpoints, and audit status.
          </p>
        </div>
        <div className="row-flex">
          {versions.length > 0 && onSelectVersion && (
            <select
              aria-label="Select project version"
              className="select"
              style={{ width: 190 }}
              value={selectedVersion?.id ?? ''}
              onChange={(e) => onSelectVersion(e.target.value)}
            >
              {versions.map((v) => (
                <option key={v.id} value={v.id}>
                  v{v.version_number} {v.label ? `(${v.label})` : `— ${v.completeness_status}`}
                </option>
              ))}
            </select>
          )}
          <button type="button" className="btn" onClick={() => onNavigate('projects')}>
            <FolderKanban size={14} /> Switch Project
          </button>
          {selectedProject && selectedVersion && (
            <button type="button" className="btn btn-primary" onClick={handleRunFullAnalysis}>
              <Play size={14} /> Run Full Analysis
            </button>
          )}
          <button type="button" className="btn" onClick={() => { onRefreshAll(); void loadMetrics(); }}>
            {loading ? <Spinner size="sm" /> : <RefreshCw size={14} />} Refresh
          </button>
        </div>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}
      {analysisMessage && <div className="alert alert-info">{analysisMessage}</div>}

      {loading && !metrics ? (
        <div className="grid-cards" style={{ marginBottom: 14 }}>
          <SkeletonCard lines={3} />
          <SkeletonCard lines={3} />
          <SkeletonCard lines={3} />
          <SkeletonCard lines={3} />
        </div>
      ) : (
        <div className="grid-cards" style={{ marginBottom: 14 }}>
          <div className="card">
            <div className="stat-label">Projects</div>
            <div className="stat-value">{projects.length}</div>
            <div className="row-flex">
              {selectedProject ? (
                <OriginBadge origin={selectedProject.origin_type} />
              ) : (
                <span style={{ color: 'var(--text-muted)' }}>No project selected</span>
              )}
            </div>
          </div>

          <div className="card">
            <div className="stat-label">Versions (Active Project)</div>
            <div className="stat-value">{versions.length}</div>
            <div style={{ color: 'var(--text-secondary)', fontSize: 12 }}>
              {selectedVersion ? `v${selectedVersion.version_number} (${selectedVersion.completeness_status})` : 'No version'}
            </div>
          </div>

          <div className="card">
            <div className="stat-label">Artifacts Indexed</div>
            <div className="stat-value">{loading ? '…' : (metrics?.artifactCount ?? 0)}</div>
            <div style={{ color: 'var(--text-secondary)', fontSize: 12 }}>
              Symbols: {metrics?.symbolCount ?? 0}
            </div>
          </div>

          <div className="card">
            <div className="stat-label">Advisory Freshness</div>
            <div className="stat-value" style={{ fontSize: 18, textTransform: 'uppercase' }}>
              {metrics?.advisoryFreshness ?? 'offline'}
            </div>
            <div style={{ color: 'var(--text-secondary)', fontSize: 12 }}>
              Advisories matched: {metrics?.advisoryCount ?? 0}
            </div>
          </div>
        </div>
      )}

      <div className="grid-2" style={{ marginBottom: 14 }}>
        <div className="card">
          <div className="space-between" style={{ marginBottom: 10 }}>
            <h2 className="card-title" style={{ margin: 0 }}>Endpoint & Traffic Breakdown</h2>
            <button type="button" className="btn btn-sm" onClick={() => onNavigate('endpoints')}>
              Inspect Endpoints
            </button>
          </div>
          <div className="grid-cards">
            <div>
              <div className="stat-label">Frontend Routes</div>
              <div className="stat-value">{metrics?.frontendRouteCount ?? 0}</div>
            </div>
            <div>
              <div className="stat-label">Source-Derived APIs</div>
              <div className="stat-value">{metrics?.apiEndpointCount ?? 0}</div>
            </div>
            <div>
              <div className="stat-label">Observed Requests</div>
              <div className="stat-value">{metrics?.observedRequestCount ?? 0}</div>
            </div>
          </div>
        </div>

        <div className="card">
          <div className="space-between" style={{ marginBottom: 10 }}>
            <h2 className="card-title" style={{ margin: 0 }}>Findings Triage Status</h2>
            <button type="button" className="btn btn-sm" onClick={() => onNavigate('audit')}>
              <ShieldAlert size={13} /> Audit Workspace
            </button>
          </div>
          <div className="grid-2">
            <div>
              <div className="stat-label">Automated Candidates</div>
              <div className="stat-value" style={{ color: 'var(--tone-warning)' }}>
                {metrics?.candidateFindings ?? 0}
              </div>
              <div style={{ color: 'var(--text-muted)', fontSize: 11 }}>
                Unconfirmed review leads
              </div>
            </div>
            <div>
              <div className="stat-label">Manually Confirmed</div>
              <div className="stat-value" style={{ color: 'var(--tone-success)' }}>
                {metrics?.confirmedFindings ?? 0}
              </div>
              <div style={{ color: 'var(--text-muted)', fontSize: 11 }}>
                Analyst verified
              </div>
            </div>
          </div>
        </div>
      </div>

      <div className="card">
        <h2 className="card-title">Recent Background Tasks</h2>
        {tasks.length === 0 ? (
          <div style={{ color: 'var(--text-muted)' }}>No acquisition or analysis tasks yet.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Task ID</th>
                  <th>Type</th>
                  <th>Status</th>
                  <th>Progress</th>
                  <th>Message</th>
                </tr>
              </thead>
              <tbody>
                {tasks.slice(0, 8).map((task) => (
                  <tr key={task.id}>
                    <td className="mono">{task.id.slice(0, 8)}</td>
                    <td className="mono">{task.task_type}</td>
                    <td>
                      <TaskStatusBadge status={task.status} />
                    </td>
                    <td style={{ minWidth: 140 }}>
                      <div className="row-flex" style={{ gap: 8, flexWrap: 'nowrap' }}>
                        <div style={{ flex: 1 }}>
                          <ProgressBar
                            value={task.progress_percent}
                            indeterminate={task.status === 'queued'}
                            animated={task.status === 'running'}
                            tone={
                              task.status === 'completed'
                                ? 'success'
                                : task.status === 'failed'
                                  ? 'danger'
                                  : 'accent'
                            }
                          />
                        </div>
                        <span className="mono" style={{ width: 32, fontSize: 11 }}>
                          {task.progress_percent}%
                        </span>
                      </div>
                    </td>
                    <td>{task.error_message || task.message || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
