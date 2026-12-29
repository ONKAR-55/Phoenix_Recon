import React, { useEffect, useState } from 'react';
import { Bot, Play, Lock, ExternalLink } from 'lucide-react';
import type { PhoenixApiClient } from '../services/apiClient';
import type {
  AgentAccessProfileDTO,
  AgentAuditReportDTO,
  ProjectSummary,
  ProjectVersion,
} from '../types/api';
import { Badge, SeverityBadge } from '../components/Badges';

interface AgentInspectorViewProps {
  api: PhoenixApiClient;
  project: ProjectSummary | null;
  version: ProjectVersion | null;
  onJumpToSource: (path: string, line?: number) => void;
}

const DEFAULT_READ_ONLY_TOOLS = [
  'list_projects',
  'get_project_overview',
  'list_tree',
  'read_artifact',
  'search_code',
  'list_symbols',
  'get_call_graph',
  'list_endpoints',
  'get_auth_diff',
  'list_findings',
  'get_finding_detail',
];

export const AgentInspectorView: React.FC<AgentInspectorViewProps> = ({
  api,
  project,
  version,
  onJumpToSource,
}) => {
  const [report, setReport] = useState<AgentAuditReportDTO | null>(null);
  const [profiles, setProfiles] = useState<AgentAccessProfileDTO[]>([]);
  const [runningAudit, setRunningAudit] = useState(false);
  const [savingProfile, setSavingProfile] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!project) {
      setProfiles([]);
      setReport(null);
      return;
    }
    setError(null);
    void api
      .getMcpProfiles(project.id)
      .then((res) => setProfiles(res.profiles))
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load MCP profile.'));
  }, [api, project]);

  const activeProfile = profiles[0] ?? null;
  const mcpEnabled = activeProfile ? activeProfile.enabled === 1 : false;

  const handleRunAudit = async () => {
    if (!project || !version) return;
    setRunningAudit(true);
    setError(null);
    try {
      const res = await api.runAgentInspection(project.id, version.id);
      setReport(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI-Agent audit failed.');
    } finally {
      setRunningAudit(false);
    }
  };

  const handleToggleMcp = async (nextEnabled: boolean) => {
    if (!project) return;
    setSavingProfile(true);
    setError(null);
    try {
      const updated = await api.updateMcpProfile(project.id, {
        enabled: nextEnabled,
        access_mode: 'read_only',
        allowed_tools: DEFAULT_READ_ONLY_TOOLS,
      });
      setProfiles([updated]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update MCP access profile.');
    } finally {
      setSavingProfile(false);
    }
  };

  if (!project || !version) {
    return (
      <div className="card">
        Select a project and version to run AI-Agent Security Audits and manage MCP Read-Only Access.
      </div>
    );
  }

  return (
    <div>
      <div className="view-header">
        <div>
          <h1 className="view-title">AI Agent / MCP Inspector</h1>
          <p className="view-subtitle">
            Deterministic read-only AI-agent security inspection and project-scoped MCP access profile.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-primary"
          disabled={runningAudit}
          onClick={handleRunAudit}
        >
          <Play size={14} /> {runningAudit ? 'Running Audit…' : 'Run AI-Agent Security Audit'}
        </button>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}

      <div className="card" style={{ marginBottom: 14 }}>
        <div className="space-between" style={{ marginBottom: 8 }}>
          <div className="row-flex">
            <Lock size={15} />
            <strong>MCP Read-Only Access Profile</strong>
            <Badge tone="info">READ-ONLY ONLY</Badge>
            <Badge tone={mcpEnabled ? 'success' : 'muted'}>
              {mcpEnabled ? 'ENABLED' : 'DISABLED BY DEFAULT'}
            </Badge>
          </div>

          <label className="checkbox-row">
            <input
              type="checkbox"
              disabled={savingProfile}
              checked={mcpEnabled}
              onChange={(e) => void handleToggleMcp(e.target.checked)}
            />
            <span>Enable project-scoped MCP read-only access</span>
          </label>
        </div>
        <p style={{ color: 'var(--text-secondary)', margin: '4px 0 8px' }}>
          External MCP agents are strictly scoped to project <code>{project.id}</code>, denied cross-project reads, and restricted to the read-only toolset below (redacted outputs only, no shell or file write access).
        </p>
        <div className="row-flex">
          {DEFAULT_READ_ONLY_TOOLS.map((tool) => (
            <Badge key={tool} tone="muted">
              {tool}
            </Badge>
          ))}
        </div>
      </div>

      {report ? (
        <div className="card">
          <div className="space-between" style={{ marginBottom: 10 }}>
            <div className="row-flex">
              <Bot size={16} color="#22d3ee" />
              <strong>AI-Agent Audit Report</strong>
              <Badge tone="info">{report.discovered_issues.length} weak points / flaws</Badge>
              <Badge tone="muted">{report.tool_calls_count} read-only tool calls</Badge>
            </div>
            <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>{report.generated_at}</span>
          </div>

          <p style={{ marginTop: 0 }}>{report.summary}</p>
          <div className="alert alert-info">{report.limitations_notice}</div>

          {report.discovered_issues.length === 0 ? (
            <div style={{ color: 'var(--text-muted)' }}>
              No weak points or logic flaws surfaced by the inspector.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {report.discovered_issues.map((issue, idx) => (
                <div
                  key={`${issue.title}-${idx}`}
                  style={{
                    padding: 12,
                    borderRadius: 6,
                    background: 'var(--bg-elevated)',
                    border: '1px solid var(--border-subtle)',
                  }}
                >
                  <div className="space-between" style={{ marginBottom: 6 }}>
                    <div className="row-flex">
                      <SeverityBadge severity={issue.severity} />
                      <Badge tone="warning">{issue.category}</Badge>
                      <Badge tone="muted">{issue.confidence} confidence</Badge>
                    </div>
                    {issue.endpoint && <span className="mono">{issue.endpoint}</span>}
                  </div>

                  <div style={{ fontWeight: 600, marginBottom: 4 }}>{issue.title}</div>
                  <div className="mono" style={{ color: 'var(--text-secondary)', fontSize: 12, marginBottom: 6 }}>
                    {issue.evidence_summary}
                  </div>
                  <div style={{ color: 'var(--text-secondary)', fontSize: 12, marginBottom: 8 }}>
                    <strong>Recommendation:</strong> {issue.recommendation}
                  </div>
                  {issue.relative_path && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onJumpToSource(issue.relative_path!, issue.line_start ?? 1)}
                    >
                      <ExternalLink size={12} /> {issue.relative_path}
                      {issue.line_start ? `:${issue.line_start}` : ''}
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      ) : (
        <div className="card" style={{ color: 'var(--text-muted)' }}>
          Click <strong>Run AI-Agent Security Audit</strong> to inspect the organized codebase for weak points, logic flaws, auth inconsistencies, and exposed secrets.
        </div>
      )}
    </div>
  );
};
