import React, { useEffect, useState } from 'react';
import { ShieldAlert, Network } from 'lucide-react';
import type { PhoenixApiClient } from '../services/apiClient';
import type {
  ApiEndpointDTO,
  AuthDiffGroupDTO,
  EndpointObservationDTO,
  FrontendRouteDTO,
  ObservedRequestDTO,
  ProjectSummary,
  ProjectVersion,
} from '../types/api';
import { Badge } from '../components/Badges';

interface EndpointsViewProps {
  api: PhoenixApiClient;
  project: ProjectSummary | null;
  version: ProjectVersion | null;
}

export const EndpointsView: React.FC<EndpointsViewProps> = ({ api, project, version }) => {
  const [tab, setTab] = useState<'frontend' | 'apis' | 'observed' | 'authdiff'>('apis');
  const [frontendRoutes, setFrontendRoutes] = useState<FrontendRouteDTO[]>([]);
  const [apiEndpoints, setApiEndpoints] = useState<ApiEndpointDTO[]>([]);
  const [observedRequests, setObservedRequests] = useState<ObservedRequestDTO[]>([]);
  const [correlations, setCorrelations] = useState<EndpointObservationDTO[]>([]);
  const [authGroups, setAuthGroups] = useState<AuthDiffGroupDTO[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!project || !version) {
      setFrontendRoutes([]);
      setApiEndpoints([]);
      setObservedRequests([]);
      setCorrelations([]);
      setAuthGroups([]);
      return;
    }
    setLoading(true);
    setError(null);
    void Promise.all([
      api.getEndpoints(project.id, version.id),
      api.getAuthDiff(project.id, version.id),
    ])
      .then(([epRes, diffRes]) => {
        setFrontendRoutes(epRes.frontend_routes);
        setApiEndpoints(epRes.api_endpoints);
        setObservedRequests(epRes.observed_requests);
        setCorrelations(epRes.correlations);
        setAuthGroups(diffRes.groups);
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load endpoints.'))
      .finally(() => setLoading(false));
  }, [api, project, version]);

  if (!project || !version) {
    return <div className="card">Select a project and version to inspect endpoints and auth diffs.</div>;
  }

  return (
    <div>
      <div className="view-header">
        <div>
          <h1 className="view-title">Endpoints & Auth Diff</h1>
          <p className="view-subtitle">
            Strict separation between client-side routes, source-derived/inferred APIs, and strictly observed live HTTP traffic.
          </p>
        </div>
        <div className="row-flex">
          <Badge tone="info">Correlations: {correlations.length}</Badge>
        </div>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}

      <div className="tabs">
        <button
          type="button"
          className={`tab-btn ${tab === 'frontend' ? 'active' : ''}`}
          onClick={() => setTab('frontend')}
        >
          Frontend Routes ({frontendRoutes.length})
        </button>
        <button
          type="button"
          className={`tab-btn ${tab === 'apis' ? 'active' : ''}`}
          onClick={() => setTab('apis')}
        >
          Source-Derived APIs ({apiEndpoints.length})
        </button>
        <button
          type="button"
          className={`tab-btn ${tab === 'observed' ? 'active' : ''}`}
          onClick={() => setTab('observed')}
        >
          Observed Requests ({observedRequests.length})
        </button>
        <button
          type="button"
          className={`tab-btn ${tab === 'authdiff' ? 'active' : ''}`}
          onClick={() => setTab('authdiff')}
        >
          Auth Diff ({authGroups.length})
        </button>
      </div>

      {loading ? (
        <div className="card">Loading endpoint intelligence…</div>
      ) : tab === 'frontend' ? (
        <div className="card">
          {frontendRoutes.length === 0 ? (
            <div style={{ color: 'var(--text-muted)' }}>No frontend routes discovered.</div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Route Pattern</th>
                    <th>Type</th>
                    <th>Discovery Method</th>
                    <th>Evidence</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {frontendRoutes.map((route) => (
                    <tr key={route.id}>
                      <td className="mono">{route.route_pattern}</td>
                      <td>{route.route_type}</td>
                      <td>{route.discovery_method}</td>
                      <td>
                        <Badge tone="muted">{route.evidence_type}</Badge>
                      </td>
                      <td>
                        <Badge tone={route.status === 'confirmed' ? 'success' : 'warning'}>
                          {route.status}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : tab === 'apis' ? (
        <div className="card">
          {apiEndpoints.length === 0 ? (
            <div style={{ color: 'var(--text-muted)' }}>No source-derived API endpoints discovered.</div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Method</th>
                    <th>Path Pattern</th>
                    <th>Discovery Source</th>
                    <th>Auth Indicator</th>
                    <th>Authorization</th>
                    <th>Resolution</th>
                  </tr>
                </thead>
                <tbody>
                  {apiEndpoints.map((ep) => (
                    <tr key={ep.id}>
                      <td>
                        <Badge tone="info">{ep.http_method}</Badge>
                      </td>
                      <td className="mono">{ep.path_pattern}</td>
                      <td>
                        <Badge tone={ep.discovery_source === 'inferred' ? 'warning' : 'muted'}>
                          {ep.discovery_source}
                        </Badge>
                      </td>
                      <td>
                        <Badge
                          tone={
                            ep.auth_indicator === 'present'
                              ? 'success'
                              : ep.auth_indicator === 'absent'
                                ? 'danger'
                                : 'muted'
                          }
                        >
                          {ep.auth_indicator}
                        </Badge>
                      </td>
                      <td>
                        <Badge
                          tone={
                            ep.authorization_indicator === 'present'
                              ? 'success'
                              : ep.authorization_indicator === 'absent'
                                ? 'warning'
                                : 'muted'
                          }
                        >
                          {ep.authorization_indicator}
                        </Badge>
                      </td>
                      <td>{ep.resolution_status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : tab === 'observed' ? (
        <div className="card">
          <div className="alert alert-info">
            <Network size={14} style={{ verticalAlign: 'text-bottom', marginRight: 6 }} />
            <strong>Observed Traffic Only:</strong> Requests listed here were strictly observed during live browser/HTTP capture. Static JS references are never listed as observed requests.
          </div>
          {observedRequests.length === 0 ? (
            <div style={{ color: 'var(--text-muted)' }}>No observed HTTP requests recorded.</div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Method</th>
                    <th>URL</th>
                    <th>Status</th>
                    <th>Resource Type</th>
                    <th>Redaction</th>
                    <th>Scope</th>
                  </tr>
                </thead>
                <tbody>
                  {observedRequests.map((req) => (
                    <tr key={req.id}>
                      <td>
                        <Badge tone="info">{req.http_method}</Badge>
                      </td>
                      <td className="mono" style={{ maxWidth: 420, wordBreak: 'break-all' }}>
                        {req.url}
                      </td>
                      <td className="mono">{req.response_status ?? '—'}</td>
                      <td>{req.resource_type || '—'}</td>
                      <td>
                        <Badge tone={req.sensitive_data_status === 'redacted' ? 'success' : 'muted'}>
                          {req.sensitive_data_status}
                        </Badge>
                      </td>
                      <td>
                        {req.was_blocked_by_scope === 1 ? (
                          <Badge tone="danger">Blocked</Badge>
                        ) : (
                          <Badge tone="success">Allowed</Badge>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : (
        <div>
          <div className="alert alert-warning">
            <ShieldAlert size={14} style={{ verticalAlign: 'text-bottom', marginRight: 6 }} />
            Auth Diff highlights sibling endpoint inconsistencies as <strong>Potential Inconsistency (Review Lead)</strong> for manual verification — never as automatically confirmed vulnerabilities.
          </div>
          {authGroups.length === 0 ? (
            <div className="card" style={{ color: 'var(--text-muted)' }}>
              No endpoint groups available for Auth Diff comparison.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {authGroups.map((group) => (
                <div className="card" key={group.resource_prefix}>
                  <div className="space-between" style={{ marginBottom: 8 }}>
                    <strong className="mono">{group.resource_prefix}</strong>
                    {group.review_status === 'potential_inconsistency' ? (
                      <Badge tone="warning">Potential Inconsistency (Review Lead)</Badge>
                    ) : (
                      <Badge tone="success">Consistent</Badge>
                    )}
                  </div>
                  {group.notes && (
                    <p style={{ color: 'var(--text-secondary)', marginTop: 0 }}>{group.notes}</p>
                  )}
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Method</th>
                          <th>Endpoint</th>
                          <th>Auth Indicator</th>
                          <th>Authorization</th>
                          <th>Middleware Chain</th>
                        </tr>
                      </thead>
                      <tbody>
                        {group.endpoints.map((ep) => {
                          const mws = group.middleware_by_endpoint[ep.id] || [];
                          return (
                            <tr key={ep.id}>
                              <td>
                                <Badge tone="info">{ep.http_method}</Badge>
                              </td>
                              <td className="mono">{ep.path_pattern}</td>
                              <td>
                                <Badge
                                  tone={
                                    ep.auth_indicator === 'present'
                                      ? 'success'
                                      : ep.auth_indicator === 'absent'
                                        ? 'danger'
                                        : 'muted'
                                  }
                                >
                                  {ep.auth_indicator}
                                </Badge>
                              </td>
                              <td>{ep.authorization_indicator}</td>
                              <td className="mono">
                                {mws.length > 0
                                  ? mws
                                      .slice()
                                      .sort((a, b) => a.execution_order - b.execution_order)
                                      .map((m) => m.middleware_name || m.middleware_id)
                                      .join(' -> ')
                                  : 'None'}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
