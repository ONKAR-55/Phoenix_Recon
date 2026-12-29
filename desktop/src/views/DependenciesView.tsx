import React, { useEffect, useState } from 'react';
import { Package, AlertTriangle } from 'lucide-react';
import type { PhoenixApiClient } from '../services/apiClient';
import type {
  AdvisoryFreshness,
  DependencyAdvisoryDTO,
  DependencyDTO,
  ProjectSummary,
  ProjectVersion,
} from '../types/api';
import { Badge, SeverityBadge } from '../components/Badges';

interface DependenciesViewProps {
  api: PhoenixApiClient;
  project: ProjectSummary | null;
  version: ProjectVersion | null;
}

export const DependenciesView: React.FC<DependenciesViewProps> = ({
  api,
  project,
  version,
}) => {
  const [dependencies, setDependencies] = useState<DependencyDTO[]>([]);
  const [advisories, setAdvisories] = useState<DependencyAdvisoryDTO[]>([]);
  const [freshness, setFreshness] = useState<AdvisoryFreshness>('offline');
  const [ecosystemFilter, setEcosystemFilter] = useState<string>('all');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!project || !version) {
      setDependencies([]);
      setAdvisories([]);
      return;
    }
    setLoading(true);
    setError(null);
    void api
      .getDependencies(project.id, version.id)
      .then((res) => {
        setDependencies(res.dependencies);
        setAdvisories(res.advisories);
        setFreshness(res.freshness);
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load dependencies.'))
      .finally(() => setLoading(false));
  }, [api, project, version]);

  if (!project || !version) {
    return <div className="card">Select a project and version to inspect dependency inventory.</div>;
  }

  const filteredDeps = dependencies.filter(
    (d) => ecosystemFilter === 'all' || d.ecosystem === ecosystemFilter,
  );

  const advisoriesByDep = new Map<string, DependencyAdvisoryDTO[]>();
  for (const adv of advisories) {
    const existing = advisoriesByDep.get(adv.dependency_id) ?? [];
    existing.push(adv);
    advisoriesByDep.set(adv.dependency_id, existing);
  }

  return (
    <div>
      <div className="view-header">
        <div>
          <h1 className="view-title">Dependencies</h1>
          <p className="view-subtitle">
            Parsed manifest & lockfile inventory across npm, PyPI, Maven, and Composer with advisory matching.
          </p>
        </div>

        <div className="row-flex">
          <Badge
            tone={
              freshness === 'fresh' ? 'success' : freshness === 'stale' ? 'warning' : 'danger'
            }
          >
            Advisory Data: {freshness.toUpperCase()}
          </Badge>
          <select
            aria-label="Filter by ecosystem"
            className="select"
            style={{ width: 160 }}
            value={ecosystemFilter}
            onChange={(e) => setEcosystemFilter(e.target.value)}
          >
            <option value="all">All Ecosystems</option>
            <option value="npm">npm</option>
            <option value="pypi">pypi</option>
            <option value="maven">maven</option>
            <option value="composer">composer</option>
          </select>
        </div>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}

      {freshness !== 'fresh' && (
        <div className="alert alert-warning">
          <AlertTriangle size={14} style={{ verticalAlign: 'text-bottom', marginRight: 6 }} />
          Advisory freshness is <strong>{freshness}</strong>. Results reflect the bundled offline advisory cache rather than live online vulnerability feeds.
        </div>
      )}

      <div className="card" style={{ marginBottom: 14 }}>
        <h2 className="card-title">
          <Package size={14} style={{ verticalAlign: 'text-bottom', marginRight: 6 }} />
          Package Inventory ({filteredDeps.length})
        </h2>
        {loading ? (
          <div>Loading dependencies…</div>
        ) : filteredDeps.length === 0 ? (
          <div style={{ color: 'var(--text-muted)' }}>No parsed dependencies in this version.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Ecosystem</th>
                  <th>Package</th>
                  <th>Version</th>
                  <th>Directness</th>
                  <th>Status</th>
                  <th>Advisories</th>
                </tr>
              </thead>
              <tbody>
                {filteredDeps.map((dep) => {
                  const matched = advisoriesByDep.get(dep.id) ?? [];
                  return (
                    <tr key={dep.id}>
                      <td>
                        <Badge tone="info">{dep.ecosystem}</Badge>
                      </td>
                      <td className="mono">{dep.package_name}</td>
                      <td className="mono">{dep.version || dep.requested_version || '—'}</td>
                      <td>
                        <Badge tone={dep.directness === 'direct' ? 'success' : 'muted'}>
                          {dep.directness}
                        </Badge>
                      </td>
                      <td>{dep.inventory_status}</td>
                      <td>
                        {matched.length === 0 ? (
                          <span style={{ color: 'var(--text-muted)' }}>None</span>
                        ) : (
                          <div className="row-flex">
                            {matched.map((adv) => (
                              <SeverityBadge
                                key={adv.id}
                                severity={adv.severity || 'unknown'}
                              />
                            ))}
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {advisories.length > 0 && (
        <div className="card">
          <h2 className="card-title">Matched Advisories ({advisories.length})</h2>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Advisory ID</th>
                  <th>Severity</th>
                  <th>Summary</th>
                  <th>Fixed Version</th>
                  <th>Fetched At</th>
                </tr>
              </thead>
              <tbody>
                {advisories.map((adv) => (
                  <tr key={adv.id}>
                    <td className="mono">{adv.advisory_id}</td>
                    <td>
                      <SeverityBadge severity={adv.severity || 'unknown'} />
                    </td>
                    <td>{adv.summary || '—'}</td>
                    <td className="mono">{adv.fixed_version || '—'}</td>
                    <td className="mono">{adv.data_fetched_at}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
