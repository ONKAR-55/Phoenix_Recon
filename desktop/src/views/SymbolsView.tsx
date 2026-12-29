import React, { useEffect, useMemo, useState } from 'react';
import { Code2, ExternalLink } from 'lucide-react';
import type { PhoenixApiClient } from '../services/apiClient';
import type { CodeSymbolDTO, ProjectSummary, ProjectVersion } from '../types/api';
import { Badge } from '../components/Badges';

interface SymbolsViewProps {
  api: PhoenixApiClient;
  project: ProjectSummary | null;
  version: ProjectVersion | null;
  onJumpToSource: (path: string, line?: number) => void;
}

export const SymbolsView: React.FC<SymbolsViewProps> = ({
  api,
  project,
  version,
  onJumpToSource,
}) => {
  const [symbols, setSymbols] = useState<CodeSymbolDTO[]>([]);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!project || !version) {
      setSymbols([]);
      return;
    }
    setLoading(true);
    setError(null);
    void api
      .getSymbols(project.id, version.id)
      .then((res) => setSymbols(res.symbols))
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load symbols.'))
      .finally(() => setLoading(false));
  }, [api, project, version]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return symbols.filter((sym) => {
      if (typeFilter !== 'all' && sym.symbol_type !== typeFilter) return false;
      if (!q) return true;
      return (
        sym.name.toLowerCase().includes(q) ||
        (sym.qualified_name ?? '').toLowerCase().includes(q) ||
        (sym.relative_path ?? '').toLowerCase().includes(q)
      );
    });
  }, [symbols, search, typeFilter]);

  if (!project || !version) {
    return <div className="card">Select a project and version to inspect extracted symbols.</div>;
  }

  return (
    <div>
      <div className="view-header">
        <div>
          <h1 className="view-title">Functions & Symbols</h1>
          <p className="view-subtitle">
            Classes, functions, methods, interfaces, and route handlers with extraction confidence and source links.
          </p>
        </div>

        <div className="row-flex">
          <input
            aria-label="Filter symbols"
            className="input"
            style={{ width: 220 }}
            placeholder="Filter by name or file..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select
            aria-label="Symbol type filter"
            className="select"
            style={{ width: 160 }}
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
          >
            <option value="all">All Types</option>
            <option value="class">Class</option>
            <option value="function">Function</option>
            <option value="method">Method</option>
            <option value="route_handler">Route Handler</option>
            <option value="interface">Interface</option>
            <option value="module">Module</option>
          </select>
        </div>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}

      <div className="card">
        {loading ? (
          <div>Loading symbols…</div>
        ) : filtered.length === 0 ? (
          <div style={{ color: 'var(--text-muted)' }}>
            No symbols match the current filter. Run Code Intelligence analysis if not yet analyzed.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Symbol</th>
                  <th>Type</th>
                  <th>Parameters / Signature</th>
                  <th>Location</th>
                  <th>Extraction Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((sym) => {
                  const paramsText = sym.parameters?.length
                    ? sym.parameters
                        .map((p) =>
                          p.type_annotation ? `${p.name}: ${p.type_annotation}` : p.name,
                        )
                        .join(', ')
                    : null;
                  return (
                    <tr key={sym.id}>
                      <td>
                        <div className="row-flex">
                          <Code2 size={14} color="#38bdf8" />
                          <strong className="mono">{sym.qualified_name || sym.name}</strong>
                          {sym.is_async === 1 && <Badge tone="info">async</Badge>}
                          {sym.is_exported === 1 && <Badge tone="muted">exported</Badge>}
                        </div>
                      </td>
                      <td className="mono">{sym.symbol_type}</td>
                      <td className="mono" style={{ color: 'var(--text-secondary)' }}>
                        {sym.signature || (paramsText ? `(${paramsText})` : '()')}
                      </td>
                      <td className="mono">
                        {sym.relative_path || sym.source_file_id}:{sym.start_line}-{sym.end_line}
                      </td>
                      <td>
                        <Badge
                          tone={
                            sym.extraction_status === 'parser_confirmed'
                              ? 'success'
                              : sym.extraction_status === 'partial'
                                ? 'warning'
                                : 'muted'
                          }
                        >
                          {sym.extraction_status}
                        </Badge>
                      </td>
                      <td>
                        {sym.relative_path ? (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => onJumpToSource(sym.relative_path!, sym.start_line)}
                          >
                            <ExternalLink size={12} /> Source
                          </button>
                        ) : (
                          <span style={{ color: 'var(--text-muted)' }}>—</span>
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
    </div>
  );
};
