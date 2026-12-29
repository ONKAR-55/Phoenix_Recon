import React, { useEffect, useMemo, useState } from 'react';
import { GitFork, ExternalLink } from 'lucide-react';
import type { PhoenixApiClient } from '../services/apiClient';
import type {
  CodeSymbolDTO,
  ProjectSummary,
  ProjectVersion,
  SymbolRelationshipDTO,
} from '../types/api';
import { Badge } from '../components/Badges';

interface CallGraphViewProps {
  api: PhoenixApiClient;
  project: ProjectSummary | null;
  version: ProjectVersion | null;
  onJumpToSource: (path: string, line?: number) => void;
}

export const CallGraphView: React.FC<CallGraphViewProps> = ({
  api,
  project,
  version,
  onJumpToSource,
}) => {
  const [symbols, setSymbols] = useState<CodeSymbolDTO[]>([]);
  const [relationships, setRelationships] = useState<SymbolRelationshipDTO[]>([]);
  const [selectedSymbolId, setSelectedSymbolId] = useState<string | null>(null);
  const [resolutionFilter, setResolutionFilter] = useState<string>('all');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!project || !version) {
      setSymbols([]);
      setRelationships([]);
      return;
    }
    setLoading(true);
    setError(null);
    void api
      .getCallGraph(project.id, version.id)
      .then((res) => {
        setSymbols(res.symbols);
        setRelationships(res.relationships);
        if (res.symbols.length > 0) {
          setSelectedSymbolId(res.symbols[0].id);
        }
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load call graph.'))
      .finally(() => setLoading(false));
  }, [api, project, version]);

  const symbolMap = useMemo(() => {
    const map = new Map<string, CodeSymbolDTO>();
    for (const s of symbols) map.set(s.id, s);
    return map;
  }, [symbols]);

  const filteredRelationships = useMemo(() => {
    return relationships.filter((rel) => {
      if (resolutionFilter !== 'all' && rel.resolution_status !== resolutionFilter) return false;
      if (!selectedSymbolId) return true;
      return rel.from_symbol_id === selectedSymbolId || rel.to_symbol_id === selectedSymbolId;
    });
  }, [relationships, resolutionFilter, selectedSymbolId]);

  // Compute compact SVG node coordinates for top connected symbols
  const svgLayout = useMemo(() => {
    const visibleSymbols = symbols.slice(0, 14);
    const positions = new Map<string, { x: number; y: number }>();
    const cols = 3;
    visibleSymbols.forEach((sym, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      positions.set(sym.id, {
        x: 110 + col * 240,
        y: 50 + row * 72,
      });
    });
    const edges = relationships
      .filter((r) => r.to_symbol_id && positions.has(r.from_symbol_id) && positions.has(r.to_symbol_id))
      .slice(0, 24);
    const height = Math.max(240, Math.ceil(visibleSymbols.length / cols) * 72 + 40);
    return { visibleSymbols, positions, edges, height };
  }, [symbols, relationships]);

  if (!project || !version) {
    return <div className="card">Select a project and version to inspect call relationships.</div>;
  }

  return (
    <div>
      <div className="view-header">
        <div>
          <h1 className="view-title">Call Graph</h1>
          <p className="view-subtitle">
            Caller-callee, import, and route-handler relationships with explicit resolution certainty.
          </p>
        </div>

        <div className="row-flex">
          <select
            aria-label="Filter by resolution status"
            className="select"
            style={{ width: 190 }}
            value={resolutionFilter}
            onChange={(e) => setResolutionFilter(e.target.value)}
          >
            <option value="all">All Resolution States</option>
            <option value="resolved">Resolved</option>
            <option value="partial">Partially Resolved</option>
            <option value="unresolved">Unresolved</option>
          </select>
          {selectedSymbolId && (
            <button
              type="button"
              className="btn"
              onClick={() => setSelectedSymbolId(null)}
            >
              Show All Edges
            </button>
          )}
        </div>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}

      {loading ? (
        <div className="card">Loading call graph…</div>
      ) : (
        <>
          <div className="card" style={{ marginBottom: 14 }}>
            <div className="space-between" style={{ marginBottom: 8 }}>
              <strong className="row-flex">
                <GitFork size={14} /> Interactive Relationship Graph
              </strong>
              <span style={{ color: 'var(--text-muted)', fontSize: 12 }}>
                Click any node to filter caller/callee edges
              </span>
            </div>

            {svgLayout.visibleSymbols.length === 0 ? (
              <div style={{ color: 'var(--text-muted)' }}>No symbols indexed yet.</div>
            ) : (
              <div style={{ overflowX: 'auto' }}>
                <svg
                  width={760}
                  height={svgLayout.height}
                  style={{ background: '#090d14', borderRadius: 6, border: '1px solid var(--border-subtle)' }}
                  role="img"
                  aria-label="Symbol call graph SVG"
                >
                  <defs>
                    <marker
                      id="arrow"
                      markerWidth="8"
                      markerHeight="8"
                      refX="7"
                      refY="3"
                      orient="auto"
                    >
                      <path d="M0,0 L0,6 L7,3 z" fill="#64748b" />
                    </marker>
                  </defs>

                  {svgLayout.edges.map((edge) => {
                    const from = svgLayout.positions.get(edge.from_symbol_id)!;
                    const to = svgLayout.positions.get(edge.to_symbol_id!)!;
                    const stroke =
                      edge.resolution_status === 'resolved'
                        ? '#38bdf8'
                        : edge.resolution_status === 'partial'
                          ? '#f59e0b'
                          : '#64748b';
                    return (
                      <line
                        key={edge.id}
                        x1={from.x}
                        y1={from.y}
                        x2={to.x}
                        y2={to.y}
                        stroke={stroke}
                        strokeWidth={1.5}
                        strokeDasharray={edge.resolution_status === 'resolved' ? undefined : '4 3'}
                        markerEnd="url(#arrow)"
                      />
                    );
                  })}

                  {svgLayout.visibleSymbols.map((sym) => {
                    const pos = svgLayout.positions.get(sym.id)!;
                    const isSelected = sym.id === selectedSymbolId;
                    return (
                      <g
                        key={sym.id}
                        transform={`translate(${pos.x - 90}, ${pos.y - 18})`}
                        style={{ cursor: 'pointer' }}
                        onClick={() => setSelectedSymbolId(sym.id)}
                      >
                        <rect
                          width={180}
                          height={36}
                          rx={6}
                          fill={isSelected ? '#1e2d45' : '#111722'}
                          stroke={isSelected ? '#38bdf8' : '#32415c'}
                          strokeWidth={isSelected ? 2 : 1}
                        />
                        <text
                          x={10}
                          y={16}
                          fill="#e6edf7"
                          fontSize={11}
                          fontFamily="monospace"
                        >
                          {sym.name.slice(0, 22)}
                        </text>
                        <text x={10} y={29} fill="#9fb0c7" fontSize={10}>
                          {sym.symbol_type}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
            )}
          </div>

          <div className="card">
            <h2 className="card-title">
              Relationships ({filteredRelationships.length})
            </h2>
            {filteredRelationships.length === 0 ? (
              <div style={{ color: 'var(--text-muted)' }}>No relationships matching selection.</div>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>From</th>
                      <th>Relationship</th>
                      <th>Target</th>
                      <th>Resolution</th>
                      <th>Line</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredRelationships.map((rel) => {
                      const fromSym = symbolMap.get(rel.from_symbol_id);
                      const toSym = rel.to_symbol_id ? symbolMap.get(rel.to_symbol_id) : undefined;
                      const resTone =
                        rel.resolution_status === 'resolved'
                          ? 'success'
                          : rel.resolution_status === 'partial'
                            ? 'warning'
                            : 'danger';
                      return (
                        <tr key={rel.id}>
                          <td className="mono">
                            <div className="row-flex">
                              <span>{fromSym?.name || rel.from_symbol_id}</span>
                              {fromSym?.relative_path && (
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  onClick={() =>
                                    onJumpToSource(fromSym.relative_path!, rel.line_number ?? fromSym.start_line)
                                  }
                                >
                                  <ExternalLink size={11} />
                                </button>
                              )}
                            </div>
                          </td>
                          <td>
                            <Badge tone="info">{rel.relationship_type}</Badge>
                          </td>
                          <td className="mono">
                            {toSym?.name || rel.target_name || rel.to_symbol_id || 'unknown'}
                          </td>
                          <td>
                            <Badge tone={resTone}>{rel.resolution_status}</Badge>
                          </td>
                          <td className="mono">{rel.line_number ?? '—'}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
};
