import React, { useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, FileCode2, Folder, Search } from 'lucide-react';
import type { PhoenixApiClient } from '../services/apiClient';
import type {
  ArtifactViewResponse,
  ProjectSummary,
  ProjectVersion,
  SearchHitDTO,
  TreeNodeDTO,
} from '../types/api';
import { ProvenanceBadge, SourceMapBadge } from '../components/Badges';
import { CodeViewer } from '../components/CodeViewer';

const NON_FILE_SEARCH_ENTITY_TYPES = new Set(['frontend_route', 'api_endpoint', 'finding']);
const FILE_BACKED_SEARCH_ENTITY_TYPES = new Set([
  'artifact',
  'source_file',
  'symbol',
  'code_symbol',
]);

function isFileBackedSearchHit(hit: SearchHitDTO): boolean {
  const targetPath = hit.path_or_route?.trim() ?? '';
  if (!targetPath || /^https?:\/\//i.test(targetPath) || targetPath.startsWith('/')) {
    return false;
  }
  if (NON_FILE_SEARCH_ENTITY_TYPES.has(hit.entity_type)) {
    return false;
  }
  if (FILE_BACKED_SEARCH_ENTITY_TYPES.has(hit.entity_type)) {
    return true;
  }
  return targetPath.startsWith('source/');
}

interface ProjectExplorerViewProps {
  api: PhoenixApiClient;
  project: ProjectSummary | null;
  version: ProjectVersion | null;
  initialJumpTarget?: { path: string; line?: number | null } | null;
  onJumpConsumed?: () => void;
}

export const ProjectExplorerView: React.FC<ProjectExplorerViewProps> = ({
  api,
  project,
  version,
  initialJumpTarget,
  onJumpConsumed,
}) => {
  const [tree, setTree] = useState<TreeNodeDTO[]>([]);
  const [expandedDirs, setExpandedDirs] = useState<Record<string, boolean>>({
    pages: true,
    assets: true,
    'source-maps': true,
    routes: true,
    'api-endpoints': true,
  });
  const [selectedNode, setSelectedNode] = useState<TreeNodeDTO | null>(null);
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<'original' | 'beautified'>('original');
  const [artifactResponse, setArtifactResponse] = useState<ArtifactViewResponse | null>(null);
  const [highlightLine, setHighlightLine] = useState<number | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchHits, setSearchHits] = useState<SearchHitDTO[] | null>(null);
  const [loadingTree, setLoadingTree] = useState(false);
  const [loadingFile, setLoadingFile] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!project || !version) {
      setTree([]);
      setSelectedNode(null);
      setSelectedPath(null);
      setArtifactResponse(null);
      return;
    }
    setLoadingTree(true);
    setError(null);
    void api
      .getTree(project.id, version.id)
      .then((res) => {
        setTree(res.tree);
        const nextExpanded: Record<string, boolean> = { ...expandedDirs };
        for (const root of res.tree) {
          if (root.node_type === 'directory') {
            nextExpanded[root.path] = true;
          }
        }
        setExpandedDirs(nextExpanded);
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : 'Failed to load project tree.');
      })
      .finally(() => setLoadingTree(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project?.id, version?.id]);

  const loadArtifact = async (
    path: string,
    mode: 'original' | 'beautified',
    line: number | null = null,
  ) => {
    if (!project || !version) return;
    setLoadingFile(true);
    setError(null);
    setSelectedPath(path);
    setViewMode(mode);
    setHighlightLine(line);
    try {
      const res = await api.getArtifact(project.id, version.id, {
        path,
        view: mode,
        start_line: 1,
        end_line: 800,
      });
      setArtifactResponse(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load artifact.');
    } finally {
      setLoadingFile(false);
    }
  };

  useEffect(() => {
    if (initialJumpTarget?.path && project && version) {
      void loadArtifact(initialJumpTarget.path, 'original', initialJumpTarget.line ?? null);
      onJumpConsumed?.();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialJumpTarget?.path, initialJumpTarget?.line, project?.id, version?.id]);

  const handleSelectFileNode = (node: TreeNodeDTO) => {
    setSelectedNode(node);
    void loadArtifact(node.path, 'original', null);
  };

  const handleToggleViewMode = (mode: 'original' | 'beautified') => {
    if (!selectedPath) return;
    void loadArtifact(selectedPath, mode, highlightLine);
  };

  const handleSearchSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!project || !version || !searchQuery.trim()) {
      setSearchHits(null);
      return;
    }
    setError(null);
    try {
      const res = await api.searchVersion(project.id, version.id, searchQuery.trim(), 50);
      setSearchHits(res.results);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Search failed.');
    }
  };

  const toggleDir = (dirPath: string) => {
    setExpandedDirs((prev) => ({ ...prev, [dirPath]: !prev[dirPath] }));
  };

  const renderTreeNodes = (nodes: TreeNodeDTO[], depth = 0): React.ReactNode =>
    nodes.map((node) => {
      if (node.node_type === 'directory') {
        const isOpen = !!expandedDirs[node.path];
        return (
          <div key={node.path}>
            <button
              type="button"
              className="tree-node-btn"
              style={{ paddingLeft: 6 + depth * 14 }}
              onClick={() => toggleDir(node.path)}
            >
              {isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
              <Folder size={14} color="#60a5fa" />
              <span className="mono">{node.name}</span>
            </button>
            {isOpen && node.children?.length > 0 && renderTreeNodes(node.children, depth + 1)}
          </div>
        );
      }

      const isSelected = selectedPath === node.path;
      return (
        <button
          key={node.path}
          type="button"
          className={`tree-node-btn ${isSelected ? 'selected' : ''}`}
          style={{ paddingLeft: 20 + depth * 14 }}
          onClick={() => handleSelectFileNode(node)}
        >
          <FileCode2 size={14} color="#94a3b8" />
          <span className="mono" style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis' }}>
            {node.name}
          </span>
          {node.has_beautified && (
            <span className="badge badge-info" title="Beautified view available">
              JS+
            </span>
          )}
        </button>
      );
    });

  if (!project || !version) {
    return (
      <div className="card">
        Select a project and version to inspect files in the Project Explorer.
      </div>
    );
  }

  const canBeautify =
    Boolean(selectedNode?.has_beautified) ||
    Boolean(artifactResponse?.artifact.deobfuscated_relative_path);

  const activeArtifact = artifactResponse?.artifact;

  return (
    <div>
      <div className="view-header">
        <div>
          <h1 className="view-title">Project Explorer</h1>
          <p className="view-subtitle">
            Browse code-editor hierarchy, provenance, source-map status, Original vs Beautified code, and FTS5 search.
          </p>
        </div>

        <form className="row-flex" onSubmit={handleSearchSubmit}>
          <input
            aria-label="FTS5 code search"
            className="input"
            style={{ width: 260 }}
            placeholder="FTS5 search code, routes, symbols..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          <button type="submit" className="btn btn-primary">
            <Search size={14} /> Search
          </button>
          {searchHits && (
            <button
              type="button"
              className="btn"
              onClick={() => {
                setSearchHits(null);
                setSearchQuery('');
              }}
            >
              Clear
            </button>
          )}
        </form>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}

      {searchHits && (
        <div className="card" style={{ marginBottom: 12 }}>
          <div className="space-between" style={{ marginBottom: 8 }}>
            <strong>FTS5 Search Results ({searchHits.length})</strong>
          </div>
          {searchHits.length === 0 ? (
            <div style={{ color: 'var(--text-muted)' }}>No matching entries in this version.</div>
          ) : (
            <div style={{ maxHeight: 170, overflowY: 'auto' }}>
              {searchHits.map((hit) => (
                <div
                  key={`${hit.entity_type}-${hit.entity_id}-${hit.path_or_route}`}
                  className="space-between"
                  style={{
                    padding: '6px 8px',
                    borderBottom: '1px solid var(--border-subtle)',
                  }}
                >
                  <div>
                    <span className="badge badge-muted" style={{ marginRight: 6 }}>
                      {hit.entity_type}
                    </span>
                    <span className="mono">{hit.path_or_route}</span>
                    {hit.symbol_or_title && (
                      <span style={{ color: 'var(--text-secondary)', marginLeft: 8 }}>
                        {hit.symbol_or_title}
                      </span>
                    )}
                    <div style={{ color: 'var(--text-muted)', fontSize: 11 }}>{hit.excerpt}</div>
                  </div>
                  {isFileBackedSearchHit(hit) ? (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        const lineMatch = hit.excerpt.match(/line\s+(\d+)/i);
                        const line = lineMatch ? Number(lineMatch[1]) : 1;
                        void loadArtifact(hit.path_or_route, 'original', line);
                      }}
                    >
                      Jump
                    </button>
                  ) : (
                    <span style={{ color: 'var(--text-muted)', fontSize: 11, whiteSpace: 'nowrap' }}>
                      Non-file index hit
                    </span>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      <div className="explorer-layout">
        <div className="tree-pane">
          <div className="code-toolbar">
            <strong>Files</strong>
            <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>
              {loadingTree ? 'Loading…' : `v${version.version_number}`}
            </span>
          </div>
          <div className="tree-scroll">
            {tree.length === 0 ? (
              <div style={{ color: 'var(--text-muted)', padding: 8 }}>No artifacts indexed yet.</div>
            ) : (
              renderTreeNodes(tree)
            )}
          </div>
        </div>

        <div className="code-pane">
          <div className="code-toolbar">
            <div className="row-flex">
              <span className="mono" style={{ fontWeight: 600 }}>
                {selectedPath || 'Select a file to inspect'}
              </span>
              {activeArtifact && <ProvenanceBadge provenance={activeArtifact.provenance_type} />}
              {activeArtifact && (
                <SourceMapBadge status={activeArtifact.source_map_status} />
              )}
            </div>

            <div className="row-flex" role="group" aria-label="Code view toggle">
              <button
                type="button"
                className={`btn btn-sm ${viewMode === 'original' ? 'btn-primary' : ''}`}
                disabled={!selectedPath}
                onClick={() => handleToggleViewMode('original')}
              >
                Original
              </button>
              <button
                type="button"
                className={`btn btn-sm ${viewMode === 'beautified' ? 'btn-primary' : ''}`}
                disabled={!selectedPath || !canBeautify}
                onClick={() => handleToggleViewMode('beautified')}
              >
                Beautified
              </button>
            </div>
          </div>

          {loadingFile ? (
            <div style={{ padding: 16, color: 'var(--text-secondary)' }}>Loading file content…</div>
          ) : artifactResponse ? (
            <>
              <CodeViewer
                content={artifactResponse.content}
                startLine={1}
                highlightLine={highlightLine}
              />
              {artifactResponse.truncated && (
                <div className="provenance-banner">
                  Preview truncated at {artifactResponse.total_lines} total lines.
                </div>
              )}
            </>
          ) : (
            <div style={{ padding: 20, color: 'var(--text-muted)' }}>
              Choose a file from the left tree (or jump from search/symbols/findings) to view syntax-highlighted source with line numbers.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
