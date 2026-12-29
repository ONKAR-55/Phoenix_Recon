import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ProjectExplorerView } from '../src/views/ProjectExplorerView';
import type { PhoenixApiClient } from '../src/services/apiClient';
import type { ProjectSummary, ProjectVersion, TreeNodeDTO } from '../src/types/api';

const mockProject: ProjectSummary = {
  id: 'proj-1',
  name: 'Target Web App',
  description: null,
  origin_type: 'live_web',
  primary_target: 'http://127.0.0.1:9000',
  storage_path: 'projects/proj-1',
  default_branch: null,
  default_version_id: 'ver-1',
  status: 'active',
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
  deleted_at: null,
};

const mockVersion: ProjectVersion = {
  id: 'ver-1',
  project_id: 'proj-1',
  version_number: 1,
  label: 'initial',
  origin_type: 'live_web',
  source_revision: null,
  manifest_path: null,
  content_fingerprint: null,
  completeness_status: 'complete',
  created_at: '2026-12-29T00:00:00Z',
  created_by_run_id: null,
};

const mockTree: TreeNodeDTO[] = [
  {
    name: 'assets',
    path: 'assets',
    node_type: 'directory',
    artifact_id: null,
    artifact_type: null,
    provenance_type: null,
    language: null,
    has_beautified: false,
    deobfuscated_relative_path: null,
    source_map_exposed: false,
    source_map_status: null,
    children: [
      {
        name: 'scripts',
        path: 'assets/scripts',
        node_type: 'directory',
        artifact_id: null,
        artifact_type: null,
        provenance_type: null,
        language: null,
        has_beautified: false,
        deobfuscated_relative_path: null,
        source_map_exposed: false,
        source_map_status: null,
        children: [
          {
            name: 'app.min.js',
            path: 'assets/scripts/app.min.js',
            node_type: 'file',
            artifact_id: 'art-1',
            artifact_type: 'javascript',
            provenance_type: 'downloaded',
            language: 'javascript',
            has_beautified: true,
            deobfuscated_relative_path: 'derived/deobfuscated/assets/scripts/app.min.js',
            source_map_exposed: true,
            source_map_status: 'retrieved_valid',
            children: [],
          },
        ],
      },
    ],
  },
];

describe('ProjectExplorerView', () => {
  it('renders tree, toggles Original vs Beautified, and jumps from FTS5 search', async () => {
    const user = userEvent.setup();

    const getArtifact = vi.fn().mockImplementation(async (_p, _v, params) => {
      if (params.view === 'beautified') {
        return {
          artifact: {
            id: 'art-1',
            project_id: 'proj-1',
            project_version_id: 'ver-1',
            artifact_type: 'javascript',
            provenance_type: 'downloaded',
            relative_path: 'assets/scripts/app.min.js',
            deobfuscated_relative_path: 'derived/deobfuscated/assets/scripts/app.min.js',
            original_url: 'http://127.0.0.1:9000/static/js/app.min.js',
            mime_type: 'application/javascript',
            size_bytes: 120,
            sha256: 'abc',
            http_status: 200,
            source_map_url: '/static/js/app.min.js.map',
            source_map_exposed: 1,
            source_map_status: 'retrieved_valid',
            created_at: '2026-12-29T00:00:00Z',
          },
          content: 'function checkout() {\n  return fetch("/api/orders/checkout");\n}',
          is_beautified: true,
          total_lines: 3,
          truncated: false,
        };
      }
      return {
        artifact: {
          id: 'art-1',
          project_id: 'proj-1',
          project_version_id: 'ver-1',
          artifact_type: 'javascript',
          provenance_type: 'downloaded',
          relative_path: 'assets/scripts/app.min.js',
          deobfuscated_relative_path: 'derived/deobfuscated/assets/scripts/app.min.js',
          original_url: 'http://127.0.0.1:9000/static/js/app.min.js',
          mime_type: 'application/javascript',
          size_bytes: 90,
          sha256: 'abc',
          http_status: 200,
          source_map_url: '/static/js/app.min.js.map',
          source_map_exposed: 1,
          source_map_status: 'retrieved_valid',
          created_at: '2026-12-29T00:00:00Z',
        },
        content: 'function checkout(){return fetch("/api/orders/checkout");}',
        is_beautified: false,
        total_lines: 1,
        truncated: false,
      };
    });

    const mockApi = {
      getTree: vi.fn().mockResolvedValue({ version: mockVersion, tree: mockTree }),
      getArtifact,
      searchVersion: vi.fn().mockResolvedValue({
        results: [
          {
            entity_type: 'artifact',
            entity_id: 'art-1',
            path_or_route: 'assets/scripts/app.min.js',
            symbol_or_title: 'checkout',
            excerpt: 'Matched line 1: checkout',
          },
        ],
      }),
    } as unknown as PhoenixApiClient;

    render(
      <ProjectExplorerView api={mockApi} project={mockProject} version={mockVersion} />,
    );

    // Expand directory assets/scripts
    const scriptsDir = await screen.findByRole('button', { name: /scripts/i });
    await user.click(scriptsDir);

    const fileBtn = await screen.findByRole('button', { name: /app\.min\.js/i });
    await user.click(fileBtn);

    await waitFor(() => {
      expect(getArtifact).toHaveBeenCalledWith('proj-1', 'ver-1', {
        path: 'assets/scripts/app.min.js',
        view: 'original',
        start_line: 1,
        end_line: 800,
      });
    });

    expect(await screen.findByText('SourceMap: Valid')).toBeInTheDocument();

    const beautifiedBtn = screen.getByRole('button', { name: 'Beautified' });
    expect(beautifiedBtn).not.toBeDisabled();
    await user.click(beautifiedBtn);

    await waitFor(() => {
      expect(getArtifact).toHaveBeenCalledWith('proj-1', 'ver-1', {
        path: 'assets/scripts/app.min.js',
        view: 'beautified',
        start_line: 1,
        end_line: 800,
      });
    });

    // FTS5 search
    const searchInput = screen.getByLabelText('FTS5 code search');
    await user.type(searchInput, 'checkout');
    await user.click(screen.getByRole('button', { name: /search/i }));

    const jumpBtn = await screen.findByRole('button', { name: 'Jump' });
    await user.click(jumpBtn);

    await waitFor(() => {
      expect(getArtifact).toHaveBeenCalledTimes(3);
    });
  });

  it('renders Jump only for file-backed FTS5 hits and excludes finding/api_endpoint/frontend_route hits', async () => {
    const user = userEvent.setup();

    const getArtifact = vi.fn().mockResolvedValue({
      artifact: {
        id: 'art-1',
        project_id: 'proj-1',
        project_version_id: 'ver-1',
        artifact_type: 'javascript',
        provenance_type: 'downloaded',
        relative_path: 'assets/scripts/app.min.js',
        deobfuscated_relative_path: null,
        original_url: 'http://127.0.0.1:9000/static/js/app.min.js',
        mime_type: 'application/javascript',
        size_bytes: 90,
        sha256: 'abc',
        http_status: 200,
        source_map_url: null,
        source_map_exposed: 0,
        source_map_status: 'not_referenced',
        created_at: '2026-12-29T00:00:00Z',
      },
      content: 'function checkout(){return fetch("/api/orders/checkout");}',
      is_beautified: false,
      total_lines: 1,
      truncated: false,
    });

    const mockApi = {
      getTree: vi.fn().mockResolvedValue({ version: mockVersion, tree: mockTree }),
      getArtifact,
      searchVersion: vi.fn().mockResolvedValue({
        results: [
          {
            entity_type: 'artifact',
            entity_id: 'art-1',
            path_or_route: 'assets/scripts/app.min.js',
            symbol_or_title: 'app.min.js',
            excerpt: 'Matched line 1: checkout',
          },
          {
            entity_type: 'finding',
            entity_id: 'fnd-1',
            path_or_route: 'auth_bypass',
            symbol_or_title: 'Missing authorization check',
            excerpt: 'Checkout endpoint lacks role check',
          },
          {
            entity_type: 'api_endpoint',
            entity_id: 'ep-1',
            path_or_route: '/api/orders/checkout',
            symbol_or_title: 'POST /api/orders/checkout',
            excerpt: 'rest (inferred)',
          },
          {
            entity_type: 'frontend_route',
            entity_id: 'rt-1',
            path_or_route: '/checkout',
            symbol_or_title: 'spa_route route',
            excerpt: 'static_ast',
          },
        ],
      }),
    } as unknown as PhoenixApiClient;

    render(
      <ProjectExplorerView api={mockApi} project={mockProject} version={mockVersion} />,
    );

    const searchInput = screen.getByLabelText('FTS5 code search');
    await user.type(searchInput, 'checkout');
    await user.click(screen.getByRole('button', { name: /search/i }));

    expect(await screen.findByText('FTS5 Search Results (4)')).toBeInTheDocument();

    const jumpButtons = screen.getAllByRole('button', { name: 'Jump' });
    expect(jumpButtons).toHaveLength(1);

    const nonFileLabels = screen.getAllByText('Non-file index hit');
    expect(nonFileLabels).toHaveLength(3);

    await user.click(jumpButtons[0]);

    await waitFor(() => {
      expect(getArtifact).toHaveBeenCalledTimes(1);
    });
    expect(getArtifact).toHaveBeenCalledWith('proj-1', 'ver-1', {
      path: 'assets/scripts/app.min.js',
      view: 'original',
      start_line: 1,
      end_line: 800,
    });
  });
});
