import { describe, expect, it, vi } from 'vitest';
import { PhoenixApiClient, PhoenixApiError } from '../src/services/apiClient';

describe('PhoenixApiClient', () => {
  it('calls GET /api/health without X-Phoenix-Token', async () => {
    const mockFetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ status: 'ok', version: '1.0.0' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    const client = new PhoenixApiClient({
      baseUrl: 'http://127.0.0.1:8123/',
      token: 'secret-session-token',
      fetchImpl: mockFetch,
    });

    const health = await client.health();
    expect(health).toEqual({ status: 'ok', version: '1.0.0' });

    const [url, init] = mockFetch.mock.calls[0];
    expect(url).toBe('http://127.0.0.1:8123/api/health');
    const headers = init.headers as Headers;
    expect(headers.get('X-Phoenix-Token')).toBeNull();
  });

  it('attaches X-Phoenix-Token header to authenticated API calls', async () => {
    const mockFetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ projects: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    const client = new PhoenixApiClient({
      baseUrl: 'http://127.0.0.1:8123',
      token: 'ephemeral-token-xyz',
      fetchImpl: mockFetch,
    });

    await client.listProjects();
    const [url, init] = mockFetch.mock.calls[0];
    expect(url).toBe('http://127.0.0.1:8123/api/projects');
    const headers = init.headers as Headers;
    expect(headers.get('X-Phoenix-Token')).toBe('ephemeral-token-xyz');
  });

  it('rejects authenticated requests when session token is missing', async () => {
    const mockFetch = vi.fn();
    const client = new PhoenixApiClient({
      baseUrl: 'http://127.0.0.1:8123',
      token: '',
      fetchImpl: mockFetch,
    });

    await expect(client.listProjects()).rejects.toMatchObject({
      name: 'PhoenixApiError',
      status: 401,
      code: 'missing_token',
    });
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('parses structured error envelopes into PhoenixApiError', async () => {
    const mockFetch = vi.fn().mockImplementation(async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'scope_confirmation_required',
            message: 'Authorization confirmation is mandatory.',
            details: { field: 'authorization_confirmed' },
          },
        }),
        { status: 400, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const client = new PhoenixApiClient({
      baseUrl: 'http://127.0.0.1:8123',
      token: 'token-123',
      fetchImpl: mockFetch,
    });

    await expect(client.shutdown()).rejects.toBeInstanceOf(PhoenixApiError);
    await expect(client.shutdown()).rejects.toMatchObject({
      status: 400,
      code: 'scope_confirmation_required',
      message: 'Authorization confirmation is mandatory.',
      details: { field: 'authorization_confirmed' },
    });
  });

  it('encodes artifact query parameters accurately', async () => {
    const mockFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          artifact: { id: 'art-1', relative_path: 'assets/scripts/app.min.js' },
          content: 'console.log(1);',
          is_beautified: true,
          total_lines: 1,
          truncated: false,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const client = new PhoenixApiClient({
      baseUrl: 'http://127.0.0.1:8123',
      token: 'token-123',
      fetchImpl: mockFetch,
    });

    await client.getArtifact('proj-1', 'ver-1', {
      path: 'assets/scripts/app.min.js',
      view: 'beautified',
      start_line: 10,
      end_line: 200,
    });

    const [url] = mockFetch.mock.calls[0];
    expect(url).toContain('/api/projects/proj-1/versions/ver-1/artifact?');
    expect(url).toContain('path=assets%2Fscripts%2Fapp.min.js');
    expect(url).toContain('view=beautified');
    expect(url).toContain('start_line=10');
    expect(url).toContain('end_line=200');
  });

  it('routes requests via window.phoenixBridge.apiRequest when Electron IPC bridge is present', async () => {
    const originalBridge = window.phoenixBridge;
    const apiRequest = vi.fn().mockImplementation(async (req) => {
      if (req.path === '/api/health') {
        return {
          status: 200,
          ok: true,
          bodyText: JSON.stringify({ status: 'ok', version: '1.0.0' }),
        };
      }
      if (req.path === '/api/projects' && req.method === 'POST') {
        return {
          status: 201,
          ok: true,
          bodyText: JSON.stringify({
            id: 'proj-ipc',
            name: 'Electron IPC Project',
            origin_type: 'live_web',
          }),
        };
      }
      return {
        status: 403,
        ok: false,
        bodyText: JSON.stringify({
          error: { code: 'invalid_token', message: 'Forbidden', details: null },
        }),
      };
    });

    window.phoenixBridge = {
      getConnectionInfo: vi.fn().mockResolvedValue({
        apiUrl: 'http://127.0.0.1:9123',
        hasToken: true,
        usesIpcProxy: true,
        mode: 'managed-python',
        platform: 'win32',
      }),
      apiRequest,
      selectDirectory: vi.fn(),
      selectZipFile: vi.fn(),
      saveReportDialog: vi.fn(),
    };

    try {
      const client = new PhoenixApiClient({ baseUrl: '', token: '' });
      client.updateConnection('http://127.0.0.1:9123', '', true);
      expect(client.hasToken()).toBe(true);

      const health = await client.health();
      expect(health).toEqual({ status: 'ok', version: '1.0.0' });
      expect(apiRequest).toHaveBeenCalledWith({
        path: '/api/health',
        method: 'GET',
        headers: {},
        body: undefined,
        authenticated: false,
      });

      const created = await client.createProject({
        name: 'Electron IPC Project',
        origin_type: 'live_web',
      });
      expect(created.id).toBe('proj-ipc');
      expect(apiRequest).toHaveBeenLastCalledWith({
        path: '/api/projects',
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'Electron IPC Project', origin_type: 'live_web' }),
        authenticated: true,
      });

      await expect(client.listProjects()).rejects.toMatchObject({
        status: 403,
        code: 'invalid_token',
        message: 'Forbidden',
      });
    } finally {
      window.phoenixBridge = originalBridge;
    }
  });
});
