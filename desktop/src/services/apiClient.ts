import type {
  AcquireResponse,
  AdvisoryFreshness,
  AgentAccessProfileDTO,
  AgentAuditReportDTO,
  AnalysisStage,
  ApiEndpointDTO,
  ApiErrorPayload,
  ArtifactViewResponse,
  AuditNoteDTO,
  AuditNoteType,
  AuthDiffGroupDTO,
  BackgroundTaskDTO,
  CodeSymbolDTO,
  CreateManualFindingInput,
  DependencyAdvisoryDTO,
  DependencyDTO,
  EndpointObservationDTO,
  FindingDTO,
  FindingStatus,
  FrontendRouteDTO,
  LiveAcquireRequest,
  ObservedRequestDTO,
  OriginType,
  ProjectSummary,
  ProjectVersion,
  SearchHitDTO,
  SourceAcquireRequest,
  SymbolRelationshipDTO,
  TreeNodeDTO,
} from '../types/api';

export class PhoenixApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: Record<string, unknown> | null;

  constructor(
    status: number,
    code: string,
    message: string,
    details: Record<string, unknown> | null = null,
  ) {
    super(message);
    this.name = 'PhoenixApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export interface ApiClientConfig {
  baseUrl: string;
  token: string;
  fetchImpl?: typeof fetch;
}

export class PhoenixApiClient {
  private baseUrl: string;
  private token: string;
  private ipcHasToken = false;
  private readonly hasCustomFetch: boolean;
  private readonly fetchImpl: typeof fetch;

  constructor(config: ApiClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/+$/, '');
    this.token = config.token;
    this.hasCustomFetch = Boolean(config.fetchImpl);
    this.fetchImpl = config.fetchImpl ?? ((...args) => globalThis.fetch(...args));
  }

  private usesIpcProxy(): boolean {
    return (
      !this.hasCustomFetch &&
      typeof window !== 'undefined' &&
      typeof window.phoenixBridge?.apiRequest === 'function'
    );
  }

  updateConnection(baseUrl: string, token: string, ipcHasToken = false): void {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.token = token;
    this.ipcHasToken = ipcHasToken || token.length > 0;
  }

  getBaseUrl(): string {
    return this.baseUrl;
  }

  hasToken(): boolean {
    return this.token.length > 0 || (this.usesIpcProxy() && this.ipcHasToken);
  }

  private async request<T>(
    path: string,
    init: RequestInit = {},
    authenticated = true,
  ): Promise<T> {
    let status: number;
    let ok: boolean;
    let text: string;

    if (this.usesIpcProxy()) {
      const headers: Record<string, string> = {};
      if (init.headers) {
        new Headers(init.headers).forEach((value, key) => {
          headers[key] = value;
        });
      }
      if (init.body !== undefined && !headers['Content-Type'] && !headers['content-type']) {
        headers['Content-Type'] = 'application/json';
      }

      const proxyRes = await window.phoenixBridge!.apiRequest({
        path,
        method: init.method ?? 'GET',
        headers,
        body: typeof init.body === 'string' ? init.body : undefined,
        authenticated,
      });
      status = proxyRes.status;
      ok = proxyRes.ok;
      text = proxyRes.bodyText;
    } else {
      if (!this.baseUrl) {
        throw new PhoenixApiError(0, 'no_backend_url', 'Backend API URL is not configured.');
      }

      const headers = new Headers(init.headers);
      if (init.body !== undefined && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }
      if (authenticated) {
        if (!this.token) {
          throw new PhoenixApiError(401, 'missing_token', 'Session token is not available.');
        }
        headers.set('X-Phoenix-Token', this.token);
      }

      const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        ...init,
        headers,
      });
      status = response.status;
      ok = response.ok;
      text = await response.text();
    }

    let parsed: unknown = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = null;
      }
    }

    if (!ok) {
      const payload = parsed as Partial<ApiErrorPayload> | null;
      if (payload?.error?.message) {
        throw new PhoenixApiError(
          status,
          payload.error.code || 'api_error',
          payload.error.message,
          payload.error.details ?? null,
        );
      }
      throw new PhoenixApiError(
        status,
        'http_error',
        `Request failed with status ${status}`,
      );
    }

    return parsed as T;
  }

  health(): Promise<{ status: string; version: string }> {
    return this.request('/api/health', { method: 'GET' }, false);
  }

  shutdown(): Promise<{ status: string }> {
    return this.request('/api/shutdown', { method: 'POST' });
  }

  listProjects(): Promise<{ projects: ProjectSummary[] }> {
    return this.request('/api/projects', { method: 'GET' });
  }

  createProject(input: {
    name: string;
    description?: string | null;
    origin_type: OriginType;
  }): Promise<ProjectSummary> {
    return this.request('/api/projects', {
      method: 'POST',
      body: JSON.stringify(input),
    });
  }

  getProject(
    projectId: string,
  ): Promise<{ project: ProjectSummary; versions: ProjectVersion[] }> {
    return this.request(`/api/projects/${encodeURIComponent(projectId)}`, { method: 'GET' });
  }

  deleteProject(projectId: string): Promise<{ status: string }> {
    return this.request(`/api/projects/${encodeURIComponent(projectId)}`, { method: 'DELETE' });
  }

  acquireSource(projectId: string, input: SourceAcquireRequest): Promise<AcquireResponse> {
    return this.request(`/api/projects/${encodeURIComponent(projectId)}/acquire/source`, {
      method: 'POST',
      body: JSON.stringify(input),
    });
  }

  acquireLive(projectId: string, input: LiveAcquireRequest): Promise<AcquireResponse> {
    return this.request(`/api/projects/${encodeURIComponent(projectId)}/acquire/live`, {
      method: 'POST',
      body: JSON.stringify(input),
    });
  }

  getTree(
    projectId: string,
    versionId: string,
  ): Promise<{ version: ProjectVersion; tree: TreeNodeDTO[] }> {
    return this.request(
      `/api/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(versionId)}/tree`,
      { method: 'GET' },
    );
  }

  getArtifact(
    projectId: string,
    versionId: string,
    params: {
      path: string;
      view?: 'original' | 'beautified';
      start_line?: number;
      end_line?: number;
    },
  ): Promise<ArtifactViewResponse> {
    const query = new URLSearchParams();
    query.set('path', params.path);
    query.set('view', params.view ?? 'original');
    query.set('start_line', String(params.start_line ?? 1));
    query.set('end_line', String(params.end_line ?? 500));
    return this.request(
      `/api/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(versionId)}/artifact?${query.toString()}`,
      { method: 'GET' },
    );
  }

  searchVersion(
    projectId: string,
    versionId: string,
    q: string,
    limit = 50,
  ): Promise<{ results: SearchHitDTO[] }> {
    const query = new URLSearchParams({ q, limit: String(limit) });
    return this.request(
      `/api/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(versionId)}/search?${query.toString()}`,
      { method: 'GET' },
    );
  }

  analyzeVersion(
    projectId: string,
    versionId: string,
    stages: AnalysisStage[] = ['code', 'endpoints', 'security', 'dependencies'],
  ): Promise<{ task_id: string }> {
    return this.request(
      `/api/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(versionId)}/analyze`,
      {
        method: 'POST',
        body: JSON.stringify({ stages }),
      },
    );
  }

  getSymbols(
    projectId: string,
    versionId: string,
  ): Promise<{ symbols: CodeSymbolDTO[]; relationships: SymbolRelationshipDTO[] }> {
    return this.request(
      `/api/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(versionId)}/symbols`,
      { method: 'GET' },
    );
  }

  getCallGraph(
    projectId: string,
    versionId: string,
  ): Promise<{ symbols: CodeSymbolDTO[]; relationships: SymbolRelationshipDTO[] }> {
    return this.request(
      `/api/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(versionId)}/call-graph`,
      { method: 'GET' },
    );
  }

  getEndpoints(projectId: string, versionId: string): Promise<{
    frontend_routes: FrontendRouteDTO[];
    api_endpoints: ApiEndpointDTO[];
    observed_requests: ObservedRequestDTO[];
    correlations: EndpointObservationDTO[];
  }> {
    return this.request(
      `/api/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(versionId)}/endpoints`,
      { method: 'GET' },
    );
  }

  getAuthDiff(
    projectId: string,
    versionId: string,
  ): Promise<{ groups: AuthDiffGroupDTO[] }> {
    return this.request(
      `/api/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(versionId)}/auth-diff`,
      { method: 'GET' },
    );
  }

  getFindings(projectId: string, versionId: string): Promise<{ findings: FindingDTO[] }> {
    return this.request(
      `/api/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(versionId)}/findings`,
      { method: 'GET' },
    );
  }

  createManualFinding(
    projectId: string,
    versionId: string,
    input: CreateManualFindingInput,
  ): Promise<FindingDTO> {
    return this.request(
      `/api/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(versionId)}/findings`,
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
    );
  }

  updateFindingStatus(
    findingId: string,
    input: { status: FindingStatus; verification_notes?: string | null },
  ): Promise<FindingDTO> {
    return this.request(`/api/findings/${encodeURIComponent(findingId)}`, {
      method: 'PATCH',
      body: JSON.stringify(input),
    });
  }

  addFindingNote(
    findingId: string,
    input: { note_type: AuditNoteType; content: string },
  ): Promise<AuditNoteDTO> {
    return this.request(`/api/findings/${encodeURIComponent(findingId)}/notes`, {
      method: 'POST',
      body: JSON.stringify(input),
    });
  }

  getDependencies(projectId: string, versionId: string): Promise<{
    dependencies: DependencyDTO[];
    advisories: DependencyAdvisoryDTO[];
    freshness: AdvisoryFreshness;
  }> {
    return this.request(
      `/api/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(versionId)}/dependencies`,
      { method: 'GET' },
    );
  }

  generateReport(
    projectId: string,
    versionId: string,
    format: 'markdown' | 'json',
  ): Promise<{ report_path: string; content: string }> {
    return this.request(
      `/api/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(versionId)}/reports`,
      {
        method: 'POST',
        body: JSON.stringify({ format }),
      },
    );
  }

  runAgentInspection(
    projectId: string,
    versionId: string,
  ): Promise<AgentAuditReportDTO> {
    return this.request(
      `/api/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(versionId)}/agent/inspect`,
      { method: 'POST' },
    );
  }

  getMcpProfiles(projectId: string): Promise<{ profiles: AgentAccessProfileDTO[] }> {
    return this.request(`/api/projects/${encodeURIComponent(projectId)}/mcp-profiles`, {
      method: 'GET',
    });
  }

  updateMcpProfile(
    projectId: string,
    input: {
      enabled: boolean;
      access_mode: 'read_only';
      allowed_tools?: string[] | null;
    },
  ): Promise<AgentAccessProfileDTO> {
    return this.request(`/api/projects/${encodeURIComponent(projectId)}/mcp-profiles`, {
      method: 'PUT',
      body: JSON.stringify(input),
    });
  }

  listTasks(): Promise<{ tasks: BackgroundTaskDTO[] }> {
    return this.request('/api/tasks', { method: 'GET' });
  }

  getTask(taskId: string): Promise<BackgroundTaskDTO> {
    return this.request(`/api/tasks/${encodeURIComponent(taskId)}`, { method: 'GET' });
  }

  cancelTask(taskId: string): Promise<BackgroundTaskDTO> {
    return this.request(`/api/tasks/${encodeURIComponent(taskId)}/cancel`, { method: 'POST' });
  }
}
