import { app, BrowserWindow, dialog, ipcMain, session } from 'electron';
import { ChildProcess, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

interface InternalConnectionInfo {
  apiUrl: string;
  token: string;
  mode: 'managed-python' | 'external-env';
  platform: string;
}

interface PublicConnectionInfo {
  apiUrl: string;
  hasToken: boolean;
  usesIpcProxy: boolean;
  mode: 'managed-python' | 'external-env';
  platform: string;
}

interface ApiProxyRequest {
  path: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  authenticated?: boolean;
}

interface ApiProxyResponse {
  status: number;
  ok: boolean;
  headers: Record<string, string>;
  bodyText: string;
}

interface SaveReportDialogInput {
  defaultName: string;
  content: string;
  format: 'markdown' | 'json';
}

let mainWindow: BrowserWindow | null = null;
let backendProcess: ChildProcess | null = null;
let connectionInfo: InternalConnectionInfo = {
  apiUrl: process.env.PHOENIX_API_URL || '',
  token: process.env.PHOENIX_API_TOKEN || '',
  mode: process.env.PHOENIX_API_URL ? 'external-env' : 'managed-python',
  platform: process.platform,
};
let isShuttingDown = false;
let backendReadyPromise: Promise<InternalConnectionInfo> | null = null;

function resolveRepoRoot(): string {
  // dist-electron/main.js -> desktop -> repoRoot
  return path.resolve(__dirname, '..', '..');
}

function resolvePythonExecutable(repoRoot: string): string {
  if (process.platform === 'win32') {
    const winVenv = path.join(repoRoot, '.venv', 'Scripts', 'python.exe');
    if (fs.existsSync(winVenv)) {
      return winVenv;
    }
    return 'python';
  }
  const posixVenv = path.join(repoRoot, '.venv', 'bin', 'python');
  if (fs.existsSync(posixVenv)) {
    return posixVenv;
  }
  return 'python3';
}

function parseHandshakeLine(line: string): { apiUrl?: string; token?: string } | null {
  const trimmed = line.trim();
  if (!trimmed) return null;

  const jsonCandidate = trimmed.startsWith('PHOENIX_HANDSHAKE:')
    ? trimmed.slice('PHOENIX_HANDSHAKE:'.length).trim()
    : trimmed;

  if (jsonCandidate.startsWith('{') && jsonCandidate.endsWith('}')) {
    try {
      const parsed = JSON.parse(jsonCandidate) as Record<string, unknown>;
      const urlValue =
        typeof parsed.api_url === 'string'
          ? parsed.api_url
          : typeof parsed.url === 'string'
            ? parsed.url
            : undefined;
      const tokenValue =
        typeof parsed.token === 'string'
          ? parsed.token
          : typeof parsed.session_token === 'string'
            ? parsed.session_token
            : undefined;
      if (urlValue || tokenValue) {
        return { apiUrl: urlValue, token: tokenValue };
      }
    } catch {
      // Ignore non-JSON stdout lines
    }
  }

  const urlMatch = trimmed.match(/https?:\/\/127\.0\.0\.1:\d+/i);
  const tokenMatch = trimmed.match(/(?:token|X-Phoenix-Token)\s*[:=]\s*([A-Za-z0-9_-]{16,})/i);
  if (urlMatch || tokenMatch) {
    return {
      apiUrl: urlMatch ? urlMatch[0] : undefined,
      token: tokenMatch ? tokenMatch[1] : undefined,
    };
  }
  return null;
}

function startPythonBackend(): Promise<InternalConnectionInfo> {
  if (process.env.PHOENIX_API_URL) {
    connectionInfo = {
      apiUrl: process.env.PHOENIX_API_URL.replace(/\/+$/, ''),
      token: process.env.PHOENIX_API_TOKEN || '',
      mode: 'external-env',
      platform: process.platform,
    };
    return Promise.resolve(connectionInfo);
  }

  if (backendReadyPromise) {
    return backendReadyPromise;
  }

  const repoRoot = resolveRepoRoot();
  const pythonBin = resolvePythonExecutable(repoRoot);

  backendReadyPromise = new Promise<InternalConnectionInfo>((resolve) => {
    let resolved = false;
    let discoveredUrl = '';
    let discoveredToken = '';
    let stdoutBuffer = '';

    const child = spawn(pythonBin, ['-m', 'backend.api.server'], {
      cwd: repoRoot,
      env: {
        ...process.env,
        PYTHONUNBUFFERED: '1',
        PHOENIX_API_HOST: process.env.PHOENIX_API_HOST || '127.0.0.1',
        PHOENIX_API_PORT: process.env.PHOENIX_API_PORT || '0',
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    backendProcess = child;

    const finishHandshake = (info: InternalConnectionInfo) => {
      if (!resolved) {
        resolved = true;
        connectionInfo = info;
        resolve(info);
      }
    };

    const timeout = setTimeout(() => {
      finishHandshake({
        apiUrl: discoveredUrl,
        token: discoveredToken,
        mode: 'managed-python',
        platform: process.platform,
      });
    }, 10000);

    child.stdout?.on('data', (chunk: Buffer) => {
      stdoutBuffer += chunk.toString('utf8');
      const lines = stdoutBuffer.split(/\r?\n/);
      stdoutBuffer = lines.pop() ?? '';
      for (const line of lines) {
        const parsed = parseHandshakeLine(line);
        if (parsed?.apiUrl) discoveredUrl = parsed.apiUrl.replace(/\/+$/, '');
        if (parsed?.token) discoveredToken = parsed.token;
        if (discoveredUrl && discoveredToken) {
          clearTimeout(timeout);
          finishHandshake({
            apiUrl: discoveredUrl,
            token: discoveredToken,
            mode: 'managed-python',
            platform: process.platform,
          });
        }
      }
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      const parsed = parseHandshakeLine(text);
      if (parsed?.apiUrl && !discoveredUrl) discoveredUrl = parsed.apiUrl.replace(/\/+$/, '');
      if (parsed?.token && !discoveredToken) discoveredToken = parsed.token;
      if (discoveredUrl && discoveredToken) {
        clearTimeout(timeout);
        finishHandshake({
          apiUrl: discoveredUrl,
          token: discoveredToken,
          mode: 'managed-python',
          platform: process.platform,
        });
      }
    });

    child.on('exit', () => {
      clearTimeout(timeout);
      backendProcess = null;
      finishHandshake(connectionInfo);
    });

    child.on('error', () => {
      clearTimeout(timeout);
      backendProcess = null;
      finishHandshake(connectionInfo);
    });
  });

  return backendReadyPromise;
}

async function shutdownBackendGracefully(): Promise<void> {
  if (!backendProcess) {
    return;
  }

  const proc = backendProcess;
  const { apiUrl, token } = connectionInfo;

  if (apiUrl && token) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    try {
      await fetch(`${apiUrl}/api/shutdown`, {
        method: 'POST',
        headers: {
          'X-Phoenix-Token': token,
          'Content-Type': 'application/json',
        },
        signal: controller.signal,
      });
    } catch {
      // Backend may already be exiting
    } finally {
      clearTimeout(timer);
    }
  }

  await new Promise<void>((resolve) => {
    if (!proc || proc.exitCode !== null || proc.killed) {
      resolve();
      return;
    }
    const waitTimer = setTimeout(() => {
      try {
        proc.kill('SIGTERM');
      } catch {
        // Ignore if already closed
      }
      resolve();
    }, 3000);

    proc.once('exit', () => {
      clearTimeout(waitTimer);
      resolve();
    });

    try {
      proc.stdin?.end();
    } catch {
      // Ignore closed stdin
    }
  });

  backendProcess = null;
}

function isAllowedRendererNavigation(targetUrl: string, devServerUrl?: string): boolean {
  if (devServerUrl) {
    try {
      const target = new URL(targetUrl);
      const allowed = new URL(devServerUrl);
      return target.origin === allowed.origin;
    } catch {
      return false;
    }
  }
  return targetUrl.startsWith('file://');
}

function installSecurityPolicies(): void {
  const cspHeader =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' http://127.0.0.1:* http://localhost:*; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    const responseHeaders = { ...details.responseHeaders };
    if (details.resourceType === 'mainFrame' || details.resourceType === 'subFrame') {
      responseHeaders['Content-Security-Policy'] = [cspHeader];
    }
    callback({ responseHeaders });
  });
}

function createMainWindow(): void {
  const devServerUrl = process.env.VITE_DEV_SERVER_URL;

  const win = new BrowserWindow({
    width: 1440,
    height: 920,
    minWidth: 1080,
    minHeight: 700,
    backgroundColor: '#0d1117',
    title: 'Phoenix Recon — Security Inspection Workspace',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });

  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));

  win.webContents.on('will-navigate', (event, targetUrl) => {
    if (!isAllowedRendererNavigation(targetUrl, devServerUrl)) {
      event.preventDefault();
    }
  });

  if (devServerUrl) {
    void win.loadURL(devServerUrl);
  } else {
    const indexPath = path.join(__dirname, '..', 'dist', 'index.html');
    void win.loadFile(indexPath);
  }

  win.on('closed', () => {
    mainWindow = null;
  });

  mainWindow = win;
}

const ALLOWED_PROXY_METHODS = new Set(['GET', 'POST', 'PATCH', 'PUT', 'DELETE']);

function isValidApiPath(reqPath: string): boolean {
  if (!reqPath || typeof reqPath !== 'string') return false;
  if (!reqPath.startsWith('/api/')) return false;
  if (/[\r\n\0]/.test(reqPath)) return false;
  if (reqPath.startsWith('//') || reqPath.includes('://')) return false;
  return true;
}

function registerIpcHandlers(): void {
  ipcMain.handle('phoenix:get-connection-info', async (): Promise<PublicConnectionInfo> => {
    if (!connectionInfo.apiUrl && !process.env.PHOENIX_API_URL) {
      await startPythonBackend();
    }
    return {
      apiUrl: connectionInfo.apiUrl,
      hasToken: Boolean(connectionInfo.token),
      usesIpcProxy: true,
      mode: connectionInfo.mode,
      platform: connectionInfo.platform,
    };
  });

  ipcMain.handle(
    'phoenix:api-request',
    async (_event, req: ApiProxyRequest): Promise<ApiProxyResponse> => {
      if (!connectionInfo.apiUrl && !process.env.PHOENIX_API_URL) {
        await startPythonBackend();
      }
      if (!connectionInfo.apiUrl) {
        return {
          status: 503,
          ok: false,
          headers: { 'content-type': 'application/json' },
          bodyText: JSON.stringify({
            error: {
              code: 'no_backend_url',
              message: 'Backend API URL is not configured.',
              details: null,
            },
          }),
        };
      }
      if (!req || !isValidApiPath(req.path)) {
        return {
          status: 400,
          ok: false,
          headers: { 'content-type': 'application/json' },
          bodyText: JSON.stringify({
            error: {
              code: 'invalid_api_path',
              message: 'API proxy path must start with /api/.',
              details: null,
            },
          }),
        };
      }

      const method = (req.method || 'GET').toUpperCase();
      if (!ALLOWED_PROXY_METHODS.has(method)) {
        return {
          status: 405,
          ok: false,
          headers: { 'content-type': 'application/json' },
          bodyText: JSON.stringify({
            error: {
              code: 'method_not_allowed',
              message: `Unsupported HTTP method: ${method}`,
              details: null,
            },
          }),
        };
      }

      const authenticated = req.authenticated !== false;
      if (authenticated && !connectionInfo.token) {
        return {
          status: 401,
          ok: false,
          headers: { 'content-type': 'application/json' },
          bodyText: JSON.stringify({
            error: {
              code: 'missing_token',
              message: 'Session token is not available.',
              details: null,
            },
          }),
        };
      }

      const outboundHeaders: Record<string, string> = {};
      if (req.headers) {
        for (const [key, val] of Object.entries(req.headers)) {
          const lower = key.toLowerCase();
          if (lower === 'content-type' || lower === 'accept') {
            outboundHeaders[key] = val;
          }
        }
      }
      if (req.body !== undefined && !outboundHeaders['Content-Type'] && !outboundHeaders['content-type']) {
        outboundHeaders['Content-Type'] = 'application/json';
      }
      if (authenticated) {
        outboundHeaders['X-Phoenix-Token'] = connectionInfo.token;
      }

      const response = await fetch(`${connectionInfo.apiUrl}${req.path}`, {
        method,
        headers: outboundHeaders,
        body: req.body,
      });

      const bodyText = await response.text();
      return {
        status: response.status,
        ok: response.ok,
        headers: Object.fromEntries(response.headers.entries()),
        bodyText,
      };
    },
  );

  ipcMain.handle('phoenix:select-directory', async () => {
    const targetWindow = mainWindow ?? undefined;
    const result = targetWindow
      ? await dialog.showOpenDialog(targetWindow, {
          properties: ['openDirectory'],
          title: 'Select Source Directory',
        })
      : await dialog.showOpenDialog({
          properties: ['openDirectory'],
          title: 'Select Source Directory',
        });
    if (result.canceled || result.filePaths.length === 0) {
      return null;
    }
    return result.filePaths[0];
  });

  ipcMain.handle('phoenix:select-zip-file', async () => {
    const targetWindow = mainWindow ?? undefined;
    const result = targetWindow
      ? await dialog.showOpenDialog(targetWindow, {
          properties: ['openFile'],
          title: 'Select ZIP Archive',
          filters: [{ name: 'ZIP Archives', extensions: ['zip'] }],
        })
      : await dialog.showOpenDialog({
          properties: ['openFile'],
          title: 'Select ZIP Archive',
          filters: [{ name: 'ZIP Archives', extensions: ['zip'] }],
        });
    if (result.canceled || result.filePaths.length === 0) {
      return null;
    }
    return result.filePaths[0];
  });

  ipcMain.handle('phoenix:save-report-dialog', async (_event, input: SaveReportDialogInput) => {
    const ext = input.format === 'json' ? 'json' : 'md';
    const targetWindow = mainWindow ?? undefined;
    const options: Electron.SaveDialogOptions = {
      title: 'Save Phoenix Recon Report',
      defaultPath: input.defaultName || `phoenix-recon-report.${ext}`,
      filters: [
        {
          name: input.format === 'json' ? 'JSON Report' : 'Markdown Report',
          extensions: [ext],
        },
      ],
    };
    const result = targetWindow
      ? await dialog.showSaveDialog(targetWindow, options)
      : await dialog.showSaveDialog(options);

    if (result.canceled || !result.filePath) {
      return { saved: false, filePath: null };
    }
    fs.writeFileSync(result.filePath, input.content, 'utf8');
    return { saved: true, filePath: result.filePath };
  });
}

app.whenReady().then(async () => {
  installSecurityPolicies();
  registerIpcHandlers();
  await startPythonBackend();
  createMainWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createMainWindow();
    }
  });
});

app.on('before-quit', (event) => {
  if (isShuttingDown) {
    return;
  }
  if (backendProcess) {
    event.preventDefault();
    isShuttingDown = true;
    void shutdownBackendGracefully().finally(() => {
      app.quit();
    });
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
