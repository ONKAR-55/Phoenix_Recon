import { contextBridge, ipcRenderer } from 'electron';

export interface ConnectionInfo {
  apiUrl: string;
  token?: string;
  hasToken: boolean;
  usesIpcProxy: boolean;
  mode: 'managed-python' | 'external-env';
  platform: string;
}

export interface ApiProxyRequest {
  path: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  authenticated?: boolean;
}

export interface ApiProxyResponse {
  status: number;
  ok: boolean;
  headers?: Record<string, string>;
  bodyText: string;
}

export interface SaveReportDialogInput {
  defaultName: string;
  content: string;
  format: 'markdown' | 'json';
}

export interface SaveReportDialogResult {
  saved: boolean;
  filePath: string | null;
}

export interface PhoenixBridge {
  getConnectionInfo: () => Promise<ConnectionInfo>;
  apiRequest: (req: ApiProxyRequest) => Promise<ApiProxyResponse>;
  selectDirectory: () => Promise<string | null>;
  selectZipFile: () => Promise<string | null>;
  saveReportDialog: (input: SaveReportDialogInput) => Promise<SaveReportDialogResult>;
}

const phoenixBridge: PhoenixBridge = {
  getConnectionInfo: () => ipcRenderer.invoke('phoenix:get-connection-info'),
  apiRequest: (req: ApiProxyRequest) => ipcRenderer.invoke('phoenix:api-request', req),
  selectDirectory: () => ipcRenderer.invoke('phoenix:select-directory'),
  selectZipFile: () => ipcRenderer.invoke('phoenix:select-zip-file'),
  saveReportDialog: (input: SaveReportDialogInput) =>
    ipcRenderer.invoke('phoenix:save-report-dialog', input),
};

contextBridge.exposeInMainWorld('phoenixBridge', phoenixBridge);
