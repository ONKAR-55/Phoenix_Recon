/// <reference types="vite/client" />
import type {
  ApiProxyRequest,
  ApiProxyResponse,
  ConnectionInfo,
  SaveReportDialogInput,
  SaveReportDialogResult,
} from '../electron/preload';

export interface PhoenixBridgeAPI {
  getConnectionInfo: () => Promise<ConnectionInfo>;
  apiRequest: (req: ApiProxyRequest) => Promise<ApiProxyResponse>;
  selectDirectory: () => Promise<string | null>;
  selectZipFile: () => Promise<string | null>;
  saveReportDialog: (input: SaveReportDialogInput) => Promise<SaveReportDialogResult>;
}

declare global {
  interface Window {
    phoenixBridge?: PhoenixBridgeAPI;
  }
}
