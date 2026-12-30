import React, { useState } from 'react';
import { Server, Shield, RefreshCw, Sun, Moon } from 'lucide-react';
import type { PhoenixApiClient } from '../services/apiClient';
import { Badge } from '../components/Badges';

interface SettingsViewProps {
  api: PhoenixApiClient;
  connectionMode: 'managed-python' | 'external-env' | 'browser-dev';
  platform: string;
  healthStatus: { status: string; version: string } | null;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onUpdateConnection: (apiUrl: string, token: string) => void;
  onCheckHealth: () => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  api,
  connectionMode,
  platform,
  healthStatus,
  theme,
  onToggleTheme,
  onUpdateConnection,
  onCheckHealth,
}) => {
  const [customUrl, setCustomUrl] = useState(api.getBaseUrl());
  const [customToken, setCustomToken] = useState('');
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const handleApplyConnection = (e: React.FormEvent) => {
    e.preventDefault();
    onUpdateConnection(customUrl.trim(), customToken.trim());
    setCustomToken('');
    setSavedMsg('Updated in-memory API connection settings (token is never persisted to browser storage).');
  };

  return (
    <div>
      <div className="view-header">
        <div>
          <h1 className="view-title">Settings</h1>
          <p className="view-subtitle">
            Local loopback backend status, Electron security boundary posture, and default redaction/scope configuration.
          </p>
        </div>
        <div className="row-flex">
          <button type="button" className="theme-toggle" onClick={onToggleTheme}>
            {theme === 'dark' ? <Sun size={14} /> : <Moon size={14} />}
            <span>{theme === 'dark' ? 'Switch to Day Theme' : 'Switch to Night Theme'}</span>
          </button>
          <button type="button" className="btn" onClick={onCheckHealth}>
            <RefreshCw size={14} /> Check Health
          </button>
        </div>
      </div>

      {savedMsg && <div className="alert alert-info">{savedMsg}</div>}

      <div className="grid-2" style={{ marginBottom: 14 }}>
        <div className="card">
          <h2 className="card-title">
            <Server size={14} style={{ verticalAlign: 'text-bottom', marginRight: 6 }} />
            Backend Connection Status
          </h2>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div className="space-between">
              <span>Health</span>
              {healthStatus ? (
                <Badge tone="success">
                  {healthStatus.status.toUpperCase()} (v{healthStatus.version})
                </Badge>
              ) : (
                <Badge tone="danger">DISCONNECTED</Badge>
              )}
            </div>
            <div className="space-between">
              <span>API Endpoint</span>
              <span className="mono">{api.getBaseUrl() || 'Not set'}</span>
            </div>
            <div className="space-between">
              <span>Session Token Loaded</span>
              <Badge tone={api.hasToken() ? 'success' : 'warning'}>
                {api.hasToken() ? 'In-Memory Only' : 'Missing'}
              </Badge>
            </div>
            <div className="space-between">
              <span>Launch Mode</span>
              <Badge tone="info">{connectionMode}</Badge>
            </div>
            <div className="space-between">
              <span>Platform</span>
              <span className="mono">{platform}</span>
            </div>
          </div>
        </div>

        <div className="card">
          <h2 className="card-title">
            <Shield size={14} style={{ verticalAlign: 'text-bottom', marginRight: 6 }} />
            Security & Redaction Defaults
          </h2>
          <ul style={{ margin: 0, paddingLeft: 18, color: 'var(--text-secondary)' }}>
            <li>Electron contextIsolation=true, nodeIntegration=false, sandbox=true</li>
            <li>Ephemeral X-Phoenix-Token kept strictly in memory (never localStorage/sessionStorage)</li>
            <li>Live capture defaults: capture_bodies=false, allow_local_targets=false</li>
            <li>Metadata IP 169.254.0.0/16 unconditionally blocked on all requests & redirects</li>
            <li>MCP external agent profiles disabled by default and restricted to read-only</li>
          </ul>
        </div>
      </div>

      <form className="card" onSubmit={handleApplyConnection}>
        <h2 className="card-title">Manual / Dev Loopback Connection Override</h2>
        <div className="grid-2">
          <div className="form-field">
            <label className="form-label" htmlFor="settings-api-url">Loopback API URL</label>
            <input
              id="settings-api-url"
              className="input"
              placeholder="http://127.0.0.1:8000"
              value={customUrl}
              onChange={(e) => setCustomUrl(e.target.value)}
            />
          </div>
          <div className="form-field">
            <label className="form-label" htmlFor="settings-token">X-Phoenix-Token</label>
            <input
              id="settings-token"
              type="password"
              className="input"
              placeholder="Paste ephemeral session token (stored in memory only)"
              value={customToken}
              onChange={(e) => setCustomToken(e.target.value)}
            />
          </div>
        </div>
        <button type="submit" className="btn btn-primary">
          Apply Connection
        </button>
      </form>
    </div>
  );
};
