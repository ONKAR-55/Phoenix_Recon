import React, { useState } from 'react';
import { FileText, Download } from 'lucide-react';
import type { PhoenixApiClient } from '../services/apiClient';
import type { ProjectSummary, ProjectVersion } from '../types/api';

interface ReportsViewProps {
  api: PhoenixApiClient;
  project: ProjectSummary | null;
  version: ProjectVersion | null;
}

export const ReportsView: React.FC<ReportsViewProps> = ({ api, project, version }) => {
  const [format, setFormat] = useState<'markdown' | 'json'>('markdown');
  const [reportPath, setReportPath] = useState<string | null>(null);
  const [content, setContent] = useState<string>('');
  const [loading, setLoading] = useState(false);
  const [saveFeedback, setSaveFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!project || !version) {
    return <div className="card">Select a project and version to generate and export reports.</div>;
  }

  const handleGenerate = async () => {
    setLoading(true);
    setError(null);
    setSaveFeedback(null);
    try {
      const res = await api.generateReport(project.id, version.id, format);
      setReportPath(res.report_path);
      setContent(res.content);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate report.');
    } finally {
      setLoading(false);
    }
  };

  const handleExport = async () => {
    if (!content) return;
    const ext = format === 'json' ? 'json' : 'md';
    const defaultName = `${project.name.replace(/[^a-zA-Z0-9_-]+/g, '_')}_v${version.version_number}.${ext}`;
    if (window.phoenixBridge) {
      const res = await window.phoenixBridge.saveReportDialog({
        defaultName,
        content,
        format,
      });
      if (res.saved && res.filePath) {
        setSaveFeedback(`Saved report to ${res.filePath}`);
      }
      return;
    }

    const blob = new Blob([content], {
      type: format === 'json' ? 'application/json' : 'text/markdown',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = defaultName;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div>
      <div className="view-header">
        <div>
          <h1 className="view-title">Reports</h1>
          <p className="view-subtitle">
            Generate redacted Markdown or JSON reports with explicit Candidate vs Confirmed findings separation and reconstruction scope notices.
          </p>
        </div>

        <div className="row-flex">
          <select
            aria-label="Report format"
            className="select"
            style={{ width: 150 }}
            value={format}
            onChange={(e) => setFormat(e.target.value as 'markdown' | 'json')}
          >
            <option value="markdown">Markdown (.md)</option>
            <option value="json">JSON (.json)</option>
          </select>
          <button
            type="button"
            className="btn btn-primary"
            disabled={loading}
            onClick={handleGenerate}
          >
            <FileText size={14} /> {loading ? 'Generating…' : 'Generate Report'}
          </button>
          {content && (
            <button type="button" className="btn" onClick={handleExport}>
              <Download size={14} /> Save As…
            </button>
          )}
        </div>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}
      {saveFeedback && <div className="alert alert-info">{saveFeedback}</div>}

      {reportPath && (
        <div className="alert alert-info">
          Stored server-side report artifact: <code className="mono">{reportPath}</code>
        </div>
      )}

      <div className="card">
        {content ? (
          <pre
            className="mono"
            style={{
              margin: 0,
              whiteSpace: 'pre-wrap',
              wordBreak: 'break-word',
              maxHeight: '65vh',
              overflowY: 'auto',
              fontSize: 12,
            }}
          >
            {content}
          </pre>
        ) : (
          <div style={{ color: 'var(--text-muted)' }}>
            Choose Markdown or JSON format and click <strong>Generate Report</strong> to preview.
          </div>
        )}
      </div>
    </div>
  );
};
