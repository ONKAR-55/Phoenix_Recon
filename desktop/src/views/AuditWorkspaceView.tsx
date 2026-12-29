import React, { useEffect, useMemo, useState } from 'react';
import { Plus, MessageSquarePlus, ExternalLink } from 'lucide-react';
import type { PhoenixApiClient } from '../services/apiClient';
import type {
  AuditNoteType,
  FindingConfidence,
  FindingDTO,
  FindingSeverity,
  FindingStatus,
  ProjectSummary,
  ProjectVersion,
} from '../types/api';
import { Badge, CandidateConfirmedBadge, SeverityBadge } from '../components/Badges';

interface AuditWorkspaceViewProps {
  api: PhoenixApiClient;
  project: ProjectSummary | null;
  version: ProjectVersion | null;
  onJumpToSource: (path: string, line?: number) => void;
}

const FINDING_STATUSES: FindingStatus[] = [
  'new',
  'under_investigation',
  'confirmed',
  'false_positive',
  'accepted_risk',
  'resolved',
];

const NOTE_TYPES: AuditNoteType[] = [
  'investigation',
  'verification',
  'false_positive_reason',
  'risk_acceptance',
  'resolution',
];

export const AuditWorkspaceView: React.FC<AuditWorkspaceViewProps> = ({
  api,
  project,
  version,
  onJumpToSource,
}) => {
  const [findings, setFindings] = useState<FindingDTO[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [confidenceFilter, setConfidenceFilter] = useState<string>('all');

  const [verificationNotes, setVerificationNotes] = useState('');
  const [newStatus, setNewStatus] = useState<FindingStatus>('under_investigation');
  const [noteType, setNoteType] = useState<AuditNoteType>('investigation');
  const [noteContent, setNoteContent] = useState('');

  // Manual finding creation form
  const [showManualForm, setShowManualForm] = useState(false);
  const [manualTitle, setManualTitle] = useState('');
  const [manualCategory, setManualCategory] = useState('access_control');
  const [manualSeverity, setManualSeverity] = useState<FindingSeverity>('medium');
  const [manualConfidence, setManualConfidence] = useState<FindingConfidence>('high');
  const [manualDescription, setManualDescription] = useState('');
  const [manualImpact, setManualImpact] = useState('');
  const [manualRemediation, setManualRemediation] = useState('');

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadFindings = async () => {
    if (!project || !version) {
      setFindings([]);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await api.getFindings(project.id, version.id);
      setFindings(res.findings);
      if (res.findings.length > 0 && !res.findings.some((f) => f.id === selectedId)) {
        setSelectedId(res.findings[0].id);
        setNewStatus(res.findings[0].status);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load findings.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadFindings();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project?.id, version?.id]);

  const categories = useMemo(
    () => Array.from(new Set(findings.map((f) => f.category))).sort(),
    [findings],
  );

  const filtered = useMemo(() => {
    return findings.filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      if (confidenceFilter !== 'all' && f.confidence !== confidenceFilter) return false;
      return true;
    });
  }, [findings, severityFilter, statusFilter, categoryFilter, confidenceFilter]);

  const selectedFinding = useMemo(
    () => findings.find((f) => f.id === selectedId) ?? null,
    [findings, selectedId],
  );

  const handleSelectFinding = (f: FindingDTO) => {
    setSelectedId(f.id);
    setNewStatus(f.status);
    setVerificationNotes(f.verification_notes ?? '');
  };

  const handleTransitionStatus = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFinding) return;
    setError(null);
    try {
      const updated = await api.updateFindingStatus(selectedFinding.id, {
        status: newStatus,
        verification_notes: verificationNotes.trim() || null,
      });
      setFindings((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update finding status.');
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFinding || !noteContent.trim()) return;
    setError(null);
    try {
      const createdNote = await api.addFindingNote(selectedFinding.id, {
        note_type: noteType,
        content: noteContent.trim(),
      });
      setFindings((prev) =>
        prev.map((f) =>
          f.id === selectedFinding.id
            ? { ...f, notes: [...(f.notes ?? []), createdNote] }
            : f,
        ),
      );
      setNoteContent('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add audit note.');
    }
  };

  const handleCreateManualFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!project || !version || !manualTitle.trim()) return;
    setError(null);
    try {
      const created = await api.createManualFinding(project.id, version.id, {
        title: manualTitle.trim(),
        category: manualCategory,
        severity: manualSeverity,
        confidence: manualConfidence,
        description: manualDescription.trim() || null,
        impact: manualImpact.trim() || null,
        remediation: manualRemediation.trim() || null,
      });
      setFindings((prev) => [created, ...prev]);
      setSelectedId(created.id);
      setManualTitle('');
      setManualDescription('');
      setManualImpact('');
      setManualRemediation('');
      setShowManualForm(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create manual finding.');
    }
  };

  if (!project || !version) {
    return <div className="card">Select a project and version to open the Security Audit Workspace.</div>;
  }

  return (
    <div>
      <div className="view-header">
        <div>
          <h1 className="view-title">Security Analysis & Audit Workspace</h1>
          <p className="view-subtitle">
            Automated findings start as unconfirmed candidates. Confirm, triage, and attach redacted evidence & audit notes.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-primary"
          onClick={() => setShowManualForm((prev) => !prev)}
        >
          <Plus size={14} /> {showManualForm ? 'Close Manual Finding' : 'New Manual Finding'}
        </button>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}

      {showManualForm && (
        <form className="card" style={{ marginBottom: 14 }} onSubmit={handleCreateManualFinding}>
          <h2 className="card-title">Create Manual Security Finding</h2>
          <div className="grid-2">
            <div className="form-field">
              <label className="form-label" htmlFor="manual-title">Title</label>
              <input
                id="manual-title"
                className="input"
                required
                value={manualTitle}
                onChange={(e) => setManualTitle(e.target.value)}
              />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="manual-category">Category</label>
              <select
                id="manual-category"
                className="select"
                value={manualCategory}
                onChange={(e) => setManualCategory(e.target.value)}
              >
                <option value="access_control">Access Control</option>
                <option value="idor_bola">IDOR / BOLA</option>
                <option value="injection">Injection</option>
                <option value="xss">XSS</option>
                <option value="authentication">Authentication</option>
                <option value="cryptography">Cryptography</option>
                <option value="ssrf">SSRF</option>
                <option value="information_exposure">Information Exposure</option>
                <option value="other">Other</option>
              </select>
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="manual-severity">Severity</label>
              <select
                id="manual-severity"
                className="select"
                value={manualSeverity}
                onChange={(e) => setManualSeverity(e.target.value as FindingSeverity)}
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="informational">Informational</option>
              </select>
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="manual-confidence">Confidence</label>
              <select
                id="manual-confidence"
                className="select"
                value={manualConfidence}
                onChange={(e) => setManualConfidence(e.target.value as FindingConfidence)}
              >
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
          </div>
          <div className="form-field">
            <label className="form-label" htmlFor="manual-desc">Description</label>
            <textarea
              id="manual-desc"
              className="textarea"
              rows={2}
              value={manualDescription}
              onChange={(e) => setManualDescription(e.target.value)}
            />
          </div>
          <div className="grid-2">
            <div className="form-field">
              <label className="form-label" htmlFor="manual-impact">Impact</label>
              <input
                id="manual-impact"
                className="input"
                value={manualImpact}
                onChange={(e) => setManualImpact(e.target.value)}
              />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="manual-rem">Remediation</label>
              <input
                id="manual-rem"
                className="input"
                value={manualRemediation}
                onChange={(e) => setManualRemediation(e.target.value)}
              />
            </div>
          </div>
          <button type="submit" className="btn btn-primary">
            Save Manual Finding
          </button>
        </form>
      )}

      <div className="card" style={{ marginBottom: 14 }}>
        <div className="row-flex">
          <select
            aria-label="Filter by severity"
            className="select"
            style={{ width: 150 }}
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>

          <select
            aria-label="Filter by status"
            className="select"
            style={{ width: 185 }}
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="all">All Statuses</option>
            {FINDING_STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by confidence"
            className="select"
            style={{ width: 155 }}
            value={confidenceFilter}
            onChange={(e) => setConfidenceFilter(e.target.value)}
          >
            <option value="all">All Confidences</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <select
            aria-label="Filter by category"
            className="select"
            style={{ width: 185 }}
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
          >
            <option value="all">All Categories</option>
            {categories.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="split-audit">
        <div className="card">
          <h2 className="card-title">Findings ({filtered.length})</h2>
          {loading ? (
            <div>Loading findings…</div>
          ) : filtered.length === 0 ? (
            <div style={{ color: 'var(--text-muted)' }}>No findings match the current filters.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {filtered.map((finding) => {
                const selected = finding.id === selectedFinding?.id;
                return (
                  <button
                    key={finding.id}
                    type="button"
                    onClick={() => handleSelectFinding(finding)}
                    style={{
                      textAlign: 'left',
                      padding: 10,
                      borderRadius: 6,
                      border: `1px solid ${selected ? 'var(--accent-primary)' : 'var(--border-subtle)'}`,
                      background: selected ? 'var(--bg-selected)' : 'var(--bg-elevated)',
                      cursor: 'pointer',
                    }}
                  >
                    <div className="space-between" style={{ marginBottom: 6 }}>
                      <div className="row-flex">
                        <SeverityBadge severity={finding.severity} />
                        <CandidateConfirmedBadge status={finding.status} />
                      </div>
                      <Badge tone="muted">{finding.confidence} conf</Badge>
                    </div>
                    <div style={{ fontWeight: 600, marginBottom: 4 }}>{finding.title}</div>
                    <div style={{ color: 'var(--text-muted)', fontSize: 11 }}>
                      <span className="mono">{finding.category}</span>
                      {finding.detector && ` • detector: ${finding.detector}`}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="card">
          {!selectedFinding ? (
            <div style={{ color: 'var(--text-muted)' }}>
              Select a finding to inspect redacted evidence, transition lifecycle status, and record audit notes.
            </div>
          ) : (
            <div>
              <div className="space-between" style={{ marginBottom: 8 }}>
                <div className="row-flex">
                  <SeverityBadge severity={selectedFinding.severity} />
                  <CandidateConfirmedBadge status={selectedFinding.status} />
                </div>
                <span className="mono" style={{ color: 'var(--text-muted)', fontSize: 11 }}>
                  {selectedFinding.rule_id || selectedFinding.finding_key}
                </span>
              </div>

              <h2 style={{ margin: '0 0 8px', fontSize: 16 }}>{selectedFinding.title}</h2>
              {selectedFinding.description && (
                <p style={{ color: 'var(--text-secondary)' }}>{selectedFinding.description}</p>
              )}

              {selectedFinding.impact && (
                <div style={{ marginBottom: 8 }}>
                  <strong>Impact:</strong>{' '}
                  <span style={{ color: 'var(--text-secondary)' }}>{selectedFinding.impact}</span>
                </div>
              )}

              {selectedFinding.remediation && (
                <div style={{ marginBottom: 12 }}>
                  <strong>Remediation:</strong>{' '}
                  <span style={{ color: 'var(--text-secondary)' }}>{selectedFinding.remediation}</span>
                </div>
              )}

              <h3 className="card-title">Redacted Evidence ({selectedFinding.evidence?.length ?? 0})</h3>
              {!selectedFinding.evidence?.length ? (
                <div style={{ color: 'var(--text-muted)', marginBottom: 12 }}>No evidence attached.</div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 12 }}>
                  {selectedFinding.evidence.map((ev) => (
                    <div
                      key={ev.id}
                      style={{
                        padding: 8,
                        borderRadius: 6,
                        background: 'var(--bg-input)',
                        border: '1px solid var(--border-subtle)',
                      }}
                    >
                      <div className="space-between" style={{ marginBottom: 4 }}>
                        <Badge tone="info">{ev.evidence_type}</Badge>
                        <Badge tone={ev.redaction_status === 'redacted' ? 'success' : 'muted'}>
                          {ev.redaction_status}
                        </Badge>
                      </div>
                      <div className="mono" style={{ fontSize: 12, whiteSpace: 'pre-wrap' }}>
                        {ev.summary}
                      </div>
                      {ev.content_path && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          style={{ marginTop: 6 }}
                          onClick={() => onJumpToSource(ev.content_path!, ev.line_start ?? 1)}
                        >
                          <ExternalLink size={12} /> {ev.content_path}:{ev.line_start ?? 1}
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}

              <form onSubmit={handleTransitionStatus} style={{ marginBottom: 14 }}>
                <h3 className="card-title">Lifecycle Verification</h3>
                <div className="grid-2">
                  <div className="form-field">
                    <label className="form-label" htmlFor="finding-status-select">Status</label>
                    <select
                      id="finding-status-select"
                      className="select"
                      value={newStatus}
                      onChange={(e) => setNewStatus(e.target.value as FindingStatus)}
                    >
                      {FINDING_STATUSES.map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="form-field">
                    <label className="form-label" htmlFor="finding-verify-notes">
                      Verification Notes
                    </label>
                    <input
                      id="finding-verify-notes"
                      className="input"
                      value={verificationNotes}
                      onChange={(e) => setVerificationNotes(e.target.value)}
                    />
                  </div>
                </div>
                <button type="submit" className="btn btn-primary btn-sm">
                  Update Status
                </button>
              </form>

              <h3 className="card-title">Audit Notes Timeline ({selectedFinding.notes?.length ?? 0})</h3>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 10 }}>
                {(selectedFinding.notes ?? []).map((note) => (
                  <div
                    key={note.id}
                    style={{
                      padding: 8,
                      borderRadius: 6,
                      background: 'var(--bg-elevated)',
                      border: '1px solid var(--border-subtle)',
                    }}
                  >
                    <div className="space-between" style={{ marginBottom: 4 }}>
                      <Badge tone="muted">{note.note_type}</Badge>
                      <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>
                        {note.created_at}
                      </span>
                    </div>
                    <div>{note.content}</div>
                  </div>
                ))}
              </div>

              <form onSubmit={handleAddNote}>
                <div className="row-flex" style={{ marginBottom: 6 }}>
                  <select
                    aria-label="Note type"
                    className="select"
                    style={{ width: 190 }}
                    value={noteType}
                    onChange={(e) => setNoteType(e.target.value as AuditNoteType)}
                  >
                    {NOTE_TYPES.map((nt) => (
                      <option key={nt} value={nt}>
                        {nt}
                      </option>
                    ))}
                  </select>
                  <input
                    aria-label="Audit note content"
                    className="input"
                    style={{ flex: 1 }}
                    placeholder="Add investigation or verification note..."
                    value={noteContent}
                    onChange={(e) => setNoteContent(e.target.value)}
                  />
                  <button type="submit" className="btn btn-sm">
                    <MessageSquarePlus size={13} /> Add Note
                  </button>
                </div>
              </form>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
