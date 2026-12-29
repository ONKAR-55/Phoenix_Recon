import React from 'react';
import type {
  FindingSeverity,
  FindingStatus,
  OriginType,
  ProvenanceType,
  SourceMapStatus,
  TaskStatus,
} from '../types/api';
import { formatOriginLabel, formatSourceMapBadge } from '../utils/syntax';

export const Badge: React.FC<{
  tone?: 'muted' | 'info' | 'success' | 'warning' | 'danger';
  children: React.ReactNode;
}> = ({ tone = 'muted', children }) => (
  <span className={`badge badge-${tone}`}>{children}</span>
);

export const OriginBadge: React.FC<{ origin: OriginType }> = ({ origin }) => {
  const tone = origin === 'live_web' ? 'info' : 'muted';
  return <Badge tone={tone}>{formatOriginLabel(origin)}</Badge>;
};

export const ProvenanceBadge: React.FC<{ provenance: ProvenanceType | null }> = ({
  provenance,
}) => {
  if (!provenance) return null;
  const labels: Record<ProvenanceType, string> = {
    downloaded: 'Downloaded',
    imported: 'Imported',
    generated: 'Extracted / Derived',
    observed_metadata: 'Observed Metadata',
    inferred: 'Inferred',
  };
  const tone =
    provenance === 'generated'
      ? 'info'
      : provenance === 'inferred'
        ? 'warning'
        : 'muted';
  return <Badge tone={tone}>{labels[provenance]}</Badge>;
};

export const SourceMapBadge: React.FC<{ status: SourceMapStatus | null }> = ({ status }) => {
  if (!status || status === 'not_referenced') {
    return <Badge tone="muted">SourceMap: None</Badge>;
  }
  const info = formatSourceMapBadge(status);
  return <Badge tone={info.tone}>{info.label}</Badge>;
};

export const SeverityBadge: React.FC<{ severity: FindingSeverity | string }> = ({ severity }) => {
  const s = severity.toLowerCase();
  const tone =
    s === 'critical' || s === 'high'
      ? 'danger'
      : s === 'medium'
        ? 'warning'
        : s === 'low' || s === 'informational'
          ? 'info'
          : 'muted';
  return <Badge tone={tone}>{severity.toUpperCase()}</Badge>;
};

export const CandidateConfirmedBadge: React.FC<{ status: FindingStatus }> = ({ status }) => {
  if (status === 'confirmed') {
    return <Badge tone="success">CONFIRMED (Manual)</Badge>;
  }
  if (status === 'false_positive') {
    return <Badge tone="muted">FALSE POSITIVE</Badge>;
  }
  if (status === 'accepted_risk') {
    return <Badge tone="warning">ACCEPTED RISK</Badge>;
  }
  if (status === 'resolved') {
    return <Badge tone="info">RESOLVED</Badge>;
  }
  return <Badge tone="warning">CANDIDATE ({status.replace('_', ' ')})</Badge>;
};

export const TaskStatusBadge: React.FC<{ status: TaskStatus }> = ({ status }) => {
  const tone =
    status === 'completed'
      ? 'success'
      : status === 'running' || status === 'queued'
        ? 'info'
        : status === 'partial' || status === 'cancelling' || status === 'cancelled'
          ? 'warning'
          : 'danger';
  return <Badge tone={tone}>{status}</Badge>;
};
