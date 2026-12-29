import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AuditWorkspaceView } from '../src/views/AuditWorkspaceView';
import type { PhoenixApiClient } from '../src/services/apiClient';
import type { FindingDTO, ProjectSummary, ProjectVersion } from '../src/types/api';

const mockProject: ProjectSummary = {
  id: 'proj-1',
  name: 'Security Audit Target',
  description: null,
  origin_type: 'git',
  primary_target: null,
  storage_path: 'projects/proj-1',
  default_branch: 'main',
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
  label: 'v1',
  origin_type: 'git',
  source_revision: 'abc123',
  manifest_path: null,
  content_fingerprint: null,
  completeness_status: 'complete',
  created_at: '2026-12-29T00:00:00Z',
  created_by_run_id: null,
};

const initialFindings: FindingDTO[] = [
  {
    id: 'find-1',
    project_id: 'proj-1',
    project_version_id: 'ver-1',
    analysis_run_id: 'run-1',
    finding_key: 'dom-xss-1',
    title: 'DOM XSS via innerHTML',
    category: 'xss',
    severity: 'high',
    confidence: 'medium',
    status: 'new',
    detector: 'phoenix_static',
    rule_id: 'PHX-JS-XSS-001',
    description: 'Unsanitized query parameter assigned to innerHTML.',
    impact: 'Arbitrary client-side script execution.',
    remediation: 'Use textContent instead of innerHTML.',
    verification_notes: null,
    first_seen_at: '2026-12-29T00:00:00Z',
    last_seen_at: '2026-12-29T00:00:00Z',
    resolved_at: null,
    evidence: [
      {
        id: 'ev-1',
        project_id: 'proj-1',
        project_version_id: 'ver-1',
        evidence_type: 'source_location',
        summary: 'document.getElementById("results").innerHTML = q;',
        redaction_status: 'redacted',
        created_at: '2026-12-29T00:00:00Z',
        artifact_id: 'art-1',
        source_file_id: null,
        line_start: 14,
        line_end: 14,
        content_path: 'assets/scripts/app.js',
        content_hash: null,
      },
    ],
    notes: [],
  },
  {
    id: 'find-2',
    project_id: 'proj-1',
    project_version_id: 'ver-1',
    analysis_run_id: null,
    finding_key: 'manual-idor-1',
    title: 'Missing ownership check on /api/users/{id}/profile',
    category: 'idor_bola',
    severity: 'high',
    confidence: 'high',
    status: 'confirmed',
    detector: 'manual',
    rule_id: null,
    description: 'Confirmed IDOR during manual audit.',
    impact: 'Cross-user profile read.',
    remediation: 'Verify req.user.id === targetUserId.',
    verification_notes: 'Verified manually.',
    first_seen_at: '2026-12-29T00:00:00Z',
    last_seen_at: '2026-12-29T00:00:00Z',
    resolved_at: null,
    evidence: [],
    notes: [],
  },
];

describe('AuditWorkspaceView', () => {
  it('separates candidate vs confirmed badges and supports lifecycle transitions + notes', async () => {
    const user = userEvent.setup();

    const updateFindingStatus = vi.fn().mockResolvedValue({
      ...initialFindings[0],
      status: 'confirmed',
      verification_notes: 'Reproduced in local target.',
    });

    const addFindingNote = vi.fn().mockResolvedValue({
      id: 'note-1',
      finding_id: 'find-1',
      note_type: 'verification',
      content: 'Confirmed payload execution.',
      created_at: '2026-12-29T00:05:00Z',
      updated_at: '2026-12-29T00:05:00Z',
    });

    const mockApi = {
      getFindings: vi.fn().mockResolvedValue({ findings: initialFindings }),
      updateFindingStatus,
      addFindingNote,
    } as unknown as PhoenixApiClient;

    render(
      <AuditWorkspaceView
        api={mockApi}
        project={mockProject}
        version={mockVersion}
        onJumpToSource={vi.fn()}
      />,
    );

    expect(await screen.findAllByText('CANDIDATE (new)')).not.toHaveLength(0);
    expect(screen.getByText('CONFIRMED (Manual)')).toBeInTheDocument();

    // Transition candidate finding to confirmed
    await user.selectOptions(screen.getByLabelText('Status'), 'confirmed');
    await user.type(
      screen.getByLabelText('Verification Notes'),
      'Reproduced in local target.',
    );
    await user.click(screen.getByRole('button', { name: 'Update Status' }));

    await waitFor(() => {
      expect(updateFindingStatus).toHaveBeenCalledWith('find-1', {
        status: 'confirmed',
        verification_notes: 'Reproduced in local target.',
      });
    });

    // Add audit note
    await user.selectOptions(screen.getByLabelText('Note type'), 'verification');
    await user.type(
      screen.getByLabelText('Audit note content'),
      'Confirmed payload execution.',
    );
    await user.click(screen.getByRole('button', { name: /Add Note/i }));

    await waitFor(() => {
      expect(addFindingNote).toHaveBeenCalledWith('find-1', {
        note_type: 'verification',
        content: 'Confirmed payload execution.',
      });
    });

    expect(await screen.findByText('Confirmed payload execution.')).toBeInTheDocument();
  });
});
