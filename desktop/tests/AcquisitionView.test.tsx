import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AcquisitionView } from '../src/views/AcquisitionView';
import type { PhoenixApiClient } from '../src/services/apiClient';
import type { ProjectSummary } from '../src/types/api';

const mockProject: ProjectSummary = {
  id: 'proj-live',
  name: 'Authorized Lab',
  description: null,
  origin_type: 'live_web',
  primary_target: null,
  storage_path: 'projects/proj-live',
  default_branch: null,
  default_version_id: null,
  status: 'active',
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
  deleted_at: null,
};

describe('AcquisitionView Separated Workflows', () => {
  it('gates live capture submission behind explicit authorization confirmation', async () => {
    const user = userEvent.setup();
    const acquireLive = vi.fn().mockResolvedValue({
      task_id: 'task-99',
      acquisition_run_id: 'run-99',
      project_version_id: 'ver-99',
    });

    const mockApi = {
      acquireLive,
    } as unknown as PhoenixApiClient;

    const onTaskStarted = vi.fn();

    render(
      <AcquisitionView
        api={mockApi}
        projects={[mockProject]}
        selectedProject={mockProject}
        initialTab="local"
        onProjectCreated={vi.fn()}
        onTaskStarted={onTaskStarted}
      />,
    );

    await user.click(screen.getByRole('tab', { name: /Live Application/i }));

    const startBtn = screen.getByRole('button', { name: 'Start Live Capture' });
    expect(startBtn).toBeDisabled();

    const rootUrlInput = screen.getByLabelText('Root Target URL');
    await user.clear(rootUrlInput);
    await user.type(rootUrlInput, 'https://app.example.test/');

    const captureBodiesCheckbox = screen.getByLabelText(/Capture response bodies/i);
    await user.click(captureBodiesCheckbox);
    expect(screen.getByText(/Opt-In Body Capture Enabled:/i)).toBeInTheDocument();

    expect(startBtn).toBeDisabled();
    expect(acquireLive).not.toHaveBeenCalled();

    const authCheckbox = screen.getByLabelText(/Explicit Authorization Confirmation:/i);
    await user.click(authCheckbox);
    expect(startBtn).not.toBeDisabled();

    await user.click(startBtn);

    await waitFor(() => {
      expect(acquireLive).toHaveBeenCalledWith(
        'proj-live',
        expect.objectContaining({
          capture_bodies: true,
          scope: expect.objectContaining({
            root_url: 'https://app.example.test/',
            allowed_hosts: ['app.example.test'],
            authorization_confirmed: true,
          }),
        }),
      );
    });
    expect(onTaskStarted).toHaveBeenCalledWith('task-99');
  });

  it('supports dedicated Local Project and GitHub Repo acquisition tabs', async () => {
    const user = userEvent.setup();
    const acquireSource = vi.fn().mockResolvedValue({
      task_id: 'task-src-1',
      acquisition_run_id: 'run-src-1',
      project_version_id: 'ver-src-1',
    });

    const mockApi = {
      acquireSource,
    } as unknown as PhoenixApiClient;

    render(
      <AcquisitionView
        api={mockApi}
        projects={[mockProject]}
        selectedProject={mockProject}
        initialTab="github"
        onProjectCreated={vi.fn()}
        onTaskStarted={vi.fn()}
      />,
    );

    const repoInput = screen.getByLabelText(/GitHub \/ Git Repository URL/i);
    await user.clear(repoInput);
    await user.type(repoInput, 'https://github.com/acme/webapp.git');
    await user.click(screen.getByRole('button', { name: /Clone & Acquire Repository/i }));

    await waitFor(() => {
      expect(acquireSource).toHaveBeenCalledWith(
        'proj-live',
        expect.objectContaining({
          mode: 'git',
          source_ref: 'https://github.com/acme/webapp.git',
        }),
      );
    });

    await user.click(screen.getByRole('tab', { name: /Local Project/i }));
    const localInput = screen.getByLabelText(/Local Project Directory Path/i);
    await user.type(localInput, 'E:\\samples\\my-app');
    await user.click(screen.getByRole('button', { name: /Import Local Directory/i }));

    await waitFor(() => {
      expect(acquireSource).toHaveBeenCalledWith(
        'proj-live',
        expect.objectContaining({
          mode: 'local_directory',
          source_ref: 'E:\\samples\\my-app',
        }),
      );
    });
  });
});
