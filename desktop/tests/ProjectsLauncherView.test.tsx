import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ProjectsLauncherView } from '../src/views/ProjectsLauncherView';
import type { PhoenixApiClient } from '../src/services/apiClient';
import type { ProjectSummary } from '../src/types/api';

const makeProject = (id: string, name: string, origin_type: ProjectSummary['origin_type']): ProjectSummary => ({
  id,
  name,
  description: `Notes for ${name}`,
  origin_type,
  primary_target: origin_type === 'live_web' ? 'https://portal.example.test' : null,
  storage_path: `projects/${id}`,
  default_branch: null,
  default_version_id: null,
  status: 'active',
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
  deleted_at: null,
});

describe('ProjectsLauncherView', () => {
  it('shows app version on starting page, filters projects, creates and deletes with confirmation', async () => {
    const user = userEvent.setup();
    const projA = makeProject('p-1', 'Acme Portal', 'live_web');
    const projB = makeProject('p-2', 'Internal API', 'git');
    const createdProj = makeProject('p-3', 'Local Audit', 'local_directory');

    const createProject = vi.fn().mockResolvedValue(createdProj);
    const deleteProject = vi.fn().mockResolvedValue({ status: 'deleted' });
    const onProjectCreated = vi.fn();
    const onProjectDeleted = vi.fn();
    const onToggleTheme = vi.fn();

    const mockApi = {
      createProject,
      deleteProject,
    } as unknown as PhoenixApiClient;

    render(
      <ProjectsLauncherView
        api={mockApi}
        projects={[projA, projB]}
        selectedProjectId="p-1"
        loading={false}
        appVersion="1.2.3"
        backendOnline={true}
        theme="dark"
        onToggleTheme={onToggleTheme}
        onRefresh={vi.fn()}
        onSelectProject={vi.fn()}
        onProjectCreated={onProjectCreated}
        onProjectDeleted={onProjectDeleted}
        onNotify={vi.fn()}
      />,
    );

    // App version shown on starting page
    expect(screen.getByText('v1.2.3')).toBeInTheDocument();

    // Theme toggle works
    await user.click(screen.getByRole('button', { name: /Switch to day theme/i }));
    expect(onToggleTheme).toHaveBeenCalledTimes(1);

    // Filter projects
    await user.type(screen.getByLabelText('Filter projects'), 'Internal');
    expect(screen.getByText('Internal API')).toBeInTheDocument();
    expect(screen.queryByText('Acme Portal')).not.toBeInTheDocument();
    await user.clear(screen.getByLabelText('Filter projects'));

    // Create new project modal
    await user.click(screen.getByRole('button', { name: 'New Project' }));
    await user.type(screen.getByLabelText('Project Name'), 'Local Audit');
    await user.selectOptions(screen.getByLabelText('Source Type'), 'local_directory');
    await user.click(screen.getByRole('button', { name: 'Create Project' }));

    await waitFor(() => {
      expect(createProject).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'Local Audit',
          origin_type: 'local_directory',
        }),
      );
    });
    expect(onProjectCreated).toHaveBeenCalledWith(createdProj, true);

    // Delete confirmation modal
    await user.click(screen.getByRole('button', { name: 'Delete project Acme Portal' }));
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Delete Permanently/i }));

    await waitFor(() => {
      expect(deleteProject).toHaveBeenCalledWith('p-1');
    });
    expect(onProjectDeleted).toHaveBeenCalledWith('p-1');
  });
});
