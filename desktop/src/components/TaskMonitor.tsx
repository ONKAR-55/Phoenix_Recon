import React, { useState } from 'react';
import { Activity, ChevronDown, ChevronUp, RefreshCw, XCircle } from 'lucide-react';
import type { BackgroundTaskDTO } from '../types/api';
import { TaskStatusBadge } from './Badges';
import { ProgressBar, Spinner } from './Loaders';

interface TaskMonitorProps {
  tasks: BackgroundTaskDTO[];
  onRefresh: () => void;
  onCancelTask: (taskId: string) => void;
}

export const TaskMonitor: React.FC<TaskMonitorProps> = ({
  tasks,
  onRefresh,
  onCancelTask,
}) => {
  const [expanded, setExpanded] = useState(false);

  const activeTasks = tasks.filter(
    (t) => t.status === 'queued' || t.status === 'running' || t.status === 'cancelling',
  );
  const activeCount = activeTasks.length;
  const avgProgress =
    activeCount > 0
      ? Math.round(
          activeTasks.reduce((sum, t) => sum + (t.progress_percent || 0), 0) / activeCount,
        )
      : 0;

  return (
    <aside className="task-drawer" aria-label="Global Task Monitor">
      {activeCount > 0 && (
        <ProgressBar
          thin
          value={avgProgress}
          indeterminate={avgProgress === 0}
          animated={avgProgress > 0}
          label="Active background tasks progress"
        />
      )}

      <div
        className="task-drawer-bar"
        role="button"
        tabIndex={0}
        onClick={() => setExpanded((prev) => !prev)}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            setExpanded((prev) => !prev);
          }
        }}
      >
        <div className="row-flex">
          {activeCount > 0 ? (
            <Spinner size="sm" label="Tasks running" />
          ) : (
            <Activity size={15} color="var(--accent-primary)" />
          )}
          <strong>Task Monitor</strong>
          <span className={`badge ${activeCount > 0 ? 'badge-info' : 'badge-muted'}`}>
            {activeCount} active
          </span>
          <span className="badge badge-muted">{tasks.length} total</span>
          {activeCount > 0 && (
            <span style={{ color: 'var(--text-secondary)', fontSize: 12 }}>
              {activeTasks[0].message || activeTasks[0].task_type}
            </span>
          )}
        </div>
        <div className="row-flex">
          <button
            type="button"
            className="btn btn-sm"
            onClick={(e) => {
              e.stopPropagation();
              onRefresh();
            }}
          >
            <RefreshCw size={12} /> Refresh
          </button>
          {expanded ? <ChevronDown size={16} /> : <ChevronUp size={16} />}
        </div>
      </div>

      {expanded && (
        <div className="task-drawer-body">
          {tasks.length === 0 ? (
            <div style={{ color: 'var(--text-muted)' }}>No background tasks recorded yet.</div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Task Type</th>
                  <th>Status</th>
                  <th style={{ minWidth: 170 }}>Progress</th>
                  <th>Message</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {tasks.map((task) => {
                  const isRunning =
                    task.status === 'queued' ||
                    task.status === 'running' ||
                    task.status === 'cancelling';
                  const cancellable =
                    task.status === 'queued' || task.status === 'running';
                  const barTone =
                    task.status === 'completed'
                      ? 'success'
                      : task.status === 'failed'
                        ? 'danger'
                        : task.status === 'partial' || task.status === 'cancelled'
                          ? 'warning'
                          : 'accent';
                  return (
                    <tr key={task.id}>
                      <td className="mono">{task.task_type}</td>
                      <td>
                        <TaskStatusBadge status={task.status} />
                      </td>
                      <td>
                        <div className="row-flex" style={{ gap: 8, flexWrap: 'nowrap' }}>
                          <div style={{ flex: 1 }}>
                            <ProgressBar
                              value={task.progress_percent}
                              indeterminate={task.status === 'queued'}
                              animated={task.status === 'running'}
                              tone={barTone}
                              label={`${task.task_type} progress`}
                            />
                          </div>
                          <span className="mono" style={{ width: 34, textAlign: 'right', fontSize: 11 }}>
                            {isRunning && task.status === 'queued' ? '…' : `${task.progress_percent}%`}
                          </span>
                        </div>
                      </td>
                      <td>{task.error_message || task.message || '—'}</td>
                      <td>
                        {cancellable ? (
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            onClick={() => onCancelTask(task.id)}
                          >
                            <XCircle size={12} /> Cancel
                          </button>
                        ) : (
                          <span style={{ color: 'var(--text-muted)' }}>—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      )}
    </aside>
  );
};
