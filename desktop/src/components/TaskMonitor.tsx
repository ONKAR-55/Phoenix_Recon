import React, { useState } from 'react';
import { Activity, ChevronDown, ChevronUp, RefreshCw, XCircle } from 'lucide-react';
import type { BackgroundTaskDTO } from '../types/api';
import { TaskStatusBadge } from './Badges';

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

  const activeCount = tasks.filter(
    (t) => t.status === 'queued' || t.status === 'running' || t.status === 'cancelling',
  ).length;

  return (
    <aside className="task-drawer" aria-label="Global Task Monitor">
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
          <Activity size={15} />
          <strong>Task Monitor</strong>
          <span className="badge badge-info">{activeCount} active</span>
          <span className="badge badge-muted">{tasks.length} total</span>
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
                  <th>Progress</th>
                  <th>Message</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {tasks.map((task) => {
                  const cancellable =
                    task.status === 'queued' || task.status === 'running';
                  return (
                    <tr key={task.id}>
                      <td className="mono">{task.task_type}</td>
                      <td>
                        <TaskStatusBadge status={task.status} />
                      </td>
                      <td className="mono">{task.progress_percent}%</td>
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
