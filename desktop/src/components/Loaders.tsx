import React from 'react';
import { CheckCircle2, AlertCircle, Info, X } from 'lucide-react';

export const Spinner: React.FC<{ size?: 'sm' | 'md' | 'lg'; label?: string }> = ({
  size = 'sm',
  label = 'Loading',
}) => <span className={`spinner spinner-${size}`} role="status" aria-label={label} />;

export const ProgressBar: React.FC<{
  value?: number;
  indeterminate?: boolean;
  tone?: 'accent' | 'success' | 'warning' | 'danger';
  animated?: boolean;
  thin?: boolean;
  label?: string;
}> = ({
  value = 0,
  indeterminate = false,
  tone = 'accent',
  animated = false,
  thin = false,
  label = 'Progress',
}) => {
  const clamped = Math.max(0, Math.min(100, Math.round(value)));
  return (
    <div
      className={`progress-track ${thin ? 'progress-thin' : ''}`}
      role="progressbar"
      aria-label={label}
      aria-valuenow={indeterminate ? undefined : clamped}
      aria-valuemin={0}
      aria-valuemax={100}
    >
      {indeterminate ? (
        <div className="progress-indeterminate" />
      ) : (
        <div
          className={`progress-fill ${tone !== 'accent' ? tone : ''} ${animated ? 'animated' : ''}`}
          style={{ width: `${clamped}%` }}
        />
      )}
    </div>
  );
};

export const SkeletonCard: React.FC<{ lines?: number }> = ({ lines = 3 }) => (
  <div className="card" aria-hidden="true">
    <div className="skeleton" style={{ height: 12, width: '42%', marginBottom: 12 }} />
    <div className="skeleton" style={{ height: 26, width: '60%', marginBottom: 10 }} />
    {Array.from({ length: Math.max(0, lines - 2) }).map((_, i) => (
      <div
        key={i}
        className="skeleton"
        style={{ height: 10, width: i % 2 === 0 ? '85%' : '68%', marginBottom: 6 }}
      />
    ))}
  </div>
);

export const SkeletonList: React.FC<{ rows?: number }> = ({ rows = 5 }) => (
  <div style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: 8 }} aria-hidden="true">
    {Array.from({ length: rows }).map((_, i) => (
      <div
        key={i}
        className="skeleton"
        style={{ height: 22, width: `${72 + ((i * 9) % 26)}%` }}
      />
    ))}
  </div>
);

export const PageLoader: React.FC<{ message?: string }> = ({ message = 'Loading workspace…' }) => (
  <div className="page-loader">
    <Spinner size="lg" label={message} />
    <div style={{ fontSize: 13 }}>{message}</div>
  </div>
);

export interface ToastItem {
  id: string;
  tone: 'info' | 'success' | 'danger';
  message: string;
}

export const ToastHost: React.FC<{
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}> = ({ toasts, onDismiss }) => {
  if (toasts.length === 0) return null;
  return (
    <div className="toast-stack" role="status" aria-live="polite">
      {toasts.map((toast) => {
        const Icon =
          toast.tone === 'success'
            ? CheckCircle2
            : toast.tone === 'danger'
              ? AlertCircle
              : Info;
        const iconColor =
          toast.tone === 'success'
            ? 'var(--tone-success)'
            : toast.tone === 'danger'
              ? 'var(--tone-danger)'
              : 'var(--accent-primary)';
        return (
          <div key={toast.id} className={`toast ${toast.tone}`}>
            <Icon size={16} color={iconColor} style={{ flexShrink: 0 }} />
            <span style={{ flex: 1 }}>{toast.message}</span>
            <button
              type="button"
              aria-label="Dismiss notification"
              onClick={() => onDismiss(toast.id)}
              style={{
                background: 'transparent',
                border: 'none',
                color: 'var(--text-muted)',
                cursor: 'pointer',
                padding: 2,
              }}
            >
              <X size={13} />
            </button>
          </div>
        );
      })}
    </div>
  );
};
