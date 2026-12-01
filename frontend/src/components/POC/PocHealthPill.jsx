import { useState } from 'react';

/**
 * PoC 4b: Blameless 3-Tier Connection Health Pill
 * Tier 1: Surface pill + 20-tick heartbeat bar
 * Tier 2: Structured popover (rooms, ring buffer, dropped frames)
 * Tier 3: Blameless 4-Part Recovery Drawer
 */
export function PocHealthPill({
  connectionState = 'live',
  latencyMs = 18,
  ticks = [],
  totalBuffered = 0,
  droppedCount = 0,
  onSimulateDegraded,
  onSimulateDisconnect,
  onRetrySync,
}) {
  const [tierOpen, setTierOpen] = useState(false);

  const statusMeta =
    connectionState === 'error'
      ? { label: 'Error · Offline', color: 'var(--nv-danger)' }
      : connectionState === 'degraded'
      ? { label: 'Degraded · Polling', color: 'var(--nv-warning)' }
      : { label: `Live · ${latencyMs}ms`, color: 'var(--nv-success)' };

  return (
    <section
      aria-label="PoC 4 Blameless Connection Health Pill"
      style={{
        background: 'var(--nv-surface)',
        border: '1px solid var(--nv-border)',
        borderRadius: 'var(--nv-radius-md)',
        padding: '1rem',
        color: 'var(--nv-text)',
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
        <button
          type="button"
          aria-expanded={tierOpen}
          onClick={() => setTierOpen((v) => !v)}
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '0.6rem',
            padding: '0.45rem 0.85rem',
            borderRadius: '999px',
            border: `1px solid ${statusMeta.color}`,
            background: 'var(--nv-surface-strong)',
            color: 'var(--nv-text)',
            cursor: 'pointer',
            fontWeight: 600,
            fontSize: '0.82rem',
          }}
        >
          <span
            aria-hidden="true"
            style={{
              width: '8px',
              height: '8px',
              borderRadius: '50%',
              background: statusMeta.color,
            }}
          />
          <span>{statusMeta.label}</span>
          <span aria-label="20-tick heartbeat history" style={{ display: 'inline-flex', gap: '2px', alignItems: 'center', marginLeft: '0.25rem' }}>
            {ticks.slice(-20).map((t, idx) => (
              <span
                key={idx}
                style={{
                  width: '3px',
                  height: '12px',
                  borderRadius: '1px',
                  background: t === 'error' ? 'var(--nv-danger)' : t === 'degraded' ? 'var(--nv-warning)' : 'var(--nv-success)',
                }}
              />
            ))}
          </span>
        </button>

        <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
          <button
            type="button"
            onClick={onSimulateDegraded}
            style={{
              padding: '0.35rem 0.65rem',
              borderRadius: 'var(--nv-radius-sm)',
              border: '1px solid var(--nv-warning)',
              background: 'var(--nv-surface-soft)',
              color: 'var(--nv-text)',
              cursor: 'pointer',
              fontSize: '0.75rem',
            }}
          >
            Simulate Degraded
          </button>
          <button
            type="button"
            onClick={onSimulateDisconnect}
            style={{
              padding: '0.35rem 0.65rem',
              borderRadius: 'var(--nv-radius-sm)',
              border: '1px solid var(--nv-danger)',
              background: 'var(--nv-surface-soft)',
              color: 'var(--nv-text)',
              cursor: 'pointer',
              fontSize: '0.75rem',
            }}
          >
            Simulate Disconnect
          </button>
          {connectionState !== 'live' && (
            <button
              type="button"
              onClick={onRetrySync}
              style={{
                padding: '0.35rem 0.65rem',
                borderRadius: 'var(--nv-radius-sm)',
                border: '1px solid var(--nv-success)',
                background: 'var(--nv-accent-soft)',
                color: 'var(--nv-text)',
                cursor: 'pointer',
                fontSize: '0.75rem',
                fontWeight: 600,
              }}
            >
              Retry Sync
            </button>
          )}
        </div>
      </div>

      {(tierOpen || connectionState !== 'live') && (
        <div
          style={{
            marginTop: '0.75rem',
            padding: '0.75rem',
            borderRadius: 'var(--nv-radius-sm)',
            border: '1px solid var(--nv-border)',
            background: 'var(--nv-surface-soft)',
            display: 'grid',
            gap: '0.6rem',
            fontSize: '0.78rem',
          }}
        >
          <div style={{ display: 'flex', gap: '1.25rem', flexWrap: 'wrap', color: 'var(--nv-text-soft)' }}>
            <span>Rooms: <code>org:demo, authenticated</code></span>
            <span>Ring Buffer: <strong>{totalBuffered} / 2000</strong></span>
            <span>Dropped Frames: <strong>{droppedCount}</strong></span>
          </div>

          {connectionState !== 'live' && (
            <div
              role="region"
              aria-label="Blameless 4-Part Recovery"
              style={{
                padding: '0.65rem',
                borderRadius: 'var(--nv-radius-sm)',
                border: `1px solid ${statusMeta.color}`,
                background: 'var(--nv-surface-strong)',
              }}
            >
              <div style={{ fontWeight: 700, marginBottom: '0.35rem', color: statusMeta.color }}>
                Blameless 4-Part Recovery
              </div>
              <ul style={{ margin: '0 0 0 1.1rem', padding: 0, display: 'grid', gap: '0.2rem' }}>
                <li><strong>What happened:</strong> {connectionState === 'error' ? 'Realtime Socket.IO stream disconnected.' : 'Stream latency exceeded 200ms threshold.'}</li>
                <li><strong>Why:</strong> {connectionState === 'error' ? 'Upstream WebSocket transport closed before heartbeat ack.' : 'Backpressure on packet_event fanout; falling back to visibility polling.'}</li>
                <li><strong>Actionable Fix:</strong> Click <strong>Retry Sync</strong> to re-establish WebSocket handshake or continue inspecting buffered rows.</li>
                <li><strong>Trace ID:</strong> <code>nv-ws-trace-8x1a3c5d</code></li>
              </ul>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
