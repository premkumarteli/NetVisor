import { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { NVQL } from '../utils/nvql.js';
import { usePocTelemetryStream } from '../components/POC/usePocTelemetryStream';
import { PocNvqlCommandBar } from '../components/POC/PocNvqlCommandBar';
import { PocFlowWorkspace } from '../components/POC/PocFlowWorkspace';
import { PocTopologyMap } from '../components/POC/PocTopologyMap';
import { PocTelemetryStrip } from '../components/POC/PocTelemetryStrip';
import { PocHealthPill } from '../components/POC/PocHealthPill';

function compileChipsQuery(chips) {
  if (!chips || chips.length === 0) return '';
  return chips
    .map((c) => (c.negated ? `!(${c.clause})` : `(${c.clause})`))
    .join(' && ');
}

/**
 * PoC Lab Page — Interactive UI upgrade prototypes (PoC 1–4) mounted at /poc.
 */
export function PocLabPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const stream = usePocTelemetryStream();

  const [chips, setChips] = useState(() => {
    const initial = searchParams.get('nvql');
    if (initial && NVQL.validate(initial).valid) {
      return [{ id: `chip-${Date.now()}`, clause: initial, negated: false }];
    }
    return [];
  });

  const nvqlString = useMemo(() => compileChipsQuery(chips), [chips]);

  // Sync ?nvql= search param cleanly
  useEffect(() => {
    const current = searchParams.get('nvql') || '';
    if (current !== nvqlString) {
      const next = new URLSearchParams(searchParams);
      if (nvqlString) next.set('nvql', nvqlString);
      else next.delete('nvql');
      setSearchParams(next, { replace: true });
    }
  }, [nvqlString, searchParams, setSearchParams]);

  const addChip = useCallback((clause, negated = false) => {
    const trimmed = clause.trim();
    if (!trimmed || !NVQL.validate(trimmed).valid) return;
    setChips((prev) => {
      const exists = prev.find((c) => c.clause === trimmed && c.negated === negated);
      if (exists) return prev;
      return [...prev, { id: `chip-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`, clause: trimmed, negated }];
    });
  }, []);

  const toggleNegateChip = useCallback((id) => {
    setChips((prev) => prev.map((c) => (c.id === id ? { ...c, negated: !c.negated } : c)));
  }, []);

  const removeChip = useCallback((id) => {
    setChips((prev) => prev.filter((c) => c.id !== id));
  }, []);

  const clearChips = useCallback(() => setChips([]), []);

  const activeNodeIp = useMemo(() => {
    const match = chips.find((c) => !c.negated && c.clause.startsWith('ip.addr == '));
    return match ? match.clause.replace('ip.addr == ', '').trim() : null;
  }, [chips]);

  const handleSelectNodeIp = useCallback((ip) => {
    setChips((prev) => {
      const withoutIpAddr = prev.filter((c) => !c.clause.startsWith('ip.addr == '));
      if (!ip) return withoutIpAddr;
      return [...withoutIpAddr, { id: `node-${ip}`, clause: `ip.addr == ${ip}`, negated: false }];
    });
  }, []);

  const filteredPackets = useMemo(() => {
    if (!nvqlString) return stream.packets;
    const predicate = NVQL.compile(nvqlString);
    return stream.packets.filter(predicate);
  }, [stream.packets, nvqlString]);

  return (
    <div
      style={{
        padding: '1.25rem',
        maxWidth: '1320px',
        margin: '0 auto',
        display: 'grid',
        gap: '1rem',
        color: 'var(--nv-text)',
      }}
    >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div>
            <h1 style={{ margin: 0, fontSize: '1.35rem', color: 'var(--nv-text)' }}>
              NetVisor UI Upgrade Lab (M2 Prototypes)
            </h1>
            <p style={{ margin: '0.2rem 0 0 0', fontSize: '0.82rem', color: 'var(--nv-text-muted)' }}>
              Interactive PoCs 1–4 styled via <code>--nv-*</code> Immersion tokens with deterministic synthetic or live backend streams.
            </p>
          </div>
          <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
            <button
              type="button"
              onClick={() => stream.switchMode(stream.mode === 'synthetic' ? 'live' : 'synthetic')}
              style={{
                padding: '0.4rem 0.75rem',
                borderRadius: 'var(--nv-radius-sm)',
                border: '1px solid var(--nv-border-strong)',
                background: 'var(--nv-surface-soft)',
                color: 'var(--nv-text)',
                cursor: 'pointer',
                fontSize: '0.78rem',
              }}
            >
              Adapter: {stream.mode === 'synthetic' ? 'Synthetic Stream' : 'Live Backend'}
            </button>
          </div>
        </div>

        <PocHealthPill
          connectionState={stream.connectionState}
          latencyMs={stream.latencyMs}
          ticks={stream.ticks}
          totalBuffered={stream.totalBuffered}
          droppedCount={stream.droppedCount}
          onSimulateDegraded={stream.simulateDegraded}
          onSimulateDisconnect={stream.simulateDisconnect}
          onRetrySync={stream.retrySync}
        />

        <PocNvqlCommandBar
          chips={chips}
          onAddChip={addChip}
          onToggleNegateChip={toggleNegateChip}
          onRemoveChip={removeChip}
          onClearChips={clearChips}
          onTogglePause={stream.togglePause}
          isPaused={stream.isPaused}
          onBurst={stream.burst}
          nvqlString={nvqlString}
        />

        <PocFlowWorkspace
          packets={filteredPackets}
          totalBuffered={stream.totalBuffered}
          isPaused={stream.isPaused}
          queuedCount={stream.queuedCount}
          onTogglePause={stream.togglePause}
          onBurst={stream.burst}
          onPivotNvql={addChip}
        />

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))', gap: '1rem' }}>
          <PocTopologyMap
            packets={filteredPackets}
            activeNodeIp={activeNodeIp}
            onSelectNodeIp={handleSelectNodeIp}
          />
          <PocTelemetryStrip buckets={stream.seriesBuckets} />
        </div>
    </div>
  );
}

export default PocLabPage;
