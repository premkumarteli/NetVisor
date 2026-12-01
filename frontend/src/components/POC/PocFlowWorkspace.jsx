import { useMemo, useRef, useState } from 'react';

const ROW_HEIGHT = 32;
const VIEWPORT_HEIGHT = 288;
const OVERSCAN = 4;

function buildHexRows(packet) {
  if (!packet) return [];
  const text = `${packet.protocol} ${packet.src_ip}:${packet.src_port} -> ${packet.dst_ip}:${packet.dst_port} ${packet.tls_sni || ''}`;
  const bytes = Array.from(text).map((ch) => ch.charCodeAt(0));
  const rows = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.slice(i, i + 16);
    const hex = chunk.map((b) => b.toString(16).padStart(2, '0')).join(' ');
    const ascii = chunk.map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('');
    rows.push({
      offset: i.toString(16).padStart(4, '0'),
      hex: hex.padEnd(47, ' '),
      ascii,
    });
  }
  return rows;
}

function PivotField({ label, nvqlClause, onPivot }) {
  return (
    <div
      style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        gap: '0.5rem',
        padding: '0.35rem 0.5rem',
        borderRadius: '6px',
        background: 'var(--nv-surface-soft)',
        border: '1px solid var(--nv-border)',
        fontSize: '0.78rem',
      }}
    >
      <div>
        <span style={{ color: 'var(--nv-text-muted)', marginRight: '0.4rem' }}>{label}:</span>
        <code style={{ color: 'var(--nv-text)' }}>{nvqlClause}</code>
      </div>
      <div style={{ display: 'inline-flex', gap: '0.25rem' }}>
        <button
          type="button"
          title={`Include ${nvqlClause}`}
          aria-label={`Include ${nvqlClause}`}
          onClick={() => onPivot?.(nvqlClause, false)}
          style={{
            padding: '0.15rem 0.45rem',
            borderRadius: '4px',
            border: '1px solid var(--nv-success)',
            background: 'transparent',
            color: 'var(--nv-success)',
            cursor: 'pointer',
            fontWeight: 700,
            fontSize: '0.72rem',
          }}
        >
          +
        </button>
        <button
          type="button"
          title={`Exclude ${nvqlClause}`}
          aria-label={`Exclude ${nvqlClause}`}
          onClick={() => onPivot?.(nvqlClause, true)}
          style={{
            padding: '0.15rem 0.45rem',
            borderRadius: '4px',
            border: '1px solid var(--nv-danger)',
            background: 'transparent',
            color: 'var(--nv-danger)',
            cursor: 'pointer',
            fontWeight: 700,
            fontSize: '0.72rem',
          }}
        >
          -
        </button>
      </div>
    </div>
  );
}

export function PocFlowWorkspace({
  packets = [],
  totalBuffered = 0,
  isPaused = false,
  queuedCount = 0,
  onTogglePause,
  onBurst,
  onPivotNvql,
}) {
  const [scrollTop, setScrollTop] = useState(0);
  const [splitPct, setSplitPct] = useState(58);
  const [selectedId, setSelectedId] = useState(null);
  const [inspectorTab, setInspectorTab] = useState('Summary');
  const containerRef = useRef(null);

  const selectedPacket = useMemo(
    () => packets.find((p) => p.id === selectedId) || packets[0] || null,
    [packets, selectedId],
  );

  const visibleCount = Math.ceil(VIEWPORT_HEIGHT / ROW_HEIGHT) + OVERSCAN * 2;
  const startIdx = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  const endIdx = Math.min(packets.length, startIdx + visibleCount);
  const visibleRows = useMemo(() => packets.slice(startIdx, endIdx), [packets, startIdx, endIdx]);
  const hexRows = useMemo(() => buildHexRows(selectedPacket), [selectedPacket]);

  const handleSeparatorMouseDown = (e) => {
    e.preventDefault();
    const rect = containerRef.current?.getBoundingClientRect();
    if (!rect) return;
    const onMove = (moveEvent) => {
      const pct = Math.round(((moveEvent.clientX - rect.left) / rect.width) * 100);
      setSplitPct(Math.max(30, Math.min(75, pct)));
    };
    const onUp = () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  };

  return (
    <section
      aria-label="PoC 2 Buffered Virtualized Flow Stream and Packet Inspector"
      style={{
        background: 'var(--nv-surface)',
        border: '1px solid var(--nv-border)',
        borderRadius: 'var(--nv-radius-md)',
        overflow: 'hidden',
        color: 'var(--nv-text)',
      }}
    >
      <header
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '0.75rem 1rem',
          background: 'var(--nv-surface-strong)',
          borderBottom: '1px solid var(--nv-border)',
          gap: '0.75rem',
          flexWrap: 'wrap',
        }}
      >
        <div>
          <span style={{ fontSize: '0.7rem', textTransform: 'uppercase', letterSpacing: '0.08em', color: 'var(--nv-accent)', fontWeight: 700 }}>
            PoC 2 · Buffered Virtualized Stream &amp; Split-Pane Inspector
          </span>
          <div style={{ fontSize: '0.78rem', color: 'var(--nv-text-muted)' }}>
            Showing {packets.length} matching flows ({totalBuffered} buffered in ring)
          </div>
        </div>
        <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
          <button
            type="button"
            onClick={onTogglePause}
            style={{
              padding: '0.35rem 0.75rem',
              borderRadius: 'var(--nv-radius-sm)',
              border: `1px solid ${isPaused ? 'var(--nv-warning)' : 'var(--nv-success)'}`,
              background: 'var(--nv-surface-soft)',
              color: 'var(--nv-text)',
              cursor: 'pointer',
              fontSize: '0.78rem',
              fontWeight: 600,
            }}
          >
            {isPaused ? `Paused (+${queuedCount} queued) · Resume` : 'Live · Pause'}
          </button>
          <button
            type="button"
            onClick={() => onBurst?.(250)}
            style={{
              padding: '0.35rem 0.75rem',
              borderRadius: 'var(--nv-radius-sm)',
              border: '1px solid var(--nv-accent)',
              background: 'var(--nv-accent-soft)',
              color: 'var(--nv-text)',
              cursor: 'pointer',
              fontSize: '0.78rem',
              fontWeight: 600,
            }}
          >
            Burst +250
          </button>
        </div>
      </header>

      <div
        ref={containerRef}
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          minHeight: `${VIEWPORT_HEIGHT + 36}px`,
        }}
      >
        {/* Left Virtualized Flow Table */}
        <div style={{ flex: `1 1 ${splitPct}%`, minWidth: '280px', borderRight: '1px solid var(--nv-border)' }}>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: '72px 1.2fr 1.2fr 56px 1fr 64px 76px',
              padding: '0.45rem 0.65rem',
              fontSize: '0.72rem',
              fontWeight: 700,
              color: 'var(--nv-text-muted)',
              background: 'var(--nv-surface-soft)',
              borderBottom: '1px solid var(--nv-border)',
            }}
          >
            <span>Time</span>
            <span>Source</span>
            <span>Destination</span>
            <span>Proto</span>
            <span>App / SNI</span>
            <span>Bytes</span>
            <span>Verdict</span>
          </div>

          <div
            role="list"
            aria-label="Virtualized flow rows"
            onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
            style={{
              height: `${VIEWPORT_HEIGHT}px`,
              overflowY: 'auto',
              position: 'relative',
            }}
          >
            <div style={{ height: `${packets.length * ROW_HEIGHT}px`, position: 'relative' }}>
              <div style={{ position: 'absolute', top: `${startIdx * ROW_HEIGHT}px`, left: 0, right: 0 }}>
                {visibleRows.map((pkt) => {
                  const isSelected = selectedPacket?.id === pkt.id;
                  const verdictColor =
                    pkt.verdict === 'blocked'
                      ? 'var(--nv-danger)'
                      : pkt.verdict === 'elevated'
                      ? 'var(--nv-warning)'
                      : 'var(--nv-success)';
                  return (
                    <button
                      key={pkt.id}
                      type="button"
                      role="listitem"
                      onClick={() => setSelectedId(pkt.id)}
                      style={{
                        width: '100%',
                        height: `${ROW_HEIGHT}px`,
                        display: 'grid',
                        gridTemplateColumns: '72px 1.2fr 1.2fr 56px 1fr 64px 76px',
                        alignItems: 'center',
                        padding: '0 0.65rem',
                        border: 'none',
                        borderBottom: '1px solid var(--nv-border)',
                        background: isSelected ? 'var(--nv-accent-soft)' : 'transparent',
                        color: 'var(--nv-text)',
                        textAlign: 'left',
                        cursor: 'pointer',
                        fontSize: '0.74rem',
                        fontVariantNumeric: 'tabular-nums',
                        fontFamily: 'var(--nv-font-mono, monospace)',
                      }}
                    >
                      <span style={{ color: 'var(--nv-text-muted)' }}>{pkt.time_label}</span>
                      <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {pkt.src_ip}:{pkt.src_port}
                      </span>
                      <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {pkt.dst_ip}:{pkt.dst_port}
                      </span>
                      <span>{pkt.protocol}</span>
                      <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {pkt.tls_sni || pkt.application}
                      </span>
                      <span>{pkt.bytes}B</span>
                      <span style={{ color: verdictColor, fontWeight: 700 }}>{pkt.verdict}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </div>

        {/* Draggable & Keyboard-Accessible Separator */}
        <div
          role="separator"
          tabIndex={0}
          aria-orientation="vertical"
          aria-label="Resize flow table and packet inspector"
          aria-valuemin={30}
          aria-valuemax={75}
          aria-valuenow={splitPct}
          onMouseDown={handleSeparatorMouseDown}
          onKeyDown={(e) => {
            if (e.key === 'ArrowLeft') setSplitPct((p) => Math.max(30, p - 5));
            if (e.key === 'ArrowRight') setSplitPct((p) => Math.min(75, p + 5));
          }}
          style={{
            width: '6px',
            cursor: 'col-resize',
            background: 'var(--nv-border)',
            flexShrink: 0,
          }}
        />

        {/* Right Split-Pane Packet Inspector */}
        <div style={{ flex: `1 1 ${100 - splitPct - 2}%`, minWidth: '260px', padding: '0.75rem', display: 'grid', gap: '0.6rem', alignContent: 'start' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
            <strong style={{ fontSize: '0.82rem' }}>Packet Inspector</strong>
            <div role="tablist" aria-label="Inspector views" style={{ display: 'flex', gap: '0.25rem' }}>
              {['Summary', 'Headers', 'Hex'].map((tab) => (
                <button
                  key={tab}
                  type="button"
                  role="tab"
                  aria-selected={inspectorTab === tab}
                  onClick={() => setInspectorTab(tab)}
                  style={{
                    padding: '0.25rem 0.55rem',
                    borderRadius: '4px',
                    border: `1px solid ${inspectorTab === tab ? 'var(--nv-accent)' : 'var(--nv-border)'}`,
                    background: inspectorTab === tab ? 'var(--nv-accent-soft)' : 'var(--nv-surface-soft)',
                    color: 'var(--nv-text)',
                    cursor: 'pointer',
                    fontSize: '0.74rem',
                  }}
                >
                  {tab}
                </button>
              ))}
            </div>
          </div>

          {!selectedPacket ? (
            <div style={{ fontSize: '0.78rem', color: 'var(--nv-text-muted)' }}>No packets match current NVQL filter.</div>
          ) : inspectorTab === 'Summary' ? (
            <div style={{ display: 'grid', gap: '0.4rem' }}>
              <PivotField label="Src IP" nvqlClause={`ip.src == ${selectedPacket.src_ip}`} onPivot={onPivotNvql} />
              <PivotField label="Dst IP" nvqlClause={`ip.dst == ${selectedPacket.dst_ip}`} onPivot={onPivotNvql} />
              <PivotField label="Port" nvqlClause={`tcp.port == ${selectedPacket.dst_port}`} onPivot={onPivotNvql} />
              <PivotField label="Proto" nvqlClause={`frame.protocols == "${selectedPacket.protocol.toLowerCase()}"`} onPivot={onPivotNvql} />
              {selectedPacket.tls_sni && (
                <PivotField label="SNI" nvqlClause={`tls.handshake.sni == "${selectedPacket.tls_sni}"`} onPivot={onPivotNvql} />
              )}
            </div>
          ) : inspectorTab === 'Headers' ? (
            <pre
              style={{
                margin: 0,
                padding: '0.6rem',
                borderRadius: '6px',
                background: 'var(--nv-surface-strong)',
                border: '1px solid var(--nv-border)',
                fontSize: '0.74rem',
                overflowX: 'auto',
              }}
            >
              {JSON.stringify(
                {
                  id: selectedPacket.id,
                  timestamp: selectedPacket.timestamp,
                  src: `${selectedPacket.src_ip}:${selectedPacket.src_port}`,
                  dst: `${selectedPacket.dst_ip}:${selectedPacket.dst_port}`,
                  protocol: selectedPacket.protocol,
                  application: selectedPacket.application,
                  tls_sni: selectedPacket.tls_sni,
                  bytes: selectedPacket.bytes,
                  risk_score: selectedPacket.risk_score,
                },
                null,
                2,
              )}
            </pre>
          ) : (
            <div
              style={{
                padding: '0.6rem',
                borderRadius: '6px',
                background: 'var(--nv-surface-strong)',
                border: '1px solid var(--nv-border)',
                fontFamily: 'var(--nv-font-mono, monospace)',
                fontSize: '0.72rem',
                overflowX: 'auto',
              }}
            >
              {hexRows.map((row) => (
                <div key={row.offset} style={{ display: 'flex', gap: '0.75rem', whiteSpace: 'pre' }}>
                  <span style={{ color: 'var(--nv-text-muted)' }}>{row.offset}</span>
                  <span>{row.hex}</span>
                  <span style={{ color: 'var(--nv-accent)' }}>{row.ascii}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
