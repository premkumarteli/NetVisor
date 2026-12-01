import { useMemo, useState } from 'react';
import { POC_SUBNET_DEVICES } from './usePocTelemetryStream';

const NODE_POSITIONS = {
  'dev-ws1': { x: 95, y: 80 },
  'dev-ws2': { x: 95, y: 155 },
  'dev-byod': { x: 95, y: 230 },
  'dev-gw': { x: 320, y: 115 },
  'dev-db': { x: 320, y: 205 },
  'dev-vpn': { x: 545, y: 115 },
  'dev-ext': { x: 545, y: 205 },
};

const SUBNET_ZONES = [
  { label: '10.0.1.0/24 Corporate', x: 20, y: 24, w: 165, h: 252 },
  { label: '10.0.2.0/24 Core Servers', x: 245, y: 55, w: 165, h: 200 },
  { label: '172.16.0.0/24 DMZ / VPN', x: 470, y: 55, w: 165, h: 200 },
];

export function PocTopologyMap({ packets = [], activeNodeIp = null, onSelectNodeIp }) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [animateEdges, setAnimateEdges] = useState(true);
  const [dragging, setDragging] = useState(null);

  const edges = useMemo(() => {
    const map = new Map();
    packets.slice(0, 40).forEach((pkt) => {
      const srcDev = POC_SUBNET_DEVICES.find((d) => d.ip === pkt.src_ip);
      const dstDev = POC_SUBNET_DEVICES.find((d) => d.ip === pkt.dst_ip);
      if (!srcDev || !dstDev || srcDev.id === dstDev.id) return;
      const key = `${srcDev.id}->${dstDev.id}`;
      const prev = map.get(key);
      const rank = pkt.verdict === 'blocked' ? 3 : pkt.verdict === 'elevated' ? 2 : 1;
      if (!prev || rank > prev.rank) {
        map.set(key, { id: key, src: srcDev, dst: dstDev, verdict: pkt.verdict, rank });
      }
    });
    return Array.from(map.values());
  }, [packets]);

  return (
    <section
      aria-label="PoC 3 2D Interactive Subnet Topology Map"
      style={{
        background: 'var(--nv-surface)',
        border: '1px solid var(--nv-border)',
        borderRadius: 'var(--nv-radius-md)',
        padding: '1rem',
        color: 'var(--nv-text)',
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap', marginBottom: '0.75rem' }}>
        <div>
          <span style={{ fontSize: '0.7rem', textTransform: 'uppercase', letterSpacing: '0.08em', color: 'var(--nv-accent)', fontWeight: 700 }}>
            PoC 3 · 2D Subnet &amp; Threat Topology Map
          </span>
          <div style={{ fontSize: '0.78rem', color: 'var(--nv-text-muted)' }}>
            Click a device node to filter PoC 1 &amp; PoC 2 (<code>ip.addr == ...</code>), or drag to pan.
          </div>
        </div>
        <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
          <button type="button" onClick={() => setZoom((z) => Math.min(1.6, +(z + 0.15).toFixed(2)))} style={btnStyle}>
            Zoom +
          </button>
          <button type="button" onClick={() => setZoom((z) => Math.max(0.7, +(z - 0.15).toFixed(2)))} style={btnStyle}>
            Zoom -
          </button>
          <button type="button" onClick={() => { setZoom(1); setPan({ x: 0, y: 0 }); }} style={btnStyle}>
            Reset View
          </button>
          <button type="button" aria-pressed={animateEdges} onClick={() => setAnimateEdges((a) => !a)} style={btnStyle}>
            {animateEdges ? 'Animate Edges: On' : 'Animate Edges: Off'}
          </button>
          {activeNodeIp && (
            <button type="button" onClick={() => onSelectNodeIp?.(null)} style={{ ...btnStyle, borderColor: 'var(--nv-accent)' }}>
              Clear Node Filter ({activeNodeIp})
            </button>
          )}
        </div>
      </div>

      <div
        onMouseDown={(e) => {
          if (e.target.closest('button')) return;
          setDragging({ startX: e.clientX - pan.x, startY: e.clientY - pan.y });
        }}
        onMouseMove={(e) => {
          if (!dragging) return;
          setPan({ x: e.clientX - dragging.startX, y: e.clientY - dragging.startY });
        }}
        onMouseUp={() => setDragging(null)}
        onMouseLeave={() => setDragging(null)}
        style={{
          position: 'relative',
          height: '300px',
          overflow: 'hidden',
          borderRadius: 'var(--nv-radius-sm)',
          border: '1px solid var(--nv-border)',
          background: 'var(--nv-surface-strong)',
          cursor: dragging ? 'grabbing' : 'grab',
        }}
      >
        <div
          style={{
            position: 'relative',
            width: '660px',
            height: '290px',
            transform: `translate3d(${pan.x}px, ${pan.y}px, 0) scale(${zoom})`,
            transformOrigin: 'top left',
          }}
        >
          <svg width="660" height="290" style={{ position: 'absolute', inset: 0, pointerEvents: 'none' }}>
            {SUBNET_ZONES.map((z) => (
              <g key={z.label}>
                <rect x={z.x} y={z.y} width={z.w} height={z.h} rx="10" fill="none" stroke="var(--nv-border-strong)" strokeDasharray="4 4" />
                <text x={z.x + 10} y={z.y + 18} fill="var(--nv-text-muted)" fontSize="10" fontWeight="600">
                  {z.label}
                </text>
              </g>
            ))}

            {edges.map((edge) => {
              const p1 = NODE_POSITIONS[edge.src.id];
              const p2 = NODE_POSITIONS[edge.dst.id];
              const isHighlighted = !activeNodeIp || edge.src.ip === activeNodeIp || edge.dst.ip === activeNodeIp;
              const stroke =
                edge.verdict === 'blocked'
                  ? 'var(--nv-danger)'
                  : edge.verdict === 'elevated'
                  ? 'var(--nv-warning)'
                  : 'var(--nv-success)';
              return (
                <line
                  key={edge.id}
                  x1={p1.x}
                  y1={p1.y}
                  x2={p2.x}
                  y2={p2.y}
                  stroke={stroke}
                  strokeWidth={isHighlighted ? 2 : 1}
                  strokeOpacity={isHighlighted ? 0.85 : 0.2}
                  strokeDasharray={animateEdges ? '6 4' : undefined}
                />
              );
            })}
          </svg>

          {POC_SUBNET_DEVICES.map((dev) => {
            const pos = NODE_POSITIONS[dev.id];
            const isSelected = activeNodeIp === dev.ip;
            const ringColor = dev.risk >= 70 ? 'var(--nv-danger)' : dev.risk >= 40 ? 'var(--nv-warning)' : 'var(--nv-success)';
            return (
              <button
                key={dev.id}
                type="button"
                aria-pressed={isSelected}
                aria-label={`${dev.hostname}, ${dev.ip}, risk ${dev.risk}`}
                onClick={() => onSelectNodeIp?.(isSelected ? null : dev.ip)}
                style={{
                  position: 'absolute',
                  left: `${pos.x - 56}px`,
                  top: `${pos.y - 22}px`,
                  width: '112px',
                  padding: '0.3rem 0.45rem',
                  borderRadius: '8px',
                  border: `2px solid ${isSelected ? 'var(--nv-accent)' : ringColor}`,
                  background: isSelected ? 'var(--nv-accent-soft)' : 'var(--nv-surface)',
                  color: 'var(--nv-text)',
                  cursor: 'pointer',
                  textAlign: 'left',
                  fontSize: '0.7rem',
                }}
              >
                <div style={{ fontWeight: 700, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {dev.hostname}
                </div>
                <div style={{ color: 'var(--nv-text-muted)', fontFamily: 'var(--nv-font-mono, monospace)' }}>
                  {dev.ip}
                </div>
              </button>
            );
          })}
        </div>

        <div
          style={{
            position: 'absolute',
            right: '8px',
            bottom: '8px',
            padding: '0.25rem 0.5rem',
            borderRadius: '6px',
            background: 'var(--nv-surface)',
            border: '1px solid var(--nv-border)',
            fontSize: '0.68rem',
            display: 'flex',
            gap: '0.5rem',
          }}
        >
          <span style={{ color: 'var(--nv-success)' }}>● Allowed</span>
          <span style={{ color: 'var(--nv-warning)' }}>● Elevated</span>
          <span style={{ color: 'var(--nv-danger)' }}>● Blocked</span>
        </div>
      </div>
    </section>
  );
}

const btnStyle = {
  padding: '0.3rem 0.6rem',
  borderRadius: 'var(--nv-radius-sm)',
  border: '1px solid var(--nv-border)',
  background: 'var(--nv-surface-soft)',
  color: 'var(--nv-text)',
  cursor: 'pointer',
  fontSize: '0.74rem',
};
