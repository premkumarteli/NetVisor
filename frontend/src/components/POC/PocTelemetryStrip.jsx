import { useState } from 'react';

const CHART_WIDTH = 520;
const CHART_HEIGHT = 64;

function buildPolyline(buckets, key, maxVal) {
  if (buckets.length === 0) return '';
  const stepX = CHART_WIDTH / Math.max(1, buckets.length - 1);
  return buckets
    .map((b, i) => {
      const x = +(i * stepX).toFixed(1);
      const y = +(CHART_HEIGHT - 8 - (Math.min(maxVal, b[key]) / maxVal) * (CHART_HEIGHT - 16)).toFixed(1);
      return `${x},${y}`;
    })
    .join(' ');
}

export function PocTelemetryStrip({ buckets = [] }) {
  const [hoverIdx, setHoverIdx] = useState(null);

  const charts = [
    { key: 'throughput', label: 'Throughput (Mbps)', max: 80, stroke: 'var(--nv-accent)' },
    { key: 'drops', label: 'Packet Drops', max: 12, stroke: 'var(--nv-warning)' },
    { key: 'highRisk', label: 'High-Risk Flows', max: 10, stroke: 'var(--nv-danger)' },
  ];

  const activeBucket = hoverIdx !== null && buckets[hoverIdx] ? buckets[hoverIdx] : buckets[buckets.length - 1];
  const stepX = CHART_WIDTH / Math.max(1, buckets.length - 1);
  const crosshairX = hoverIdx !== null ? hoverIdx * stepX : null;

  return (
    <section
      aria-label="PoC 4 Crosshair-Synchronized Telemetry Strip"
      style={{
        background: 'var(--nv-surface)',
        border: '1px solid var(--nv-border)',
        borderRadius: 'var(--nv-radius-md)',
        padding: '1rem',
        color: 'var(--nv-text)',
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.65rem', flexWrap: 'wrap', gap: '0.5rem' }}>
        <div>
          <span style={{ fontSize: '0.7rem', textTransform: 'uppercase', letterSpacing: '0.08em', color: 'var(--nv-accent)', fontWeight: 700 }}>
            PoC 4 · Crosshair-Synchronized Telemetry Strip
          </span>
          <div style={{ fontSize: '0.78rem', color: 'var(--nv-text-muted)' }}>
            Hover any stacked chart to lock the vertical crosshair across all 3 telemetry rows.
          </div>
        </div>
        {activeBucket && (
          <div
            data-testid="poc-telemetry-readout"
            style={{
              padding: '0.3rem 0.65rem',
              borderRadius: 'var(--nv-radius-sm)',
              background: 'var(--nv-surface-strong)',
              border: '1px solid var(--nv-border)',
              fontSize: '0.75rem',
              fontFamily: 'var(--nv-font-mono, monospace)',
            }}
          >
            {activeBucket.label} · {activeBucket.throughput} Mbps · {activeBucket.drops} drops · {activeBucket.highRisk} high-risk
          </div>
        )}
      </div>

      <div style={{ display: 'grid', gap: '0.5rem' }}>
        {charts.map((chart) => (
          <div
            key={chart.key}
            style={{
              padding: '0.4rem 0.6rem',
              borderRadius: 'var(--nv-radius-sm)',
              background: 'var(--nv-surface-strong)',
              border: '1px solid var(--nv-border)',
            }}
          >
            <div style={{ fontSize: '0.72rem', color: 'var(--nv-text-soft)', marginBottom: '0.2rem' }}>{chart.label}</div>
            <svg
              viewBox={`0 0 ${CHART_WIDTH} ${CHART_HEIGHT}`}
              width="100%"
              height={CHART_HEIGHT}
              role="img"
              aria-label={chart.label}
              onMouseMove={(e) => {
                const rect = e.currentTarget.getBoundingClientRect();
                const ratio = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
                setHoverIdx(Math.round(ratio * Math.max(0, buckets.length - 1)));
              }}
              onMouseLeave={() => setHoverIdx(null)}
              style={{ display: 'block', cursor: 'crosshair' }}
            >
              {buckets.map((b, i) =>
                b.anomaly ? (
                  <rect
                    key={`anom-${i}`}
                    x={Math.max(0, i * stepX - stepX / 2)}
                    y={0}
                    width={stepX}
                    height={CHART_HEIGHT}
                    fill="var(--nv-danger)"
                    fillOpacity="0.12"
                  />
                ) : null,
              )}
              <polyline
                fill="none"
                stroke={chart.stroke}
                strokeWidth="2"
                points={buildPolyline(buckets, chart.key, chart.max)}
              />
              {crosshairX !== null && (
                <line
                  x1={crosshairX}
                  y1={0}
                  x2={crosshairX}
                  y2={CHART_HEIGHT}
                  stroke="var(--nv-text-muted)"
                  strokeWidth="1"
                  strokeDasharray="3 3"
                />
              )}
            </svg>
          </div>
        ))}
      </div>
    </section>
  );
}
