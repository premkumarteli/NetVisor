import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import PageHeader from '../components/V2/PageHeader';
import SectionCard from '../components/V2/SectionCard';
import StatusBadge from '../components/V2/StatusBadge';
import MetricCard from '../components/V2/MetricCard';
import { VirtualizedPacketInspector } from '../components/PacketInspector/VirtualizedPacketInspector';
import { useWebSocket } from '../hooks/useWebSocket';
import { systemService } from '../services/api';
import { PcapParser } from '../utils/pcapParser';

const MAX_LIVE_PACKETS = 5000;

function normalizeLiveFlow(payload, fallbackId) {
  const tsRaw = payload.timestamp_epoch_ms || payload.timestamp || payload.last_seen || payload.time_str;
  let tsMs = Date.now();
  if (typeof tsRaw === 'number') {
    tsMs = tsRaw < 1e11 ? tsRaw * 1000 : tsRaw;
  } else if (typeof tsRaw === 'string' && tsRaw) {
    const parsed = Date.parse(tsRaw);
    if (!Number.isNaN(parsed)) tsMs = parsed;
  }

  const riskScore = Number(payload.risk_score ?? 0);
  const threatIndicator = payload.threat_indicator || (riskScore >= 70 ? 'HIGH_RISK_FLOW' : '');

  return {
    id: payload.id || payload.flow_id || fallbackId,
    flow_id: payload.flow_id || payload.id || fallbackId,
    timestamp_epoch_ms: tsMs,
    src_ip: payload.src_ip || '0.0.0.0',
    dst_ip: payload.dst_ip || '0.0.0.0',
    src_port: Number(payload.src_port || 0),
    dst_port: Number(payload.dst_port || payload.port || 0),
    protocol: String(payload.protocol || 'TCP').toUpperCase(),
    bytes: Number(payload.byte_count ?? payload.bytes ?? payload.size ?? 64),
    length: Number(payload.byte_count ?? payload.bytes ?? payload.size ?? 64),
    flags: payload.flags || '',
    dns_query: payload.dns_query || payload.domain || payload.host || '',
    tls_sni: payload.tls_sni || payload.sni || payload.domain || '',
    threat_indicator: threatIndicator,
    risk_score: riskScore,
  };
}

const PacketInspectorPage = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const initialNvql = searchParams.get('nvql') || '';

  const [sourceMode, setSourceMode] = useState('live'); // 'live' | 'pcap'
  const [isPaused, setIsPaused] = useState(false);
  const [livePackets, setLivePackets] = useState([]);
  const [pcapPackets, setPcapPackets] = useState([]);
  const [pcapMeta, setPcapMeta] = useState(null);
  const [parseError, setParseError] = useState(null);
  const [isDragging, setIsDragging] = useState(false);

  const fileInputRef = useRef(null);
  const pausedRef = useRef(false);
  const seqRef = useRef(1);

  useEffect(() => {
    pausedRef.current = isPaused;
  }, [isPaused]);

  // Seed initial flows in live mode
  useEffect(() => {
    let active = true;
    const loadInitialFlows = async () => {
      try {
        const res = await systemService.getFlowLogs({ limit: 150 });
        const rows = Array.isArray(res?.data?.items)
          ? res.data.items
          : Array.isArray(res?.data)
            ? res.data
            : [];
        if (active && rows.length > 0) {
          setLivePackets(rows.map((row, idx) => normalizeLiveFlow(row, `flow-init-${idx}`)));
        }
      } catch (err) {
        console.debug('Live flow seed unavailable, awaiting WebSocket or PCAP upload:', err?.message);
      }
    };
    loadInitialFlows();
    return () => {
      active = false;
    };
  }, []);

  const handleLivePacket = useCallback((payload) => {
    if (!payload || pausedRef.current) return;
    const pkt = normalizeLiveFlow(payload, `ws-pkt-${seqRef.current++}`);
    setLivePackets((prev) => [pkt, ...prev.slice(0, MAX_LIVE_PACKETS - 1)]);
  }, []);

  const { status: wsStatus } = useWebSocket(
    sourceMode === 'live' ? 'packet_event' : null,
    handleLivePacket,
  );

  const processPcapBuffer = useCallback((buffer, fileName, byteSize) => {
    setParseError(null);
    try {
      const { header, packets } = PcapParser.parse(buffer);
      setPcapPackets(packets);
      setPcapMeta({
        fileName,
        byteSize,
        format: header.format || 'pcap',
        version: `${header.versionMajor}.${header.versionMinor}`,
        packetCount: packets.length,
      });
      setSourceMode('pcap');
    } catch (err) {
      setParseError(err?.message || 'Failed to parse capture file.');
    }
  }, []);

  const handleFileSelection = useCallback(
    async (file) => {
      if (!file) return;
      try {
        const buffer = await file.arrayBuffer();
        processPcapBuffer(buffer, file.name, file.size);
      } catch (err) {
        setParseError(err?.message || 'Unable to read selected file.');
      }
    },
    [processPcapBuffer],
  );

  const handleDrop = useCallback(
    (e) => {
      e.preventDefault();
      e.stopPropagation();
      setIsDragging(false);
      const file = e.dataTransfer?.files?.[0];
      if (file) {
        handleFileSelection(file);
      }
    },
    [handleFileSelection],
  );

  const handleDragOver = useCallback((e) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(true);
  }, []);

  const handleDragLeave = useCallback((e) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
  }, []);

  const handleLoadSamplePcap = useCallback(() => {
    const buf = PcapParser.generateSamplePcap(250);
    processPcapBuffer(buf, 'synthetic-demo-capture.pcap', buf.byteLength);
  }, [processPcapBuffer]);

  const handleFilterChange = useCallback(
    (nextQuery) => {
      const next = new URLSearchParams(searchParams);
      if (nextQuery && nextQuery.trim()) {
        next.set('nvql', nextQuery.trim());
      } else {
        next.delete('nvql');
      }
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  const activePackets = sourceMode === 'pcap' ? pcapPackets : livePackets;

  const stats = useMemo(() => {
    const threats = activePackets.filter((p) => Boolean(p.threat_indicator || p.risk_score > 50)).length;
    const totalBytes = activePackets.reduce((acc, p) => acc + (Number(p.bytes || p.length) || 0), 0);
    return {
      count: activePackets.length,
      threats,
      totalBytes,
    };
  }, [activePackets]);

  return (
    <div className="nv-page">
      <PageHeader
        eyebrow="Investigation"
        title="Packet Inspector Workstation"
        description="Inspect live WebSocket wire telemetry or drop a binary .pcap / .pcapng capture for 60 FPS virtualized dissection, synchronized hex dumps, and NVQL filtering."
        actions={(
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
            <button
              type="button"
              className={`nv-button ${sourceMode === 'live' ? 'nv-button--primary' : 'nv-button--secondary'}`}
              onClick={() => setSourceMode('live')}
            >
              <i className="ri-broadcast-line"></i>
              Live Wire Stream
            </button>
            <button
              type="button"
              className={`nv-button ${sourceMode === 'pcap' ? 'nv-button--primary' : 'nv-button--secondary'}`}
              onClick={() => fileInputRef.current?.click()}
            >
              <i className="ri-upload-cloud-2-line"></i>
              Open PCAP / PCAPNG
            </button>
            <button
              type="button"
              className="nv-button nv-button--secondary"
              onClick={handleLoadSamplePcap}
            >
              <i className="ri-flask-line"></i>
              Load Sample PCAP
            </button>
            {sourceMode === 'live' ? (
              <>
                <button
                  type="button"
                  className="nv-button nv-button--secondary"
                  onClick={() => setIsPaused((prev) => !prev)}
                >
                  <i className={isPaused ? 'ri-play-line' : 'ri-pause-line'}></i>
                  {isPaused ? 'Resume Stream' : 'Pause Stream'}
                </button>
                <button
                  type="button"
                  className="nv-button nv-button--secondary"
                  onClick={() => setLivePackets([])}
                >
                  <i className="ri-delete-bin-line"></i>
                  Clear Buffer
                </button>
              </>
            ) : null}
          </div>
        )}
      />

      <input
        ref={fileInputRef}
        type="file"
        accept=".pcap,.pcapng,.cap"
        style={{ display: 'none' }}
        onChange={(e) => handleFileSelection(e.target.files?.[0])}
        data-testid="pcap-file-input"
      />

      <div className="nv-kpi-grid" style={{ marginBottom: '1rem' }}>
        <MetricCard
          label="Active Source"
          value={sourceMode === 'pcap' ? (pcapMeta?.fileName || 'PCAP Capture') : 'Live Stream'}
          icon={sourceMode === 'pcap' ? 'ri-file-code-line' : 'ri-radar-line'}
          meta={
            sourceMode === 'pcap' ? (
              <StatusBadge tone="accent">{String(pcapMeta?.format || 'pcap').toUpperCase()}</StatusBadge>
            ) : (
              <StatusBadge tone={wsStatus === 'connected' ? 'good' : 'warn'}>
                {isPaused ? 'PAUSED' : String(wsStatus || 'connecting').toUpperCase()}
              </StatusBadge>
            )
          }
        />
        <MetricCard
          label="Captured Packets"
          value={stats.count.toLocaleString()}
          icon="ri-stack-line"
          meta="Virtualized 60 FPS window"
        />
        <MetricCard
          label="Flagged Anomalies"
          value={stats.threats.toLocaleString()}
          icon="ri-shield-flash-line"
          accent={stats.threats > 0 ? '#f87171' : undefined}
          meta={stats.threats > 0 ? 'Threat heuristics matched' : 'No anomalies in view'}
        />
        <MetricCard
          label="Payload Volume"
          value={`${(stats.totalBytes / 1024).toFixed(1)} KB`}
          icon="ri-hard-drive-2-line"
          meta="Frame bytes dissected"
        />
      </div>

      {/* Drag and Drop PCAP Ingestion Zone */}
      <div
        onDrop={handleDrop}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        style={{
          marginBottom: '1rem',
          padding: '0.85rem 1.1rem',
          borderRadius: '14px',
          border: `1.5px dashed ${isDragging ? 'var(--nv-accent)' : 'var(--nv-border-strong)'}`,
          background: isDragging ? 'rgba(34, 211, 238, 0.08)' : 'rgba(15, 23, 42, 0.45)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '1rem',
          flexWrap: 'wrap',
          transition: 'all 150ms ease',
        }}
        data-testid="pcap-dropzone"
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <i className="ri-drag-drop-line" style={{ fontSize: '1.3rem', color: 'var(--nv-accent)' }}></i>
          <div>
            <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--nv-text)' }}>
              Drop <code>.pcap</code> or <code>.pcapng</code> capture files anywhere in this zone
            </div>
            <div style={{ fontSize: '0.76rem', color: 'var(--nv-text-muted)' }}>
              Zero-upload client-side binary dissection — raw packet buffers stay in browser memory.
            </div>
          </div>
        </div>
        {pcapMeta ? (
          <div style={{ fontSize: '0.76rem', color: 'var(--nv-text-soft)' }}>
            Loaded <strong>{pcapMeta.fileName}</strong> ({(pcapMeta.byteSize / 1024).toFixed(1)} KB, v{pcapMeta.version})
          </div>
        ) : null}
      </div>

      {parseError ? (
        <div
          role="alert"
          style={{
            marginBottom: '1rem',
            padding: '0.75rem 1rem',
            borderRadius: '10px',
            background: 'rgba(239, 68, 68, 0.14)',
            border: '1px solid rgba(239, 68, 68, 0.35)',
            color: '#fca5a5',
            fontSize: '0.82rem',
          }}
        >
          <i className="ri-error-warning-line" style={{ marginRight: '0.45rem' }}></i>
          {parseError}
        </div>
      ) : null}

      <SectionCard
        title="Virtualized 3-Pane Protocol Workstation"
        subtitle="Frame List · Protocol Dissection Tree · Synchronized 16-Byte Hex & ASCII Byte Stream"
      >
        <VirtualizedPacketInspector
          packets={activePackets}
          height={680}
          initialFilter={initialNvql}
          onFilterChange={handleFilterChange}
        />
      </SectionCard>
    </div>
  );
};

export default PacketInspectorPage;
