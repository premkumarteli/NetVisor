import { useCallback, useEffect, useRef, useState } from 'react';
import { useWebSocket } from '../../hooks/useWebSocket';
import { systemService } from '../../services/api';

const MAX_BUFFER = 2000;

export const POC_SUBNET_DEVICES = [
  { id: 'dev-gw', hostname: 'core-gw-01', ip: '10.0.2.1', subnet: '10.0.2.0/24', zone: 'Core Servers', mode: 'managed', os: 'Linux', risk: 12 },
  { id: 'dev-db', hostname: 'vault-db-02', ip: '10.0.2.24', subnet: '10.0.2.0/24', zone: 'Core Servers', mode: 'managed', os: 'Linux', risk: 18 },
  { id: 'dev-ws1', hostname: 'eng-laptop-14', ip: '10.0.1.14', subnet: '10.0.1.0/24', zone: 'Corporate', mode: 'managed', os: 'Windows', risk: 8 },
  { id: 'dev-ws2', hostname: 'soc-analyst-03', ip: '10.0.1.33', subnet: '10.0.1.0/24', zone: 'Corporate', mode: 'managed', os: 'macOS', risk: 42 },
  { id: 'dev-byod', hostname: 'byod-pixel-9', ip: '10.0.1.88', subnet: '10.0.1.0/24', zone: 'Corporate', mode: 'byod', os: 'Android', risk: 68 },
  { id: 'dev-vpn', hostname: 'dmz-vpn-edge', ip: '172.16.0.10', subnet: '172.16.0.0/24', zone: 'DMZ / VPN', mode: 'managed', os: 'Linux', risk: 79 },
  { id: 'dev-ext', hostname: 'dmz-proxy-02', ip: '172.16.0.45', subnet: '172.16.0.0/24', zone: 'DMZ / VPN', mode: 'byod', os: 'Linux', risk: 25 },
];

const PROTOCOLS = ['TCP', 'TLS', 'DNS', 'UDP', 'HTTP'];
const APPS = [
  { app: 'GitHub', sni: 'api.github.com', port: 443 },
  { app: 'Cloudflare DNS', sni: 'one.one.one.one', port: 53 },
  { app: 'Slack', sni: 'wss-primary.slack.com', port: 443 },
  { app: 'Internal Vault', sni: 'vault.corp.local', port: 8200 },
  { app: 'Unknown Tunnel', sni: 'cdn-edge-99.invalid', port: 8443 },
];

function buildSyntheticPacket(seq) {
  const src = POC_SUBNET_DEVICES[seq % POC_SUBNET_DEVICES.length];
  const dst = POC_SUBNET_DEVICES[(seq + 2) % POC_SUBNET_DEVICES.length];
  const appInfo = APPS[seq % APPS.length];
  const proto = PROTOCOLS[seq % PROTOCOLS.length];
  const isThreat = seq % 11 === 0 || src.risk >= 70;
  const isElevated = !isThreat && (seq % 5 === 0 || src.risk >= 40);
  const bytes = 128 + ((seq * 137) % 1420);
  const verdict = isThreat ? 'blocked' : isElevated ? 'elevated' : 'allowed';
  const now = new Date(1796000000000 + seq * 250);

  return {
    id: `poc-pkt-${seq}`,
    seq,
    timestamp: now.toISOString(),
    time_label: now.toISOString().slice(11, 19),
    src_ip: src.ip,
    dst_ip: dst.ip,
    src_port: 49152 + ((seq * 31) % 10000),
    dst_port: appInfo.port,
    protocol: proto,
    application: appInfo.app,
    tls_sni: appInfo.sni,
    dns_query: proto === 'DNS' ? appInfo.sni : '',
    bytes,
    risk_score: isThreat ? 88 : isElevated ? 54 : 12,
    threat_detected: isThreat,
    verdict,
    management_mode: src.mode,
    payload_summary: `${proto} ${src.ip} -> ${dst.ip}:${appInfo.port} (${appInfo.sni})`,
  };
}

function buildInitialBuckets() {
  return Array.from({ length: 24 }, (_, idx) => ({
    label: `T-${24 - idx}s`,
    throughput: 18 + ((idx * 7) % 28) + (idx >= 15 && idx <= 18 ? 24 : 0),
    drops: idx >= 15 && idx <= 18 ? 6 + (idx % 4) : idx % 3,
    highRisk: idx >= 15 && idx <= 18 ? 5 + (idx % 3) : idx % 2,
    anomaly: idx >= 15 && idx <= 18,
  }));
}

export function usePocTelemetryStream() {
  const ringRef = useRef([]);
  const seqRef = useRef(1);
  const pausedRef = useRef(false);
  const queuedRef = useRef(0);
  const droppedRef = useRef(0);

  const [mode, setMode] = useState('synthetic'); // 'synthetic' | 'live'
  const [packets, setPackets] = useState(() => {
    const initial = Array.from({ length: 48 }, (_, i) => buildSyntheticPacket(i + 1));
    seqRef.current = 49;
    ringRef.current = initial.slice().reverse();
    return ringRef.current;
  });
  const [isPaused, setIsPaused] = useState(false);
  const [queuedCount, setQueuedCount] = useState(0);
  const [droppedCount, setDroppedCount] = useState(0);
  const [connectionState, setConnectionState] = useState('live'); // 'live' | 'degraded' | 'error'
  const [latencyMs, setLatencyMs] = useState(18);
  const [ticks, setTicks] = useState(() =>
    Array.from({ length: 20 }, (_, i) => (i === 13 ? 'degraded' : 'ok')),
  );
  const [seriesBuckets, setSeriesBuckets] = useState(buildInitialBuckets);

  const pushPackets = useCallback((incoming) => {
    const list = Array.isArray(incoming) ? incoming : [incoming];
    if (list.length === 0) return;

    const nextRing = [...list, ...ringRef.current];
    if (nextRing.length > MAX_BUFFER) {
      droppedRef.current += nextRing.length - MAX_BUFFER;
      nextRing.length = MAX_BUFFER;
    }
    ringRef.current = nextRing;

    if (pausedRef.current) {
      queuedRef.current += list.length;
      setQueuedCount(queuedRef.current);
      setDroppedCount(droppedRef.current);
    } else {
      setPackets(ringRef.current);
      setDroppedCount(droppedRef.current);
    }
  }, []);

  const burst = useCallback(
    (count = 250) => {
      const batch = [];
      for (let i = 0; i < count; i += 1) {
        batch.push(buildSyntheticPacket(seqRef.current++));
      }
      pushPackets(batch.reverse());
      setSeriesBuckets((prev) => [
        ...prev.slice(1),
        {
          label: 'Burst',
          throughput: 64,
          drops: 7,
          highRisk: 6,
          anomaly: true,
        },
      ]);
    },
    [pushPackets],
  );

  const togglePause = useCallback(() => {
    const next = !pausedRef.current;
    pausedRef.current = next;
    setIsPaused(next);
    if (!next) {
      queuedRef.current = 0;
      setQueuedCount(0);
      setPackets([...ringRef.current]);
    }
  }, []);

  const simulateDegraded = useCallback(() => {
    setConnectionState('degraded');
    setLatencyMs(240);
    setTicks((prev) => [...prev.slice(1), 'degraded']);
  }, []);

  const simulateDisconnect = useCallback(() => {
    setConnectionState('error');
    setLatencyMs(0);
    setTicks((prev) => [...prev.slice(1), 'error']);
  }, []);

  const retrySync = useCallback(() => {
    setConnectionState('live');
    setLatencyMs(18);
    setTicks((prev) => [...prev.slice(1), 'ok']);
  }, []);

  // Periodic synthetic tick when in synthetic + live state
  useEffect(() => {
    if (mode !== 'synthetic' || connectionState === 'error') return undefined;
    const intervalMs = connectionState === 'degraded' ? 1800 : 900;
    const timer = window.setInterval(() => {
      const pkt = buildSyntheticPacket(seqRef.current++);
      pushPackets(pkt);
      setTicks((prev) => [...prev.slice(1), connectionState === 'degraded' ? 'degraded' : 'ok']);
      setSeriesBuckets((prev) => [
        ...prev.slice(1),
        {
          label: pkt.time_label,
          throughput: Math.round((pkt.bytes / 1500) * 52) + 12,
          drops: pkt.verdict === 'blocked' ? 3 : 0,
          highRisk: pkt.threat_detected ? 4 : pkt.verdict === 'elevated' ? 2 : 0,
          anomaly: pkt.threat_detected,
        },
      ]);
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [mode, connectionState, pushPackets]);

  // Optional live backend WebSocket listener (only subscribed in 'live' mode)
  const handleWsPacket = useCallback(
    (payload) => {
      if (mode !== 'live' || !payload) return;
      const pkt = {
        id: payload.id || `ws-${seqRef.current++}`,
        seq: seqRef.current,
        timestamp: payload.timestamp || payload.time_str || new Date().toISOString(),
        time_label: String(payload.time_str || new Date().toISOString().slice(11, 19)),
        src_ip: payload.src_ip || '0.0.0.0',
        dst_ip: payload.dst_ip || '0.0.0.0',
        src_port: Number(payload.src_port || 0),
        dst_port: Number(payload.dst_port || 0),
        protocol: payload.protocol || 'TCP',
        application: payload.application || 'Network Flow',
        tls_sni: payload.domain || payload.tls_sni || '',
        dns_query: payload.domain || '',
        bytes: Number(payload.byte_count ?? payload.size ?? 0),
        risk_score: Number(payload.risk_score ?? 0),
        threat_detected: Number(payload.risk_score ?? 0) >= 70,
        verdict: Number(payload.risk_score ?? 0) >= 70 ? 'blocked' : Number(payload.risk_score ?? 0) >= 40 ? 'elevated' : 'allowed',
        management_mode: payload.management_mode || 'observed',
        payload_summary: `${payload.protocol || 'TCP'} ${payload.src_ip || ''} -> ${payload.dst_ip || ''}`,
      };
      pushPackets(pkt);
    },
    [mode, pushPackets],
  );

  useWebSocket(mode === 'live' ? 'packet_event' : null, handleWsPacket);

  const switchMode = useCallback(
    async (nextMode) => {
      setMode(nextMode);
      if (nextMode === 'live') {
        try {
          const res = await systemService.getFlowLogs({ limit: 50 });
          const rows = Array.isArray(res?.data?.items) ? res.data.items : Array.isArray(res?.data) ? res.data : [];
          if (rows.length > 0) {
            const normalized = rows.map((f, idx) => ({
              id: f.id || `live-${idx}`,
              seq: idx + 1,
              timestamp: f.last_seen || f.timestamp || new Date().toISOString(),
              time_label: String(f.last_seen || f.timestamp || '').slice(11, 19) || 'live',
              src_ip: f.src_ip || '0.0.0.0',
              dst_ip: f.dst_ip || '0.0.0.0',
              src_port: Number(f.src_port || 0),
              dst_port: Number(f.dst_port || 0),
              protocol: f.protocol || 'TCP',
              application: f.application || 'Flow',
              tls_sni: f.host || f.domain || '',
              dns_query: f.host || '',
              bytes: Number(f.byte_count ?? 0),
              risk_score: Number(f.risk_score ?? 0),
              threat_detected: Number(f.risk_score ?? 0) >= 70,
              verdict: Number(f.risk_score ?? 0) >= 70 ? 'blocked' : 'allowed',
              management_mode: f.management_mode || 'observed',
              payload_summary: `${f.protocol || 'TCP'} ${f.src_ip || ''} -> ${f.dst_ip || ''}`,
            }));
            ringRef.current = normalized;
            setPackets(normalized);
          }
          setConnectionState('live');
        } catch {
          setConnectionState('degraded');
        }
      }
    },
    [],
  );

  return {
    mode,
    switchMode,
    packets,
    totalBuffered: ringRef.current.length,
    isPaused,
    queuedCount,
    droppedCount,
    togglePause,
    burst,
    connectionState,
    latencyMs,
    ticks,
    seriesBuckets,
    simulateDegraded,
    simulateDisconnect,
    retrySync,
  };
}
