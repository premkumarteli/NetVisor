import { describe, it, expect } from 'vitest';
import { PcapParser } from './pcapParser.js';

describe('PcapParser', () => {
  it('generates a valid sample libpcap buffer and parses it', () => {
    const sampleBuffer = PcapParser.generateSamplePcap(20);
    expect(sampleBuffer.byteLength).toBeGreaterThan(500);

    const { header, packets } = PcapParser.parse(sampleBuffer);

    expect(header.versionMajor).toBe(2);
    expect(header.versionMinor).toBe(4);
    expect(header.linkType).toBe(1); // LINKTYPE_ETHERNET
    expect(packets.length).toBe(20);

    // Verify first packet dissection
    const p1 = packets[0];
    expect(p1.id).toBe(1);
    expect(p1.src_ip).toBe('192.168.1.100');
    expect(p1.protocol).toMatch(/TCP|UDP/);
    expect(p1.raw_bytes.length).toBeGreaterThan(0);
  });

  it('correctly flags threat packets and port anomalies', () => {
    const sampleBuffer = PcapParser.generateSamplePcap(20);
    const { packets } = PcapParser.parse(sampleBuffer);

    const threatPkt = packets.find((p) => p.threat_indicator === 'SUSPICIOUS_PORT');
    expect(threatPkt).toBeDefined();
    expect(threatPkt.dst_port).toBe(4444);
    expect(threatPkt.risk_score).toBeGreaterThanOrEqual(70);
  });

  it('rejects invalid or corrupted PCAP buffers', () => {
    expect(() => PcapParser.parse(new ArrayBuffer(10))).toThrow(/too small/i);

    const corrupted = new ArrayBuffer(24);
    const view = new DataView(corrupted);
    view.setUint32(0, 0x12345678, true); // Invalid magic
    expect(() => PcapParser.parse(corrupted)).toThrow(/Unsupported PCAP magic/i);
  });

  it('parses PCAPNG Section Header and Enhanced Packet Block', () => {
    // Construct SHB (28 bytes) + EPB (28 bytes header + 54 bytes Ethernet/IPv4/TCP + 2 bytes pad + 4 bytes trailing length = 88 bytes)
    const epbLen = 88;
    const buf = new ArrayBuffer(28 + epbLen);
    const view = new DataView(buf);
    const u8 = new Uint8Array(buf);

    // Section Header Block
    view.setUint32(0, 0x0a0d0d0a, true);
    view.setUint32(4, 28, true);
    view.setUint32(8, 0x1a2b3c4d, true); // LE byte-order magic
    view.setUint16(12, 1, true); // version major
    view.setUint16(14, 0, true); // version minor
    view.setUint32(24, 28, true);

    // Enhanced Packet Block
    const o = 28;
    view.setUint32(o, 0x00000006, true);
    view.setUint32(o + 4, epbLen, true);
    view.setUint32(o + 12, 0, true);
    view.setUint32(o + 16, 1000000, true);
    view.setUint32(o + 20, 54, true); // caplen
    view.setUint32(o + 24, 54, true); // origlen

    // Minimal Ethernet/IPv4/TCP frame at o + 28
    const f = o + 28;
    u8[f + 12] = 0x08; u8[f + 13] = 0x00; // IPv4
    u8[f + 14] = 0x45;
    u8[f + 23] = 6; // TCP
    u8[f + 26] = 10; u8[f + 27] = 20; u8[f + 28] = 30; u8[f + 29] = 40;
    u8[f + 30] = 1; u8[f + 31] = 1; u8[f + 32] = 1; u8[f + 33] = 1;
    u8[f + 36] = 0x01; u8[f + 37] = 0xbb; // port 443
    view.setUint32(o + epbLen - 4, epbLen, true);

    const { header, packets } = PcapParser.parse(buf);
    expect(header.format).toBe('pcapng');
    expect(packets.length).toBe(1);
    expect(packets[0].src_ip).toBe('10.20.30.40');
    expect(packets[0].dst_ip).toBe('1.1.1.1');
    expect(packets[0].dst_port).toBe(443);
  });
});
