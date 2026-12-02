/**
 * Client-Side In-Browser PCAP Binary Parser & Generator.
 * 
 * Supports:
 * - Classic libpcap format (magic 0xa1b2c3d4 / 0xd4c3b2a1)
 * - Little-endian and big-endian captures
 * - Microsecond and nanosecond precision
 * - Ethernet II, IPv4, TCP, UDP, DNS, and TLS extraction
 * - Synthetic sample PCAP creation for demos and testing
 */

const PCAP_MAGIC_LE = 0xd4c3b2a1;
const PCAP_MAGIC_BE = 0xa1b2c3d4;
const PCAP_MAGIC_NS_LE = 0x4d3cb2a1;
const PCAP_MAGIC_NS_BE = 0xa1b23c4d;
const PCAPNG_SHB_TYPE = 0x0a0d0d0a;
const PCAPNG_EPB_TYPE = 0x00000006;
const PCAPNG_SPB_TYPE = 0x00000003;
const PCAPNG_BYTE_ORDER_MAGIC = 0x1a2b3c4d;

export class PcapParser {
  /**
   * Parses an ArrayBuffer of a PCAP or PCAPNG file into an array of NetVisor packet objects.
   * @param {ArrayBuffer} buffer 
   * @param {number} maxPackets 
   * @returns {{ header: object, packets: Array<object> }}
   */
  static parse(buffer, maxPackets = 100000) {
    if (!buffer || buffer.byteLength < 24) {
      throw new Error('Invalid PCAP buffer: file is too small to contain global header.');
    }

    const view = new DataView(buffer);
    const magic = view.getUint32(0, true);

    if (magic === PCAPNG_SHB_TYPE && buffer.byteLength >= 28) {
      return this.parsePcapNg(buffer, view, maxPackets);
    }

    let isLittleEndian = true;
    let isNanosecond = false;

    if (magic === PCAP_MAGIC_LE) {
      isLittleEndian = true;
    } else if (magic === PCAP_MAGIC_BE) {
      isLittleEndian = false;
    } else if (magic === PCAP_MAGIC_NS_LE) {
      isLittleEndian = true;
      isNanosecond = true;
    } else if (magic === PCAP_MAGIC_NS_BE) {
      isLittleEndian = false;
      isNanosecond = true;
    } else {
      throw new Error(`Unsupported PCAP magic number: 0x${magic.toString(16)}. Ensure file is standard libpcap or pcapng.`);
    }

    const versionMajor = view.getUint16(4, isLittleEndian);
    const versionMinor = view.getUint16(6, isLittleEndian);
    const snaplen = view.getUint32(16, isLittleEndian);
    const linkType = view.getUint32(20, isLittleEndian);

    const header = {
      format: 'pcap',
      versionMajor,
      versionMinor,
      snaplen,
      linkType,
      isNanosecond,
      isLittleEndian,
    };

    const packets = [];
    let offset = 24;
    let packetIndex = 1;

    while (offset + 16 <= buffer.byteLength && packets.length < maxPackets) {
      const tsSec = view.getUint32(offset, isLittleEndian);
      const tsSub = view.getUint32(offset + 4, isLittleEndian);
      const caplen = view.getUint32(offset + 8, isLittleEndian);
      const origlen = view.getUint32(offset + 12, isLittleEndian);

      offset += 16;
      if (caplen === 0 || offset + caplen > buffer.byteLength) {
        break; // Empty/trailing padding or truncated final packet
      }

      const rawBytes = new Uint8Array(buffer, offset, caplen);
      const parsed = this.dissectPacket(rawBytes, packetIndex, tsSec, tsSub, origlen, isNanosecond);
      packets.push(parsed);

      offset += caplen;
      packetIndex++;
    }

    return { header, packets };
  }

  /**
   * Parses PCAP Next Generation (PCAPNG) blocks (SHB, EPB, SPB).
   */
  static parsePcapNg(buffer, view, maxPackets = 100000) {
    const isLittleEndian = view.getUint32(8, true) === PCAPNG_BYTE_ORDER_MAGIC;
    const isBigEndian = view.getUint32(8, false) === PCAPNG_BYTE_ORDER_MAGIC;
    if (!isLittleEndian && !isBigEndian) {
      throw new Error('Unsupported PCAPNG byte-order magic.');
    }
    const le = isLittleEndian;
    const versionMajor = view.getUint16(12, le);
    const versionMinor = view.getUint16(14, le);

    const header = {
      format: 'pcapng',
      versionMajor,
      versionMinor,
      snaplen: 65535,
      linkType: 1,
      isNanosecond: false,
      isLittleEndian: le,
    };

    const packets = [];
    let offset = 0;
    let packetIndex = 1;

    while (offset + 12 <= buffer.byteLength && packets.length < maxPackets) {
      const blockType = view.getUint32(offset, le);
      const blockTotalLen = view.getUint32(offset + 4, le);

      if (blockTotalLen < 12 || offset + blockTotalLen > buffer.byteLength) {
        break;
      }

      if (blockType === PCAPNG_EPB_TYPE && blockTotalLen >= 32) {
        const tsHigh = view.getUint32(offset + 12, le);
        const tsLow = view.getUint32(offset + 16, le);
        const caplen = view.getUint32(offset + 20, le);
        const origlen = view.getUint32(offset + 24, le);

        if (caplen > 0 && offset + 28 + caplen <= offset + blockTotalLen) {
          const totalMicros = tsHigh * 4294967296 + tsLow;
          const tsSec = Math.floor(totalMicros / 1e6);
          const tsSub = totalMicros % 1e6;
          const rawBytes = new Uint8Array(buffer, offset + 28, caplen);
          packets.push(this.dissectPacket(rawBytes, packetIndex++, tsSec, tsSub, origlen, false));
        }
      } else if (blockType === PCAPNG_SPB_TYPE && blockTotalLen >= 16) {
        const origlen = view.getUint32(offset + 8, le);
        const caplen = Math.min(origlen, blockTotalLen - 16);
        if (caplen > 0 && offset + 12 + caplen <= offset + blockTotalLen) {
          const rawBytes = new Uint8Array(buffer, offset + 12, caplen);
          packets.push(this.dissectPacket(rawBytes, packetIndex++, Math.floor(Date.now() / 1000), 0, origlen, false));
        }
      }

      offset += blockTotalLen;
    }

    return { header, packets };
  }

  /**
   * Dissects a raw Ethernet frame into high-level protocol fields.
   */
  static dissectPacket(raw, packetIndex, tsSec, tsSub, origlen, isNanosecond) {
    const tsMs = tsSec * 1000 + (isNanosecond ? Math.floor(tsSub / 1e6) : Math.floor(tsSub / 1e3));

    let srcMac = '00:00:00:00:00:00';
    let dstMac = '00:00:00:00:00:00';
    let etherType = 0;

    let srcIp = '0.0.0.0';
    let dstIp = '0.0.0.0';
    let protocol = 'ETHERNET';
    let srcPort = 0;
    let dstPort = 0;
    let flags = '';
    let dnsQuery = '';
    let tlsSni = '';
    let threatIndicator = '';
    let riskScore = 0;

    if (raw.length >= 14) {
      dstMac = this.formatMac(raw.subarray(0, 6));
      srcMac = this.formatMac(raw.subarray(6, 12));
      etherType = (raw[12] << 8) | raw[13];

      // IPv4
      if (etherType === 0x0800 && raw.length >= 34) {
        const ipHeaderStart = 14;
        const ihl = (raw[ipHeaderStart] & 0x0f) * 4;
        const ipProto = raw[ipHeaderStart + 9];

        srcIp = `${raw[ipHeaderStart + 12]}.${raw[ipHeaderStart + 13]}.${raw[ipHeaderStart + 14]}.${raw[ipHeaderStart + 15]}`;
        dstIp = `${raw[ipHeaderStart + 16]}.${raw[ipHeaderStart + 17]}.${raw[ipHeaderStart + 18]}.${raw[ipHeaderStart + 19]}`;

        const l4Start = ipHeaderStart + ihl;

        if (ipProto === 6 && raw.length >= l4Start + 20) {
          // TCP
          protocol = 'TCP';
          srcPort = (raw[l4Start] << 8) | raw[l4Start + 1];
          dstPort = (raw[l4Start + 2] << 8) | raw[l4Start + 3];
          const flagByte = raw[l4Start + 13];
          flags = this.formatTcpFlags(flagByte);

          // Check TLS Client Hello SNI heuristic
          const tcpDataOffset = ((raw[l4Start + 12] >> 4) & 0x0f) * 4;
          const payloadStart = l4Start + tcpDataOffset;
          if (raw.length > payloadStart + 5) {
            // TLS ContentType 22 = Handshake
            if (raw[payloadStart] === 0x16) {
              protocol = 'TLS';
              tlsSni = this.extractTlsSni(raw.subarray(payloadStart));
            }
          }
        } else if (ipProto === 17 && raw.length >= l4Start + 8) {
          // UDP
          protocol = 'UDP';
          srcPort = (raw[l4Start] << 8) | raw[l4Start + 1];
          dstPort = (raw[l4Start + 2] << 8) | raw[l4Start + 3];

          if (srcPort === 53 || dstPort === 53) {
            protocol = 'DNS';
            dnsQuery = this.extractDnsQuery(raw.subarray(l4Start + 8));
          }
        } else if (ipProto === 1) {
          protocol = 'ICMP';
        } else {
          protocol = `IP (${ipProto})`;
        }
      } else if (etherType === 0x86dd) {
        protocol = 'IPv6';
      } else if (etherType === 0x0806) {
        protocol = 'ARP';
      }
    }

    // Basic threat heuristics for demo / PCAP inspection
    if (dstPort === 4444 || dstPort === 1337 || dstPort === 8888) {
      threatIndicator = 'SUSPICIOUS_PORT';
      riskScore = 75;
    } else if (dnsQuery.includes('c2') || dnsQuery.includes('tunnel') || dnsQuery.includes('evil')) {
      threatIndicator = 'DNS_TUNNEL';
      riskScore = 90;
    }

    return {
      id: packetIndex,
      flow_id: `pcap_${packetIndex}`,
      timestamp_epoch_ms: tsMs,
      src_ip: srcIp,
      dst_ip: dstIp,
      src_port: srcPort,
      dst_port: dstPort,
      src_mac: srcMac,
      dst_mac: dstMac,
      protocol,
      bytes: origlen,
      length: origlen,
      flags,
      dns_query: dnsQuery,
      tls_sni: tlsSni,
      threat_indicator: threatIndicator,
      risk_score: riskScore,
      raw_bytes: Array.from(raw),
    };
  }

  static formatMac(bytes) {
    return Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join(':');
  }

  static formatTcpFlags(b) {
    const list = [];
    if (b & 0x02) list.push('SYN');
    if (b & 0x10) list.push('ACK');
    if (b & 0x08) list.push('PSH');
    if (b & 0x01) list.push('FIN');
    if (b & 0x04) list.push('RST');
    return list.join(', ');
  }

  static extractDnsQuery(payload) {
    if (payload.length < 13) return '';
    let pos = 12; // Skip 12-byte DNS header
    const labels = [];
    while (pos < payload.length) {
      const len = payload[pos];
      if (len === 0) break;
      if (len > 63 || pos + 1 + len > payload.length) break;
      const label = new TextDecoder().decode(payload.subarray(pos + 1, pos + 1 + len));
      labels.push(label);
      pos += 1 + len;
    }
    return labels.join('.');
  }

  static extractTlsSni(tlsPayload) {
    // Basic Client Hello SNI search
    try {
      const ascii = new TextDecoder('latin1').decode(tlsPayload);
      const match = ascii.match(/([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)/);
      if (match && match[1].length > 3 && !match[1].startsWith('.')) {
        return match[1];
      }
    } catch {
      // ignore
    }
    return '';
  }

  /**
   * Generates a valid standard libpcap binary ArrayBuffer containing synthetic demo packets.
   */
  static generateSamplePcap(count = 50) {
    const maxPktLen = 160;
    const totalSize = 24 + count * (16 + maxPktLen);
    const buf = new ArrayBuffer(totalSize);
    const view = new DataView(buf);
    const u8 = new Uint8Array(buf);

    // Global Header
    view.setUint32(0, PCAP_MAGIC_LE, true);
    view.setUint16(4, 2, true); // Version 2.4
    view.setUint16(6, 4, true);
    view.setUint32(8, 0, true);
    view.setUint32(12, 0, true);
    view.setUint32(16, 65535, true); // Snaplen
    view.setUint32(20, 1, true); // LINKTYPE_ETHERNET

    let offset = 24;
    const baseEpoch = Math.floor(Date.now() / 1000);

    for (let i = 0; i < count; i++) {
      const isDns = i % 4 === 1;
      const isTls = i % 4 === 2;
      const isThreat = i % 10 === 7;

      const pktLen = isDns ? 74 : isTls ? 128 : 54;

      // Packet Header
      view.setUint32(offset, baseEpoch + i, true);
      view.setUint32(offset + 4, (i * 20000) % 1000000, true);
      view.setUint32(offset + 8, pktLen, true);
      view.setUint32(offset + 12, pktLen, true);
      offset += 16;

      // Ethernet II (14 bytes)
      u8[offset] = 0x00; u8[offset + 1] = 0x50; u8[offset + 2] = 0x56; // Dst MAC
      u8[offset + 3] = 0xc0; u8[offset + 4] = 0x00; u8[offset + 5] = 0x01;
      u8[offset + 6] = 0x00; u8[offset + 7] = 0x0c; u8[offset + 8] = 0x29; // Src MAC
      u8[offset + 9] = 0x12; u8[offset + 10] = 0x34; u8[offset + 11] = 0x56;
      u8[offset + 12] = 0x08; u8[offset + 13] = 0x00; // EtherType IPv4

      // IPv4 Header (20 bytes)
      const ipStart = offset + 14;
      u8[ipStart] = 0x45; // Version 4, IHL 5
      u8[ipStart + 1] = 0x00;
      u8[ipStart + 2] = 0x00; u8[ipStart + 3] = pktLen - 14; // Total Len
      u8[ipStart + 8] = 64; // TTL
      u8[ipStart + 9] = isDns ? 17 : 6; // UDP or TCP

      // Src IP: 192.168.1.100
      u8[ipStart + 12] = 192; u8[ipStart + 13] = 168; u8[ipStart + 14] = 1; u8[ipStart + 15] = 100;
      // Dst IP: 1.1.1.1 or 8.8.8.8 or 45.33.32.156
      if (isThreat) {
        u8[ipStart + 16] = 45; u8[ipStart + 17] = 33; u8[ipStart + 18] = 32; u8[ipStart + 19] = 156;
      } else if (isDns) {
        u8[ipStart + 16] = 8; u8[ipStart + 17] = 8; u8[ipStart + 18] = 8; u8[ipStart + 19] = 8;
      } else {
        u8[ipStart + 16] = 104; u8[ipStart + 17] = 21; u8[ipStart + 18] = 42; u8[ipStart + 19] = 99;
      }

      // L4 Header
      const l4Start = ipStart + 20;
      if (isDns) {
        // UDP Ports
        u8[l4Start] = 0xc0; u8[l4Start + 1] = 0x01; // Sport 49153
        u8[l4Start + 2] = 0x00; u8[l4Start + 3] = 0x35; // Dport 53
      } else {
        // TCP Ports
        u8[l4Start] = 0xd0; u8[l4Start + 1] = 0x02; // Sport 53250
        u8[l4Start + 2] = isThreat ? 0x11 : 0x01;
        u8[l4Start + 3] = isThreat ? 0x5c : 0xbb; // Dport 4444 (Threat) or 443 (TLS)
        u8[l4Start + 13] = 0x18; // PSH, ACK
      }

      offset += pktLen;
    }

    return buf.slice(0, offset);
  }
}
