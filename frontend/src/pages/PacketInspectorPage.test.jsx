import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import PacketInspectorPage from './PacketInspectorPage';
import { systemService } from '../services/api';
import { PcapParser } from '../utils/pcapParser';

vi.mock('../services/api', () => ({
  systemService: {
    getFlowLogs: vi.fn(),
  },
}));

vi.mock('../hooks/useWebSocket', () => ({
  useWebSocket: vi.fn(() => ({ status: 'connected', socket: null })),
}));

describe('PacketInspectorPage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    systemService.getFlowLogs.mockResolvedValue({
      data: {
        items: [
          {
            id: 'flow_seed_1',
            src_ip: '10.0.1.25',
            dst_ip: '8.8.8.8',
            src_port: 51000,
            dst_port: 53,
            protocol: 'UDP',
            byte_count: 96,
            domain: 'dns.google',
            risk_score: 10,
          },
          {
            id: 'flow_seed_2',
            src_ip: '10.0.1.99',
            dst_ip: '45.33.32.156',
            src_port: 49200,
            dst_port: 4444,
            protocol: 'TCP',
            byte_count: 1500,
            risk_score: 88,
          },
        ],
      },
    });
  });

  it('loads seeded live flows and displays them in the inspector', async () => {
    render(
      <MemoryRouter initialEntries={['/inspector']}>
        <PacketInspectorPage />
      </MemoryRouter>,
    );

    expect(screen.getByText('Packet Inspector Workstation')).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByText('10.0.1.25:51000')).toBeInTheDocument();
      expect(screen.getByText('10.0.1.99:49200')).toBeInTheDocument();
    });
  });

  it('applies initial ?nvql= query parameter filter automatically', async () => {
    render(
      <MemoryRouter initialEntries={['/inspector?nvql=ip.src%20%3D%3D%2010.0.1.99']}>
        <PacketInspectorPage />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText('10.0.1.99:49200')).toBeInTheDocument();
    });
    expect(screen.queryByText('10.0.1.25:51000')).not.toBeInTheDocument();
  });

  it('loads and dissects synthetic demo PCAP on click', async () => {
    render(
      <MemoryRouter initialEntries={['/inspector']}>
        <PacketInspectorPage />
      </MemoryRouter>,
    );

    const sampleBtn = screen.getByRole('button', { name: /Load Sample PCAP/i });
    fireEvent.click(sampleBtn);

    await waitFor(() => {
      expect(screen.getAllByText(/synthetic-demo-capture\.pcap/i).length).toBeGreaterThanOrEqual(1);
      expect(screen.getAllByText('192.168.1.100:53250').length).toBeGreaterThanOrEqual(1);
    });
  });

  it('handles dropped binary .pcap file cleanly', async () => {
    render(
      <MemoryRouter initialEntries={['/inspector']}>
        <PacketInspectorPage />
      </MemoryRouter>,
    );

    const buf = PcapParser.generateSamplePcap(12);
    const file = {
      name: 'dropped-capture.pcap',
      size: buf.byteLength,
      arrayBuffer: async () => buf,
    };

    const dropzone = screen.getByTestId('pcap-dropzone');
    fireEvent.drop(dropzone, { dataTransfer: { files: [file] } });

    await waitFor(() => {
      expect(screen.getAllByText(/dropped-capture\.pcap/i).length).toBeGreaterThanOrEqual(1);
      expect(screen.getByText('12 / 12 pkts')).toBeInTheDocument();
    });
  });

  it('shows error banner on corrupted capture drop', async () => {
    render(
      <MemoryRouter initialEntries={['/inspector']}>
        <PacketInspectorPage />
      </MemoryRouter>,
    );

    const badBuf = new ArrayBuffer(12);
    const badFile = {
      name: 'corrupt.pcap',
      size: 12,
      arrayBuffer: async () => badBuf,
    };

    const dropzone = screen.getByTestId('pcap-dropzone');
    fireEvent.drop(dropzone, { dataTransfer: { files: [badFile] } });

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/too small/i);
    });
  });
});
