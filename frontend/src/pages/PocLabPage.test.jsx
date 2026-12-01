import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import PocLabPage from './PocLabPage';

vi.mock('../hooks/useWebSocket', () => ({
  useWebSocket: vi.fn(),
}));

vi.mock('../services/api', () => ({
  systemService: {
    getFlowLogs: vi.fn().mockResolvedValue({ data: { items: [] } }),
  },
}));

vi.mock('../immersion/engine/useImmersion', () => ({
  useImmersion: () => ({
    themeId: 'core',
    activeTheme: { id: 'core', terminology: {} },
    themesList: [{ id: 'core', name: 'Core' }],
    changeTheme: vi.fn(),
    animationsEnabled: true,
  }),
}));

function renderPocLab(initialEntry = '/poc') {
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <PocLabPage />
    </MemoryRouter>,
  );
}

describe('PocLabPage (M2 Interactive PoCs 1–4)', () => {
  it('renders all four PoC sections without runtime errors', () => {
    renderPocLab();
    expect(screen.getByText(/NetVisor UI Upgrade Lab/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/PoC 1 Tokenized NVQL Query Bar/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/PoC 2 Buffered Virtualized Flow Stream/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/PoC 3 2D Interactive Subnet Topology Map/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/PoC 4 Crosshair-Synchronized Telemetry Strip/i)).toBeInTheDocument();
  });

  it('PoC 1: validates NVQL, adds/negates chips, and opens/closes Command Palette', () => {
    renderPocLab();
    const input = screen.getByPlaceholderText(/e\.g\. ip\.addr == 10\.0\.1\.88/i);

    // Invalid NVQL shows inline alert without crashing
    fireEvent.change(input, { target: { value: 'ip.src ===' } });
    expect(screen.getByRole('alert')).toHaveTextContent(/NVQL syntax error/i);

    // Valid NVQL creates a tokenized chip
    fireEvent.change(input, { target: { value: 'threat.detected == true' } });
    fireEvent.keyDown(input, { key: 'Enter' });
    const toggleBtn = screen.getByRole('button', { name: /Toggle include or exclude for threat\.detected == true/i });
    expect(toggleBtn).toHaveTextContent('+ Include');

    // Toggle to - Exclude
    fireEvent.click(toggleBtn);
    expect(toggleBtn).toHaveTextContent('- Exclude');

    // Open & close Command Palette with Ctrl+K / Escape
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(screen.getByRole('dialog', { name: /NetVisor Command Palette/i })).toBeInTheDocument();
    const paletteInput = screen.getByPlaceholderText(/Type a command/i);
    fireEvent.keyDown(paletteInput, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: /NetVisor Command Palette/i })).not.toBeInTheDocument();
  });

  it('PoC 2: buffers Burst +250 while paused, virtualizes rows, resizes separator, and switches inspector tabs', () => {
    renderPocLab();
    const pauseBtn = screen.getByRole('button', { name: /Live · Pause/i });
    fireEvent.click(pauseBtn);

    const burstBtn = screen.getByRole('button', { name: /Burst \+250/i });
    fireEvent.click(burstBtn);
    expect(screen.getByRole('button', { name: /Paused \(\+250 queued\) · Resume/i })).toBeInTheDocument();

    // Resume merges queued packets while keeping virtualized DOM row count bounded
    fireEvent.click(screen.getByRole('button', { name: /Paused \(\+250 queued\) · Resume/i }));
    const renderedRows = screen.getAllByRole('listitem');
    expect(renderedRows.length).toBeLessThan(30);

    // Separator keyboard resize
    const separator = screen.getByRole('separator');
    const beforeVal = Number(separator.getAttribute('aria-valuenow'));
    fireEvent.keyDown(separator, { key: 'ArrowLeft' });
    expect(Number(separator.getAttribute('aria-valuenow'))).toBe(beforeVal - 5);

    // Inspector tab switching
    fireEvent.click(screen.getByRole('tab', { name: 'Hex' }));
    expect(screen.getByRole('tab', { name: 'Hex' })).toHaveAttribute('aria-selected', 'true');
  });

  it('PoC 3: clicking a topology node filters PoC 1 & PoC 2 via ip.addr', () => {
    renderPocLab();
    const nodeBtn = screen.getByRole('button', { name: /byod-pixel-9, 10\.0\.1\.88/i });
    fireEvent.click(nodeBtn);
    expect(nodeBtn).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByRole('button', { name: /Clear Node Filter \(10\.0\.1\.88\)/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Toggle include or exclude for ip\.addr == 10\.0\.1\.88/i })).toBeInTheDocument();
  });

  it('PoC 4: simulates disconnect to reveal Blameless 4-Part Recovery and recovers on Retry Sync', () => {
    renderPocLab();
    fireEvent.click(screen.getByRole('button', { name: /Simulate Disconnect/i }));
    expect(screen.getByRole('region', { name: /Blameless 4-Part Recovery/i })).toBeInTheDocument();
    expect(screen.getByText(/nv-ws-trace-8x1a3c5d/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Retry Sync/i }));
    expect(screen.queryByRole('region', { name: /Blameless 4-Part Recovery/i })).not.toBeInTheDocument();
    expect(screen.getByText(/Live · 18ms/i)).toBeInTheDocument();
  });
});
