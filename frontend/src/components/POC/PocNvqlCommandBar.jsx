import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { NVQL } from '../../utils/nvql.js';
import { useImmersion } from '../../immersion/engine/useImmersion';

const NVQL_AUTOCOMPLETE_FIELDS = [
  { field: 'ip.addr', sample: 'ip.addr == 10.0.1.88', desc: 'Source or destination IP' },
  { field: 'ip.src', sample: 'ip.src == 10.0.1.14', desc: 'Source IP address' },
  { field: 'ip.dst', sample: 'ip.dst == 10.0.2.24', desc: 'Destination IP address' },
  { field: 'tcp.port', sample: 'tcp.port == 443', desc: 'Source or destination TCP port' },
  { field: 'frame.protocols', sample: 'frame.protocols == "tls"', desc: 'Protocol name (tcp, tls, dns)' },
  { field: 'tls.handshake.sni', sample: 'tls.handshake.sni contains "github"', desc: 'TLS SNI hostname' },
  { field: 'dns.qry.name', sample: 'dns.qry.name contains "one"', desc: 'DNS query hostname' },
  { field: 'threat.detected', sample: 'threat.detected == true', desc: 'Flagged threat flow' },
  { field: 'frame.len', sample: 'frame.len > 500', desc: 'Packet size in bytes' },
];

export function PocNvqlCommandBar({
  chips = [],
  onAddChip,
  onToggleNegateChip,
  onRemoveChip,
  onClearChips,
  onTogglePause,
  isPaused,
  onBurst,
  nvqlString,
}) {
  const navigate = useNavigate();
  const { themeId, themesList, changeTheme } = useImmersion();
  const [inputValue, setInputValue] = useState('');
  const [showSuggestions, setShowSuggestions] = useState(false);
  const [activeSuggestion, setActiveSuggestion] = useState(0);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState('');
  const [paletteIdx, setPaletteIdx] = useState(0);
  const inputRef = useRef(null);
  const triggerRef = useRef(null);

  const validation = useMemo(() => NVQL.validate(inputValue), [inputValue]);

  const suggestions = useMemo(() => {
    const q = inputValue.trim().toLowerCase();
    if (!q) return NVQL_AUTOCOMPLETE_FIELDS.slice(0, 5);
    return NVQL_AUTOCOMPLETE_FIELDS.filter(
      (item) => item.field.includes(q) || item.sample.toLowerCase().includes(q),
    );
  }, [inputValue]);

  const commitInput = useCallback(
    (rawText) => {
      const clause = (rawText ?? inputValue).trim();
      if (!clause) return;
      const check = NVQL.validate(clause);
      if (!check.valid) return;
      onAddChip?.(clause, false);
      setInputValue('');
      setShowSuggestions(false);
    },
    [inputValue, onAddChip],
  );

  // Cmd/Ctrl+K global shortcut
  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
        setPaletteQuery('');
        setPaletteIdx(0);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const paletteCommands = useMemo(() => {
    const items = [
      { id: 'preset-threats', group: 'NVQL Presets', label: 'Filter: threat.detected == true', run: () => onAddChip?.('threat.detected == true', false) },
      { id: 'preset-tls', group: 'NVQL Presets', label: 'Filter: frame.protocols == "tls"', run: () => onAddChip?.('frame.protocols == "tls"', false) },
      { id: 'preset-large', group: 'NVQL Presets', label: 'Filter: frame.len > 800', run: () => onAddChip?.('frame.len > 800', false) },
      { id: 'stream-pause', group: 'Stream Controls', label: isPaused ? 'Resume Live Stream' : 'Pause Live Stream', run: () => onTogglePause?.() },
      { id: 'stream-burst', group: 'Stream Controls', label: 'Inject Burst +250 Packets', run: () => onBurst?.(250) },
      { id: 'route-dash', group: 'Workspace Routes', label: 'Go to Dashboard (/dashboard)', run: () => navigate('/dashboard') },
      { id: 'route-logs', group: 'Workspace Routes', label: 'Go to Flow Logs (/logs)', run: () => navigate('/logs') },
      { id: 'route-devices', group: 'Workspace Routes', label: 'Go to Devices (/devices)', run: () => navigate('/devices') },
      ...(themesList || []).slice(0, 4).map((t) => ({
        id: `theme-${t.id}`,
        group: 'Theme Switcher',
        label: `Theme: ${t.name}${t.id === themeId ? ' (Active)' : ''}`,
        run: () => changeTheme?.(t.id),
      })),
    ];
    const q = paletteQuery.trim().toLowerCase();
    if (!q) return items;
    return items.filter((item) => item.label.toLowerCase().includes(q) || item.group.toLowerCase().includes(q));
  }, [paletteQuery, isPaused, onAddChip, onTogglePause, onBurst, navigate, themesList, themeId, changeTheme]);

  const closePalette = useCallback(() => {
    setPaletteOpen(false);
    triggerRef.current?.focus();
  }, []);

  const handlePaletteKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      closePalette();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setPaletteIdx((i) => Math.min(i + 1, Math.max(0, paletteCommands.length - 1)));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setPaletteIdx((i) => Math.max(0, i - 1));
    } else if (e.key === 'Enter' && paletteCommands[paletteIdx]) {
      e.preventDefault();
      paletteCommands[paletteIdx].run();
      closePalette();
    }
  };

  return (
    <section
      aria-label="PoC 1 Tokenized NVQL Query Bar"
      style={{
        background: 'var(--nv-surface)',
        border: '1px solid var(--nv-border)',
        borderRadius: 'var(--nv-radius-md)',
        padding: '1rem',
        color: 'var(--nv-text)',
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.65rem', gap: '0.5rem', flexWrap: 'wrap' }}>
        <div>
          <span style={{ fontSize: '0.7rem', textTransform: 'uppercase', letterSpacing: '0.08em', color: 'var(--nv-accent)', fontWeight: 700 }}>
            PoC 1 · Tokenized NVQL &amp; Command Palette
          </span>
          <div style={{ fontSize: '0.78rem', color: 'var(--nv-text-muted)' }}>
            Press Enter to tokenize NVQL clauses, toggle + / - chips, or press Cmd/Ctrl+K.
          </div>
        </div>
        <button
          ref={triggerRef}
          type="button"
          onClick={() => { setPaletteOpen(true); setPaletteQuery(''); setPaletteIdx(0); }}
          style={{
            padding: '0.4rem 0.75rem',
            borderRadius: 'var(--nv-radius-sm)',
            border: '1px solid var(--nv-border-strong)',
            background: 'var(--nv-surface-soft)',
            color: 'var(--nv-text)',
            cursor: 'pointer',
            fontSize: '0.78rem',
            fontWeight: 600,
          }}
        >
          Command Palette (Ctrl+K)
        </button>
      </div>

      <div style={{ position: 'relative', display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
        <input
          ref={inputRef}
          type="text"
          role="combobox"
          aria-expanded={showSuggestions && suggestions.length > 0}
          aria-controls="poc-nvql-suggestions"
          aria-activedescendant={showSuggestions && suggestions[activeSuggestion] ? `nvql-opt-${activeSuggestion}` : undefined}
          placeholder='e.g. ip.addr == 10.0.1.88 or threat.detected == true'
          value={inputValue}
          onFocus={() => setShowSuggestions(true)}
          onBlur={() => window.setTimeout(() => setShowSuggestions(false), 150)}
          onChange={(e) => { setInputValue(e.target.value); setShowSuggestions(true); setActiveSuggestion(0); }}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              commitInput();
            } else if (e.key === 'Escape') {
              setShowSuggestions(false);
            } else if (e.key === 'ArrowDown' && suggestions.length > 0) {
              e.preventDefault();
              setActiveSuggestion((i) => Math.min(i + 1, suggestions.length - 1));
            } else if (e.key === 'ArrowUp' && suggestions.length > 0) {
              e.preventDefault();
              setActiveSuggestion((i) => Math.max(0, i - 1));
            } else if (e.key === 'Tab' && showSuggestions && suggestions[activeSuggestion]) {
              e.preventDefault();
              setInputValue(suggestions[activeSuggestion].sample);
            }
          }}
          style={{
            flex: 1,
            padding: '0.55rem 0.75rem',
            borderRadius: 'var(--nv-radius-sm)',
            border: `1px solid ${validation.valid ? 'var(--nv-border-strong)' : 'var(--nv-danger)'}`,
            background: 'var(--nv-surface-strong)',
            color: 'var(--nv-text)',
            fontFamily: 'var(--nv-font-mono, monospace)',
            fontSize: '0.82rem',
          }}
        />
        <button
          type="button"
          disabled={!inputValue.trim() || !validation.valid}
          onClick={() => commitInput()}
          style={{
            padding: '0.55rem 0.9rem',
            borderRadius: 'var(--nv-radius-sm)',
            border: '1px solid var(--nv-accent)',
            background: 'var(--nv-accent-soft)',
            color: 'var(--nv-text)',
            cursor: inputValue.trim() && validation.valid ? 'pointer' : 'not-allowed',
            fontWeight: 600,
            fontSize: '0.8rem',
          }}
        >
          Add Filter
        </button>

        {showSuggestions && suggestions.length > 0 && (
          <ul
            id="poc-nvql-suggestions"
            role="listbox"
            style={{
              position: 'absolute',
              top: 'calc(100% + 4px)',
              left: 0,
              right: '110px',
              zIndex: 20,
              margin: 0,
              padding: '0.25rem',
              listStyle: 'none',
              background: 'var(--nv-surface-strong)',
              border: '1px solid var(--nv-border-strong)',
              borderRadius: 'var(--nv-radius-sm)',
              boxShadow: 'var(--nv-shadow-md)',
            }}
          >
            {suggestions.map((item, idx) => (
              <li
                key={item.field}
                id={`nvql-opt-${idx}`}
                role="option"
                aria-selected={idx === activeSuggestion}
                onMouseDown={(e) => {
                  e.preventDefault();
                  setInputValue(item.sample);
                  commitInput(item.sample);
                }}
                style={{
                  padding: '0.4rem 0.6rem',
                  borderRadius: '6px',
                  cursor: 'pointer',
                  display: 'flex',
                  justifyContent: 'space-between',
                  gap: '0.75rem',
                  background: idx === activeSuggestion ? 'var(--nv-accent-soft)' : 'transparent',
                  fontSize: '0.78rem',
                }}
              >
                <code style={{ color: 'var(--nv-accent)' }}>{item.sample}</code>
                <span style={{ color: 'var(--nv-text-muted)' }}>{item.desc}</span>
              </li>
            ))}
          </ul>
        )}
      </div>

      {!validation.valid && (
        <div role="alert" style={{ marginTop: '0.4rem', fontSize: '0.76rem', color: 'var(--nv-danger)' }}>
          NVQL syntax error: {validation.error}
        </div>
      )}

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem', marginTop: '0.65rem', alignItems: 'center' }}>
        {chips.map((chip) => (
          <span
            key={chip.id}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.35rem',
              padding: '0.25rem 0.55rem',
              borderRadius: '999px',
              border: `1px solid ${chip.negated ? 'var(--nv-danger)' : 'var(--nv-accent)'}`,
              background: 'var(--nv-surface-soft)',
              fontSize: '0.75rem',
              fontFamily: 'var(--nv-font-mono, monospace)',
            }}
          >
            <button
              type="button"
              aria-label={`Toggle include or exclude for ${chip.clause}`}
              onClick={() => onToggleNegateChip?.(chip.id)}
              style={{
                border: 'none',
                background: 'transparent',
                color: chip.negated ? 'var(--nv-danger)' : 'var(--nv-success)',
                fontWeight: 700,
                cursor: 'pointer',
                padding: 0,
              }}
            >
              {chip.negated ? '- Exclude' : '+ Include'}
            </button>
            <span>{chip.clause}</span>
            <button
              type="button"
              aria-label={`Remove ${chip.clause}`}
              onClick={() => onRemoveChip?.(chip.id)}
              style={{
                border: 'none',
                background: 'transparent',
                color: 'var(--nv-text-muted)',
                cursor: 'pointer',
                padding: '0 0.15rem',
                fontWeight: 700,
              }}
            >
              ×
            </button>
          </span>
        ))}
        {chips.length > 0 && (
          <button
            type="button"
            onClick={onClearChips}
            style={{
              border: 'none',
              background: 'transparent',
              color: 'var(--nv-text-muted)',
              cursor: 'pointer',
              fontSize: '0.75rem',
              textDecoration: 'underline',
            }}
          >
            Clear all
          </button>
        )}
      </div>

      <div style={{ marginTop: '0.5rem', fontSize: '0.73rem', color: 'var(--nv-text-muted)' }}>
        URL Sync: <code>{nvqlString ? `?nvql=${encodeURIComponent(nvqlString)}` : '(none)'}</code>
      </div>

      {paletteOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="NetVisor Command Palette"
          onClick={closePalette}
          style={{
            position: 'fixed',
            inset: 0,
            zIndex: 50,
            background: 'rgba(0, 0, 0, 0.55)',
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'center',
            paddingTop: '12vh',
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            onKeyDown={handlePaletteKeyDown}
            style={{
              width: 'min(540px, 92vw)',
              background: 'var(--nv-surface-strong)',
              border: '1px solid var(--nv-border-strong)',
              borderRadius: 'var(--nv-radius-md)',
              boxShadow: 'var(--nv-shadow-lg)',
              padding: '0.75rem',
              color: 'var(--nv-text)',
            }}
          >
            <input
              autoFocus
              type="text"
              placeholder="Type a command, NVQL preset, route, or theme..."
              value={paletteQuery}
              onChange={(e) => { setPaletteQuery(e.target.value); setPaletteIdx(0); }}
              style={{
                width: '100%',
                padding: '0.55rem 0.75rem',
                borderRadius: 'var(--nv-radius-sm)',
                border: '1px solid var(--nv-border)',
                background: 'var(--nv-surface)',
                color: 'var(--nv-text)',
                marginBottom: '0.5rem',
              }}
            />
            <ul role="listbox" style={{ listStyle: 'none', margin: 0, padding: 0, maxHeight: '260px', overflowY: 'auto' }}>
              {paletteCommands.map((cmd, idx) => (
                <li
                  key={cmd.id}
                  role="option"
                  aria-selected={idx === paletteIdx}
                  onClick={() => { cmd.run(); closePalette(); }}
                  style={{
                    padding: '0.45rem 0.65rem',
                    borderRadius: '6px',
                    cursor: 'pointer',
                    display: 'flex',
                    justifyContent: 'space-between',
                    background: idx === paletteIdx ? 'var(--nv-accent-soft)' : 'transparent',
                    fontSize: '0.82rem',
                  }}
                >
                  <span>{cmd.label}</span>
                  <span style={{ color: 'var(--nv-text-muted)', fontSize: '0.72rem' }}>{cmd.group}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </section>
  );
}
