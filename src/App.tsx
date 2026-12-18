import { useState, useEffect, useRef } from 'react';
import './App.css';

interface Device {
  id: string;
  label: string;
  x: number;
  y: number;
  type: string;
  ip?: string;
}

interface PacketEvent {
  time: number;
  from: string;
  to: string;
  label: string;
  color: string;
  stage?: string;
}

interface Scenario {
  id: string;
  title: string;
  description: string;
  stages: string[];
  devices: Device[];
  connections: [string, string][];
  events: PacketEvent[];
}

const scenarios: Record<string, Scenario> = {
  tcp: {
    id: 'tcp',
    title: 'TCP Three-Way Handshake',
    description: 'Establishes a reliable connection. Stage 1: Environment. Stage 2: Normal handshake. Stage 3: Connection ready.',
    stages: ['Environment', 'Handshake', 'Established'],
    devices: [
      { id: 'client', label: 'Client', x: 120, y: 180, type: 'client', ip: '192.168.1.10' },
      { id: 'router', label: 'Router', x: 350, y: 180, type: 'router', ip: '192.168.1.1' },
      { id: 'server', label: 'Server', x: 580, y: 180, type: 'server', ip: '203.0.113.10' },
    ],
    connections: [['client', 'router'], ['router', 'server']],
    events: [
      { time: 0.5, from: 'client', to: 'server', label: 'SYN', color: '#3b82f6', stage: 'Handshake' },
      { time: 2.0, from: 'server', to: 'client', label: 'SYN-ACK', color: '#10b981', stage: 'Handshake' },
      { time: 3.5, from: 'client', to: 'server', label: 'ACK', color: '#3b82f6', stage: 'Established' },
    ],
  },
  http: {
    id: 'http',
    title: 'HTTP Request / Response',
    description: 'Browser requests a page. Stage 1: Environment. Stage 2: Request. Stage 3: Response.',
    stages: ['Environment', 'Request', 'Response'],
    devices: [
      { id: 'client', label: 'Browser', x: 140, y: 180, type: 'client', ip: '10.0.0.5' },
      { id: 'server', label: 'Web Server', x: 560, y: 180, type: 'server', ip: '93.184.216.34' },
    ],
    connections: [['client', 'server']],
    events: [
      { time: 0.5, from: 'client', to: 'server', label: 'GET / HTTP/1.1', color: '#3b82f6', stage: 'Request' },
      { time: 2.5, from: 'server', to: 'client', label: '200 OK', color: '#10b981', stage: 'Response' },
    ],
  },
  dns: {
    id: 'dns',
    title: 'DNS Resolution',
    description: 'Client resolves a hostname before connecting. Stage 1: Environment. Stage 2: Query. Stage 3: Reply.',
    stages: ['Environment', 'Query', 'Resolved'],
    devices: [
      { id: 'client', label: 'Client', x: 100, y: 200, type: 'client', ip: '192.168.1.10' },
      { id: 'resolver', label: 'DNS Resolver', x: 350, y: 120, type: 'dns', ip: '8.8.8.8' },
      { id: 'server', label: 'Web Server', x: 600, y: 200, type: 'server', ip: '93.184.216.34' },
    ],
    connections: [['client', 'resolver'], ['resolver', 'server']],
    events: [
      { time: 0.5, from: 'client', to: 'resolver', label: 'DNS Query', color: '#3b82f6', stage: 'Query' },
      { time: 2.0, from: 'resolver', to: 'client', label: 'DNS Reply', color: '#10b981', stage: 'Resolved' },
    ],
  },
  tls: {
    id: 'tls',
    title: 'TLS Handshake (Conceptual)',
    description: 'Secure channel setup. Stage 1: Environment. Stage 2: Negotiation. Stage 3: Encrypted.',
    stages: ['Environment', 'Handshake', 'Encrypted'],
    devices: [
      { id: 'client', label: 'Client', x: 140, y: 180, type: 'client', ip: '10.0.0.5' },
      { id: 'server', label: 'TLS Server', x: 560, y: 180, type: 'server', ip: '203.0.113.20' },
    ],
    connections: [['client', 'server']],
    events: [
      { time: 0.5, from: 'client', to: 'server', label: 'ClientHello', color: '#a78bfa', stage: 'Handshake' },
      { time: 2.0, from: 'server', to: 'client', label: 'ServerHello', color: '#a78bfa', stage: 'Handshake' },
      { time: 3.5, from: 'client', to: 'server', label: 'Finished', color: '#10b981', stage: 'Encrypted' },
    ],
  },
  heartbleed: {
    id: 'heartbleed',
    title: 'Heartbleed (CVE-2014-0160)',
    description: 'Conceptual memory disclosure via oversized heartbeat. Educational only — no exploit.',
    stages: ['Environment', 'Vulnerable Request', 'Memory Leak', 'Impact'],
    devices: [
      { id: 'attacker', label: 'Attacker', x: 120, y: 200, type: 'client', ip: '198.51.100.5' },
      { id: 'server', label: 'Vulnerable Server', x: 560, y: 200, type: 'server', ip: '203.0.113.50' },
    ],
    connections: [['attacker', 'server']],
    events: [
      { time: 0.5, from: 'attacker', to: 'server', label: 'Oversized Heartbeat', color: '#f59e0b', stage: 'Vulnerable Request' },
      { time: 2.5, from: 'server', to: 'attacker', label: 'Memory Leak Response', color: '#ef4444', stage: 'Memory Leak' },
    ],
  },
  log4shell: {
    id: 'log4shell',
    title: 'Log4Shell (CVE-2021-44228)',
    description: 'Conceptual JNDI lookup leading to remote code execution risk. Educational only.',
    stages: ['Environment', 'Malicious Log', 'JNDI Lookup', 'Impact'],
    devices: [
      { id: 'attacker', label: 'Attacker', x: 100, y: 220, type: 'client', ip: '198.51.100.10' },
      { id: 'app', label: 'Java App (Log4j)', x: 350, y: 180, type: 'server', ip: '10.0.0.20' },
      { id: 'ldap', label: 'LDAP Server', x: 600, y: 220, type: 'server', ip: '198.51.100.50' },
    ],
    connections: [['attacker', 'app'], ['app', 'ldap']],
    events: [
      { time: 0.5, from: 'attacker', to: 'app', label: '${jndi:ldap://...}', color: '#f59e0b', stage: 'Malicious Log' },
      { time: 2.2, from: 'app', to: 'ldap', label: 'JNDI Lookup', color: '#ef4444', stage: 'JNDI Lookup' },
    ],
  },
};

function App() {
  const [query, setQuery] = useState('');
  const [current, setCurrent] = useState<Scenario>(scenarios.tcp);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [time, setTime] = useState(0);
  const [view, setView] = useState<'network' | 'sequence'>('network');
  const [selected, setSelected] = useState<string | null>(null);
  const animRef = useRef<number | null>(null);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const q = query.toLowerCase().trim();
    let next = scenarios.tcp;
    if (q.includes('heartbleed') || q.includes('2014-0160')) next = scenarios.heartbleed;
    else if (q.includes('log4') || q.includes('44228')) next = scenarios.log4shell;
    else if (q.includes('dns')) next = scenarios.dns;
    else if (q.includes('tls') || q.includes('https')) next = scenarios.tls;
    else if (q.includes('http')) next = scenarios.http;
    else if (q.includes('tcp') || q.includes('handshake')) next = scenarios.tcp;
    setCurrent(next);
    setTime(0);
    setPlaying(false);
    setSelected(null);
  };

  useEffect(() => {
    if (!playing) return;
    const start = performance.now() - (time / speed) * 1000;
    const loop = (now: number) => {
      const t = ((now - start) / 1000) * speed;
      setTime(t);
      if (t < 8) {
        animRef.current = requestAnimationFrame(loop);
      } else {
        setPlaying(false);
      }
    };
    animRef.current = requestAnimationFrame(loop);
    return () => { if (animRef.current) cancelAnimationFrame(animRef.current); };
  }, [playing, speed, current]);

  const getDevice = (id: string) => current.devices.find(d => d.id === id);

  const activeEvents = current.events.filter(e => time >= e.time);

  const packetProgress = (ev: PacketEvent) => {
    const elapsed = time - ev.time;
    return Math.min(1, Math.max(0, elapsed / 1.4));
  };

  const currentStage = () => {
    const active = [...activeEvents].reverse().find(e => e.stage);
    return active?.stage || current.stages[0];
  };

  return (
    <div className="app">
      <header className="header">
        <div className="logo">Packet Studio</div>
        <form onSubmit={handleSearch} className="search">
          <input
            placeholder="Search CVE, protocol, or concept (Heartbleed, DNS, TLS, Log4Shell…)"
            value={query}
            onChange={e => setQuery(e.target.value)}
          />
          <button type="submit">Visualize</button>
        </form>
        <div className="scenario-title">{current.title}</div>
      </header>

      <div className="stage-bar">
        {current.stages.map((s, i) => (
          <span key={s} className={currentStage() === s ? 'stage active' : 'stage'}>
            {i + 1}. {s}
          </span>
        ))}
      </div>

      <main className="main">
        <div className="diagram-container">
          {view === 'network' ? (
            <svg className="network" viewBox="0 0 720 420">
              <defs>
                <pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse">
                  <path d="M 40 0 L 0 0 0 40" fill="none" stroke="#1e293b" strokeWidth="0.5" />
                </pattern>
              </defs>
              <rect width="100%" height="100%" fill="url(#grid)" />

              {current.connections.map(([a, b], i) => {
                const da = getDevice(a), db = getDevice(b);
                if (!da || !db) return null;
                return <line key={i} x1={da.x} y1={da.y} x2={db.x} y2={db.y} stroke="#334155" strokeWidth="3" />;
              })}

              {current.devices.map(d => (
                <g key={d.id}>
                  <circle cx={d.x} cy={d.y} r="30" fill="#0f172a" stroke="#38bdf8" strokeWidth="2" />
                  <text x={d.x} y={d.y + 5} textAnchor="middle" fill="#e2e8f0" fontSize="12" fontWeight="600">
                    {d.label.split(' ')[0]}
                  </text>
                  <text x={d.x} y={d.y + 50} textAnchor="middle" fill="#94a3b8" fontSize="10">{d.ip}</text>
                </g>
              ))}

              {activeEvents.map((ev, i) => {
                const from = getDevice(ev.from), to = getDevice(ev.to);
                if (!from || !to) return null;
                const p = packetProgress(ev);
                const x = from.x + (to.x - from.x) * p;
                const y = from.y + (to.y - from.y) * p;
                return (
                  <g key={i} onClick={() => setSelected(ev.label)} style={{ cursor: 'pointer' }}>
                    <circle cx={x} cy={y} r="13" fill={ev.color} />
                    <text x={x} y={y + 4} textAnchor="middle" fill="#fff" fontSize="8" fontWeight="bold">
                      {ev.label.slice(0, 8)}
                    </text>
                  </g>
                );
              })}
            </svg>
          ) : (
            <div className="sequence">
              <h3>Sequence Diagram</h3>
              <div className="seq-rows">
                {current.devices.map(d => (
                  <div key={d.id} className="seq-col">
                    <div className="seq-label">{d.label}</div>
                    <div className="seq-line" />
                  </div>
                ))}
              </div>
              {activeEvents.map((ev, i) => (
                <div key={i} className="seq-event" style={{ opacity: packetProgress(ev) }}>
                  <span style={{ color: ev.color }}>{ev.from} → {ev.to}: {ev.label}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <aside className="sidebar">
          <div className="controls">
            <button onClick={() => setPlaying(p => !p)}>{playing ? 'Pause' : 'Play'}</button>
            <button onClick={() => { setTime(0); setPlaying(false); }}>Restart</button>
            <select value={speed} onChange={e => setSpeed(Number(e.target.value))}>
              <option value={0.5}>0.5x</option>
              <option value={1}>1x</option>
              <option value={2}>2x</option>
              <option value={4}>4x</option>
            </select>
            <button onClick={() => setView(v => v === 'network' ? 'sequence' : 'network')}>
              {view === 'network' ? 'Sequence' : 'Network'}
            </button>
          </div>

          <div className="description">
            <h3>About</h3>
            <p>{current.description}</p>
            <p className="note">Educational visualization only. Conceptual — not a real exploit or capture.</p>
          </div>

          {selected && (
            <div className="inspector">
              <h3>Selected Event</h3>
              <p><strong>{selected}</strong></p>
              <p className="note">Synthetic educational representation.</p>
            </div>
          )}

          <div className="time">Time: {time.toFixed(1)}s</div>
        </aside>
      </main>

      <footer>Packet Studio — Interactive Cybersecurity Education | Open source</footer>
    </div>
  );
}

export default App;
