import { useState, useEffect, useRef, useMemo } from 'react';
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
  explanation?: string;
}

interface Scenario {
  id: string;
  title: string;
  description: string;
  stages: string[];
  devices: Device[];
  connections: [string, string][];
  events: PacketEvent[];
  duration: number;
}

const scenarios: Record<string, Scenario> = {
  tcp: {
    id: 'tcp',
    title: 'TCP Three-Way Handshake',
    description: 'Establishes a reliable connection between client and server.',
    stages: ['Environment', 'Handshake', 'Established'],
    devices: [
      { id: 'client', label: 'Client', x: 140, y: 180, type: 'client', ip: '192.168.1.10' },
      { id: 'router', label: 'Router', x: 360, y: 180, type: 'router', ip: '192.168.1.1' },
      { id: 'server', label: 'Server', x: 580, y: 180, type: 'server', ip: '203.0.113.10' },
    ],
    connections: [['client', 'router'], ['router', 'server']],
    events: [
      { time: 1, from: 'client', to: 'server', label: 'SYN', color: '#3b82f6', stage: 'Handshake', explanation: 'Client initiates connection with SYN.' },
      { time: 3, from: 'server', to: 'client', label: 'SYN-ACK', color: '#10b981', stage: 'Handshake', explanation: 'Server acknowledges and sends its own SYN.' },
      { time: 5, from: 'client', to: 'server', label: 'ACK', color: '#3b82f6', stage: 'Established', explanation: 'Client acknowledges. Connection is established.' },
    ],
    duration: 8,
  },
  http: {
    id: 'http',
    title: 'HTTP Request / Response',
    description: 'Browser requests a resource and receives a response.',
    stages: ['Environment', 'Request', 'Response'],
    devices: [
      { id: 'client', label: 'Browser', x: 160, y: 180, type: 'client', ip: '10.0.0.5' },
      { id: 'server', label: 'Web Server', x: 540, y: 180, type: 'server', ip: '93.184.216.34' },
    ],
    connections: [['client', 'server']],
    events: [
      { time: 1, from: 'client', to: 'server', label: 'GET / HTTP/1.1', color: '#3b82f6', stage: 'Request', explanation: 'Client requests the root resource.' },
      { time: 4, from: 'server', to: 'client', label: '200 OK', color: '#10b981', stage: 'Response', explanation: 'Server returns the resource successfully.' },
    ],
    duration: 7,
  },
  dns: {
    id: 'dns',
    title: 'DNS Resolution',
    description: 'Client resolves a hostname to an IP address.',
    stages: ['Environment', 'Query', 'Resolved'],
    devices: [
      { id: 'client', label: 'Client', x: 120, y: 200, type: 'client', ip: '192.168.1.10' },
      { id: 'resolver', label: 'DNS Resolver', x: 360, y: 120, type: 'dns', ip: '8.8.8.8' },
      { id: 'server', label: 'Web Server', x: 600, y: 200, type: 'server', ip: '93.184.216.34' },
    ],
    connections: [['client', 'resolver'], ['resolver', 'server']],
    events: [
      { time: 1, from: 'client', to: 'resolver', label: 'DNS Query', color: '#3b82f6', stage: 'Query', explanation: 'Client asks resolver for the IP of a hostname.' },
      { time: 3.5, from: 'resolver', to: 'client', label: 'DNS Reply', color: '#10b981', stage: 'Resolved', explanation: 'Resolver returns the IP address.' },
    ],
    duration: 6,
  },
  tls: {
    id: 'tls',
    title: 'TLS Handshake (Conceptual)',
    description: 'Establishes an encrypted channel. Conceptual educational view.',
    stages: ['Environment', 'Handshake', 'Encrypted'],
    devices: [
      { id: 'client', label: 'Client', x: 160, y: 180, type: 'client', ip: '10.0.0.5' },
      { id: 'server', label: 'TLS Server', x: 540, y: 180, type: 'server', ip: '203.0.113.20' },
    ],
    connections: [['client', 'server']],
    events: [
      { time: 1, from: 'client', to: 'server', label: 'ClientHello', color: '#a78bfa', stage: 'Handshake', explanation: 'Client proposes TLS parameters.' },
      { time: 3, from: 'server', to: 'client', label: 'ServerHello', color: '#a78bfa', stage: 'Handshake', explanation: 'Server responds with chosen parameters and certificate.' },
      { time: 5.5, from: 'client', to: 'server', label: 'Finished', color: '#10b981', stage: 'Encrypted', explanation: 'Handshake completes; subsequent traffic is encrypted.' },
    ],
    duration: 8,
  },
  heartbleed: {
    id: 'heartbleed',
    title: 'Heartbleed (CVE-2014-0160)',
    description: 'Conceptual visualization of OpenSSL heartbeat memory disclosure. Educational only — no exploit.',
    stages: ['Environment', 'Vulnerable Request', 'Memory Leak', 'Impact'],
    devices: [
      { id: 'attacker', label: 'Attacker', x: 140, y: 200, type: 'client', ip: '198.51.100.5' },
      { id: 'server', label: 'Vulnerable Server', x: 560, y: 200, type: 'server', ip: '203.0.113.50' },
    ],
    connections: [['attacker', 'server']],
    events: [
      { time: 1, from: 'attacker', to: 'server', label: 'Oversized Heartbeat', color: '#f59e0b', stage: 'Vulnerable Request', explanation: 'Malformed heartbeat request with claimed length larger than actual payload.' },
      { time: 4, from: 'server', to: 'attacker', label: 'Memory Leak Response', color: '#ef4444', stage: 'Memory Leak', explanation: 'Server returns more data than requested, leaking adjacent memory.' },
      { time: 7, from: 'attacker', to: 'server', label: 'Impact Observed', color: '#ef4444', stage: 'Impact', explanation: 'Leaked memory may contain sensitive data (keys, passwords, etc.). Conceptual only.' },
    ],
    duration: 10,
  },
  log4shell: {
    id: 'log4shell',
    title: 'Log4Shell (CVE-2021-44228)',
    description: 'Conceptual JNDI lookup leading to remote code execution risk. Educational only.',
    stages: ['Environment', 'Malicious Log', 'JNDI Lookup', 'Impact'],
    devices: [
      { id: 'attacker', label: 'Attacker', x: 120, y: 220, type: 'client', ip: '198.51.100.10' },
      { id: 'app', label: 'Java App (Log4j)', x: 360, y: 180, type: 'server', ip: '10.0.0.20' },
      { id: 'ldap', label: 'LDAP Server', x: 600, y: 220, type: 'server', ip: '198.51.100.50' },
    ],
    connections: [['attacker', 'app'], ['app', 'ldap']],
    events: [
      { time: 1, from: 'attacker', to: 'app', label: '${jndi:ldap://...}', color: '#f59e0b', stage: 'Malicious Log', explanation: 'Attacker sends a log message containing a JNDI lookup string.' },
      { time: 4, from: 'app', to: 'ldap', label: 'JNDI Lookup', color: '#ef4444', stage: 'JNDI Lookup', explanation: 'Vulnerable Log4j performs a lookup to the attacker-controlled LDAP server.' },
      { time: 7.5, from: 'ldap', to: 'app', label: 'Impact / Class Load', color: '#ef4444', stage: 'Impact', explanation: 'Conceptual: remote class loading could lead to code execution. Educational only.' },
    ],
    duration: 11,
  },
  eternalblue: {
    id: 'eternalblue',
    title: 'EternalBlue (CVE-2017-0144)',
    description: 'Conceptual SMBv1 vulnerability allowing remote code execution. Educational only — no exploit.',
    stages: ['Environment', 'SMB Connection', 'Vulnerable Request', 'Impact'],
    devices: [
      { id: 'attacker', label: 'Attacker', x: 140, y: 200, type: 'client', ip: '198.51.100.20' },
      { id: 'target', label: 'Windows Target', x: 560, y: 200, type: 'server', ip: '10.0.0.50' },
    ],
    connections: [['attacker', 'target']],
    events: [
      { time: 1, from: 'attacker', to: 'target', label: 'SMB Negotiate', color: '#3b82f6', stage: 'SMB Connection', explanation: 'Normal SMB negotiation begins.' },
      { time: 3.5, from: 'attacker', to: 'target', label: 'Malformed Trans2', color: '#f59e0b', stage: 'Vulnerable Request', explanation: 'Specially crafted SMBv1 request targeting the vulnerability.' },
      { time: 7, from: 'target', to: 'attacker', label: 'Impact Observed', color: '#ef4444', stage: 'Impact', explanation: 'Conceptual: successful exploitation could lead to remote code execution. Educational only.' },
    ],
    duration: 10,
  },
  kerberos: {
    id: 'kerberos',
    title: 'Kerberos Authentication',
    description: 'Conceptual Kerberos ticket-granting flow for educational purposes.',
    stages: ['Environment', 'AS Request', 'TGS Request', 'Service Access'],
    devices: [
      { id: 'client', label: 'Client', x: 100, y: 200, type: 'client', ip: '10.0.0.10' },
      { id: 'kdc', label: 'KDC / AS', x: 350, y: 120, type: 'server', ip: '10.0.0.1' },
      { id: 'service', label: 'Service', x: 600, y: 200, type: 'server', ip: '10.0.0.30' },
    ],
    connections: [['client', 'kdc'], ['kdc', 'service']],
    events: [
      { time: 1, from: 'client', to: 'kdc', label: 'AS-REQ', color: '#3b82f6', stage: 'AS Request', explanation: 'Client requests a Ticket Granting Ticket (TGT).' },
      { time: 3, from: 'kdc', to: 'client', label: 'AS-REP', color: '#10b981', stage: 'AS Request', explanation: 'KDC returns encrypted TGT.' },
      { time: 5.5, from: 'client', to: 'kdc', label: 'TGS-REQ', color: '#3b82f6', stage: 'TGS Request', explanation: 'Client requests a service ticket using the TGT.' },
      { time: 8, from: 'kdc', to: 'client', label: 'TGS-REP', color: '#10b981', stage: 'Service Access', explanation: 'KDC returns service ticket. Client can now access the service.' },
    ],
    duration: 11,
  },
};

function matchScenario(q: string): Scenario | null {
  const lower = q.toLowerCase().trim();
  if (!lower) return null;

  // Exact CVE matches first
  if (lower.includes('cve-2017-0144') || lower.includes('2017-0144') || lower.includes('eternalblue')) return scenarios.eternalblue;
  if (lower.includes('cve-2014-0160') || lower.includes('2014-0160') || lower.includes('heartbleed')) return scenarios.heartbleed;
  if (lower.includes('cve-2021-44228') || (lower.includes('44228') && lower.includes('log4')) || lower.includes('log4shell') || lower.includes('log4j')) return scenarios.log4shell;

  // Protocols / concepts
  if (lower.includes('kerberos')) return scenarios.kerberos;
  if (lower.includes('dns')) return scenarios.dns;
  if (lower.includes('tls') || lower.includes('https')) return scenarios.tls;
  if (lower.includes('http')) return scenarios.http;
  if (lower.includes('tcp') || lower.includes('handshake')) return scenarios.tcp;

  return null; // No silent fallback
}

function App() {
  const [query, setQuery] = useState('');
  const [current, setCurrent] = useState<Scenario | null>(scenarios.tcp);
  const [, setNotFound] = useState(false);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [time, setTime] = useState(0);
  const [view, setView] = useState<'network' | 'sequence'>('network');
  const [selected, setSelected] = useState<PacketEvent | null>(null);
  const animRef = useRef<number | null>(null);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const match = matchScenario(query);
    if (match) {
      setCurrent(match);
      setNotFound(false);
    } else {
      setCurrent(null);
      setNotFound(true);
    }
    setTime(0);
    setPlaying(false);
    setSelected(null);
  };

  useEffect(() => {
    if (!playing || !current) return;
    const start = performance.now() - (time / speed) * 1000;
    const loop = (now: number) => {
      const t = ((now - start) / 1000) * speed;
      setTime(t);
      if (t < current.duration) {
        animRef.current = requestAnimationFrame(loop);
      } else {
        setPlaying(false);
      }
    };
    animRef.current = requestAnimationFrame(loop);
    return () => { if (animRef.current) cancelAnimationFrame(animRef.current); };
  }, [playing, speed, current]);

  const getDevice = (id: string) => current?.devices.find(d => d.id === id);

  const activeEvents = useMemo(() => 
    current?.events.filter(e => time >= e.time) || [], 
  [current, time]);

  const packetProgress = (ev: PacketEvent) => {
    const elapsed = time - ev.time;
    return Math.min(1, Math.max(0, elapsed / 1.6));
  };

  const currentStage = () => {
    if (!current) return '';
    const active = [...activeEvents].reverse().find(e => e.stage);
    return active?.stage || current.stages[0];
  };

  if (!current) {
    return (
      <div className="app">
        <header className="header">
          <div className="logo">Packet Studio</div>
          <form onSubmit={handleSearch} className="search">
            <input
              placeholder="Search CVE, protocol, or concept (e.g. CVE-2017-0144, Kerberos, Heartbleed)"
              value={query}
              onChange={e => setQuery(e.target.value)}
            />
            <button type="submit">Visualize</button>
          </form>
        </header>
        <div className="not-found">
          <h2>No matching scenario found</h2>
          <p>Try a supported CVE (CVE-2017-0144, CVE-2014-0160, CVE-2021-44228) or protocol (TCP, HTTP, DNS, TLS, Kerberos).</p>
          <p className="note">More scenarios and automatic CVE generation coming in future versions.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="app">
      <header className="header">
        <div className="logo">Packet Studio</div>
        <form onSubmit={handleSearch} className="search">
          <input
            placeholder="Search CVE, protocol, or concept (CVE-2017-0144, Kerberos, DNS…)"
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
                  <circle cx={d.x} cy={d.y} r="32" fill="#0f172a" stroke="#38bdf8" strokeWidth="2" />
                  <text x={d.x} y={d.y + 5} textAnchor="middle" fill="#e2e8f0" fontSize="12" fontWeight="600">
                    {d.label.split(' ')[0]}
                  </text>
                  <text x={d.x} y={d.y + 52} textAnchor="middle" fill="#94a3b8" fontSize="10">{d.ip}</text>
                </g>
              ))}

              {activeEvents.map((ev, i) => {
                const progress = packetProgress(ev);
                if (progress >= 1) return null; // Disappear after arrival
                const from = getDevice(ev.from), to = getDevice(ev.to);
                if (!from || !to) return null;
                const x = from.x + (to.x - from.x) * progress;
                const y = from.y + (to.y - from.y) * progress;
                return (
                  <g key={i} onClick={() => setSelected(ev)} style={{ cursor: 'pointer' }}>
                    <circle cx={x} cy={y} r="14" fill={ev.color} />
                    <text x={x} y={y + 4} textAnchor="middle" fill="#fff" fontSize="9" fontWeight="bold">
                      {ev.label.length > 12 ? ev.label.slice(0, 10) + '…' : ev.label}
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
                <div key={i} className="seq-event" style={{ opacity: Math.min(1, packetProgress(ev) + 0.3) }}>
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
              <option value={0.25}>0.25x</option>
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
              <h3>Packet Inspector</h3>
              <p><strong>Label:</strong> {selected.label}</p>
              <p><strong>From:</strong> {selected.from} → <strong>To:</strong> {selected.to}</p>
              <p><strong>Stage:</strong> {selected.stage || '—'}</p>
              <p><strong>Explanation:</strong> {selected.explanation || 'Synthetic educational event.'}</p>
              <p className="note">Synthetic educational packet. Not a real capture.</p>
            </div>
          )}

          <div className="time">Time: {time.toFixed(1)}s / {current.duration}s</div>
        </aside>
      </main>

      <footer>Packet Studio v0.3 — Interactive Cybersecurity Education</footer>
    </div>
  );
}

export default App;
