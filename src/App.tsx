import { useState, useEffect, useRef } from 'react';
import './App.css';

// Types
interface Device {
  id: string;
  label: string;
  x: number;
  y: number;
  type: 'client' | 'server' | 'router' | 'dns';
  ip?: string;
}

interface Packet {
  id: string;
  from: string;
  to: string;
  label: string;
  color: string;
  progress: number;
  active: boolean;
}

interface Scenario {
  id: string;
  title: string;
  description: string;
  devices: Device[];
  connections: [string, string][];
  events: { time: number; packet: Omit<Packet, 'id' | 'progress' | 'active'> }[];
}

// Sample scenarios
const scenarios: Record<string, Scenario> = {
  tcp: {
    id: 'tcp',
    title: 'TCP Three-Way Handshake',
    description: 'How a reliable connection is established between client and server.',
    devices: [
      { id: 'client', label: 'Client', x: 100, y: 200, type: 'client', ip: '192.168.1.10' },
      { id: 'router', label: 'Router', x: 350, y: 200, type: 'router', ip: '192.168.1.1' },
      { id: 'server', label: 'Web Server', x: 600, y: 200, type: 'server', ip: '203.0.113.10' },
    ],
    connections: [['client', 'router'], ['router', 'server']],
    events: [
      { time: 0, packet: { from: 'client', to: 'server', label: 'SYN', color: '#3b82f6' } },
      { time: 1.5, packet: { from: 'server', to: 'client', label: 'SYN-ACK', color: '#10b981' } },
      { time: 3, packet: { from: 'client', to: 'server', label: 'ACK', color: '#3b82f6' } },
    ],
  },
  http: {
    id: 'http',
    title: 'HTTP Request/Response',
    description: 'A simple GET request and response over an established connection.',
    devices: [
      { id: 'client', label: 'Browser', x: 120, y: 180, type: 'client', ip: '10.0.0.5' },
      { id: 'server', label: 'Web Server', x: 580, y: 180, type: 'server', ip: '93.184.216.34' },
    ],
    connections: [['client', 'server']],
    events: [
      { time: 0, packet: { from: 'client', to: 'server', label: 'GET / HTTP/1.1', color: '#3b82f6' } },
      { time: 2, packet: { from: 'server', to: 'client', label: '200 OK', color: '#10b981' } },
    ],
  },
  heartbleed: {
    id: 'heartbleed',
    title: 'Heartbleed (CVE-2014-0160)',
    description: 'Conceptual visualization of the OpenSSL heartbeat memory disclosure. Educational only — no real exploit.',
    devices: [
      { id: 'attacker', label: 'Attacker', x: 100, y: 220, type: 'client', ip: '198.51.100.5' },
      { id: 'server', label: 'Vulnerable Server', x: 550, y: 220, type: 'server', ip: '203.0.113.50' },
    ],
    connections: [['attacker', 'server']],
    events: [
      { time: 0, packet: { from: 'attacker', to: 'server', label: 'Heartbeat Request (oversized)', color: '#f59e0b' } },
      { time: 2, packet: { from: 'server', to: 'attacker', label: 'Heartbeat Response + Memory Leak', color: '#ef4444' } },
    ],
  },
};

function App() {
  const [query, setQuery] = useState('');
  const [currentScenario, setCurrentScenario] = useState<Scenario>(scenarios.tcp);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [time, setTime] = useState(0);
  const [packets, setPackets] = useState<Packet[]>([]);
  const [selectedPacket, setSelectedPacket] = useState<Packet | null>(null);
  const animRef = useRef<number | null>(null);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const q = query.toLowerCase().trim();
    if (q.includes('heartbleed') || q.includes('2014-0160') || q.includes('cve-2014')) {
      setCurrentScenario(scenarios.heartbleed);
    } else if (q.includes('http')) {
      setCurrentScenario(scenarios.http);
    } else if (q.includes('tcp') || q.includes('handshake')) {
      setCurrentScenario(scenarios.tcp);
    } else {
      // Fallback
      setCurrentScenario(scenarios.tcp);
    }
    setTime(0);
    setPackets([]);
    setPlaying(false);
  };

  useEffect(() => {
    if (!playing) return;
    const start = performance.now() - (time / speed) * 1000;
    const loop = (now: number) => {
      const t = ((now - start) / 1000) * speed;
      setTime(t);
      // Spawn packets based on events
      const newPackets: Packet[] = [];
      currentScenario.events.forEach((ev, i) => {
        if (t >= ev.time) {
          const progress = Math.min(1, (t - ev.time) / 1.2); // 1.2s travel time
          newPackets.push({
            id: `p-${i}`,
            ...ev.packet,
            progress,
            active: progress < 1,
          });
        }
      });
      setPackets(newPackets);
      if (t < 6) {
        animRef.current = requestAnimationFrame(loop);
      } else {
        setPlaying(false);
      }
    };
    animRef.current = requestAnimationFrame(loop);
    return () => cancelAnimationFrame(animRef.current!);
  }, [playing, speed, currentScenario]);

  const getDevice = (id: string) => currentScenario.devices.find(d => d.id === id);

  const packetPos = (p: Packet) => {
    const from = getDevice(p.from);
    const to = getDevice(p.to);
    if (!from || !to) return { x: 0, y: 0 };
    const x = from.x + (to.x - from.x) * p.progress;
    const y = from.y + (to.y - from.y) * p.progress;
    return { x, y };
  };

  return (
    <div className="app">
      <header className="header">
        <div className="logo">Packet Studio</div>
        <form onSubmit={handleSearch} className="search">
          <input
            type="text"
            placeholder="Enter CVE, protocol or concept (e.g. Heartbleed, TCP, HTTP)"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <button type="submit">Visualize</button>
        </form>
        <div className="scenario-title">{currentScenario.title}</div>
      </header>

      <main className="main">
        <div className="diagram-container">
          <svg className="network" viewBox="0 0 700 400">
            {/* Grid */}
            <defs>
              <pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse">
                <path d="M 40 0 L 0 0 0 40" fill="none" stroke="#1e293b" strokeWidth="0.5" />
              </pattern>
            </defs>
            <rect width="100%" height="100%" fill="url(#grid)" />

            {/* Connections */}
            {currentScenario.connections.map(([a, b], i) => {
              const da = getDevice(a);
              const db = getDevice(b);
              if (!da || !db) return null;
              return (
                <line
                  key={i}
                  x1={da.x}
                  y1={da.y}
                  x2={db.x}
                  y2={db.y}
                  stroke="#334155"
                  strokeWidth="3"
                  strokeLinecap="round"
                />
              );
            })}

            {/* Devices */}
            {currentScenario.devices.map((d) => (
              <g key={d.id} className="device">
                <circle cx={d.x} cy={d.y} r="28" fill="#0f172a" stroke="#38bdf8" strokeWidth="2" />
                <text x={d.x} y={d.y + 4} textAnchor="middle" fill="#e2e8f0" fontSize="11" fontWeight="600">
                  {d.label.split(' ')[0]}
                </text>
                <text x={d.x} y={d.y + 48} textAnchor="middle" fill="#94a3b8" fontSize="10">
                  {d.ip}
                </text>
              </g>
            ))}

            {/* Packets */}
            {packets.map((p) => {
              const pos = packetPos(p);
              return (
                <g key={p.id} onClick={() => setSelectedPacket(p)} style={{ cursor: 'pointer' }}>
                  <circle cx={pos.x} cy={pos.y} r="12" fill={p.color} opacity={0.9} />
                  <text x={pos.x} y={pos.y + 4} textAnchor="middle" fill="#fff" fontSize="8" fontWeight="bold">
                    {p.label.slice(0, 6)}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        <aside className="sidebar">
          <div className="controls">
            <button onClick={() => { setPlaying(!playing); if (!playing && time > 5) setTime(0); }}>
              {playing ? 'Pause' : 'Play'}
            </button>
            <button onClick={() => { setTime(0); setPackets([]); setPlaying(false); }}>Restart</button>
            <label>
              Speed:
              <select value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>
                <option value={0.5}>0.5x</option>
                <option value={1}>1x</option>
                <option value={2}>2x</option>
                <option value={4}>4x</option>
              </select>
            </label>
          </div>

          <div className="description">
            <h3>About this scenario</h3>
            <p>{currentScenario.description}</p>
            <p className="note">Educational visualization only. Conceptual representation of defensive concepts.</p>
          </div>

          {selectedPacket && (
            <div className="inspector">
              <h3>Packet Inspector</h3>
              <p><strong>Label:</strong> {selectedPacket.label}</p>
              <p><strong>From:</strong> {selectedPacket.from} → <strong>To:</strong> {selectedPacket.to}</p>
              <p><strong>Progress:</strong> {(selectedPacket.progress * 100).toFixed(0)}%</p>
              <p className="note">Synthetic educational packet. Not a real capture.</p>
            </div>
          )}
        </aside>
      </main>

      <footer className="footer">
        Packet Studio — Interactive Cybersecurity Education | Open source | Built for threat hunting & protocol understanding
      </footer>
    </div>
  );
}

export default App;
