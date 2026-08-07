import { useCallback, useEffect, useMemo, useState, type CSSProperties } from 'react'
import {
  api,
  type DemoRun,
  type GarudaConfig,
  type Health,
  type Overview,
  type ResearchBenchmark,
  type SecurityPosture,
  type ScaleProfile,
  type Topology,
} from './api'

type WitnessReadings = Array<[number, number]>
type SectionId = 'overview' | 'topology' | 'transaction' | 'security' | 'research'

const initialReadings: WitnessReadings = [
  [21, 55],
  [24, 60],
  [19, 48],
  [27, 52],
  [23, 57],
]
const TOPOLOGY_PAGE_SIZE = 12
const navigationItems: Array<{ id: SectionId; icon: string; label: string }> = [
  { id: 'overview', icon: '⌁', label: 'Overview' },
  { id: 'topology', icon: '◇', label: 'Network mesh' },
  { id: 'transaction', icon: '⇄', label: 'Transactions' },
  { id: 'security', icon: '⌾', label: 'Security posture' },
  { id: 'research', icon: '⌬', label: 'Research evidence' },
]

function ShieldMark() {
  return (
    <svg viewBox="0 0 48 48" aria-hidden="true">
      <path d="M24 3 42 10v12c0 11.3-7.3 19.2-18 23C13.3 41.2 6 33.3 6 22V10L24 3Z" fill="currentColor" opacity=".16" />
      <path d="M24 7.2 38 12.5v9.4c0 8.6-5.3 14.9-14 18.6-8.7-3.7-14-10-14-18.6v-9.4L24 7.2Z" fill="none" stroke="currentColor" strokeWidth="2" />
      <path d="m17.5 24 4.2 4.2 9.3-10" fill="none" stroke="currentColor" strokeLinecap="round" strokeLinejoin="round" strokeWidth="3" />
    </svg>
  )
}

function formatTime(ms: number) {
  return new Intl.DateTimeFormat(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).format(new Date(ms))
}

function App() {
  const [health, setHealth] = useState<Health | null>(null)
  const [overview, setOverview] = useState<Overview | null>(null)
  const [topology, setTopology] = useState<Topology | null>(null)
  const [security, setSecurity] = useState<SecurityPosture | null>(null)
  const [config, setConfig] = useState<GarudaConfig | null>(null)
  const [runs, setRuns] = useState<DemoRun[]>([])
  const [research, setResearch] = useState<ResearchBenchmark | null>(null)
  const [readings, setReadings] = useState<WitnessReadings>(initialReadings)
  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState(false)
  const [scaling, setScaling] = useState(false)
  const [benchmarking, setBenchmarking] = useState(false)
  const [desiredNodeCount, setDesiredNodeCount] = useState(16)
  const [topologyPage, setTopologyPage] = useState(0)
  const [scaleEvidence, setScaleEvidence] = useState<ScaleProfile | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [activeSection, setActiveSection] = useState<SectionId>(() => {
    const section = window.location.hash.slice(1)
    return navigationItems.some((item) => item.id === section) ? section as SectionId : 'overview'
  })

  const loadDashboard = useCallback(async () => {
    try {
      const [healthData, overviewData, topologyData, securityData, configData, runData, researchData] =
        await Promise.all([
          api.health(),
          api.overview(),
          api.topology(),
          api.security(),
          api.config(),
          api.runs(),
          api.researchBenchmark(),
        ])
      setHealth(healthData)
      setOverview(overviewData)
      setTopology(topologyData)
      setDesiredNodeCount(topologyData.sensor_nodes)
      setTopologyPage(0)
      setSecurity(securityData)
      setConfig(configData)
      setRuns(runData)
      setResearch(researchData)
      setError(null)
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'Unable to reach the gateway')
    } finally {
      setLoading(false)
    }
  }, [])

  const refreshActivity = useCallback(async () => {
    try {
      const [overviewData, runData] = await Promise.all([api.overview(), api.runs()])
      setOverview(overviewData)
      setRuns(runData)
      setError(null)
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'Unable to refresh gateway activity')
    }
  }, [])

  useEffect(() => {
    void loadDashboard()
    const interval = window.setInterval(() => void refreshActivity(), 30_000)
    return () => window.clearInterval(interval)
  }, [loadDashboard, refreshActivity])

  useEffect(() => {
    function restoreNavigation() {
      const section = window.location.hash.slice(1)
      if (!navigationItems.some((item) => item.id === section)) return
      setActiveSection(section as SectionId)
      const target = document.getElementById(section)
      target?.scrollIntoView({ block: 'start' })
      target?.focus({ preventScroll: true })
    }

    window.addEventListener('popstate', restoreNavigation)
    window.addEventListener('hashchange', restoreNavigation)
    return () => {
      window.removeEventListener('popstate', restoreNavigation)
      window.removeEventListener('hashchange', restoreNavigation)
    }
  }, [])

  const latest = runs[0] ?? overview?.last_run ?? null
  const aggregateMax = Math.max(...(latest?.aggregate ?? [1, 1]), 1)
  const verifiedControls = security?.controls.filter((control) => control.status === 'verified').length ?? 0
  const topologySensors = useMemo(() => topology?.nodes.filter((node) => node.role === 'sensor') ?? [], [topology])
  const topologyPages = Math.max(1, Math.ceil(topologySensors.length / TOPOLOGY_PAGE_SIZE))
  const visibleTopologyNodes = useMemo(() => {
    const gateway = topology?.nodes.find((node) => node.role === 'gateway')
    const start = topologyPage * TOPOLOGY_PAGE_SIZE
    return [...(gateway ? [gateway] : []), ...topologySensors.slice(start, start + TOPOLOGY_PAGE_SIZE)]
  }, [topology, topologyPage, topologySensors])

  const transactionLabel = useMemo(() => {
    if (running) return 'Executing cryptographic flow…'
    if (!latest) return 'Ready for first transaction'
    return `${latest.id} verified in ${latest.duration_ms} ms`
  }, [latest, running])

  async function executeTransaction() {
    setRunning(true)
    setError(null)
    try {
      const result = await api.runDemo(readings)
      setRuns((current) => [result, ...current.filter((run) => run.id !== result.id)].slice(0, 20))
      setOverview((current) => current ? {
        ...current,
        last_run: result,
        transactions_verified: current.transactions_verified + 1,
      } : current)
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'Secure transaction failed')
    } finally {
      setRunning(false)
    }
  }

  async function applyNetworkScale() {
    setScaling(true)
    setError(null)
    try {
      const evidence = await api.scaleNetwork(desiredNodeCount)
      const [topologyData, overviewData] = await Promise.all([api.topology(), api.overview()])
      setTopology(topologyData)
      setOverview(overviewData)
      setTopologyPage(0)
      setScaleEvidence(evidence)
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'Unable to scale the sensor mesh')
    } finally {
      setScaling(false)
    }
  }

  async function executeResearchBenchmark() {
    setBenchmarking(true)
    setError(null)
    try {
      setResearch(await api.runResearchBenchmark())
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'Research benchmark failed')
    } finally {
      setBenchmarking(false)
    }
  }

  function updateReading(sensor: number, dimension: 0 | 1, value: number) {
    setReadings((current) => {
      const next: WitnessReadings = current.map((reading) => [...reading] as [number, number])
      next[sensor][dimension] = Math.max(0, Math.min(65_000, value || 0))
      return next
    })
  }

  function navigateTo(section: SectionId) {
    const target = document.getElementById(section)
    if (!target) return
    setActiveSection(section)
    window.history.pushState({ section }, '', `#${section}`)
    target.scrollIntoView({ block: 'start' })
    target.focus({ preventScroll: true })
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark"><ShieldMark /></span>
          <span><strong>Garuda</strong>Net<small>POST-QUANTUM WSN</small></span>
        </div>
        <nav aria-label="Primary navigation">
          {navigationItems.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-item ${activeSection === item.id ? 'active' : ''}`}
              aria-current={activeSection === item.id ? 'page' : undefined}
              onClick={() => navigateTo(item.id)}
            >
              <span aria-hidden="true">{item.icon}</span>{item.label}
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="assurance-label">ASSURANCE BOUNDARY</div>
          <strong>Host reference</strong>
          <p>Hardware RoT evidence remains deployment-specific.</p>
          <div className="version-line"><span className="status-dot" /> API v{health?.version ?? '0.1.0'}</div>
        </div>
      </aside>

      <main>
        <header className="topbar">
          <div className="breadcrumb"><span>EPIC Research</span><b>/</b> Secure sensor fabric</div>
          <div className="top-actions">
            <span className={`gateway-pill ${health ? 'online' : ''}`}><i />{health ? 'Gateway online' : 'Connecting'}</span>
            <span className="runtime-pill">Axum · Tokio</span>
          </div>
        </header>

        <div className="content navigable-section" id="overview" tabIndex={-1}>
          {error && <div className="error-banner" role="alert"><strong>Gateway alert</strong><span>{error}</span><button onClick={() => void loadDashboard()}>Retry</button></div>}

          <section className="hero">
            <div>
              <div className="eyebrow"><span /> ZERO-TRUST SENSOR OPERATIONS</div>
              <h1>Post-quantum protection,<br /><em>visible at every hop.</em></h1>
              <p>Operate a five-witness wireless sensor transaction through a real Rust cryptographic path—from authenticated join to private aggregate release.</p>
            </div>
            <button className="run-button" onClick={() => void executeTransaction()} disabled={running || loading}>
              <span className="run-icon">{running ? '◌' : '▶'}</span>
              <span><strong>{running ? 'Securing transaction' : 'Run secure transaction'}</strong><small>{transactionLabel}</small></span>
            </button>
          </section>

          <section className="metrics" aria-label="Network metrics">
            <article><span className="metric-icon emerald">⌁</span><div><small>NETWORK STATE</small><strong>{overview?.network_status ?? '—'}</strong><em><i /> all links protected</em></div></article>
            <article><span className="metric-icon blue">◫</span><div><small>ACTIVE NODES</small><strong>{overview ? overview.sensor_nodes + overview.gateway_nodes : '—'}</strong><em>{overview?.sensor_nodes ?? 0} sensors · {overview?.gateway_nodes ?? 0} gateway</em></div></article>
            <article><span className="metric-icon violet">⌾</span><div><small>SECURITY SCORE</small><strong>{security?.score ?? '—'}<sup>/100</sup></strong><em>{verifiedControls} controls host-verified</em></div></article>
            <article><span className="metric-icon amber">⇄</span><div><small>VERIFIED RUNS</small><strong>{overview?.transactions_verified ?? '—'}</strong><em>{latest ? `latest ${formatTime(latest.completed_at_ms)}` : 'waiting for telemetry'}</em></div></article>
          </section>

          <div className="dashboard-grid">
            <section className="panel topology-panel navigable-section" id="topology" tabIndex={-1}>
              <div className="panel-heading topology-heading">
                <div><span className="section-kicker">LIVE TRUST GRAPH</span><h2>Scalable network topology</h2></div>
                <span className="live-badge"><i /> {topology?.sensor_nodes ?? 0} AUTHENTICATED</span>
              </div>
              <div className="scale-control" aria-label="Network scale controls">
                <label htmlFor="node-count">Sensor nodes <strong>{desiredNodeCount}</strong></label>
                <input
                  id="node-count"
                  type="range"
                  min="2"
                  max={topology?.capacity ?? 63}
                  value={desiredNodeCount}
                  onChange={(event) => setDesiredNodeCount(Number(event.target.value))}
                />
                <div className="scale-presets" aria-label="Scale presets">
                  {[16, 32, 63].map((count) => (
                    <button key={count} type="button" aria-pressed={desiredNodeCount === count} onClick={() => setDesiredNodeCount(count)}>{count}</button>
                  ))}
                </div>
                <button type="button" disabled={scaling || desiredNodeCount === topology?.sensor_nodes} onClick={() => void applyNetworkScale()}>
                  {scaling ? 'Scaling…' : 'Apply scale'}
                </button>
              </div>
              {scaleEvidence && (
                <output className="scale-evidence" aria-live="polite">
                  <strong>{scaleEvidence.sensor_nodes} nodes provisioned</strong>
                  <span>{scaleEvidence.encrypted_links} protected links</span>
                  <span>{scaleEvidence.topology_bytes.toLocaleString()} B topology</span>
                  <span>{scaleEvidence.provisioning_us.toLocaleString()} µs backend</span>
                </output>
              )}
              <div className="topology-canvas">
                <div className="mesh-glow" />
                {visibleTopologyNodes.map((node) => (
                  <article key={node.id} className={`network-node ${node.role} ${node.id}`}>
                    <div className="node-orbit"><span>{node.role === 'gateway' ? 'G' : node.id.slice(-2)}</span></div>
                    <div><small>{node.role}</small><strong>{node.label}</strong><p>{node.trust}</p><em><i /> {node.status}</em></div>
                  </article>
                ))}
              </div>
              <div className="topology-footer">
                <span><i className="legend sensor" /> Sensor node</span><span><i className="legend gateway" /> Gateway / aggregator</span><b>{topology?.links.length ?? 0} encrypted uplinks · capacity {topology?.capacity ?? 63}</b>
                <div className="topology-pages" aria-label="Topology pages">
                  <button type="button" disabled={topologyPage === 0} onClick={() => setTopologyPage((page) => page - 1)}>‹</button>
                  <span>{topologyPage + 1} / {topologyPages}</span>
                  <button type="button" disabled={topologyPage >= topologyPages - 1} onClick={() => setTopologyPage((page) => page + 1)}>›</button>
                </div>
              </div>
            </section>

            <section className="panel posture-panel navigable-section" id="security" tabIndex={-1}>
              <div className="panel-heading"><div><span className="section-kicker">DEFENCE LAYERS</span><h2>Security posture</h2></div><div className="score-ring" style={{ '--score': security?.score ?? 0 } as CSSProperties}><span>{security?.score ?? 0}</span></div></div>
              <div className="control-list">
                {(security?.controls ?? []).map((control) => (
                  <article key={control.id}>
                    <span className={`control-state ${control.status}`}>{control.status === 'verified' ? '✓' : '↗'}</span>
                    <div><strong>{control.label}</strong><p>{control.evidence}</p></div>
                    <small>{control.id}</small>
                  </article>
                ))}
              </div>
              <div className="boundary-note"><span>!</span><p>{security?.boundary ?? 'Loading assurance boundary…'}</p></div>
            </section>

            <section className="panel transaction-panel navigable-section" id="transaction" tabIndex={-1}>
              <div className="panel-heading"><div><span className="section-kicker">INTERACTIVE EXPERIMENT</span><h2>Secure transaction lab</h2></div><span className="suite-chip">SUITE 0x01</span></div>
              <div className="reading-grid">
                {readings.map((reading, sensor) => (
                  <fieldset key={sensor}>
                    <legend><span>{sensor + 1}</span> Sensor {sensor + 1} witness</legend>
                    <label>Dimension α<input type="number" min="0" max="65000" value={reading[0]} onChange={(event) => updateReading(sensor, 0, Number(event.target.value))} /></label>
                    <label>Dimension β<input type="number" min="0" max="65000" value={reading[1]} onChange={(event) => updateReading(sensor, 1, Number(event.target.value))} /></label>
                  </fieldset>
                ))}
              </div>
              <div className="aggregate-card">
                <div><small>PRIVATE AGGREGATE</small><strong>{latest ? `[ ${latest.aggregate.join('  ·  ')} ]` : '[ — · — ]'}</strong><p>Only the verified sum is released by the gateway.</p></div>
                <div className="bar-chart" aria-label="Aggregate dimensions">
                  {(latest?.aggregate ?? [0, 0]).map((value, index) => <span key={index} style={{ height: `${Math.max(8, value / aggregateMax * 100)}%` }}><i>{value}</i></span>)}
                </div>
              </div>
              <div className="proof-row">
                <span className={latest?.tamper_rejected ? 'passed' : ''}><i>{latest?.tamper_rejected ? '✓' : '·'}</i>Tamper rejected</span>
                <span className={latest?.replay_rejected ? 'passed' : ''}><i>{latest?.replay_rejected ? '✓' : '·'}</i>Replay rejected</span>
                <span className={latest?.verified_witnesses === 5 ? 'passed' : ''}><i>{latest?.verified_witnesses === 5 ? '✓' : '·'}</i>{latest?.verified_witnesses ?? 0} witnesses</span>
              </div>
            </section>

            <section className="panel flow-panel">
              <div className="panel-heading"><div><span className="section-kicker">PROTOCOL TRACE</span><h2>Authenticated flow</h2></div><span className="duration">{latest?.duration_ms ?? '—'} ms</span></div>
              <div className="flow-list">
                {(latest?.stages ?? []).map((stage, index) => (
                  <article key={stage.code}>
                    <div className="flow-line"><span>{stage.code}</span>{index < (latest?.stages.length ?? 0) - 1 && <i />}</div>
                    <div><strong>{stage.label}</strong><p>{stage.detail}</p></div>
                    <em>verified</em>
                  </article>
                ))}
                {!latest && <div className="empty-state">Run a transaction to inspect its M1–M4 trace.</div>}
              </div>
            </section>

            <section className="panel history-panel">
              <div className="panel-heading"><div><span className="section-kicker">EVIDENCE LOG</span><h2>Recent executions</h2></div><button className="text-button" onClick={() => void refreshActivity()}>Refresh ↻</button></div>
              <div className="history-list">
                {runs.slice(0, 6).map((run) => (
                  <article key={run.id}>
                    <span className="history-check">✓</span>
                    <div><strong>{run.id}</strong><p>{run.readings.map((reading) => reading.join('·')).join(' + ')}</p></div>
                    <b>[{run.aggregate.join(' · ')}]</b>
                    <time>{formatTime(run.completed_at_ms)}</time>
                  </article>
                ))}
              </div>
            </section>

            <section className="panel profile-panel">
              <div className="panel-heading"><div><span className="section-kicker">NORMATIVE PROFILE</span><h2>Deployment envelope</h2></div></div>
              <div className="profile-grid">
                <span><small>MEMBERS</small><strong>{config?.members ?? '—'}</strong></span>
                <span><small>THRESHOLD</small><strong>{config?.threshold ?? '—'}</strong></span>
                <span><small>DIMENSIONS</small><strong>{config?.dimensions ?? '—'}</strong></span>
                <span><small>EPOCH</small><strong>{config?.epoch_seconds ?? '—'}<em>s</em></strong></span>
              </div>
              <div className="embedded-line"><span>no_std core</span><b>{config?.embedded_limits.members ?? 64} nodes · {config?.embedded_limits.radio_frame_bytes ?? 128} B frames</b></div>
            </section>

            <section className="panel research-panel navigable-section" id="research" tabIndex={-1}>
              <div className="panel-heading research-heading">
                <div><span className="section-kicker">FALSIFIABLE EVIDENCE</span><h2>Doctoral research matrix</h2></div>
                <button type="button" className="benchmark-button" disabled={benchmarking} onClick={() => void executeResearchBenchmark()}>
                  {benchmarking ? 'Benchmarking…' : research ? 'Run again' : 'Run benchmark'}
                </button>
              </div>
              {!research ? (
                <div className="empty-state">Run the host suite to execute negative security cases, the five-witness PQ transaction, and 5/16/32/64-node scale trials.</div>
              ) : (
                <>
                  <div className="research-summary">
                    <span><small>SECURITY CASES</small><strong>{research.security_cases.filter((item) => item.passed).length}/{research.security_cases.length}</strong></span>
                    <span><small>PQ TRANSACTION</small><strong>{research.crypto_transaction_ms} ms</strong></span>
                    <span><small>WIRE REDUCTION</small><strong>{(research.wire.reduction_bps / 100).toFixed(1)}%</strong></span>
                    <span><small>WITNESSES</small><strong>{research.crypto_witnesses}</strong></span>
                  </div>
                  <div className="scale-table" role="table" aria-label="Aggregation scale benchmark">
                    <div role="row"><b>Nodes</b><b>Edges</b><b>Median</b><b>p95</b><b>State</b></div>
                    {research.scale.map((item) => (
                      <div role="row" key={item.members}>
                        <span>{item.members}</span><span>{item.pairwise_edges}</span>
                        <span>{(item.median_ns / 1_000_000).toFixed(3)} ms</span>
                        <span>{(item.p95_ns / 1_000_000).toFixed(3)} ms</span>
                        <span className={item.aggregate_correct ? 'evidence-pass' : 'evidence-fail'}>{item.aggregate_correct ? 'verified' : 'failed'}</span>
                      </div>
                    ))}
                  </div>
                  <div className="evidence-boundaries">
                    <article><strong>Host evidence</strong><p>Real ML-KEM, ML-DSA, Ascon, crash, malicious-input and constrained-wire paths executed.</p></article>
                    <article><strong>Physical evidence pending</strong><p>{research.physical.status}</p></article>
                  </div>
                </>
              )}
            </section>
          </div>
        </div>
      </main>
    </div>
  )
}

export default App
