const API_BASE = import.meta.env.VITE_API_BASE ?? '/api/v1'

export interface DemoStage {
  code: string
  label: string
  detail: string
  status: string
}

export interface DemoRun {
  id: string
  completed_at_ms: number
  duration_ms: number
  status: string
  readings: Array<[number, number]>
  aggregate: [number, number]
  encrypted_frame_bytes: number[]
  kem_ciphertext_bytes: number[]
  authenticated_joins: number
  verified_witnesses: number
  survivor_bitmap: number
  replay_rejected: boolean
  tamper_rejected: boolean
  rekey_generation: number
  stages: DemoStage[]
}

export interface Health {
  status: string
  service: string
  version: string
  runtime: string
  crypto_profile: string
  uptime_seconds: number
}

export interface Overview {
  network_status: string
  assurance: string
  sensor_nodes: number
  gateway_nodes: number
  transactions_verified: number
  suite: string
  transport: string
  last_run: DemoRun | null
}

export interface TopologyNode {
  id: string
  label: string
  role: 'sensor' | 'gateway'
  status: string
  trust: string
  detail: string
}

export interface TopologyLink {
  source: string
  target: string
  channel: string
  protection: string
  status: string
}

export interface Topology {
  nodes: TopologyNode[]
  links: TopologyLink[]
  sensor_nodes: number
  gateway_nodes: number
  capacity: number
}

export interface ScaleProfile {
  sensor_nodes: number
  gateway_nodes: number
  encrypted_links: number
  capacity: number
  topology_bytes: number
  provisioning_us: number
}

export interface SecurityControl {
  id: string
  label: string
  status: 'verified' | 'wired'
  evidence: string
}

export interface SecurityPosture {
  score: number
  profile: string
  boundary: string
  controls: SecurityControl[]
}

export interface GarudaConfig {
  cluster_id: number
  members: number
  threshold: number
  dimensions: number
  epoch_seconds: number
  rekey_epochs: number
  max_quantized: number
  embedded_limits: {
    members: number
    dimensions: number
    fragments: number
    fragment_bytes: number
    radio_frame_bytes: number
  }
}

interface ApiErrorEnvelope {
  error?: { code?: string; message?: string }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      Accept: 'application/json',
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...init?.headers,
    },
  })
  if (!response.ok) {
    const detail = (await response.json().catch(() => ({}))) as ApiErrorEnvelope
    throw new Error(detail.error?.message ?? `Gateway request failed (${response.status})`)
  }
  return response.json() as Promise<T>
}

export const api = {
  health: () => request<Health>('/health'),
  overview: () => request<Overview>('/overview'),
  topology: () => request<Topology>('/topology'),
  scaleNetwork: (sensorNodes: number) =>
    request<ScaleProfile>('/network/scale', {
      method: 'POST',
      body: JSON.stringify({ sensor_nodes: sensorNodes }),
    }),
  security: () => request<SecurityPosture>('/security'),
  config: () => request<GarudaConfig>('/config'),
  runs: () => request<DemoRun[]>('/runs'),
  runDemo: (readings: Array<[number, number]>) =>
    request<DemoRun>('/demo/run', {
      method: 'POST',
      body: JSON.stringify({ readings }),
    }),
}
