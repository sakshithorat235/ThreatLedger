export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';
export type Tlp = 'CLEAR' | 'GREEN' | 'AMBER' | 'RED';
export type Status = 'active' | 'verified' | 'disputed' | 'revoked' | 'expired';
export type Verdict = 'confirm' | 'dispute';

export interface User {
  id: string;
  name: string;
  email: string;
  role: 'analyst' | 'reviewer' | 'admin';
}

export interface NodeRef {
  nodeId: string;
  nodeName: string;
}

export interface Reporter extends NodeRef {
  author: string;
  txId: string;
  blockIndex: number | null;
  timestamp: number;
  severity: Severity;
  confidence: number;
  threatType: string;
  description: string;
  validDays?: number | null;
}

export interface Vote extends NodeRef {
  author: string;
  verdict: Verdict;
  comment: string;
  weight?: number;
  txId: string;
  blockIndex: number;
  timestamp: number;
}

export interface Indicator {
  key: string;
  scope: 'ledger' | 'private';
  type: string;
  value: string;
  threatType: string;
  severity: Severity;
  tlp: Tlp;
  confidence: number;
  score: number;
  status: Status;
  confirmations: number;
  disputes: number;
  weightedConfirmations?: number;
  weightedDisputes?: number;
  tags: string[];
  description: string;
  origin: NodeRef;
  reporters?: Reporter[];
  votes?: Vote[];
  revoked?: (NodeRef & { author: string; reason: string; timestamp: number }) | null;
  firstSeen: number;
  lastSeen: number;
  blockIndex: number | null;
  txId: string;
  // Encrypted TLP:AMBER: `unsealed` is true when this node is a recipient
  // and the contents were decrypted for this view.
  sealed?: boolean;
  unsealed?: boolean;
  unsealError?: string;
  recipients?: NodeRef[];
  // Expiry: score fades as the indicator ages; added by the API when read.
  baseScore?: number;
  freshness?: number;
  ttlDays?: number;
  lastActivity?: number;
  expiresAt?: number;
  expired?: boolean;
}

export interface PendingTx {
  txId: string;
  type: string;
  key: string;
  value?: string;
  timestamp: number;
}

export interface IndicatorList {
  data: Indicator[];
  total: number;
  page: number;
  pages: number;
  pending: PendingTx[];
}

export interface Provenance {
  txId: string;
  type: string;
  nodeName: string;
  nodeId: string;
  author: string;
  timestamp: number;
  blockIndex: number;
  blockHash: string;
  signatureValid: boolean;
  payload: Record<string, unknown>;
}

export interface IndicatorDetail {
  data: Indicator;
  provenance: Provenance[];
  permissions: { canVote: boolean; canRevoke: boolean; myVote: Verdict | null };
}

export interface IndicatorSummary {
  key: string;
  scope: 'ledger' | 'private';
  type: string;
  value: string;
  threatType: string;
  severity: Severity;
  tlp: Tlp;
  score: number;
  status: Status;
  origin: NodeRef;
  reporters: number;
  confirmations: number;
  disputes: number;
  lastSeen: number;
  expiresAt?: number;
  freshness?: number;
}

export interface LookupResult {
  checked: number;
  matched: number;
  expired?: number;
  invalid: number;
  results: { input: string; type: string | null; value: string | null; key: string | null; match: IndicatorSummary | null }[];
}

export interface Bucket {
  key: string;
  count: number;
}

export interface ActivityItem {
  txId: string;
  type: string;
  nodeName: string;
  author: string;
  timestamp: number;
  blockIndex: number;
  value?: string;
  indicatorType?: string;
  severity?: Severity;
  key?: string;
  verdict?: Verdict;
}

export interface Organisation {
  nodeId: string;
  name: string;
  reputation: number;
  voteWeight?: number;
  submissions: number;
  verified: number;
  confirmationsReceived: number;
  disputesReceived: number;
  corroborations: number;
  revoked: number;
  blocks: number;
  transactions: number;
  votesCast: number;
  lastBlockAt: number | null;
}

export interface Stats {
  totals: {
    indicators: number;
    verified: number;
    disputed: number;
    revoked: number;
    expired?: number;
    private: number;
    critical: number;
    blocks: number;
    pending: number;
    organisations: number;
    peersOnline: number;
    peersTotal: number;
    transactions14d: number;
  };
  bySeverity: Bucket[];
  byThreatType: Bucket[];
  byType: Bucket[];
  timeline: { day: string; submissions: number; votes: number }[];
  recent: ActivityItem[];
  top: (Pick<Indicator, 'key' | 'value' | 'type' | 'severity' | 'score' | 'status' | 'threatType'> & { reporters: number })[];
  organisations: Organisation[];
}

export interface BlockSummary {
  index: number;
  hash: string;
  prevHash: string;
  timestamp: number;
  merkleRoot: string;
  validator: { nodeId: string; name: string } | null;
  txCount: number;
  txTypes: string[];
}

export interface Tx {
  id: string;
  type: string;
  payload: Record<string, unknown>;
  origin: { nodeId: string; nodeName: string };
  author: { name: string; userId?: string };
  timestamp: number;
  signature: string;
  signatureValid: boolean;
}

export interface BlockDetail {
  data: Omit<BlockSummary, 'txCount' | 'txTypes'> & { signature: string | null; transactions: Tx[] };
  checks: { hashValid: boolean; merkleValid: boolean; signatureValid: boolean };
  isTip: boolean;
}

export interface Peer {
  url: string;
  nodeId?: string;
  name?: string;
  status: 'online' | 'offline' | 'unknown';
  height: number;
  tipHash: string | null;
  latencyMs: number | null;
  lastSeen: number | null;
  since?: number;
}

export interface NetworkInfo {
  self: {
    nodeId: string;
    name: string;
    url: string;
    publicKey: string;
    height: number;
    tipHash: string;
    pending: number;
    uptimeMs: number;
  };
  peers: Peer[];
  lastSync: { url: string; at: number; replaced: boolean; reason?: string } | null;
  organisations: Organisation[];
}

export interface NodeStatus {
  nodeId: string;
  name: string;
  url: string;
  height: number;
  peersOnline: number;
}
