// Types and data hooks for public anchoring (kept apart from components for Fast Refresh).

import { useApi } from '../hooks';

export interface AnchorStatus {
  enabled: boolean;
  reason?: string;
  connected?: boolean;
  chainId?: number | null;
  localChain?: boolean;
  contract?: string;
  account?: string | null;
  balance?: string | null;
  intervalMs?: number;
  depth?: number;
  explorerUrl?: string | null;
  lastError?: string | null;
  lastTickAt?: number | null;
}

export interface AnchorRecord {
  blockHash: string;
  height: number;
  status: 'pending' | 'confirmed' | 'failed';
  txHash: string | null;
  blockNumber: number | null;
  submitter: string | null;
  own: boolean;
  submitterName?: string | null;
  matchesLocal?: boolean;
  chainId: number;
  contract: string;
  anchoredAt: number;
}

export interface AnchorIntegrity {
  status: 'ok' | 'mismatch' | 'unverified' | 'disabled';
  checked: number;
  matched: number;
  ahead: number;
  ignored?: number;
  mismatches: { height: number; anchoredHash: string; localHash: string | null; txHash: string | null }[];
}

export interface AnchorOverview {
  status: AnchorStatus;
  anchors: AnchorRecord[];
  total: number;
  latest: AnchorRecord | null;
  integrity: AnchorIntegrity;
}

export interface OnChainCheck {
  blockHash: string;
  chainId: number;
  contract: string;
  onChain: { exists: boolean; height?: number; timestamp?: number; submitter?: string };
  local: { index: number; hash: string } | null;
  match: boolean;
}

export function useAnchorOverview(limit = 8) {
  return useApi<{ data: AnchorOverview }>(`/anchors?limit=${limit}`);
}

/** Highest ledger height committed on-chain, or null when nothing trustworthy is anchored. */
export function anchoredHeight(overview: AnchorOverview | undefined | null) {
  if (!overview?.status.enabled || !overview.latest || overview.integrity.status === 'mismatch') return null;
  return overview.latest.height;
}

