/**
 * Audit Ledger - Immutable Decision Log
 *
 * Every authorization decision is recorded in the audit ledger.
 * Entries are append-only, tamper-evident, and provide full traceability.
 */

import { z } from 'zod';
import { ulid } from 'ulid';
import { createHash } from 'crypto';

import type {
  AuditEntry,
  TenantId,
  PrincipalId,
  ActionId,
  Decision,
  EvaluationResult,
  AuthorizationGrant,
  CanonicalPolicyId,
  GrantId,
} from '../types';

/**
 * Ledger entry with cryptographic chaining for tamper evidence.
 */
export const ChainedAuditEntrySchema = z.object({
  entryId: z.string().ulid(),
  tenantId: z.string().ulid(),
  principalId: z.string().ulid(),
  actionId: z.string().ulid(),
  decision: z.enum(['ALLOW', 'DENY', 'REQUIRES_APPROVAL', 'UNKNOWN']),
  canonicalPolicyId: z.string().ulid().optional(),
  evaluationResult: z.unknown().optional(),
  grantId: z.string().ulid().optional(),
  executed: z.boolean().default(false),
  executedAt: z.string().datetime().nullable(),
  executionResult: z.unknown().nullable(),
  createdAt: z.string().datetime(),
  // Cryptographic chaining
  previousHash: z.string().length(64).optional(), // SHA-256 hex
  entryHash: z.string().length(64), // SHA-256 hex of this entry
});
export type ChainedAuditEntry = z.infer<typeof ChainedAuditEntrySchema>;

/**
 * Ledger query parameters.
 */
export const LedgerQuerySchema = z.object({
  tenantId: z.string().ulid().optional(),
  principalId: z.string().ulid().optional(),
  actionId: z.string().ulid().optional(),
  decision: z.enum(['ALLOW', 'DENY', 'REQUIRES_APPROVAL', 'UNKNOWN']).optional(),
  from: z.string().datetime().optional(),
  to: z.string().datetime().optional(),
  limit: z.number().int().positive().max(1000).default(100),
  offset: z.number().int().nonnegative().default(0),
});
export type LedgerQuery = z.infer<typeof LedgerQuerySchema>;

/**
 * Ledger query result.
 */
export const LedgerQueryResultSchema = z.object({
  entries: z.array(ChainedAuditEntrySchema),
  total: z.number().int().nonnegative(),
  hasMore: z.boolean(),
});
export type LedgerQueryResult = z.infer<typeof LedgerQueryResultSchema>;

/**
 * Ledger integrity verification result.
 */
export const IntegrityResultSchema = z.object({
  valid: z.boolean(),
  verifiedEntries: z.number().int().nonnegative(),
  firstInvalidIndex: z.number().int().nullable(),
  error: z.string().optional(),
});
export type IntegrityResult = z.infer<typeof IntegrityResultSchema>;

/**
 * Compute hash of a ledger entry (excluding the entryHash itself).
 */
export function computeEntryHash(entry: Omit<ChainedAuditEntry, 'entryHash'>): string {
  const hashInput = JSON.stringify(entry, (_, v) => v);
  return createHash('sha256').update(hashInput).digest('hex');
}

/**
 * Create a new chained audit entry.
 */
export function createAuditEntry(
  params: Omit<AuditEntry, 'entryId' | 'createdAt'> & { previousHash?: string }
): ChainedAuditEntry {
  const baseEntry: Omit<ChainedAuditEntry, 'entryHash'> = {
    entryId: ulid(),
    tenantId: params.tenantId,
    principalId: params.principalId,
    actionId: params.actionId,
    decision: params.decision,
    canonicalPolicyId: params.canonicalPolicyId,
    evaluationResult: params.evaluationResult,
    grantId: params.grantId,
    executed: params.executed ?? false,
    executedAt: params.executedAt ?? null,
    executionResult: params.executionResult ?? null,
    createdAt: new Date().toISOString(),
    previousHash: params.previousHash,
  };

  return {
    ...baseEntry,
    entryHash: computeEntryHash(baseEntry),
  };
}

/**
 * Ledger storage interface.
 */
export interface LedgerStore {
  append(entry: ChainedAuditEntry): Promise<void>;
  query(query: LedgerQuery): Promise<LedgerQueryResult>;
  getEntry(entryId: string): Promise<ChainedAuditEntry | null>;
  getLatestEntry(tenantId?: TenantId): Promise<ChainedAuditEntry | null>;
  getEntriesByAction(actionId: ActionId): Promise<ChainedAuditEntry[]>;
  verifyIntegrity(tenantId?: TenantId): Promise<IntegrityResult>;
  getEntryCount(tenantId?: TenantId): Promise<number>;
}

/**
 * In-memory ledger store for development/testing.
 */
export class InMemoryLedgerStore implements LedgerStore {
  private entries: ChainedAuditEntry[] = [];
  private entriesByAction = new Map<string, ChainedAuditEntry[]>();

  async append(entry: ChainedAuditEntry): Promise<void> {
    this.entries.push(entry);

    // Index by actionId
    if (!this.entriesByAction.has(entry.actionId)) {
      this.entriesByAction.set(entry.actionId, []);
    }
    this.entriesByAction.get(entry.actionId)!.push(entry);
  }

  async query(query: LedgerQuery): Promise<LedgerQueryResult> {
    let filtered = this.entries;

    if (query.tenantId) {
      filtered = filtered.filter(e => e.tenantId === query.tenantId);
    }
    if (query.principalId) {
      filtered = filtered.filter(e => e.principalId === query.principalId);
    }
    if (query.actionId) {
      filtered = filtered.filter(e => e.actionId === query.actionId);
    }
    if (query.decision) {
      filtered = filtered.filter(e => e.decision === query.decision);
    }
    if (query.from) {
      filtered = filtered.filter(e => e.createdAt >= query.from!);
    }
    if (query.to) {
      filtered = filtered.filter(e => e.createdAt <= query.to!);
    }

    // Sort by createdAt descending (newest first)
    filtered.sort((a, b) => b.createdAt.localeCompare(a.createdAt));

    const total = filtered.length;
    const offset = query.offset ?? 0;
    const limit = query.limit ?? 100;
    const entries = filtered.slice(offset, offset + limit);

    return {
      entries,
      total,
      hasMore: offset + limit < total,
    };
  }

  async getEntry(entryId: string): Promise<ChainedAuditEntry | null> {
    return this.entries.find(e => e.entryId === entryId) ?? null;
  }

  async getLatestEntry(tenantId?: TenantId): Promise<ChainedAuditEntry | null> {
    let filtered = this.entries;
    if (tenantId) {
      filtered = filtered.filter(e => e.tenantId === tenantId);
    }
    if (filtered.length === 0) return null;

    return filtered.reduce((latest, current) =>
      current.createdAt > latest.createdAt ? current : latest
    );
  }

  async getEntriesByAction(actionId: ActionId): Promise<ChainedAuditEntry[]> {
    return this.entriesByAction.get(actionId) ?? [];
  }

  async verifyIntegrity(tenantId?: TenantId): Promise<IntegrityResult> {
    let filtered: ChainedAuditEntry[] = this.entries;
    if (tenantId) {
      filtered = filtered.filter(e => e.tenantId === tenantId);
    }

    // Sort by createdAt ascending for chain verification
    filtered.sort((a, b) => a.createdAt.localeCompare(b.createdAt));

    let previousHash: string | undefined;

    for (let i = 0; i < filtered.length; i++) {
      const entry = filtered[i];

      // Verify entry hash
      const { entryHash, ...entryWithoutHash } = entry;
      const computedHash = computeEntryHash(entryWithoutHash);

      if (computedHash !== entryHash) {
        return {
          valid: false,
          verifiedEntries: i,
          firstInvalidIndex: i,
          error: `Entry ${entry.entryId} hash mismatch`,
        };
      }

      // Verify chain linkage
      if (entry.previousHash !== previousHash) {
        return {
          valid: false,
          verifiedEntries: i,
          firstInvalidIndex: i,
          error: `Entry ${entry.entryId} chain broken: expected previousHash ${previousHash}, got ${entry.previousHash}`,
        };
      }

      previousHash = entryHash;
    }

    return {
      valid: true,
      verifiedEntries: filtered.length,
      firstInvalidIndex: null,
    };
  }

  async getEntryCount(tenantId?: TenantId): Promise<number> {
    if (tenantId) {
      return this.entries.filter(e => e.tenantId === tenantId).length;
    }
    return this.entries.length;
  }

  clear(): void {
    this.entries = [];
    this.entriesByAction.clear();
  }
}

/**
 * Audit Ledger service - main interface.
 */
export class AuditLedger {
  constructor(private store: LedgerStore) {}

  /**
   * Record an authorization decision.
   * Returns the created entry with its hash.
   */
  async recordDecision(params: Omit<AuditEntry, 'entryId' | 'createdAt'>): Promise<ChainedAuditEntry> {
    // Get previous entry for chaining
    const previous = await this.store.getLatestEntry(params.tenantId);
    const previousHash = previous?.entryHash;

    const entry = createAuditEntry({ ...params, previousHash });
    await this.store.append(entry);
    return entry;
  }

  /**
   * Record execution of an authorized action.
   */
  async recordExecution(
    grantId: GrantId,
    actionId: ActionId,
    executionResult: unknown
  ): Promise<ChainedAuditEntry | null> {
    const entries = await this.store.getEntriesByAction(actionId);
    const grantEntry = entries.find(e => e.grantId === grantId);

    if (!grantEntry) return null;

    const updatedEntry = createAuditEntry({
      tenantId: grantEntry.tenantId,
      principalId: grantEntry.principalId,
      actionId: grantEntry.actionId,
      decision: grantEntry.decision,
      canonicalPolicyId: grantEntry.canonicalPolicyId,
      evaluationResult: grantEntry.evaluationResult,
      grantId: grantEntry.grantId,
      executed: true,
      executedAt: new Date().toISOString(),
      executionResult,
      previousHash: grantEntry.previousHash, // Preserve chain
    });

    // In a real implementation, we'd update the entry
    // For now, append a new execution record
    await this.store.append(updatedEntry);
    return updatedEntry;
  }

  /**
   * Query the ledger.
   */
  async query(query: LedgerQuery): Promise<LedgerQueryResult> {
    return this.store.query(query);
  }

  /**
   * Verify ledger integrity.
   */
  async verifyIntegrity(tenantId?: TenantId): Promise<IntegrityResult> {
    return this.store.verifyIntegrity(tenantId);
  }

  /**
   * Get entry by ID.
   */
  async getEntry(entryId: string): Promise<ChainedAuditEntry | null> {
    return this.store.getEntry(entryId);
  }

  /**
   * Get all entries for a specific action.
   */
  async getActionHistory(actionId: ActionId): Promise<ChainedAuditEntry[]> {
    return this.store.getEntriesByAction(actionId);
  }
}

// Singleton for development
export const ledgerStore = new InMemoryLedgerStore();
export const auditLedger = new AuditLedger(ledgerStore);

export default auditLedger;