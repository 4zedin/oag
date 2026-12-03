/**
 * Unit tests for Audit Ledger
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { ulid } from 'ulid';

import {
  computeEntryHash,
  createAuditEntry,
  InMemoryLedgerStore,
  AuditLedger,
} from '../../src/ledger';

import type { ChainedAuditEntry, TenantId, PrincipalId, ActionId, Decision, GrantId } from '../../src/types';

const createEntry = (overrides: Partial<ChainedAuditEntry> = {}): ChainedAuditEntry => ({
  entryId: ulid(),
  tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
  principalId: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
  actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAX' as ActionId,
  decision: 'ALLOW' as Decision,
  canonicalPolicyId: ulid() as any,
  evaluationResult: { decision: 'ALLOW', reason: 'Test', evaluatedAt: new Date().toISOString() },
  grantId: ulid() as GrantId,
  executed: false,
  executedAt: null,
  executionResult: null,
  createdAt: new Date().toISOString(),
  previousHash: undefined,
  entryHash: 'a'.repeat(64),
  ...overrides,
});

describe('Audit Ledger - Core Functions', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-01T12:00:00.000Z'));
  });

  describe('computeEntryHash', () => {
    it('produces deterministic hash', () => {
      const entry = createEntry({ previousHash: undefined });
      const { entryHash, ...entryWithoutHash } = entry;
      const hash1 = computeEntryHash(entryWithoutHash);
      const hash2 = computeEntryHash(entryWithoutHash);
      expect(hash1).toBe(hash2);
      expect(hash1).toHaveLength(64);
    });

    it('includes previousHash in computation', () => {
      const entry = createEntry({ previousHash: 'prev'.repeat(16) });
      const { entryHash, ...entryWithoutHash } = entry;
      const hashWithPrev = computeEntryHash(entryWithoutHash);

      const entryNoPrev = createEntry({ previousHash: undefined });
      const { entryHash: _, ...entryWithoutHashNoPrev } = entryNoPrev;
      const hashNoPrev = computeEntryHash(entryWithoutHashNoPrev);

      expect(hashWithPrev).not.toBe(hashNoPrev);
    });
  });

  describe('createAuditEntry', () => {
    it('creates entry with correct hash', () => {
      const entry = createAuditEntry({
        tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
        principalId: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
        actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAX' as ActionId,
        decision: 'ALLOW',
        previousHash: undefined,
      });

      expect(entry.entryId).toBeDefined();
      expect(entry.entryHash).toBeDefined();
      expect(entry.entryHash).toHaveLength(64);
      expect(entry.previousHash).toBeUndefined();
    });

    it('chains entries with previousHash', () => {
      const entry1 = createAuditEntry({
        tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
        principalId: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
        actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAX' as ActionId,
        decision: 'ALLOW',
        previousHash: undefined,
      });

      const entry2 = createAuditEntry({
        tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
        principalId: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
        actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAX' as ActionId,
        decision: 'DENY',
        previousHash: entry1.entryHash,
      });

      expect(entry2.previousHash).toBe(entry1.entryHash);
    });
  });
});

describe('InMemoryLedgerStore', () => {
  let store: InMemoryLedgerStore;

  beforeEach(() => {
    store = new InMemoryLedgerStore();
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-01T12:00:00.000Z'));
  });

  it('appends and retrieves entries', async () => {
    const entry = createEntry();
    await store.append(entry);

    const retrieved = await store.getEntry(entry.entryId);
    expect(retrieved).toEqual(entry);
  });

  it('queries entries with filters', async () => {
    const tenantId = '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId;
    const principalId = '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId;
    const actionId = '01ARZ3NDEKTSV4RRFFQ69G5FAX' as ActionId;

    const entry1 = createEntry({ tenantId, principalId, actionId, decision: 'ALLOW' });
    const entry2 = createEntry({ tenantId, principalId, actionId, decision: 'DENY' });
    const entry3 = createEntry({
      tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAY' as TenantId, // Different tenant
      principalId,
      actionId,
      decision: 'ALLOW',
    });

    await store.append(entry1);
    await store.append(entry2);
    await store.append(entry3);

    // Query by tenant
    const result = await store.query({ tenantId, limit: 10 });
    expect(result.entries).toHaveLength(2);
    expect(result.total).toBe(2);

    // Query by decision
    const allowResult = await store.query({ tenantId, decision: 'ALLOW', limit: 10 });
    expect(allowResult.entries).toHaveLength(1);
    expect(allowResult.entries[0].decision).toBe('ALLOW');
  });

  it('returns entries sorted by createdAt descending', async () => {
    const baseTime = '2026-12-01T10:00:00.000Z';

    const entry1 = createEntry({ createdAt: baseTime });
    vi.setSystemTime(new Date('2026-12-01T11:00:00.000Z'));
    const entry2 = createEntry({ createdAt: new Date().toISOString() });
    vi.setSystemTime(new Date('2026-12-01T12:00:00.000Z'));
    const entry3 = createEntry({ createdAt: new Date().toISOString() });

    await store.append(entry1);
    await store.append(entry2);
    await store.append(entry3);

    const result = await store.query({ limit: 10 });
    expect(result.entries[0].entryId).toBe(entry3.entryId); // Newest first
    expect(result.entries[1].entryId).toBe(entry2.entryId);
    expect(result.entries[2].entryId).toBe(entry1.entryId);
  });

  it('supports pagination', async () => {
    for (let i = 0; i < 5; i++) {
      await store.append(createEntry({ createdAt: `2026-12-01T1${i}:00:00.000Z` }));
    }

    const page1 = await store.query({ limit: 2, offset: 0 });
    expect(page1.entries).toHaveLength(2);
    expect(page1.hasMore).toBe(true);

    const page2 = await store.query({ limit: 2, offset: 2 });
    expect(page2.entries).toHaveLength(2);
    expect(page2.hasMore).toBe(true);

    const page3 = await store.query({ limit: 2, offset: 4 });
    expect(page3.entries).toHaveLength(1);
    expect(page3.hasMore).toBe(false);
  });

  it('gets latest entry for tenant', async () => {
    const tenantId = '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId;

    await store.append(createEntry({ tenantId, createdAt: '2026-12-01T10:00:00.000Z' }));
    await store.append(createEntry({ tenantId, createdAt: '2026-12-01T11:00:00.000Z' }));
    await store.append(createEntry({
      tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAY' as TenantId,
      createdAt: '2026-12-01T12:00:00.000Z',
    }));

    const latest = await store.getLatestEntry(tenantId);
    expect(latest?.createdAt).toBe('2026-12-01T11:00:00.000Z');
  });

  it('gets entries by actionId', async () => {
    const actionId = '01ARZ3NDEKTSV4RRFFQ69G5FAX' as ActionId;

    await store.append(createEntry({ actionId, decision: 'ALLOW' }));
    await store.append(createEntry({ actionId, decision: 'DENY' }));
    await store.append(createEntry({
      actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAY' as ActionId,
      decision: 'ALLOW',
    }));

    const entries = await store.getEntriesByAction(actionId);
    expect(entries).toHaveLength(2);
  });
});

describe('AuditLedger', () => {
  let store: InMemoryLedgerStore;
  let ledger: AuditLedger;

  beforeEach(() => {
    store = new InMemoryLedgerStore();
    ledger = new AuditLedger(store);
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-01T12:00:00.000Z'));
  });

  it('records decision and returns entry with hash', async () => {
    const entry = await ledger.recordDecision({
      tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
      principalId: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
      actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAX' as ActionId,
      decision: 'ALLOW',
      canonicalPolicyId: ulid() as any,
      evaluationResult: { decision: 'ALLOW', reason: 'Test', evaluatedAt: new Date().toISOString() },
    });

    expect(entry.entryId).toBeDefined();
    expect(entry.entryHash).toBeDefined();
    expect(entry.entryHash).toHaveLength(64);
    expect(entry.previousHash).toBeUndefined(); // First entry
  });

  it('chains entries correctly', async () => {
    const entry1 = await ledger.recordDecision({
      tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
      principalId: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
      actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAX' as ActionId,
      decision: 'ALLOW',
    });

    const entry2 = await ledger.recordDecision({
      tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
      principalId: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
      actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAY' as ActionId,
      decision: 'DENY',
    });

    expect(entry2.previousHash).toBe(entry1.entryHash);
  });

  it('verifies integrity of valid chain', async () => {
    await ledger.recordDecision({
      tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
      principalId: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
      actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAX' as ActionId,
      decision: 'ALLOW',
    });

    await ledger.recordDecision({
      tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
      principalId: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
      actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAY' as ActionId,
      decision: 'DENY',
    });

    const result = await ledger.verifyIntegrity();
    expect(result.valid).toBe(true);
    expect(result.verifiedEntries).toBe(2);
    expect(result.firstInvalidIndex).toBeNull();
  });

  it('detects tampered entry hash', async () => {
    await ledger.recordDecision({
      tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
      principalId: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
      actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAX' as ActionId,
      decision: 'ALLOW',
    });

    // Manually corrupt an entry in the store
    const entries = (store as any).entries;
    entries[0].decision = 'DENY'; // Change decision but not hash

    const result = await ledger.verifyIntegrity();
    expect(result.valid).toBe(false);
    expect(result.firstInvalidIndex).toBe(0);
    expect(result.error).toContain('hash mismatch');
  });

  it('detects broken chain', async () => {
    await ledger.recordDecision({
      tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
      principalId: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
      actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAX' as ActionId,
      decision: 'ALLOW',
    });

    await ledger.recordDecision({
      tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
      principalId: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
      actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAY' as ActionId,
      decision: 'DENY',
    });

    // Break the chain
    const entries = (store as any).entries;
    entries[1].previousHash = 'broken'.repeat(10);

    const result = await ledger.verifyIntegrity();
    expect(result.valid).toBe(false);
    expect(result.firstInvalidIndex).toBe(1);
    expect(result.error).toContain('hash mismatch');
  });
});