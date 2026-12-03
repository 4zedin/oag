/**
 * Unit tests for Canonicalization
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { ulid } from 'ulid';

import {
  computePolicyHash,
  verifyPolicyHash,
  canonicalizePolicy,
  resolveCanonicalPolicy,
  InMemoryPolicyStore,
  CanonicalizationService,
} from '../../src/canonicalization';

import type { Policy, CanonicalPolicy, PolicyId, TenantId, PrincipalId, CanonicalPolicyId } from '../../src/types';

const createPolicy = (overrides: Partial<Policy> = {}): Policy => ({
  policyId: ulid() as PolicyId,
  tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
  name: 'Test Policy',
  version: '1.0.0',
  description: 'Test policy',
  rules: [
    {
      ruleId: ulid(),
      name: 'Allow Finance',
      conditions: [
        { field: 'metadata.tags', operator: 'contains', value: 'finance' },
      ],
      decision: 'ALLOW',
      priority: 10,
    },
  ],
  createdAt: new Date().toISOString(),
  createdBy: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
  isActive: true,
  ...overrides,
});

describe('Canonicalization - Core Functions', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-01T12:00:00.000Z'));
  });

  describe('computePolicyHash', () => {
    it('produces deterministic hash for same policy', () => {
      const policy = createPolicy();
      const hash1 = computePolicyHash(policy);
      const hash2 = computePolicyHash(policy);
      expect(hash1).toBe(hash2);
      expect(hash1).toHaveLength(64); // SHA-256 hex
    });

    it('produces different hash for different policies', () => {
      const policy1 = createPolicy({ name: 'Policy 1' });
      const policy2 = createPolicy({ name: 'Policy 2' });
      expect(computePolicyHash(policy1)).not.toBe(computePolicyHash(policy2));
    });

    it('produces different hash for different rule sets', () => {
      const policy1 = createPolicy({
        rules: [{ ruleId: ulid(), name: 'Rule 1', conditions: [], decision: 'ALLOW', priority: 1 }],
      });
      const policy2 = createPolicy({
        rules: [{ ruleId: ulid(), name: 'Rule 2', conditions: [], decision: 'ALLOW', priority: 1 }],
      });
      expect(computePolicyHash(policy1)).not.toBe(computePolicyHash(policy2));
    });
  });

  describe('verifyPolicyHash', () => {
    it('verifies correct hash', () => {
      const policy = createPolicy();
      const hash = computePolicyHash(policy);
      const canonical = {
        canonicalPolicyId: ulid() as CanonicalPolicyId,
        policyId: policy.policyId,
        tenantId: policy.tenantId,
        canonicalizedAt: new Date().toISOString(),
        canonicalizedBy: policy.createdBy,
        policyHash: hash,
        policySnapshot: policy,
      } as CanonicalPolicy;

      expect(verifyPolicyHash(canonical)).toBe(true);
    });

    it('rejects incorrect hash', () => {
      const policy = createPolicy();
      const canonical = {
        canonicalPolicyId: ulid() as CanonicalPolicyId,
        policyId: policy.policyId,
        tenantId: policy.tenantId,
        canonicalizedAt: new Date().toISOString(),
        canonicalizedBy: policy.createdBy,
        policyHash: 'b'.repeat(64), // Wrong hash
        policySnapshot: policy,
      } as CanonicalPolicy;

      expect(verifyPolicyHash(canonical)).toBe(false);
    });
  });
});

describe('InMemoryPolicyStore', () => {
  let store: InMemoryPolicyStore;

  beforeEach(() => {
    store = new InMemoryPolicyStore();
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-01T12:00:00.000Z'));
  });

  it('stores and retrieves policies', async () => {
    const policy = createPolicy();
    store.setPolicy(policy);

    const retrieved = await store.getPolicy(policy.policyId, policy.tenantId);
    expect(retrieved).toEqual(policy);
  });

  it('returns null for non-existent policy', async () => {
    const result = await store.getPolicy(ulid() as PolicyId, '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId);
    expect(result).toBeNull();
  });

  it('stores and retrieves canonical policies', async () => {
    const policy = createPolicy();
    const canonical = {
      canonicalPolicyId: ulid() as CanonicalPolicyId,
      policyId: policy.policyId,
      tenantId: policy.tenantId,
      canonicalizedAt: new Date().toISOString(),
      canonicalizedBy: policy.createdBy,
      policyHash: computePolicyHash(policy),
      policySnapshot: policy,
    } as CanonicalPolicy;

    await store.saveCanonicalPolicy(canonical);
    const retrieved = await store.getCanonicalPolicy(canonical.canonicalPolicyId);
    expect(retrieved).toEqual(canonical);
  });

  it('returns latest canonical policy for a policy', async () => {
    const policy = createPolicy();
    store.setPolicy(policy);

    const canonical1 = {
      canonicalPolicyId: ulid() as CanonicalPolicyId,
      policyId: policy.policyId,
      tenantId: policy.tenantId,
      canonicalizedAt: '2026-12-01T10:00:00.000Z',
      canonicalizedBy: policy.createdBy,
      policyHash: computePolicyHash(policy),
      policySnapshot: policy,
    } as CanonicalPolicy;

    const canonical2 = {
      ...canonical1,
      canonicalPolicyId: ulid() as CanonicalPolicyId,
      canonicalizedAt: '2026-12-01T11:00:00.000Z', // Later
    } as CanonicalPolicy;

    await store.saveCanonicalPolicy(canonical1);
    await store.saveCanonicalPolicy(canonical2);

    const latest = await store.getLatestCanonicalPolicy(policy.policyId, policy.tenantId);
    expect(latest?.canonicalPolicyId).toBe(canonical2.canonicalPolicyId);
  });

  it('lists canonical policies in descending order', async () => {
    const policy = createPolicy();
    store.setPolicy(policy);

    const canonical1 = {
      canonicalPolicyId: ulid() as CanonicalPolicyId,
      policyId: policy.policyId,
      tenantId: policy.tenantId,
      canonicalizedAt: '2026-12-01T10:00:00.000Z',
      canonicalizedBy: policy.createdBy,
      policyHash: computePolicyHash(policy),
      policySnapshot: policy,
    } as CanonicalPolicy;

    const canonical2 = {
      ...canonical1,
      canonicalPolicyId: ulid() as CanonicalPolicyId,
      canonicalizedAt: '2026-12-01T11:00:00.000Z',
    } as CanonicalPolicy;

    await store.saveCanonicalPolicy(canonical1);
    await store.saveCanonicalPolicy(canonical2);

    const list = await store.listCanonicalPolicies(policy.policyId, policy.tenantId);
    expect(list).toHaveLength(2);
    expect(list[0].canonicalPolicyId).toBe(canonical2.canonicalPolicyId); // Latest first
    expect(list[1].canonicalPolicyId).toBe(canonical1.canonicalPolicyId);
  });
});

describe('CanonicalizationService', () => {
  let store: InMemoryPolicyStore;
  let service: CanonicalizationService;

  beforeEach(() => {
    store = new InMemoryPolicyStore();
    service = new CanonicalizationService(store);
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-01T12:00:00.000Z'));
  });

  it('canonicalizes a new policy', async () => {
    const policy = createPolicy();
    store.setPolicy(policy);

    const result = await service.canonicalize({
      policyId: policy.policyId,
      tenantId: policy.tenantId,
      canonicalizedBy: policy.createdBy,
    });

    expect(result.success).toBe(true);
    expect(result.canonicalPolicy).toBeDefined();
    expect(result.isNewVersion).toBe(true);
    expect(result.canonicalPolicy?.policyHash).toBe(computePolicyHash(policy));
  });

  it('returns existing canonical policy if unchanged', async () => {
    const policy = createPolicy();
    store.setPolicy(policy);

    // First canonicalization
    const result1 = await service.canonicalize({
      policyId: policy.policyId,
      tenantId: policy.tenantId,
      canonicalizedBy: policy.createdBy,
    });

    // Second canonicalization (no changes)
    const result2 = await service.canonicalize({
      policyId: policy.policyId,
      tenantId: policy.tenantId,
      canonicalizedBy: policy.createdBy,
    });

    expect(result1.success).toBe(true);
    expect(result2.success).toBe(true);
    expect(result1.isNewVersion).toBe(true);
    expect(result2.isNewVersion).toBe(false); // Same version
    expect(result2.canonicalPolicy?.canonicalPolicyId).toBe(result1.canonicalPolicy?.canonicalPolicyId);
  });

  it('creates new version when forceNewVersion is true', async () => {
    const policy = createPolicy();
    store.setPolicy(policy);

    const result1 = await service.canonicalize({
      policyId: policy.policyId,
      tenantId: policy.tenantId,
      canonicalizedBy: policy.createdBy,
    });

    const result2 = await service.canonicalize({
      policyId: policy.policyId,
      tenantId: policy.tenantId,
      canonicalizedBy: policy.createdBy,
      forceNewVersion: true,
    });

    expect(result1.isNewVersion).toBe(true);
    expect(result2.isNewVersion).toBe(true);
    expect(result2.canonicalPolicy?.canonicalPolicyId).not.toBe(result1.canonicalPolicy?.canonicalPolicyId);
  });

  it('fails for non-existent policy', async () => {
    const result = await service.canonicalize({
      policyId: ulid() as PolicyId,
      tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as TenantId,
      canonicalizedBy: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as PrincipalId,
    });

    expect(result.success).toBe(false);
    expect(result.error).toContain('not found');
  });

  it('fails for inactive policy', async () => {
    const policy = createPolicy({ isActive: false });
    store.setPolicy(policy);

    const result = await service.canonicalize({
      policyId: policy.policyId,
      tenantId: policy.tenantId,
      canonicalizedBy: policy.createdBy,
    });

    expect(result.success).toBe(false);
    expect(result.error).toContain('not active');
  });

  it('resolves canonical policy by ID', async () => {
    const policy = createPolicy();
    store.setPolicy(policy);

    const result = await service.canonicalize({
      policyId: policy.policyId,
      tenantId: policy.tenantId,
      canonicalizedBy: policy.createdBy,
    });

    const resolved = await service.resolve(
      result.canonicalPolicy!.canonicalPolicyId,
      policy.policyId,
      policy.tenantId
    );

    expect(resolved).toEqual(result.canonicalPolicy);
  });

  it('resolves latest canonical policy when ID not provided', async () => {
    const policy = createPolicy();
    store.setPolicy(policy);

    await service.canonicalize({
      policyId: policy.policyId,
      tenantId: policy.tenantId,
      canonicalizedBy: policy.createdBy,
    });

    const resolved = await service.resolve(
      undefined,
      policy.policyId,
      policy.tenantId
    );

    expect(resolved).toBeDefined();
  });

  it('verifies canonical policy integrity', async () => {
    const policy = createPolicy();
    store.setPolicy(policy);

    const result = await service.canonicalize({
      policyId: policy.policyId,
      tenantId: policy.tenantId,
      canonicalizedBy: policy.createdBy,
    });

    expect(service.verify(result.canonicalPolicy!)).toBe(true);
  });
});