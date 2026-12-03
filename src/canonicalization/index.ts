/**
 * Canonicalization - Versioned, Immutable Policy Snapshots
 *
 * Once a policy is canonicalized, it becomes immutable.
 * New versions create new canonical policies; old ones are never modified.
 * This ensures deterministic evaluation over time.
 */

import { z } from 'zod';
import { ulid } from 'ulid';
import { createHash } from 'crypto';

import type {
  Policy,
  CanonicalPolicy,
  CanonicalPolicyId,
  PolicyId,
  TenantId,
  PrincipalId,
} from '../types';

import {
  PolicyIdSchema,
  TenantIdSchema,
  PrincipalIdSchema,
} from '../types';

/**
 * Canonicalization request.
 */
export const CanonicalizationRequestSchema = z.object({
  policyId: PolicyIdSchema,
  tenantId: TenantIdSchema,
  canonicalizedBy: PrincipalIdSchema,
  forceNewVersion: z.boolean().default(false),
});
export type CanonicalizationRequest = z.infer<typeof CanonicalizationRequestSchema>;

/**
 * Canonicalization result.
 */
export const CanonicalizationResultSchema = z.object({
  success: z.boolean(),
  canonicalPolicy: z.custom<CanonicalPolicy>().optional(),
  error: z.string().optional(),
  isNewVersion: z.boolean().default(false),
});
export type CanonicalizationResult = z.infer<typeof CanonicalizationResultSchema>;

/**
 * Policy store interface for canonicalization.
 * In production, this would be a database.
 */
export interface PolicyStore {
  getPolicy(policyId: PolicyId, tenantId: TenantId): Promise<Policy | null>;
  getCanonicalPolicy(canonicalPolicyId: CanonicalPolicyId): Promise<CanonicalPolicy | null>;
  getLatestCanonicalPolicy(policyId: PolicyId, tenantId: TenantId): Promise<CanonicalPolicy | null>;
  saveCanonicalPolicy(canonical: CanonicalPolicy): Promise<void>;
  listCanonicalPolicies(policyId: PolicyId, tenantId: TenantId): Promise<CanonicalPolicy[]>;
}

/**
 * In-memory policy store for development/testing.
 */
export class InMemoryPolicyStore implements PolicyStore {
  private policies = new Map<string, Policy>();
  private canonicalPolicies = new Map<string, CanonicalPolicy>();
  private policyToCanonical = new Map<string, Set<string>>(); // policyId -> Set<canonicalPolicyId>

  async getPolicy(policyId: PolicyId, tenantId: TenantId): Promise<Policy | null> {
    const key = `${tenantId}:${policyId}`;
    return this.policies.get(key) ?? null;
  }

  async getCanonicalPolicy(canonicalPolicyId: CanonicalPolicyId): Promise<CanonicalPolicy | null> {
    return this.canonicalPolicies.get(canonicalPolicyId) ?? null;
  }

  async getLatestCanonicalPolicy(policyId: PolicyId, tenantId: TenantId): Promise<CanonicalPolicy | null> {
    const key = `${tenantId}:${policyId}`;
    const canonicalIds = this.policyToCanonical.get(key);
    if (!canonicalIds || canonicalIds.size === 0) return null;

    let latest: CanonicalPolicy | null = null;
    for (const id of canonicalIds) {
      const canonical = this.canonicalPolicies.get(id);
      if (canonical && (!latest || canonical.canonicalizedAt > latest.canonicalizedAt)) {
        latest = canonical;
      }
    }
    return latest;
  }

  async saveCanonicalPolicy(canonical: CanonicalPolicy): Promise<void> {
    this.canonicalPolicies.set(canonical.canonicalPolicyId, canonical);

    const key = `${canonical.tenantId}:${canonical.policyId}`;
    if (!this.policyToCanonical.has(key)) {
      this.policyToCanonical.set(key, new Set());
    }
    this.policyToCanonical.get(key)!.add(canonical.canonicalPolicyId);
  }

  async listCanonicalPolicies(policyId: PolicyId, tenantId: TenantId): Promise<CanonicalPolicy[]> {
    const key = `${tenantId}:${policyId}`;
    const canonicalIds = this.policyToCanonical.get(key);
    if (!canonicalIds) return [];

    const results: CanonicalPolicy[] = [];
    for (const id of canonicalIds) {
      const canonical = this.canonicalPolicies.get(id);
      if (canonical) results.push(canonical);
    }

    return results.sort((a, b) => b.canonicalizedAt.localeCompare(a.canonicalizedAt));
  }

  // Helper for testing
  setPolicy(policy: Policy): void {
    const key = `${policy.tenantId}:${policy.policyId}`;
    this.policies.set(key, policy);
  }

  clear(): void {
    this.policies.clear();
    this.canonicalPolicies.clear();
    this.policyToCanonical.clear();
  }
}

/**
 * Compute SHA-256 hash of a policy snapshot for integrity verification.
 */
export function computePolicyHash(policy: Policy): string {
  // Create a deterministic string representation
  const canonicalString = JSON.stringify({
    policyId: policy.policyId,
    tenantId: policy.tenantId,
    name: policy.name,
    version: policy.version,
    description: policy.description,
    rules: policy.rules,
    createdAt: policy.createdAt,
    createdBy: policy.createdBy,
    isActive: policy.isActive,
  }, (_, v) => v); // Ensure consistent ordering

  return createHash('sha256').update(canonicalString).digest('hex');
}

/**
 * Verify policy hash matches the canonical policy snapshot.
 */
export function verifyPolicyHash(canonical: CanonicalPolicy): boolean {
  const computedHash = computePolicyHash(canonical.policySnapshot);
  return computedHash === canonical.policyHash;
}

/**
 * Canonicalize a policy - create an immutable, versioned snapshot.
 * This is the ONLY way to create a CanonicalPolicy.
 */
export async function canonicalizePolicy(
  request: CanonicalizationRequest,
  store: PolicyStore
): Promise<CanonicalizationResult> {
  // Fetch the source policy
  const policy = await store.getPolicy(request.policyId, request.tenantId);
  if (!policy) {
    return {
      success: false,
      isNewVersion: false,
      error: `Policy ${request.policyId} not found for tenant ${request.tenantId}`,
    };
  }

  if (!policy.isActive) {
    return {
      success: false,
      isNewVersion: false,
      error: `Policy ${request.policyId} is not active`,
    };
  }

  // Check if latest canonical version already matches this policy
  const latest = await store.getLatestCanonicalPolicy(request.policyId, request.tenantId);
  if (latest && !request.forceNewVersion) {
    const currentHash = computePolicyHash(policy);
    if (latest.policyHash === currentHash) {
      return {
        success: true,
        canonicalPolicy: latest,
        isNewVersion: false,
      };
    }
  }

  // Create new canonical policy
  const canonicalPolicy: CanonicalPolicy = {
    canonicalPolicyId: ulid() as CanonicalPolicyId,
    policyId: policy.policyId,
    tenantId: policy.tenantId,
    canonicalizedAt: new Date().toISOString(),
    canonicalizedBy: request.canonicalizedBy as PrincipalId,
    policyHash: computePolicyHash(policy),
    policySnapshot: policy,
  };

  // Verify hash integrity
  if (!verifyPolicyHash(canonicalPolicy)) {
    return {
      success: false,
      isNewVersion: false,
      error: 'Policy hash verification failed after canonicalization',
    };
  }

  // Store the canonical policy
  await store.saveCanonicalPolicy(canonicalPolicy);

  return {
    success: true,
    canonicalPolicy,
    isNewVersion: true,
  };
}

/**
 * Resolve a canonical policy for evaluation.
 * If canonicalPolicyId provided, use that exact version.
 * Otherwise, use the latest active canonical policy.
 */
export async function resolveCanonicalPolicy(
  canonicalPolicyId: CanonicalPolicyId | undefined,
  policyId: PolicyId,
  tenantId: TenantId,
  store: PolicyStore
): Promise<CanonicalPolicy | null> {
  if (canonicalPolicyId) {
    return store.getCanonicalPolicy(canonicalPolicyId);
  }
  return store.getLatestCanonicalPolicy(policyId, tenantId);
}

/**
 * Canonicalization service - main interface.
 */
export class CanonicalizationService {
  constructor(private store: PolicyStore) {}

  async canonicalize(request: CanonicalizationRequest): Promise<CanonicalizationResult> {
    return canonicalizePolicy(request, this.store);
  }

  async resolve(
    canonicalPolicyId: CanonicalPolicyId | undefined,
    policyId: PolicyId,
    tenantId: TenantId
  ): Promise<CanonicalPolicy | null> {
    return resolveCanonicalPolicy(canonicalPolicyId, policyId, tenantId, this.store);
  }

  async getHistory(policyId: PolicyId, tenantId: TenantId): Promise<CanonicalPolicy[]> {
    return this.store.listCanonicalPolicies(policyId, tenantId);
  }

  verify(canonical: CanonicalPolicy): boolean {
    return verifyPolicyHash(canonical);
  }
}

// Singleton for development
export const policyStore = new InMemoryPolicyStore();
export const canonicalizationService = new CanonicalizationService(policyStore);

export default canonicalizationService;