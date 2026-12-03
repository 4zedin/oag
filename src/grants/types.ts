/**
 * Grant Store Types
 *
 * Defines the interface and types for the Grant Store.
 * The Grant Store manages the lifecycle of authorization grants.
 */

import { z } from 'zod';

import type {
  GrantId,
  ActionId,
  TenantId,
  PrincipalId,
  CanonicalPolicyId,
  ApprovalRequestId,
  SHA256Hex,
  ISODateTime,
  AuthorizationGrant,
} from '../types';

/**
 * Result of a grant consumption attempt.
 */
export const ConsumeResultSchema = z.object({
  success: z.boolean(),
  grant: z.custom<AuthorizationGrant>().nullable(),
  reason: z.enum([
    'SUCCESS',
    'NOT_FOUND',
    'ALREADY_CONSUMED',
    'EXPIRED',
    'VERSION_MISMATCH',
    'POLICY_CHANGED',
    'ACTION_DIGEST_MISMATCH',
    'KILL_SWITCH_ACTIVE',
  ]).optional(),
});
export type ConsumeResult = z.infer<typeof ConsumeResultSchema>;

/**
 * Grant creation parameters (internal use).
 */
export const GrantCreateParamsSchema = z.object({
  actionId: ActionIdSchema,
  tenantId: TenantIdSchema,
  principalId: PrincipalIdSchema,
  canonicalActionDigest: SHA256HexSchema,
  canonicalPolicyId: CanonicalPolicyIdSchema,
  policyHash: SHA256HexSchema,
  evaluationResultDigest: SHA256HexSchema,
  riskAssessmentDigest: SHA256HexSchema.optional(),
  approvalRequestId: ApprovalRequestIdSchema.optional(),
  decision: z.literal('ALLOW'),
  expiresAt: ISODateTimeSchema,
  idempotencyKey: z.string().max(128).optional(),
  metadata: z.record(z.unknown()).optional(),
});
export type GrantCreateParams = z.infer<typeof GrantCreateParamsSchema>;

// Re-export schemas from types for use here
import {
  ActionIdSchema,
  TenantIdSchema,
  PrincipalIdSchema,
  CanonicalPolicyIdSchema,
  ApprovalRequestIdSchema,
  SHA256HexSchema,
  ISODateTimeSchema,
} from '../types';

/**
 * Grant Store interface.
 * Implementations must provide atomic operations for grant lifecycle management.
 */
export interface GrantStore {
  /**
   * Create a new grant.
   * @param params Grant creation parameters
   * @returns The created grant
   */
  create(params: GrantCreateParams): Promise<AuthorizationGrant>;

  /**
   * Get a grant by ID.
   * @param grantId Grant identifier
   * @returns The grant or null if not found
   */
  get(grantId: GrantId): Promise<AuthorizationGrant | null>;

  /**
   * Atomically consume a grant (Compare-And-Swap).
   * Only succeeds if grant exists, is not consumed, not expired, and version matches.
   * @param grantId Grant identifier
   * @param expectedVersion Expected version for CAS
   * @returns Consumption result with grant if successful
   */
  consume(grantId: GrantId, expectedVersion: number): Promise<ConsumeResult>;

  /**
   * Find grants by action ID.
   * @param actionId Action identifier
   * @returns Array of grants for the action
   */
  findByAction(actionId: ActionId): Promise<AuthorizationGrant[]>;

  /**
   * Find grants by tenant and principal.
   * @param tenantId Tenant identifier
   * @param principalId Principal identifier
   * @returns Array of grants for the principal
   */
  findByPrincipal(tenantId: TenantId, principalId: PrincipalId): Promise<AuthorizationGrant[]>;

  /**
   * Find expired but unconsumed grants (for cleanup).
   * @param before Timestamp threshold
   * @returns Array of expired grants
   */
  findExpired(before: ISODateTime): Promise<AuthorizationGrant[]>;
}

/**
 * Grant Service - higher-level operations on grants.
 */
export class GrantService {
  constructor(private store: GrantStore) {}

  /**
   * Create a new grant after successful authorization.
   */
  async createGrant(params: GrantCreateParams): Promise<AuthorizationGrant> {
    // Check for existing grant with same action + digest (idempotency)
    const existing = await this.store.findByAction(params.actionId);
    const duplicate = existing.find(
      g => g.canonicalActionDigest === params.canonicalActionDigest &&
           g.canonicalPolicyId === params.canonicalPolicyId &&
           !g.consumed &&
           new Date(g.expiresAt) > new Date()
    );

    if (duplicate) {
      return duplicate;
    }

    return this.store.create(params);
  }

  /**
   * Consume a grant for execution (atomic CAS).
   */
  async consumeGrant(grantId: GrantId, expectedVersion: number): Promise<ConsumeResult> {
    return this.store.consume(grantId, expectedVersion);
  }

  /**
   * Get grant by ID.
   */
  async getGrant(grantId: GrantId): Promise<AuthorizationGrant | null> {
    return this.store.get(grantId);
  }

  /**
   * Find grants by action ID.
   */
  async findByAction(actionId: ActionId): Promise<AuthorizationGrant[]> {
    return this.store.findByAction(actionId);
  }

  /**
   * Find expired grants for cleanup.
   */
  async findExpiredGrants(): Promise<AuthorizationGrant[]> {
    return this.store.findExpired(new Date().toISOString() as ISODateTime);
  }
}

export default GrantService;