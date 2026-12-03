/**
 * In-Memory Grant Store Implementation
 *
 * In-memory implementation of GrantStore for development and testing.
 * Not suitable for production use.
 */

import { ulid } from 'ulid';

import type {
  AuthorizationGrant,
  GrantId,
  ActionId,
  TenantId,
  PrincipalId,
  ConsumeResult,
  ISODateTime,
  GrantCreateParams,
  CanonicalPolicyId,
  SHA256Hex,
} from '../types';

import type { GrantStore } from '../types';

interface InternalGrant extends AuthorizationGrant {
  version: number;
  updatedAt: ISODateTime;
  idempotencyKey?: string | undefined;
}

export class InMemoryGrantStore implements GrantStore {
  private grants = new Map<string, InternalGrant>();
  private grantsByAction = new Map<string, Set<string>>();
  private grantsByPrincipal = new Map<string, Set<string>>();

  async create(params: GrantCreateParams): Promise<AuthorizationGrant> {
    const now = new Date().toISOString() as ISODateTime;
    const grant: InternalGrant = {
      grantId: ulid() as GrantId,
      actionId: params.actionId,
      tenantId: params.tenantId,
      principalId: params.principalId,
      canonicalActionDigest: params.canonicalActionDigest,
      canonicalPolicyId: params.canonicalPolicyId,
      policyHash: params.policyHash,
      evaluationResultDigest: params.evaluationResultDigest,
      riskAssessmentDigest: params.riskAssessmentDigest,
      approvalRequestId: params.approvalRequestId,
      decision: params.decision,
      issuedAt: now,
      expiresAt: params.expiresAt,
      consumedAt: null,
      consumed: false,
      version: 0,
      idempotencyKey: params.idempotencyKey,
      metadata: params.metadata,
      createdAt: now,
      updatedAt: now,
    };

    this.grants.set(grant.grantId, grant);

    // Index by action
    if (!this.grantsByAction.has(params.actionId)) {
      this.grantsByAction.set(params.actionId, new Set());
    }
    this.grantsByAction.get(params.actionId)!.add(grant.grantId);

    // Index by principal
    const principalKey = `${params.tenantId}:${params.principalId}`;
    if (!this.grantsByPrincipal.has(principalKey)) {
      this.grantsByPrincipal.set(principalKey, new Set());
    }
    this.grantsByPrincipal.get(principalKey)!.add(grant.grantId);

    return grant;
  }

  async get(grantId: GrantId): Promise<AuthorizationGrant | null> {
    return this.grants.get(grantId) ?? null;
  }

  async consume(grantId: GrantId, expectedVersion: number): Promise<ConsumeResult> {
    const grant = this.grants.get(grantId);

    if (!grant) {
      return { success: false, grant: null, reason: 'NOT_FOUND' };
    }

    if (grant.consumed) {
      return { success: false, grant: null, reason: 'ALREADY_CONSUMED' };
    }

    if (new Date(grant.expiresAt) <= new Date()) {
      return { success: false, grant: null, reason: 'EXPIRED' };
    }

    if (grant.version !== expectedVersion) {
      return { success: false, grant: null, reason: 'VERSION_MISMATCH' };
    }

    // Atomic CAS update
    grant.consumed = true;
    grant.consumedAt = new Date().toISOString() as ISODateTime;
    grant.version += 1;
    grant.updatedAt = new Date().toISOString() as ISODateTime;

    this.grants.set(grantId, grant);

    return { success: true, grant };
  }

  async findByAction(actionId: ActionId): Promise<AuthorizationGrant[]> {
    const grantIds = this.grantsByAction.get(actionId);
    if (!grantIds) return [];

    const grants: AuthorizationGrant[] = [];
    for (const id of grantIds) {
      const grant = this.grants.get(id);
      if (grant) grants.push(grant);
    }
    return grants;
  }

  async findByPrincipal(tenantId: TenantId, principalId: PrincipalId): Promise<AuthorizationGrant[]> {
    const principalKey = `${tenantId}:${principalId}`;
    const grantIds = this.grantsByPrincipal.get(principalKey);
    if (!grantIds) return [];

    const grants: AuthorizationGrant[] = [];
    for (const id of grantIds) {
      const grant = this.grants.get(id);
      if (grant) grants.push(grant);
    }
    return grants;
  }

  async findExpired(before: ISODateTime): Promise<AuthorizationGrant[]> {
    const expired: AuthorizationGrant[] = [];
    const beforeDate = new Date(before);

    for (const grant of this.grants.values()) {
      if (!grant.consumed && new Date(grant.expiresAt) < beforeDate) {
        expired.push(grant);
      }
    }
    return expired;
  }

  clear(): void {
    this.grants.clear();
    this.grantsByAction.clear();
    this.grantsByPrincipal.clear();
  }
}