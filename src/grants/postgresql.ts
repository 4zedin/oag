/**
 * PostgreSQL Grant Store Implementation
 *
 * PostgreSQL implementation of GrantStore using the validated schema.
 */

import type { PoolClient, QueryResult } from 'pg';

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
import { PostgresPool } from '../persistence/postgresql';

export class PostgresGrantStore implements GrantStore {
  constructor(private pool: PostgresPool) {}

  private getClient(): any {
    return this.pool;
  }

  async create(params: GrantCreateParams): Promise<AuthorizationGrant> {
    const client = this.getClient();

    const result = await client.query(
      `INSERT INTO grants (
        action_id, tenant_id, principal_id, canonical_action_digest,
        canonical_policy_id, policy_hash, evaluation_result_digest,
        risk_assessment_digest, approval_request_id, decision,
        expires_at, idempotency_key, metadata
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
      RETURNING grant_id, action_id, tenant_id, principal_id, canonical_action_digest,
                canonical_policy_id, policy_hash, evaluation_result_digest,
                risk_assessment_digest, approval_request_id, decision,
                issued_at, expires_at, consumed, consumed_at, version,
                idempotency_key, metadata, created_at, updated_at`,
      [
        params.actionId,
        params.tenantId,
        params.principalId,
        params.canonicalActionDigest,
        params.canonicalPolicyId,
        params.policyHash,
        params.evaluationResultDigest,
        params.riskAssessmentDigest ?? null,
        params.approvalRequestId ?? null,
        params.decision,
        params.expiresAt,
        params.idempotencyKey ?? null,
        params.metadata ?? null,
      ]
    );

    return this.mapRowToGrant(result.rows[0]);
  }

  async get(grantId: GrantId): Promise<AuthorizationGrant | null> {
    const client = this.getClient();

    const result = await client.query(
      `SELECT grant_id, action_id, tenant_id, principal_id, canonical_action_digest,
              canonical_policy_id, policy_hash, evaluation_result_digest,
              risk_assessment_digest, approval_request_id, decision,
              issued_at, expires_at, consumed, consumed_at, version,
              idempotency_key, metadata, created_at, updated_at
       FROM grants
       WHERE grant_id = $1`,
      [grantId]
    );

    if (result.rows.length === 0) return null;
    return this.mapRowToGrant(result.rows[0]);
  }

  async consume(grantId: GrantId, expectedVersion: number): Promise<ConsumeResult> {
    const client = this.getClient();

    try {
      // Use FOR SHARE to lock the grant row
      const grantResult = await client.query(
        `SELECT version, expires_at, consumed, tenant_id, principal_id,
                action_id, policy_hash, canonical_action_digest
         FROM grants
         WHERE grant_id = $1
         FOR SHARE`,
        [grantId]
      );

      if (grantResult.rows.length === 0) {
        return { success: false, grant: null, reason: 'NOT_FOUND' };
      }

      const grant = grantResult.rows[0];

      if (grant.consumed) {
        return { success: false, grant: null, reason: 'ALREADY_CONSUMED' };
      }

      if (new Date(grant.expires_at) <= new Date()) {
        return { success: false, grant: null, reason: 'EXPIRED' };
      }

      if (grant.version !== expectedVersion) {
        return { success: false, grant: null, reason: 'VERSION_MISMATCH' };
      }

      // Atomic CAS: consume grant
      const consumeResult = await client.query(
        `UPDATE grants
         SET consumed = true, consumed_at = now(), version = version + 1, updated_at = now()
         WHERE grant_id = $1 AND consumed = false AND version = $2
         RETURNING version`,
        [grantId, expectedVersion]
      );

      if (consumeResult.rowCount === 0) {
        return { success: false, grant: null, reason: 'VERSION_MISMATCH' };
      }

      // Return updated grant
      const updatedGrant = await this.get(grantId);
      return { success: true, grant: updatedGrant };
    } catch (error: any) {
      return { success: false, grant: null, reason: error.message };
    }
  }

  async findByAction(actionId: ActionId): Promise<AuthorizationGrant[]> {
    const client = this.getClient();

    const result = await client.query(
      `SELECT grant_id, action_id, tenant_id, principal_id, canonical_action_digest,
              canonical_policy_id, policy_hash, evaluation_result_digest,
              risk_assessment_digest, approval_request_id, decision,
              issued_at, expires_at, consumed, consumed_at, version,
              idempotency_key, metadata, created_at, updated_at
       FROM grants
       WHERE action_id = $1
       ORDER BY created_at DESC`,
      [actionId]
    );

    return result.rows.map((row: any) => this.mapRowToGrant(row));
  }

  async findByPrincipal(tenantId: TenantId, principalId: PrincipalId): Promise<AuthorizationGrant[]> {
    const client = this.getClient();

    const result = await client.query(
      `SELECT grant_id, action_id, tenant_id, principal_id, canonical_action_digest,
              canonical_policy_id, policy_hash, evaluation_result_digest,
              risk_assessment_digest, approval_request_id, decision,
              issued_at, expires_at, consumed, consumed_at, version,
              idempotency_key, metadata, created_at, updated_at
       FROM grants
       WHERE tenant_id = $1 AND principal_id = $2
       ORDER BY created_at DESC`,
      [tenantId, principalId]
    );

    return result.rows.map((row: any) => this.mapRowToGrant(row));
  }

  async findExpired(before: ISODateTime): Promise<AuthorizationGrant[]> {
    const client = this.getClient();

    const result = await client.query(
      `SELECT grant_id, action_id, tenant_id, principal_id, canonical_action_digest,
              canonical_policy_id, policy_hash, evaluation_result_digest,
              risk_assessment_digest, approval_request_id, decision,
              issued_at, expires_at, consumed, consumed_at, version,
              idempotency_key, metadata, created_at, updated_at
       FROM grants
       WHERE consumed = false AND expires_at < $1
       ORDER BY expires_at ASC`,
      [before]
    );

    return result.rows.map((row: any) => this.mapRowToGrant(row));
  }

  private mapRowToGrant(row: any): AuthorizationGrant {
    return {
      grantId: row.grant_id,
      actionId: row.action_id,
      tenantId: row.tenant_id,
      principalId: row.principal_id,
      canonicalActionDigest: row.canonical_action_digest,
      canonicalPolicyId: row.canonical_policy_id,
      policyHash: row.policy_hash,
      evaluationResultDigest: row.evaluation_result_digest,
      riskAssessmentDigest: row.risk_assessment_digest,
      approvalRequestId: row.approval_request_id,
      decision: row.decision,
      issuedAt: row.issued_at,
      expiresAt: row.expires_at,
      consumed: row.consumed,
      consumedAt: row.consumed_at,
      version: row.version,
      idempotencyKey: row.idempotency_key,
      metadata: row.metadata,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }
}

export default PostgresGrantStore;