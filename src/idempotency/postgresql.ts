/**
 * PostgreSQL Idempotency Store Implementation
 *
 * PostgreSQL implementation using the validated schema.
 */

import type {
  IdempotencyStore,
  ReserveResult,
  IdempotencyScope,
  IdempotencyState,
  IdempotencyRecord,
  SHA256Hex,
  TenantId,
  PrincipalId,
  ISODateTime,
} from '../types';

export class PostgresIdempotencyStore implements IdempotencyStore {
  constructor(private pool: any) {}

  private getClient(): any {
    return this.pool;
  }

  async reserve(
    key: string,
    scope: IdempotencyScope,
    tenantId: TenantId,
    principalId: PrincipalId,
    requestDigest: SHA256Hex,
    ttlSeconds: number = 86400
  ): Promise<ReserveResult> {
    const client = this.getClient();
    const vExpiresAt = new Date(Date.now() + ttlSeconds * 1000);

    try {
      const result = await client.query(
        `INSERT INTO idempotency_keys (
          idempotency_key, scope_type, tenant_id, principal_id,
          request_digest, state, expires_at
        ) VALUES ($1, $2, $3, $4, $5, 'IN_PROGRESS', $6)
        ON CONFLICT (tenant_id, scope_type, idempotency_key) DO NOTHING
        RETURNING true AS acquired, state AS existing_state, request_digest AS existing_digest, response AS existing_response, version`,
        [key, scope, tenantId, principalId, requestDigest, vExpiresAt]
      );

      if (result.rowCount > 0) {
        const row = result.rows[0];
        return {
          acquired: true,
          existingState: row.existing_state,
          existingDigest: row.existing_digest,
          existingResponse: row.existing_response,
          version: row.version,
        };
      }

      // Conflict - read existing
      const existing = await client.query(
        `SELECT state, request_digest, response, version
         FROM idempotency_keys
         WHERE tenant_id = $1 AND scope_type = $2 AND idempotency_key = $3`,
        [tenantId, scope, key]
      );

      if (existing.rows.length === 0) {
        return {
          acquired: false,
          existingState: undefined,
          existingDigest: undefined,
          existingResponse: undefined,
          version: 0,
        };
      }

      const row = existing.rows[0];
      return {
        acquired: false,
        existingState: row.state as IdempotencyState,
        existingDigest: row.request_digest,
        existingResponse: row.response,
        version: row.version,
      };
    } catch (error: any) {
      return {
        acquired: false,
        existingState: undefined,
        existingDigest: undefined,
        existingResponse: undefined,
        version: 0,
      };
    }
  }

  async complete(
    key: string,
    scope: IdempotencyScope,
    tenantId: TenantId,
    expectedVersion: number,
    state: 'COMPLETED' | 'FAILED',
    response: unknown
  ): Promise<boolean> {
    const client = this.getClient();

    try {
      const result = await client.query(
        `UPDATE idempotency_keys
         SET state = $1, response = $2, version = version + 1, updated_at = now()
         WHERE tenant_id = $3 AND scope_type = $4 AND idempotency_key = $5 AND version = $6
         RETURNING 1`,
        [state, response, tenantId, scope, key, expectedVersion]
      );

      return result.rowCount > 0;
    } catch (error) {
      return false;
    }
  }

  async retry(
    key: string,
    scope: IdempotencyScope,
    tenantId: TenantId,
    expectedVersion: number,
    newRequestDigest: SHA256Hex
  ): Promise<boolean> {
    const client = this.getClient();

    try {
      // Use FOR UPDATE SKIP LOCKED to prevent concurrent retries
      const selectResult = await client.query(
        `SELECT state, version
         FROM idempotency_keys
         WHERE tenant_id = $1 AND scope_type = $2 AND idempotency_key = $3
         FOR UPDATE SKIP LOCKED`,
        [tenantId, scope, key]
      );

      if (selectResult.rows.length === 0) return false;

      const row = selectResult.rows[0];
      if (row.state !== 'FAILED') return false;
      if (row.version !== expectedVersion) return false;

      const updateResult = await client.query(
        `UPDATE idempotency_keys
         SET state = 'IN_PROGRESS', request_digest = $1, response = NULL, version = version + 1, updated_at = now()
         WHERE tenant_id = $2 AND scope_type = $3 AND idempotency_key = $4 AND version = $5
         RETURNING 1`,
        [newRequestDigest, tenantId, scope, key, expectedVersion]
      );

      return updateResult.rowCount > 0;
    } catch (error) {
      return false;
    }
  }

  async get(key: string, scope: IdempotencyScope, tenantId: TenantId): Promise<IdempotencyRecord | null> {
    const client = this.getClient();

    const result = await client.query(
      `SELECT idempotency_key, scope_type, tenant_id, principal_id, request_digest,
              state, response, created_at, updated_at, expires_at, version
       FROM idempotency_keys
       WHERE tenant_id = $1 AND scope_type = $2 AND idempotency_key = $3`,
      [tenantId, scope, key]
    );

    if (result.rows.length === 0) return null;

    const row = result.rows[0];
    return {
      idempotencyKey: row.idempotency_key,
      scopeType: row.scope_type,
      tenantId: row.tenant_id,
      principalId: row.principal_id,
      requestDigest: row.request_digest,
      state: row.state,
      response: row.response,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      expiresAt: row.expires_at,
      version: row.version,
    };
  }

  async cleanupExpired(before: ISODateTime): Promise<number> {
    const client = this.getClient();

    const result = await client.query(
      `DELETE FROM idempotency_keys
       WHERE expires_at < $1
       RETURNING 1`,
      [before]
    );

    return result.rowCount ?? 0;
  }
}

export default PostgresIdempotencyStore;