/**
 * In-Memory Idempotency Store Implementation
 *
 * In-memory implementation for development and testing.
 */

import { ulid } from 'ulid';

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

interface InternalIdempotencyRecord {
  idempotencyKey: string;
  scopeType: IdempotencyScope;
  tenantId: TenantId;
  principalId: PrincipalId;
  requestDigest: SHA256Hex;
  state: IdempotencyState;
  response: unknown | null;
  createdAt: ISODateTime;
  updatedAt: ISODateTime;
  expiresAt: ISODateTime;
  version: number;
}

export class InMemoryIdempotencyStore implements IdempotencyStore {
  private keys = new Map<string, InternalIdempotencyRecord>();

  private getCompositeKey(tenantId: TenantId, scope: IdempotencyScope, key: string): string {
    return `${tenantId}:${scope}:${key}`;
  }

  async reserve(
    key: string,
    scope: IdempotencyScope,
    tenantId: TenantId,
    principalId: PrincipalId,
    requestDigest: SHA256Hex,
    ttlSeconds: number = 86400
  ): Promise<ReserveResult> {
    const compositeKey = this.getCompositeKey(tenantId, scope, key);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString() as ISODateTime;

    const existing = this.keys.get(compositeKey);

    if (!existing) {
      const record: InternalIdempotencyRecord = {
        idempotencyKey: key,
        scopeType: scope,
        tenantId,
        principalId,
        requestDigest,
        state: 'IN_PROGRESS',
        response: null,
        createdAt: now.toISOString() as ISODateTime,
        updatedAt: now.toISOString() as ISODateTime,
        expiresAt,
        version: 0,
      };

      this.keys.set(compositeKey, record);

      return {
        acquired: true,
        existingState: 'IN_PROGRESS',
        existingDigest: requestDigest,
        existingResponse: null,
        version: 0,
      };
    }

    // Key exists - check if same digest
    if (existing.requestDigest === requestDigest) {
      // Same digest - replay
      if (existing.state === 'COMPLETED') {
        return {
          acquired: false,
          existingState: 'COMPLETED',
          existingDigest: existing.requestDigest,
          existingResponse: existing.response,
          version: existing.version,
        };
      }

      if (existing.state === 'FAILED') {
        // Allow retry - reset to IN_PROGRESS
        existing.state = 'IN_PROGRESS';
        existing.response = null;
        existing.updatedAt = new Date().toISOString() as ISODateTime;
        existing.version += 1;

        return {
          acquired: true,
          existingState: 'IN_PROGRESS',
          existingDigest: existing.requestDigest,
          existingResponse: null,
          version: existing.version,
        };
      }

      // IN_PROGRESS - return existing
      return {
        acquired: false,
        existingState: existing.state,
        existingDigest: existing.requestDigest,
        existingResponse: existing.response,
        version: existing.version,
      };
    }

    // Different digest - reject
    return {
      acquired: false,
      existingState: existing.state,
      existingDigest: existing.requestDigest,
      existingResponse: existing.response,
      version: existing.version,
    };
  }

  async complete(
    key: string,
    scope: IdempotencyScope,
    tenantId: TenantId,
    expectedVersion: number,
    state: 'COMPLETED' | 'FAILED',
    response: unknown
  ): Promise<boolean> {
    const compositeKey = this.getCompositeKey(tenantId, scope, key);
    const existing = this.keys.get(compositeKey);

    if (!existing) return false;
    if (existing.version !== expectedVersion) return false;

    existing.state = state;
    existing.response = response;
    existing.version += 1;
    existing.updatedAt = new Date().toISOString() as ISODateTime;

    return true;
  }

  async retry(
    key: string,
    scope: IdempotencyScope,
    tenantId: TenantId,
    expectedVersion: number,
    newRequestDigest: SHA256Hex
  ): Promise<boolean> {
    const compositeKey = this.getCompositeKey(tenantId, scope, key);
    const existing = this.keys.get(compositeKey);

    if (!existing) return false;
    if (existing.version !== expectedVersion) return false;
    if (existing.state !== 'FAILED') return false;

    existing.state = 'IN_PROGRESS';
    existing.requestDigest = newRequestDigest;
    existing.response = null;
    existing.version += 1;
    existing.updatedAt = new Date().toISOString() as ISODateTime;

    return true;
  }

  async get(key: string, scope: IdempotencyScope, tenantId: TenantId): Promise<IdempotencyRecord | null> {
    const compositeKey = this.getCompositeKey(tenantId, scope, key);
    const existing = this.keys.get(compositeKey);

    if (!existing) return null;

    return {
      idempotencyKey: existing.idempotencyKey,
      scopeType: existing.scopeType,
      tenantId: existing.tenantId,
      principalId: existing.principalId,
      requestDigest: existing.requestDigest,
      state: existing.state,
      response: existing.response,
      createdAt: existing.createdAt,
      updatedAt: existing.updatedAt,
      expiresAt: existing.expiresAt,
      version: existing.version,
    };
  }

  async cleanupExpired(before: ISODateTime): Promise<number> {
    const beforeDate = new Date(before);
    let deleted = 0;

    for (const [key, record] of this.keys.entries()) {
      if (new Date(record.expiresAt) < beforeDate) {
        this.keys.delete(key);
        deleted++;
      }
    }

    return deleted;
  }

  clear(): void {
    this.keys.clear();
  }
}