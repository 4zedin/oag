/**
 * Idempotency Types
 *
 * Defines the types and interfaces for the Idempotency Store.
 * Supports two scopes: AUTHORIZATION and EXECUTION.
 */

import { z } from 'zod';

import type { UUID, SHA256Hex, ISODateTime, TenantId, PrincipalId } from '../types';

export const IdempotencyScopeSchema = z.enum(['AUTHORIZATION', 'EXECUTION']);
export type IdempotencyScope = z.infer<typeof IdempotencyScopeSchema>;

export const IdempotencyStateSchema = z.enum(['IN_PROGRESS', 'COMPLETED', 'FAILED']);
export type IdempotencyState = z.infer<typeof IdempotencyStateSchema>;

export const IdempotencyRecordSchema = z.object({
  idempotencyKey: z.string().min(1).max(128),
  scopeType: IdempotencyScopeSchema,
  tenantId: TenantIdSchema,
  principalId: PrincipalIdSchema,
  requestDigest: SHA256HexSchema,
  state: IdempotencyStateSchema.default('IN_PROGRESS'),
  response: z.unknown().nullable(),
  createdAt: ISODateTimeSchema,
  updatedAt: ISODateTimeSchema,
  expiresAt: ISODateTimeSchema,
  version: z.number().int().nonnegative().default(0),
});
export type IdempotencyRecord = z.infer<typeof IdempotencyRecordSchema>;

export const ReserveResultSchema = z.object({
  acquired: z.boolean(),
  existingState: IdempotencyStateSchema.optional(),
  existingDigest: SHA256HexSchema.optional(),
  existingResponse: z.unknown().nullable().optional(),
  version: z.number().int().nonnegative().optional(),
});
export type ReserveResult = z.infer<typeof ReserveResultSchema>;

export interface IdempotencyStore {
  /**
   * Reserve an idempotency key (atomic reservation).
   * Returns the reserved record or existing record if key exists.
   */
  reserve(
    key: string,
    scope: IdempotencyScope,
    tenantId: TenantId,
    principalId: PrincipalId,
    requestDigest: SHA256Hex,
    ttlSeconds: number
  ): Promise<ReserveResult>;

  /**
   * Complete an idempotency reservation (CAS by version).
   * @returns true if successful, false if version mismatch or not found
   */
  complete(
    key: string,
    scope: IdempotencyScope,
    tenantId: TenantId,
    expectedVersion: number,
    state: 'COMPLETED' | 'FAILED',
    response: unknown
  ): Promise<boolean>;

  /**
   * Retry a failed idempotency key (atomic retry with lock).
   * Uses SELECT FOR UPDATE SKIP LOCKED to prevent concurrent retries.
   * @returns true if retry was initiated, false if not in FAILED state or version mismatch
   */
  retry(
    key: string,
    scope: IdempotencyScope,
    tenantId: TenantId,
    expectedVersion: number,
    newRequestDigest: SHA256Hex
  ): Promise<boolean>;

  /**
   * Get idempotency record by key.
   */
  get(key: string, scope: IdempotencyScope, tenantId: TenantId): Promise<IdempotencyRecord | null>;

  /**
   * Clean up expired idempotency keys.
   * @param before Timestamp threshold
   * @returns Number of deleted records
   */
  cleanupExpired(before: ISODateTime): Promise<number>;
}

export interface IdempotencyService {
  reserve(
    key: string,
    scope: 'AUTHORIZATION' | 'EXECUTION',
    tenantId: string,
    principalId: string,
    payload: Record<string, unknown>,
    ttlSeconds?: number
  ): Promise<{ acquired: boolean; existingResponse?: unknown }>;

  complete(
    key: string,
    scope: 'AUTHORIZATION' | 'EXECUTION',
    tenantId: string,
    version: number,
    state: 'COMPLETED' | 'FAILED',
    response: unknown
  ): Promise<boolean>;

  retry(
    key: string,
    scope: 'AUTHORIZATION' | 'EXECUTION',
    tenantId: string,
    version: number,
    payload: Record<string, unknown>
  ): Promise<boolean>;
}

// Re-export from core types
import {
  TenantIdSchema,
  PrincipalIdSchema,
  SHA256HexSchema,
  ISODateTimeSchema,
} from '../types';

export function computeRequestDigest(
  scope: 'AUTHORIZATION' | 'EXECUTION',
  payload: Record<string, unknown>,
  tenantId: string,
  principalId: string
): string {
  const crypto = require('crypto');
  const canonical = {
    scope,
    tenantId,
    principalId,
    ...payload,
  };
  // Sort keys for deterministic canonicalization
  const sortedKeys = Object.keys(canonical).sort();
  const canonicalStr = '{' + sortedKeys.map(k => JSON.stringify(k) + ':' + JSON.stringify((canonical as any)[k])).join(',') + '}';
  const hash = crypto.createHash('sha256').update(canonicalStr).digest('hex');
  return hash;
}

export default {
  computeRequestDigest,
};