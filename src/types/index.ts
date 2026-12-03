/**
 * Core type definitions for Open Action Governance (OAG)
 *
 * These types form the foundation of the authorization system,
 * separating intelligence (AI proposals) from authorization (policy decisions).
 */

import { z } from 'zod';
import { randomUUID } from 'crypto';

/**
 * Branded type utility for type-safe identifiers.
 */
export type Brand<T, B> = T & { __brand: B };

/**
 * SHA-256 hash as hex string (64 characters).
 */
export const SHA256HexSchema = z.string().length(64).regex(/^[a-f0-9]{64}$/);
export type SHA256Hex = z.infer<typeof SHA256HexSchema>;

/**
 * ISO 8601 datetime string.
 */
export const ISODateTimeSchema = z.string().datetime({ offset: true });
export type ISODateTime = z.infer<typeof ISODateTimeSchema>;

/**
 * UUID v4 string.
 */
export const UUIDSchema = z.string().uuid();
export type UUID = z.infer<typeof UUIDSchema>;

/**
 * Unique identifier for a tenant/organization.
 * Multi-tenant isolation is a core security principle.
 */
export const TenantIdSchema = z.string().ulid().brand('TenantId');
export type TenantId = z.infer<typeof TenantIdSchema>;

/**
 * Unique identifier for a principal (user, service, AI agent).
 */
export const PrincipalIdSchema = z.string().ulid().brand('PrincipalId');
export type PrincipalId = z.infer<typeof PrincipalIdSchema>;

/**
 * Unique identifier for an action/operation.
 */
export const ActionIdSchema = z.string().ulid().brand('ActionId');
export type ActionId = z.infer<typeof ActionIdSchema>;

/**
 * Unique identifier for a policy.
 */
export const PolicyIdSchema = z.string().ulid().brand('PolicyId');
export type PolicyId = z.infer<typeof PolicyIdSchema>;

/**
 * Unique identifier for an authorization grant.
 */
export const GrantIdSchema = z.string().ulid().brand('GrantId');
export type GrantId = z.infer<typeof GrantIdSchema>;

/**
 * Unique identifier for a canonicalized policy version.
 */
export const CanonicalPolicyIdSchema = z.string().ulid().brand('CanonicalPolicyId');
export type CanonicalPolicyId = z.infer<typeof CanonicalPolicyIdSchema>;

/**
 * Unique identifier for an approval request.
 */
export const ApprovalRequestIdSchema = z.string().ulid().brand('ApprovalRequestId');
export type ApprovalRequestId = z.infer<typeof ApprovalRequestIdSchema>;

/**
 * Decision rendered by the Policy Engine.
 * ALLOW: Action is authorized
 * DENY: Action is explicitly denied
 * REQUIRES_APPROVAL: Human approval required before execution
 * UNKNOWN: Policy engine cannot determine (fail-closed → treat as DENY)
 */
export const DecisionSchema = z.enum(['ALLOW', 'DENY', 'REQUIRES_APPROVAL', 'UNKNOWN']);
export type Decision = z.infer<typeof DecisionSchema>;

/**
 * Context provided during policy evaluation.
 * Contains all information needed for a deterministic decision.
 */
export const EvaluationContextSchema = z.object({
  tenantId: TenantIdSchema,
  principalId: PrincipalIdSchema,
  actionId: ActionIdSchema,
  resource: z.record(z.unknown()).optional(),
  metadata: z.record(z.unknown()).optional(),
  timestamp: z.string().datetime(),
  correlationId: z.string().uuid().optional(),
});
export type EvaluationContext = z.infer<typeof EvaluationContextSchema>;

/**
 * Result of a policy evaluation.
 */
export const EvaluationResultSchema = z.object({
  decision: DecisionSchema,
  policyId: PolicyIdSchema.optional(),
  canonicalPolicyId: CanonicalPolicyIdSchema.optional(),
  reason: z.string(),
  evaluatedAt: z.string().datetime(),
  expiresAt: z.string().datetime().optional(),
  metadata: z.record(z.unknown()).optional(),
});
export type EvaluationResult = z.infer<typeof EvaluationResultSchema>;

/**
 * An action proposed by an AI agent (or any proposer).
 * This is the INPUT to the authorization gateway.
 */
export const ProposedActionSchema = z.object({
  actionId: ActionIdSchema,
  tenantId: TenantIdSchema,
  principalId: PrincipalIdSchema,
  operation: z.string().min(1),
  targetResource: z.string().min(1),
  parameters: z.record(z.unknown()).optional(),
  proposedAt: z.string().datetime(),
  correlationId: z.string().uuid().optional(),
});
export type ProposedAction = z.infer<typeof ProposedActionSchema>;

/**
 * Authorization grant issued after successful evaluation.
 * Bounded, temporary, and atomically consumable.
 */
export const AuthorizationGrantSchema = z.object({
  grantId: GrantIdSchema,
  actionId: ActionIdSchema,
  tenantId: TenantIdSchema,
  principalId: PrincipalIdSchema,
  decision: DecisionSchema,
  canonicalPolicyId: CanonicalPolicyIdSchema,
  issuedAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
  consumedAt: z.string().datetime().nullable(),
  consumed: z.boolean(),
  version: z.number().int().nonnegative().default(0),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
  canonicalActionDigest: SHA256HexSchema.optional(),
  policyHash: SHA256HexSchema.optional(),
  evaluationResultDigest: SHA256HexSchema.optional(),
  riskAssessmentDigest: SHA256HexSchema.optional(),
  approvalRequestId: ApprovalRequestIdSchema.optional(),
  idempotencyKey: z.string().max(128).optional(),
  metadata: z.record(z.unknown()).optional(),
});
export type AuthorizationGrant = z.infer<typeof AuthorizationGrantSchema>;

/**
 * Policy definition (versioned and canonicalizable).
 */
export const PolicySchema = z.object({
  policyId: PolicyIdSchema,
  tenantId: TenantIdSchema,
  name: z.string().min(1).max(256),
  version: z.string().regex(/^\d+\.\d+\.\d+$/), // SemVer
  description: z.string().optional(),
  rules: z.array(z.unknown()), // Policy rule structure - defined in policy-engine
  createdAt: z.string().datetime(),
  createdBy: PrincipalIdSchema,
  isActive: z.boolean().default(true),
});
export type Policy = z.infer<typeof PolicySchema>;

/**
 * Canonicalized (immutable, versioned) policy.
 * Once canonicalized, never modified - only superseded by new versions.
 */
export const CanonicalPolicySchema = z.object({
  canonicalPolicyId: CanonicalPolicyIdSchema,
  policyId: PolicyIdSchema,
  tenantId: TenantIdSchema,
  canonicalizedAt: z.string().datetime(),
  canonicalizedBy: PrincipalIdSchema,
  policyHash: z.string().length(64), // SHA-256 hex
  policySnapshot: PolicySchema,
});
export type CanonicalPolicy = z.infer<typeof CanonicalPolicySchema>;

/**
 * Audit ledger entry - immutable record of every decision.
 */
export const AuditEntrySchema = z.object({
  entryId: z.string().ulid(),
  tenantId: TenantIdSchema,
  principalId: PrincipalIdSchema,
  actionId: ActionIdSchema,
  decision: DecisionSchema,
  canonicalPolicyId: CanonicalPolicyIdSchema.optional(),
  evaluationResult: EvaluationResultSchema.optional(),
  grantId: GrantIdSchema.optional(),
  executed: z.boolean().default(false),
  executedAt: z.string().datetime().nullable(),
  executionResult: z.unknown().nullable(),
  createdAt: z.string().datetime(),
});
export type AuditEntry = z.infer<typeof AuditEntrySchema>;

/**
 * Kill switch - emergency stop for a tenant or globally.
 */
export const KillSwitchSchema = z.object({
  killSwitchId: z.string().ulid(),
  tenantId: TenantIdSchema.nullable(), // null = global kill switch
  reason: z.string().min(1),
  activatedAt: z.string().datetime(),
  activatedBy: PrincipalIdSchema,
  isActive: z.boolean().default(true),
  deactivatedAt: z.string().datetime().nullable(),
  deactivatedBy: PrincipalIdSchema.nullable(),
});
export type KillSwitch = z.infer<typeof KillSwitchSchema>;

/**
 * Policy evaluation request (input to Policy Engine).
 */
export const EvaluationRequestSchema = z.object({
  context: EvaluationContextSchema,
  canonicalPolicyId: CanonicalPolicyIdSchema.optional(), // If omitted, resolve latest active
});
export type EvaluationRequest = z.infer<typeof EvaluationRequestSchema>;

/**
 * Authorization request (input to Authorization Gateway).
 */
export const AuthorizationRequestSchema = z.object({
  proposedAction: ProposedActionSchema,
  requireFreshEvaluation: z.boolean().default(true),
});
export type AuthorizationRequest = z.infer<typeof AuthorizationRequestSchema>;

/**
 * Authorization response (output from Authorization Gateway).
 */
export const AuthorizationResponseSchema = z.object({
  grant: AuthorizationGrantSchema.nullable(),
  evaluationResult: EvaluationResultSchema,
  requiresApproval: z.boolean(),
  approvalRequestId: z.string().ulid().nullable(),
});
export type AuthorizationResponse = z.infer<typeof AuthorizationResponseSchema>;

// Type guards
export function isAllowDecision(decision: Decision): decision is 'ALLOW' {
  return decision === 'ALLOW';
}

export function isDenyDecision(decision: Decision): decision is 'DENY' {
  return decision === 'DENY';
}

export function isRequiresApprovalDecision(decision: Decision): decision is 'REQUIRES_APPROVAL' {
  return decision === 'REQUIRES_APPROVAL';
}

export function isUnknownDecision(decision: Decision): decision is 'UNKNOWN' {
  return decision === 'UNKNOWN';
}

export function isTerminalDecision(decision: Decision): boolean {
  return decision === 'ALLOW' || decision === 'DENY';
}

export function isGrantConsumable(grant: AuthorizationGrant): boolean {
  return !grant.consumed && new Date(grant.expiresAt) > new Date();
}

/**
 * Generate a new UUID v4.
 */
export function generateUUID(): UUID {
  return randomUUID() as UUID;
}

/**
 * Generate a new ULID.
 */
export function generateULID(): string {
  const { ulid } = require('ulid');
  return ulid();
}

/**
 * Additional identifier types
 */
export const ExecutionIdSchema = z.string().ulid().brand('ExecutionId');
export type ExecutionId = z.infer<typeof ExecutionIdSchema>;

export const ExecutionStateSchema = z.enum(['PENDING', 'DISPATCHING', 'EXECUTING', 'COMPLETED', 'FAILED', 'UNKNOWN', 'CANCELLED']);
export type ExecutionState = z.infer<typeof ExecutionStateSchema>;

export const IdempotencyScopeSchema = z.enum(['AUTHORIZATION', 'EXECUTION']);
export type IdempotencyScope = z.infer<typeof IdempotencyScopeSchema>;

export const IdempotencyStateSchema = z.enum(['IN_PROGRESS', 'COMPLETED', 'FAILED']);
export type IdempotencyState = z.infer<typeof IdempotencyStateSchema>;

/**
 * ConsumeResult for grant consumption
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
 * Grant creation parameters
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

/**
 * Chained Audit Entry with cryptographic chaining
 */
export const ChainedAuditEntrySchema = z.object({
  entryId: z.string().ulid(),
  tenantId: TenantIdSchema,
  principalId: PrincipalIdSchema,
  actionId: ActionIdSchema,
  decision: DecisionSchema,
  canonicalPolicyId: CanonicalPolicyIdSchema.optional(),
  evaluationResult: EvaluationResultSchema.optional(),
  grantId: GrantIdSchema.optional(),
  executed: z.boolean().default(false),
  executedAt: z.string().datetime().nullable(),
  executionResult: z.unknown().nullable(),
  createdAt: z.string().datetime(),
  previousHash: z.string().length(64).optional(),
  entryHash: z.string().length(64),
});
export type ChainedAuditEntry = z.infer<typeof ChainedAuditEntrySchema>;

/**
 * Ledger query types
 */
export const LedgerQuerySchema = z.object({
  tenantId: TenantIdSchema.optional(),
  principalId: PrincipalIdSchema.optional(),
  actionId: ActionIdSchema.optional(),
  decision: DecisionSchema.optional(),
  from: z.string().datetime().optional(),
  to: z.string().datetime().optional(),
  limit: z.number().int().positive().max(1000).default(100),
  offset: z.number().int().nonnegative().default(0),
});
export type LedgerQuery = z.infer<typeof LedgerQuerySchema>;

export const LedgerQueryResultSchema = z.object({
  entries: z.array(ChainedAuditEntrySchema),
  total: z.number().int().nonnegative(),
  hasMore: z.boolean(),
});
export type LedgerQueryResult = z.infer<typeof LedgerQueryResultSchema>;

export const IntegrityResultSchema = z.object({
  valid: z.boolean(),
  verifiedEntries: z.number().int().nonnegative(),
  firstInvalidIndex: z.number().int().nullable(),
  error: z.string().optional(),
});
export type IntegrityResult = z.infer<typeof IntegrityResultSchema>;

/**
 * Grant Store interface
 */
export interface GrantStore {
  create(params: GrantCreateParams): Promise<AuthorizationGrant>;
  get(grantId: GrantId): Promise<AuthorizationGrant | null>;
  consume(grantId: GrantId, expectedVersion: number): Promise<ConsumeResult>;
  findByAction(actionId: ActionId): Promise<AuthorizationGrant[]>;
  findByPrincipal(tenantId: TenantId, principalId: PrincipalId): Promise<AuthorizationGrant[]>;
  findExpired(before: ISODateTime): Promise<AuthorizationGrant[]>;
}

/**
 * Idempotency Store types
 */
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
  reserve(
    key: string,
    scope: IdempotencyScope,
    tenantId: TenantId,
    principalId: PrincipalId,
    requestDigest: SHA256Hex,
    ttlSeconds: number
  ): Promise<ReserveResult>;

  complete(
    key: string,
    scope: IdempotencyScope,
    tenantId: TenantId,
    expectedVersion: number,
    state: 'COMPLETED' | 'FAILED',
    response: unknown
  ): Promise<boolean>;

  retry(
    key: string,
    scope: IdempotencyScope,
    tenantId: TenantId,
    expectedVersion: number,
    newRequestDigest: SHA256Hex
  ): Promise<boolean>;

  get(key: string, scope: IdempotencyScope, tenantId: TenantId): Promise<IdempotencyRecord | null>;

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

/**
 * Execution types
 */
export const ExecutionRequestSchema = z.object({
  grantId: GrantIdSchema,
  idempotencyKey: z.string().min(1).max(128).optional(),
  tenantId: TenantIdSchema,
  principalId: PrincipalIdSchema,
});
export type ExecutionRequest = z.infer<typeof ExecutionRequestSchema>;

export const ExecutionResultSchema = z.object({
  executionId: ExecutionIdSchema,
  state: z.enum(['COMPLETED', 'FAILED', 'UNKNOWN']),
  result: z.unknown().nullable(),
  error: z.string().nullable(),
  startedAt: ISODateTimeSchema,
  completedAt: ISODateTimeSchema,
});
export type ExecutionResult = z.infer<typeof ExecutionResultSchema>;

export const ExecutionRecordSchema = z.object({
  executionId: ExecutionIdSchema,
  grantId: GrantIdSchema,
  actionId: ActionIdSchema,
  tenantId: TenantIdSchema,
  principalId: PrincipalIdSchema,
  state: ExecutionStateSchema,
  idempotencyKey: z.string().max(128).nullable(),
  dispatchedAt: ISODateTimeSchema.nullable(),
  startedAt: ISODateTimeSchema.nullable(),
  completedAt: ISODateTimeSchema.nullable(),
  result: z.unknown().nullable(),
  error: z.string().nullable(),
  retryCount: z.number().int().nonnegative().default(0),
  version: z.number().int().nonnegative().default(0),
  createdAt: ISODateTimeSchema,
  updatedAt: ISODateTimeSchema,
});
export type ExecutionRecord = z.infer<typeof ExecutionRecordSchema>;

export interface ExecutionStore {
  create(record: Omit<ExecutionRecord, 'executionId' | 'createdAt' | 'updatedAt' | 'version'>): Promise<ExecutionRecord>;
  get(executionId: ExecutionId): Promise<ExecutionRecord | null>;
  transition(
    id: ExecutionId,
    expectedVersion: number,
    newState: ExecutionState,
    params: {
      startedAt?: ISODateTime;
      completedAt?: ISODateTime;
      result?: unknown;
      error?: string;
    }
  ): Promise<boolean>;
  findStuck(tenantId?: TenantId): Promise<ExecutionRecord[]>;
  findByGrant(grantId: GrantId): Promise<ExecutionRecord[]>;
}

export interface Executor {
  execute(grant: AuthorizationGrant, canonicalAction: CanonicalAction): Promise<{
    success: boolean;
    result?: unknown;
    error?: string;
    status: 'SUCCESS' | 'FAILURE' | 'UNKNOWN';
  }>;
}

export interface CanonicalAction {
  actionId: ActionId;
  operation: string;
  targetResource: string;
  parameters: Record<string, unknown>;
  digest: SHA256Hex;
}

export interface ExecutionGateway {
  execute(request: {
    grantId: GrantId;
    idempotencyKey?: string;
    tenantId: TenantId;
    principalId: PrincipalId;
  }): Promise<ExecutionResult>;
}

/**
 * Auth types
 */
export const AuthMethodSchema = z.enum(['JWT', 'MTLS', 'API_KEY']);
export type AuthMethod = z.infer<typeof AuthMethodSchema>;

export const AuthenticatedContextSchema = z.object({
  tenantId: TenantIdSchema,
  principalId: PrincipalIdSchema,
  authMethod: AuthMethodSchema,
  scopes: z.array(z.string()),
  expiresAt: ISODateTimeSchema,
});
export type AuthenticatedContext = z.infer<typeof AuthenticatedContextSchema>;

export interface IdentityProvider {
  authenticate(request: any): Promise<AuthenticatedContext | null>;
  validateToken(token: string): Promise<AuthenticatedContext | null>;
  validateApiKey(apiKey: string): Promise<AuthenticatedContext | null>;
  validateMTLS(cert: any): Promise<AuthenticatedContext | null>;
}

export const AuthConfigSchema = z.object({
  jwt: z.object({
    secret: z.string().optional(),
    publicKey: z.string().optional(),
    issuer: z.string().optional(),
    audience: z.string().optional(),
    algorithms: z.array(z.string()).default(['RS256', 'HS256']),
  }).optional(),
  mtls: z.object({
    caCert: z.string().optional(),
    verifyClient: z.boolean().default(true),
  }).optional(),
  apiKey: z.object({
    headerName: z.string().default('X-API-Key'),
    prefix: z.string().optional(),
  }).optional(),
  defaultTtlSeconds: z.number().int().positive().default(900),
});
export type AuthConfig = z.infer<typeof AuthConfigSchema>;

export interface AuthMiddleware {
  authenticate(request: any): Promise<{
    success: boolean;
    context?: AuthenticatedContext;
    error?: string;
  }>;
}

/**
 * Kill Switch types
 */
export const KillSwitchCheckResultSchema = z.object({
  active: z.boolean(),
  reason: z.string().optional(),
  killSwitchId: z.string().ulid().optional(),
  isGlobal: z.boolean(),
});
export type KillSwitchCheckResult = z.infer<typeof KillSwitchCheckResultSchema>;

export const ActivateKillSwitchSchema = z.object({
  tenantId: TenantIdSchema.nullable(),
  reason: z.string().min(1).max(1024),
  activatedBy: PrincipalIdSchema,
});
export type ActivateKillSwitchRequest = z.infer<typeof ActivateKillSwitchSchema>;

export const DeactivateKillSwitchSchema = z.object({
  killSwitchId: z.string().ulid(),
  deactivatedBy: PrincipalIdSchema,
});
export type DeactivateKillSwitchRequest = z.infer<typeof DeactivateKillSwitchSchema>;

/**
 * Approval types
 */
export const ApprovalRequestSchema = z.object({
  approvalRequestId: ApprovalRequestIdSchema,
  proposedAction: ProposedActionSchema,
  evaluationResult: EvaluationResultSchema,
  requestedAt: ISODateTimeSchema,
  requestedBy: PrincipalIdSchema,
  status: z.enum(['PENDING', 'APPROVED', 'REJECTED', 'EXPIRED']).default('PENDING'),
  decidedAt: ISODateTimeSchema.nullable(),
  decidedBy: PrincipalIdSchema.nullable(),
  decision: z.enum(['ALLOW', 'DENY']).nullable(),
});
export type ApprovalRequest = z.infer<typeof ApprovalRequestSchema>;

export interface ApprovalStore {
  create(request: ApprovalRequest): Promise<void>;
  get(approvalRequestId: ApprovalRequestId): Promise<ApprovalRequest | null>;
  update(request: ApprovalRequest): Promise<void>;
  listPending(tenantId?: TenantId): Promise<ApprovalRequest[]>;
}

export interface ApprovalService {
  requestApproval(
    proposedAction: ProposedAction,
    evaluationResult: EvaluationResult,
    requestedBy: PrincipalId
  ): Promise<ApprovalRequest>;

  decide(
    approvalRequestId: ApprovalRequestId,
    decision: 'ALLOW' | 'DENY',
    decidedBy: PrincipalId
  ): Promise<ApprovalRequest | null>;

  getPending(tenantId?: TenantId): Promise<ApprovalRequest[]>;
}

/**
 * Policy Store interface
 */
export interface PolicyStore {
  getPolicy(policyId: PolicyId, tenantId: TenantId): Promise<Policy | null>;
  getCanonicalPolicy(canonicalPolicyId: CanonicalPolicyId): Promise<CanonicalPolicy | null>;
  getLatestCanonicalPolicy(policyId: PolicyId, tenantId: TenantId): Promise<CanonicalPolicy | null>;
  saveCanonicalPolicy(canonical: CanonicalPolicy): Promise<void>;
  listCanonicalPolicies(policyId: PolicyId, tenantId: TenantId): Promise<CanonicalPolicy[]>;
}

/**
 * Ledger Store interface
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