/**
 * Authorization Gateway - The Main Entry Point
 *
 * Coordinates the full authorization flow:
 * 1. Receives proposed action from AI agent
 * 2. Resolves applicable canonical policy
 * 3. Evaluates via Policy Engine (deterministic)
 * 4. Issues authorization grant (bounded, temporary, atomic)
 * 5. Records decision in Audit Ledger
 * 6. Returns grant or denial to caller
 *
 * NO AI MODEL MAKES AUTHORIZATION DECISIONS DIRECTLY.
 * The Policy Engine is the sole authority.
 */

import { z } from 'zod';
import { ulid } from 'ulid';

import type {
  ProposedAction,
  AuthorizationGrant,
  AuthorizationRequest,
  AuthorizationResponse,
  EvaluationContext,
  EvaluationResult,
  Decision,
  TenantId,
  PrincipalId,
  ActionId,
  GrantId,
  CanonicalPolicyId,
} from '../types';

import { policyEngine } from '../policy-engine';
import { canonicalizationService, policyStore } from '../canonicalization';
import { auditLedger } from '../ledger';
import { killSwitchService, KillSwitchError, KillSwitchService, InMemoryKillSwitchStore } from './kill-switch';

/**
 * Kill switch check result.
 */
const KillSwitchCheckSchema = z.object({
  active: z.boolean(),
  reason: z.string().optional(),
  killSwitchId: z.string().ulid().optional(),
});
type KillSwitchCheck = z.infer<typeof KillSwitchCheckSchema>;

/**
 * Authorization configuration.
 */
const AuthConfigSchema = z.object({
  defaultGrantTtlSeconds: z.number().int().positive().default(300), // 5 minutes
  maxGrantTtlSeconds: z.number().int().positive().default(3600), // 1 hour
  requireFreshEvaluation: z.boolean().default(true),
  enableKillSwitches: z.boolean().default(true),
});
type AuthConfig = z.infer<typeof AuthConfigSchema>;

const DEFAULT_CONFIG: AuthConfig = {
  defaultGrantTtlSeconds: 300,
  maxGrantTtlSeconds: 3600,
  requireFreshEvaluation: true,
  enableKillSwitches: true,
};

/**
 * Authorization Gateway class.
 */
export class AuthorizationGateway {
  constructor(private config: AuthConfig = DEFAULT_CONFIG) {}

  /**
   * Authorize a proposed action.
   * Main entry point for AI agents.
   */
  async authorize(request: AuthorizationRequest): Promise<AuthorizationResponse> {
    const { proposedAction, requireFreshEvaluation } = request;

    // 1. Check kill switches (fail-closed)
    if (this.config.enableKillSwitches) {
      const killSwitchCheck = await this.checkKillSwitches(proposedAction.tenantId);
      if (killSwitchCheck.active) {
        return this.createDenialResponse(
          proposedAction,
          `Kill switch active: ${killSwitchCheck.reason}`,
          killSwitchCheck.killSwitchId
        );
      }
    }

    // 2. Build evaluation context
    const context: EvaluationContext = {
      tenantId: proposedAction.tenantId,
      principalId: proposedAction.principalId,
      actionId: proposedAction.actionId,
      resource: { target: proposedAction.targetResource, ...proposedAction.parameters },
      metadata: proposedAction.parameters,
      timestamp: proposedAction.proposedAt,
      correlationId: proposedAction.correlationId,
    };

    // 3. Resolve canonical policy
    // In MVP, we use a default policy or ad-hoc rule set
    // Real implementation would fetch from policy store
    const canonicalPolicy = await this.resolvePolicy(proposedAction.tenantId);

    // 4. Evaluate via Policy Engine (DETERMINISTIC)
    const evaluationRequest = {
      context,
      canonicalPolicyId: canonicalPolicy?.canonicalPolicyId,
      ruleSet: canonicalPolicy?.policySnapshot.rules as any,
    };

    const evaluationResult = requireFreshEvaluation
      ? policyEngine.evaluate(evaluationRequest)
      : policyEngine.evaluate(evaluationRequest); // In real impl, might use cached

    // 5. Record in Audit Ledger (ALWAYS, regardless of decision)
    await this.recordAuditEntry(proposedAction, evaluationResult, canonicalPolicy);

    // 6. Process decision
    switch (evaluationResult.decision) {
      case 'ALLOW':
        return this.createAllowResponse(proposedAction, evaluationResult, canonicalPolicy);

      case 'REQUIRES_APPROVAL':
        return this.createApprovalRequiredResponse(proposedAction, evaluationResult);

      case 'DENY':
      case 'UNKNOWN':
      default:
        // UNKNOWN is treated as DENY (fail-closed)
        return this.createDenialResponse(
          proposedAction,
          evaluationResult.reason,
          evaluationResult.canonicalPolicyId
        );
    }
  }

  /**
   * Consume an authorization grant (atomic, single-use).
   * Returns the grant if valid and not yet consumed.
   */
  async consumeGrant(grantId: GrantId, actionId: ActionId): Promise<AuthorizationGrant | null> {
    // In a real implementation, this would be an atomic database operation
    // For now, we simulate by checking the ledger
    const entries = await auditLedger.getActionHistory(actionId);
    const grantEntry = entries.find(e => e.grantId === grantId);

    if (!grantEntry) return null;

    // Check if already consumed (would need grant store in real impl)
    // For MVP, we check the ledger
    const executionEntries = entries.filter(e => e.grantId === grantId && e.executed);
    if (executionEntries.length > 0) {
      return null; // Already consumed
    }

    // Check expiry
    // In real impl, we'd check grant.expiresAt
    // For now, return a mock grant
    return null; // Placeholder
  }

  /**
   * Simulate execution (MVP - no real execution).
   * Records execution in ledger.
   */
  async simulateExecution(
    grantId: GrantId,
    actionId: ActionId,
    executionResult: unknown
  ): Promise<{ success: boolean; recordId: string }> {
    const record = await auditLedger.recordExecution(grantId, actionId, executionResult);
    if (!record) {
      return { success: false, recordId: '' };
    }
    return { success: true, recordId: record.entryId };
  }

  /**
   * Check if any kill switch is active for the tenant.
   */
  private async checkKillSwitches(tenantId: TenantId): Promise<KillSwitchCheck> {
    try {
      const result = await killSwitchService.check(tenantId);
      return {
        active: result.active,
        reason: result.reason,
        killSwitchId: result.killSwitchId,
      };
    } catch {
      // Fail-closed: if kill switch check fails, assume active
      return { active: true, reason: 'Kill switch check failed' };
    }
  }

  /**
   * Resolve the applicable canonical policy for a tenant.
   * In MVP, returns a default policy or undefined.
   */
  private async resolvePolicy(tenantId: TenantId): Promise<{ canonicalPolicyId: CanonicalPolicyId; policySnapshot: any } | null> {
    // For MVP, we'll use a simple default policy
    // Real implementation would query policy store
    return null;
  }

  /**
   * Record decision in audit ledger.
   */
  private async recordAuditEntry(
    proposedAction: ProposedAction,
    evaluationResult: EvaluationResult,
    canonicalPolicy: { canonicalPolicyId: CanonicalPolicyId } | null
  ): Promise<void> {
    await auditLedger.recordDecision({
      tenantId: proposedAction.tenantId,
      principalId: proposedAction.principalId,
      actionId: proposedAction.actionId,
      decision: evaluationResult.decision,
      canonicalPolicyId: canonicalPolicy?.canonicalPolicyId ?? evaluationResult.canonicalPolicyId,
      evaluationResult,
      grantId: undefined, // Set when grant is created
    });
  }

  /**
   * Create ALLOW response with authorization grant.
   */
  private createAllowResponse(
    proposedAction: ProposedAction,
    evaluationResult: EvaluationResult,
    canonicalPolicy: { canonicalPolicyId: CanonicalPolicyId } | null
  ): AuthorizationResponse {
    const now = new Date();
    const expiresAt = new Date(now.getTime() + this.config.defaultGrantTtlSeconds * 1000);

    const grant: AuthorizationGrant = {
      grantId: ulid() as GrantId,
      actionId: proposedAction.actionId,
      tenantId: proposedAction.tenantId,
      principalId: proposedAction.principalId,
      decision: 'ALLOW',
      canonicalPolicyId: canonicalPolicy?.canonicalPolicyId ?? evaluationResult.canonicalPolicyId!,
      issuedAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
      consumedAt: null,
      consumed: false,
      metadata: {
        proposedOperation: proposedAction.operation,
        targetResource: proposedAction.targetResource,
      },
    };

    // Update audit entry with grant ID (in real impl, update the ledger entry)
    // For now, we just return the grant

    return {
      grant,
      evaluationResult,
      requiresApproval: false,
      approvalRequestId: null,
    };
  }

  /**
   * Create REQUIRES_APPROVAL response.
   */
  private createApprovalRequiredResponse(
    proposedAction: ProposedAction,
    evaluationResult: EvaluationResult
  ): AuthorizationResponse {
    const approvalRequestId = ulid() as any;

    return {
      grant: null,
      evaluationResult,
      requiresApproval: true,
      approvalRequestId,
    };
  }

  /**
   * Create DENY response.
   */
  private createDenialResponse(
    proposedAction: ProposedAction,
    reason: string,
    canonicalPolicyId?: CanonicalPolicyId
  ): AuthorizationResponse {
    return {
      grant: null,
      evaluationResult: {
        decision: 'DENY',
        canonicalPolicyId,
        reason,
        evaluatedAt: new Date().toISOString(),
        metadata: { failClosed: true },
      },
      requiresApproval: false,
      approvalRequestId: null,
    };
  }
}

/**
 * Approval request for human-in-the-loop decisions.
 */
export const ApprovalRequestSchema = z.object({
  approvalRequestId: z.string().ulid(),
  proposedAction: z.custom<ProposedAction>(),
  evaluationResult: z.custom<EvaluationResult>(),
  requestedAt: z.string().datetime(),
  requestedBy: z.string().ulid(),
  status: z.enum(['PENDING', 'APPROVED', 'REJECTED', 'EXPIRED']).default('PENDING'),
  decidedAt: z.string().datetime().nullable(),
  decidedBy: z.string().ulid().nullable(),
  decision: z.enum(['ALLOW', 'DENY']).nullable(),
});
export type ApprovalRequest = z.infer<typeof ApprovalRequestSchema>;

/**
 * Approval store interface.
 */
export interface ApprovalStore {
  create(request: ApprovalRequest): Promise<void>;
  get(approvalRequestId: string): Promise<ApprovalRequest | null>;
  update(request: ApprovalRequest): Promise<void>;
  listPending(tenantId?: TenantId): Promise<ApprovalRequest[]>;
}

/**
 * In-memory approval store for development.
 */
export class InMemoryApprovalStore implements ApprovalStore {
  private approvals = new Map<string, ApprovalRequest>();

  async create(request: ApprovalRequest): Promise<void> {
    this.approvals.set(request.approvalRequestId, request);
  }

  async get(approvalRequestId: string): Promise<ApprovalRequest | null> {
    return this.approvals.get(approvalRequestId) ?? null;
  }

  async update(request: ApprovalRequest): Promise<void> {
    this.approvals.set(request.approvalRequestId, request);
  }

  async listPending(tenantId?: TenantId): Promise<ApprovalRequest[]> {
    let pending = Array.from(this.approvals.values()).filter(a => a.status === 'PENDING');
    if (tenantId) {
      pending = pending.filter(a => a.proposedAction.tenantId === tenantId);
    }
    return pending;
  }

  clear(): void {
    this.approvals.clear();
  }
}

/**
 * Approval service for human-in-the-loop.
 */
export class ApprovalService {
  constructor(private store: ApprovalStore) {}

  async requestApproval(
    proposedAction: ProposedAction,
    evaluationResult: EvaluationResult,
    requestedBy: PrincipalId
  ): Promise<ApprovalRequest> {
    const request: ApprovalRequest = {
      approvalRequestId: ulid() as any,
      proposedAction,
      evaluationResult,
      requestedAt: new Date().toISOString(),
      requestedBy,
      status: 'PENDING',
      decidedAt: null,
      decidedBy: null,
      decision: null,
    };

    await this.store.create(request);
    return request;
  }

  async decide(
    approvalRequestId: string,
    decision: 'ALLOW' | 'DENY',
    decidedBy: PrincipalId
  ): Promise<ApprovalRequest | null> {
    const request = await this.store.get(approvalRequestId);
    if (!request || request.status !== 'PENDING') return null;

    request.status = decision === 'ALLOW' ? 'APPROVED' : 'REJECTED';
    request.decidedAt = new Date().toISOString();
    request.decidedBy = decidedBy;
    request.decision = decision;

    await this.store.update(request);
    return request;
  }

  async getPending(tenantId?: TenantId): Promise<ApprovalRequest[]> {
    return this.store.listPending(tenantId);
  }
}

// Singletons for development
export const approvalStore = new InMemoryApprovalStore();
export const approvalService = new ApprovalService(approvalStore);
export const authorizationGateway = new AuthorizationGateway();

// Re-export kill switch types and classes
export { KillSwitchService, InMemoryKillSwitchStore, killSwitchService, killSwitchStore } from './kill-switch';

export default authorizationGateway;