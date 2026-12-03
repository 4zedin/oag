/**
 * Open Action Governance (OAG) - Main Entry Point
 *
 * A deterministic authorization gateway for AI-driven actions.
 * Separates intelligence (AI proposals) from authorization (policy decisions).
 */

// Core types - single source of truth
export * from './types';

// Policy Engine
export * from './policy-engine';
export { policyEngine, PolicyEngineImpl } from './policy-engine';

// Canonicalization
export * from './canonicalization';
export { canonicalizationService, policyStore, InMemoryPolicyStore } from './canonicalization';

// Audit Ledger
export * from './ledger';
export { auditLedger, ledgerStore, InMemoryLedgerStore } from './ledger';

// Authorization Gateway
export * from './authorization';
export {
  authorizationGateway,
  approvalService,
  approvalStore,
  killSwitchService,
  killSwitchStore,
  AuthorizationGateway,
  ApprovalService,
  KillSwitchService,
} from './authorization';

// Grants
export { InMemoryGrantStore, PostgresGrantStore, GrantService } from './grants';

// Idempotency
export { InMemoryIdempotencyStore, PostgresIdempotencyStore } from './idempotency';

// Execution Gateway
export { InMemoryExecutionStore, PostgresExecutionStore } from './execution';
export { ExecutionGatewayImpl, SimulatedExecutor } from './execution';

// Authentication
export { AuthMiddlewareImpl } from './auth';

// Persistence
export * from './persistence';

// Version
export const VERSION = '0.2.0';
export const OAG_VERSION = VERSION;

/**
 * Quick-start helper for common authorization flow.
 */
import { AuthorizationGateway } from './authorization';
import { ulid } from 'ulid';

export async function quickAuthorize(params: {
  tenantId: string;
  principalId: string;
  operation: string;
  targetResource: string;
  parameters?: Record<string, unknown>;
}): Promise<{
  allowed: boolean;
  grant?: any;
  reason: string;
  decision: string;
}> {
  const gateway = new AuthorizationGateway();

  const proposedAction = {
    actionId: ulid(),
    tenantId: params.tenantId,
    principalId: params.principalId,
    operation: params.operation,
    targetResource: params.targetResource,
    parameters: params.parameters,
    proposedAt: new Date().toISOString(),
  };

  const response = await gateway.authorize({ proposedAction });

  return {
    allowed: response.grant !== null,
    grant: response.grant,
    reason: response.evaluationResult.reason,
    decision: response.evaluationResult.decision,
  };
}

export default {
  VERSION,
  quickAuthorize,
  authorizationGateway,
  policyEngine,
  canonicalizationService,
  auditLedger,
  approvalService,
  killSwitchService,
};