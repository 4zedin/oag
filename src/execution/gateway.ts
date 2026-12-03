/**
 * Execution Gateway
 *
 * Coordinates the execution flow:
 * 1. Validates grant and creates execution record
 * 2. Consumes grant atomically (CAS)
 * 3. Dispatches to executor
 * 4. Records result
 */

import type {
  ExecutionGateway,
  ExecutionRequest,
  ExecutionResult,
  ExecutionRecord,
  GrantId,
  ExecutionId,
  TenantId,
  PrincipalId,
  ActionId,
  SHA256Hex,
  ISODateTime,
} from '../types';

import type { ExecutionStore as IExecutionStore, GrantStore, IdempotencyStore } from '../types';
import type { AuditLedger } from '../ledger';
import type { SimulatedExecutor } from './simulated';

export class ExecutionGatewayImpl implements ExecutionGateway {
  constructor(
    private executionStore: IExecutionStore,
    private grantStore: GrantStore,
    private auditLedger: AuditLedger,
    private executor: SimulatedExecutor,
    private idempotencyStore: IdempotencyStore
  ) {}

  async execute(request: ExecutionRequest): Promise<ExecutionResult> {
    const { grantId, idempotencyKey, tenantId, principalId } = request;

    // 1. Check idempotency for execution
    if (idempotencyKey) {
      const requestDigest = this.computeExecutionDigest(request);
      const reserve = await this.idempotencyStore.reserve(
        idempotencyKey,
        'EXECUTION',
        tenantId,
        principalId,
        requestDigest,
        3600 // 1 hour TTL
      );

      if (!reserve.acquired) {
        if (reserve.existingState === 'COMPLETED') {
          return {
            executionId: '' as ExecutionId,
            state: 'COMPLETED',
            result: reserve.existingResponse,
            error: null,
            startedAt: new Date().toISOString() as ISODateTime,
            completedAt: new Date().toISOString() as ISODateTime,
          };
        }
        if (reserve.existingState === 'IN_PROGRESS') {
          throw new Error('CONCURRENT_EXECUTION_IN_PROGRESS');
        }
        if (reserve.existingState === 'FAILED') {
          // Allow retry
        }
      }
    }

    // 2. Get grant
    const grant = await this.grantStore.get(grantId);
    if (!grant) {
      throw new Error('GRANT_NOT_FOUND');
    }

    // 3. Validate grant
    if (grant.consumed) {
      throw new Error('GRANT_ALREADY_CONSUMED');
    }
    if (new Date(grant.expiresAt) <= new Date()) {
      throw new Error('GRANT_EXPIRED');
    }
    if (grant.tenantId !== tenantId) {
      throw new Error('TENANT_MISMATCH');
    }
    if (grant.principalId !== principalId) {
      throw new Error('PRINCIPAL_MISMATCH');
    }

    // 4. Re-validate policy hash
    const policy = await this.validatePolicy(grant);
    if (!policy || policy.policyHash !== grant.policyHash) {
      throw new Error('POLICY_CHANGED');
    }

    // 5. Check kill switch
    // TODO: integrate kill switch check

    // 6. Validate action digest
    // The action should be retrieved from approval_requests or grants
    // For now, we assume the action is known

    // 7. Create execution record (PENDING)
    const execution = await this.executionStore.create({
      grantId,
      actionId: grant.actionId, // from grant
      tenantId,
      principalId,
      state: 'PENDING',
      idempotencyKey: idempotencyKey ?? null,
    });

    // 8. Atomic grant consume + dispatch (same transaction)
    // In practice, this would be a database transaction
    // For now, we simulate it
    const consumeResult = await this.grantStore.consume(grantId, grant.version);
    if (!consumeResult.success) {
      throw new Error(consumeResult.reason || 'GRANT_CONSUME_FAILED');
    }

    // Update execution to DISPATCHING
    await this.executionStore.transition(execution.executionId, 0, 'DISPATCHING', {
      startedAt: new Date().toISOString() as ISODateTime,
    });

    // 9. Execute
    const canonicalAction = {
      actionId: grant.actionId,
      operation: '', // Would be retrieved from approval_requests
      targetResource: '',
      parameters: {},
      digest: '' as SHA256Hex,
    };

    // Log execution started
    await this.auditLedger.append({
      tenantId,
      principalId,
      actionId: grant.actionId,
      eventType: 'execution.started',
      correlationId: '', // from grant
      causationId: '', // from grant.issued entry
      payload: { executionId: execution.executionId },
    });

    // 10. Execute
    let executionResult: any;
    try {
      await this.executionStore.transition(execution.executionId, 1, 'EXECUTING', {
        startedAt: new Date().toISOString() as ISODateTime,
      });

      const execResult = await this.executor.execute({
        grant,
        canonicalAction: {
          actionId: grant.actionId,
          operation: '',
          targetResource: '',
          parameters: {},
          digest: '' as SHA256Hex,
        },
      });

      executionResult = execResult;
    } catch (error: any) {
      await this.executionStore.transition(execution.executionId, 2, 'FAILED', {
        completedAt: new Date().toISOString() as ISODateTime,
        error: error.message,
      });
      throw error;
    }

    // 11. Record result
    if (executionResult.status === 'SUCCESS') {
      await this.executionStore.transition(execution.executionId, 2, 'COMPLETED', {
        completedAt: new Date().toISOString() as ISODateTime,
        result: executionResult.result,
      });
      await this.auditLedger.append({
        tenantId,
        principalId,
        actionId: grant.actionId,
        eventType: 'execution.completed',
        correlationId: '',
        causationId: '', // execution.started entry_id
        payload: { executionId: '', result: executionResult.result },
      });
    } else {
      await this.executionStore.transition(execution.executionId, 2, 'FAILED', {
        completedAt: new Date().toISOString() as ISODateTime,
        error: executionResult.error,
      });
      await this.auditLedger.append({
        tenantId,
        principalId,
        actionId: grant.actionId,
        eventType: 'execution.failed',
        correlationId: '',
        causationId: '',
        payload: { executionId: '', error: executionResult.error },
      });
    }

    return {
      executionId: execution.executionId,
      state: executionResult.status === 'SUCCESS' ? 'COMPLETED' : 'FAILED',
      result: executionResult.result,
      error: executionResult.error,
      startedAt: new Date().toISOString() as ISODateTime,
      completedAt: new Date().toISOString() as ISODateTime,
    };
  }

  private computeExecutionDigest(request: ExecutionRequest): SHA256Hex {
    const crypto = require('crypto');
    const canonical = {
      scope: 'EXECUTION',
      tenantId: request.tenantId,
      principalId: request.principalId,
      grantId: request.grantId,
    };
    const sortedKeys = Object.keys(canonical).sort();
    const canonicalStr = '{' + sortedKeys.map(k => JSON.stringify(k) + ':' + JSON.stringify((canonical as any)[k])).join(',') + '}';
    return crypto.createHash('sha256').update(canonicalStr).digest('hex') as SHA256Hex;
  }

  private async validatePolicy(grant: any): Promise<{ policyHash: string } | null> {
    // Validate policy hash matches current canonical policy
    // This would query the canonical_policies table
    return { policyHash: grant.policyHash };
  }
}

export default ExecutionGatewayImpl;