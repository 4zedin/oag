/**
 * In-Memory Execution Store Implementation
 */

import { ulid } from 'ulid';

import type {
  ExecutionStore,
  ExecutionRecord,
  ExecutionState,
  ExecutionId,
  GrantId,
  ActionId,
  TenantId,
  PrincipalId,
  ISODateTime,
} from '../types';

import type { ExecutionStore as IExecutionStore } from '../types';

interface InternalExecutionRecord extends ExecutionRecord {
  // Internal fields if needed
}

export class InMemoryExecutionStore implements IExecutionStore {
  private executions = new Map<ExecutionId, InternalExecutionRecord>();
  private executionsByGrant = new Map<GrantId, Set<ExecutionId>>();

  async create(record: Omit<ExecutionRecord, 'executionId' | 'createdAt' | 'updatedAt' | 'version'>): Promise<ExecutionRecord> {
    const now = new Date().toISOString() as ISODateTime;
    const execution: InternalExecutionRecord = {
      executionId: ulid() as ExecutionId,
      grantId: record.grantId,
      actionId: record.actionId,
      tenantId: record.tenantId,
      principalId: record.principalId,
      state: record.state || 'PENDING',
      idempotencyKey: record.idempotencyKey ?? null,
      dispatchedAt: record.dispatchedAt ?? null,
      startedAt: record.startedAt ?? null,
      completedAt: record.completedAt ?? null,
      result: record.result ?? null,
      error: record.error ?? null,
      retryCount: record.retryCount ?? 0,
      version: record.version ?? 0,
      createdAt: now,
      updatedAt: now,
    };

    this.executions.set(execution.executionId, execution);

    // Index by grant
    if (!this.executionsByGrant.has(record.grantId)) {
      this.executionsByGrant.set(record.grantId, new Set());
    }
    this.executionsByGrant.get(record.grantId)!.add(execution.executionId);

    return execution;
  }

  async get(executionId: ExecutionId): Promise<ExecutionRecord | null> {
    return this.executions.get(executionId) ?? null;
  }

  async transition(
    id: ExecutionId,
    expectedVersion: number,
    newState: ExecutionState,
    params: {
      startedAt?: ISODateTime;
      completedAt?: ISODateTime;
      result?: unknown;
      error?: string;
    }
  ): Promise<boolean> {
    const execution = this.executions.get(id);

    if (!execution) return false;
    if (execution.version !== expectedVersion) return false;

    // Validate state transition
    const validTransitions: Record<ExecutionState, ExecutionState[]> = {
      PENDING: ['DISPATCHING', 'CANCELLED'],
      DISPATCHING: ['EXECUTING'],
      EXECUTING: ['COMPLETED', 'FAILED', 'UNKNOWN'],
      COMPLETED: [],
      FAILED: [],
      UNKNOWN: [],
      CANCELLED: [],
    };

    if (!validTransitions[execution.state]?.includes(newState)) {
      return false;
    }

    // Validate required timestamps
    if (newState === 'EXECUTING' && !params.startedAt) return false;
    if (['COMPLETED', 'FAILED', 'UNKNOWN', 'CANCELLED'].includes(newState) && !params.completedAt) return false;

    execution.state = newState;
    if (params.startedAt) execution.startedAt = params.startedAt;
    if (params.completedAt) execution.completedAt = params.completedAt;
    if (params.result !== undefined) execution.result = params.result;
    if (params.error !== undefined) execution.error = params.error;
    execution.version += 1;
    execution.updatedAt = new Date().toISOString() as ISODateTime;

    return true;
  }

  async findStuck(tenantId?: TenantId): Promise<ExecutionRecord[]> {
    const now = new Date();
    const stuck: ExecutionRecord[] = [];

    for (const execution of this.executions.values()) {
      if (tenantId && execution.tenantId !== tenantId) continue;

      if (execution.state === 'DISPATCHING' && execution.dispatchedAt) {
        const dispatchedTime = new Date(execution.dispatchedAt);
        if (now.getTime() - dispatchedTime.getTime() > 30000) { // 30 seconds
          // Grant consumed but execution not started
          stuck.push(execution);
        }
      }

      if (execution.state === 'EXECUTING' && execution.startedAt) {
        const startedTime = new Date(execution.startedAt);
        if (now.getTime() - startedTime.getTime() > 300000) { // 5 minutes
          // Executor timeout
          stuck.push(execution);
        }
      }

      if (execution.state === 'PENDING') {
        const createdTime = new Date(execution.createdAt);
        if (now.getTime() - createdTime.getTime() > 3600000) { // 1 hour
          // Grant may have expired
          stuck.push(execution);
        }
      }
    }

    return stuck;
  }

  async findByGrant(grantId: GrantId): Promise<ExecutionRecord[]> {
    const executionIds = this.executionsByGrant.get(grantId);
    if (!executionIds) return [];

    const executions: ExecutionRecord[] = [];
    for (const id of executionIds) {
      const execution = this.executions.get(id);
      if (execution) executions.push(execution);
    }
    return executions;
  }

  clear(): void {
    this.executions.clear();
    this.executionsByGrant.clear();
  }
}