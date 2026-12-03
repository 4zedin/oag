/**
 * PostgreSQL Execution Store Implementation
 */

import type { PoolClient, QueryResult } from 'pg';

import type {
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

export class PostgresExecutionStore implements IExecutionStore {
  constructor(private pool: any) {}

  private getClient(): any {
    return this.pool;
  }

  async create(record: Omit<ExecutionRecord, 'executionId' | 'createdAt' | 'updatedAt' | 'version'>): Promise<ExecutionRecord> {
    const client = this.getClient();

    const result = await client.query(
      `INSERT INTO executions (
        grant_id, action_id, tenant_id, principal_id, state,
        idempotency_key, dispatched_at, started_at, completed_at,
        result, error, retry_count, version
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
      RETURNING execution_id, grant_id, action_id, tenant_id, principal_id,
                state, idempotency_key, dispatched_at, started_at, completed_at,
                result, error, retry_count, version, created_at, updated_at`,
      [
        record.grantId,
        record.actionId,
        record.tenantId,
        record.principalId,
        record.state || 'PENDING',
        record.idempotencyKey ?? null,
        record.dispatchedAt ?? null,
        record.startedAt ?? null,
        record.completedAt ?? null,
        record.result ?? null,
        record.error ?? null,
        record.retryCount ?? 0,
        record.version ?? 0,
      ]
    );

    return this.mapRowToExecution(result.rows[0]);
  }

  async get(executionId: ExecutionId): Promise<ExecutionRecord | null> {
    const client = this.getClient();

    const result = await client.query(
      `SELECT execution_id, grant_id, action_id, tenant_id, principal_id, state,
              idempotency_key, dispatched_at, started_at, completed_at,
              result, error, retry_count, version, created_at, updated_at
       FROM executions
       WHERE execution_id = $1`,
      [executionId]
    );

    if (result.rows.length === 0) return null;
    return this.mapRowToExecution(result.rows[0]);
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
    const client = this.getClient();

    try {
      // Validate transition
      const validTransitions: Record<ExecutionState, ExecutionState[]> = {
        PENDING: ['DISPATCHING', 'CANCELLED'],
        DISPATCHING: ['EXECUTING'],
        EXECUTING: ['COMPLETED', 'FAILED', 'UNKNOWN'],
        COMPLETED: [],
        FAILED: [],
        UNKNOWN: [],
        CANCELLED: [],
      };

      // Use FOR UPDATE to lock the row
      const current = await client.query(
        `SELECT state, version FROM executions WHERE execution_id = $1 FOR UPDATE`,
        [id]
      );

      if (current.rows.length === 0) return false;

      const currentState = current.rows[0].state as ExecutionState;
      const currentVersion = current.rows[0].version;

      if (!validTransitions[currentState]?.includes(newState)) {
        return false;
      }

      if (newState === 'EXECUTING' && !params.startedAt) return false;
      if (['COMPLETED', 'FAILED', 'UNKNOWN', 'CANCELLED'].includes(newState) && !params.completedAt) return false;

      const result = await client.query(
        `UPDATE executions
         SET state = $1,
             started_at = COALESCE($2, started_at),
             completed_at = $3,
             result = $4,
             error = $5,
             version = version + 1,
             updated_at = now()
         WHERE execution_id = $6 AND version = $7
         RETURNING 1`,
        [newState, params.startedAt, params.completedAt, params.result, params.error, id, expectedVersion]
      );

      return result.rowCount > 0;
    } catch (error) {
      return false;
    }
  }

  async findStuck(tenantId?: TenantId): Promise<ExecutionRecord[]> {
    const client = this.getClient();

    let query = `
      SELECT * FROM executions
      WHERE state IN ('PENDING', 'DISPATCHING', 'EXECUTING')
    `;
    const params: any[] = [];

    if (tenantId) {
      query += ` AND tenant_id = $1`;
      params.push(tenantId);
    }

    query += ` AND (
      (state = 'DISPATCHING' AND dispatched_at IS NOT NULL AND dispatched_at < now() - interval '30 seconds') OR
      (state = 'EXECUTING' AND started_at IS NOT NULL AND started_at < now() - interval '5 minutes') OR
      (state = 'PENDING' AND created_at < now() - interval '1 hour')
    )`;

    const result = await client.query(query, params);
    return result.rows.map((row: any) => this.mapRowToExecution(row));
  }

  async findByGrant(grantId: GrantId): Promise<ExecutionRecord[]> {
    const client = this.getClient();

    const result = await client.query(
      `SELECT execution_id, grant_id, action_id, tenant_id, principal_id, state,
              idempotency_key, dispatched_at, started_at, completed_at,
              result, error, retry_count, version, created_at, updated_at
       FROM executions
       WHERE grant_id = $1
       ORDER BY created_at DESC`,
      [grantId]
    );

    return result.rows.map((row: any) => this.mapRowToExecution(row));
  }

  private mapRowToExecution(row: any): ExecutionRecord {
    return {
      executionId: row.execution_id,
      grantId: row.grant_id,
      actionId: row.action_id,
      tenantId: row.tenant_id,
      principalId: row.principal_id,
      state: row.state,
      idempotencyKey: row.idempotency_key,
      dispatchedAt: row.dispatched_at,
      startedAt: row.started_at,
      completedAt: row.completed_at,
      result: row.result,
      error: row.error,
      retryCount: row.retry_count,
      version: row.version,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }
}

export default PostgresExecutionStore;