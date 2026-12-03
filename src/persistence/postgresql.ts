/**
 * PostgreSQL Persistence Layer
 *
 * PostgreSQL implementation of the persistence layer using pg (node-postgres).
 * Provides connection pooling and transaction management.
 */

import { Pool } from 'pg';
import type { PoolClient, QueryResult } from 'pg';

import type {
  UUID,
  ISODateTime,
  TenantId,
  PrincipalId,
  ActionId,
  GrantId,
  CanonicalPolicyId,
  SHA256Hex,
  ISODateTime as ISODateTimeType,
} from '../types';

export interface DatabaseConfig {
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  max?: number;
  idleTimeoutMillis?: number;
  connectionTimeoutMillis?: number;
}

export class PostgresPool {
  private pool: Pool;

  constructor(config: DatabaseConfig) {
    this.pool = new Pool({
      host: config.host,
      port: config.port,
      database: config.database,
      user: config.user,
      password: config.password,
      max: config.max ?? 20,
      idleTimeoutMillis: config.idleTimeoutMillis ?? 30000,
      connectionTimeoutMillis: config.connectionTimeoutMillis ?? 2000,
    });

    this.pool.on('error', (err) => {
      console.error('Unexpected PostgreSQL pool error:', err);
    });
  }

  getPool(): Pool {
    return this.pool;
  }

  async query<T>(text: string, params?: any[]): Promise<QueryResult<T>> {
    return this.pool.query<T>(text, params);
  }

  async getClient(): Promise<PoolClient> {
    return this.pool.connect();
  }

  async transaction<T>(callback: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await callback(client);
      await client.query('COMMIT');
      return result;
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}

/**
 * Transaction helper for explicit transaction management.
 */
export class Transaction {
  private client: PoolClient;
  private committed = false;
  private rolledBack = false;

  constructor(client: PoolClient) {
    this.client = client;
  }

  async query<T>(text: string, params?: any[]): Promise<QueryResult<T>> {
    return this.client.query<T>(text, params);
  }

  async commit(): Promise<void> {
    if (this.committed || this.rolledBack) {
      throw new Error('Transaction already completed');
    }
    await this.client.query('COMMIT');
    this.committed = true;
  }

  async rollback(): Promise<void> {
    if (this.committed || this.rolledBack) {
      throw new Error('Transaction already completed');
    }
    await this.client.query('ROLLBACK');
    this.rolledBack = true;
  }

  getClient(): PoolClient {
    return this.client;
  }
}

/**
 * Create a new transaction.
 */
export async function beginTransaction(pool: PostgresPool): Promise<Transaction> {
  const client = await pool.getClient();
  await client.query('BEGIN');
  return new Transaction(client);
}

/**
 * Set the current tenant for RLS.
 */
export async function setCurrentTenant(client: any, tenantId: string): Promise<void> {
  await client.query(`SET LOCAL app.current_tenant_id = $1`, [tenantId]);
}

/**
 * Execute a query with tenant context.
 */
export async function withTenantContext<T>(
  pool: PostgresPool,
  tenantId: string,
  callback: (client: any) => Promise<T>
): Promise<T> {
  return pool.transaction(async (client) => {
    await setCurrentTenant(client, tenantId);
    return callback(client);
  });
}

export function createPool(config: DatabaseConfig): PostgresPool {
  return new PostgresPool(config);
}

export default PostgresPool;