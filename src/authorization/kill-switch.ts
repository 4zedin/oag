/**
 * Kill Switches - Emergency Stop Mechanism
 *
 * Provides immediate, global or per-tenant authorization shutdown.
 * Fail-closed: if kill switch check fails, authorization is denied.
 */

import { z } from 'zod';
import { ulid } from 'ulid';

import type { TenantId, PrincipalId } from '../types';

/**
 * Kill switch definition.
 */
export const KillSwitchSchema = z.object({
  killSwitchId: z.string().ulid(),
  tenantId: z.string().ulid().nullable(), // null = global
  reason: z.string().min(1).max(1024),
  activatedAt: z.string().datetime(),
  activatedBy: z.string().ulid(),
  isActive: z.boolean().default(true),
  deactivatedAt: z.string().datetime().nullable(),
  deactivatedBy: z.string().ulid().nullable(),
});
export type KillSwitch = z.infer<typeof KillSwitchSchema>;

/**
 * Kill switch activation request.
 */
export const ActivateKillSwitchSchema = z.object({
  tenantId: z.string().ulid().nullable(),
  reason: z.string().min(1).max(1024),
  activatedBy: z.string().ulid(),
});
export type ActivateKillSwitchRequest = z.infer<typeof ActivateKillSwitchSchema>;

/**
 * Kill switch deactivation request.
 */
export const DeactivateKillSwitchSchema = z.object({
  killSwitchId: z.string().ulid(),
  deactivatedBy: z.string().ulid(),
});
export type DeactivateKillSwitchRequest = z.infer<typeof DeactivateKillSwitchSchema>;

/**
 * Kill switch check result.
 */
export const KillSwitchCheckResultSchema = z.object({
  active: z.boolean(),
  reason: z.string().optional(),
  killSwitchId: z.string().ulid().optional(),
  isGlobal: z.boolean(),
});
export type KillSwitchCheckResult = z.infer<typeof KillSwitchCheckResultSchema>;

/**
 * Custom error for kill switch failures.
 */
export class KillSwitchError extends Error {
  constructor(
    message: string,
    public readonly killSwitchId: string,
    public readonly isGlobal: boolean
  ) {
    super(message);
    this.name = 'KillSwitchError';
  }
}

/**
 * Kill switch store interface.
 */
export interface KillSwitchStore {
  create(killSwitch: KillSwitch): Promise<void>;
  get(killSwitchId: string): Promise<KillSwitch | null>;
  getActive(tenantId: TenantId | null): Promise<KillSwitch[]>;
  update(killSwitch: KillSwitch): Promise<void>;
  listAll(): Promise<KillSwitch[]>;
}

/**
 * In-memory kill switch store for development.
 */
export class InMemoryKillSwitchStore implements KillSwitchStore {
  private switches = new Map<string, KillSwitch>();

  async create(killSwitch: KillSwitch): Promise<void> {
    this.switches.set(killSwitch.killSwitchId, killSwitch);
  }

  async get(killSwitchId: string): Promise<KillSwitch | null> {
    return this.switches.get(killSwitchId) ?? null;
  }

  async getActive(tenantId: TenantId | null): Promise<KillSwitch[]> {
    const now = new Date().toISOString();
    return Array.from(this.switches.values()).filter(ks => {
      if (!ks.isActive) return false;
      if (ks.tenantId !== null && ks.tenantId !== tenantId) return false;
      return true;
    });
  }

  async update(killSwitch: KillSwitch): Promise<void> {
    this.switches.set(killSwitch.killSwitchId, killSwitch);
  }

  async listAll(): Promise<KillSwitch[]> {
    return Array.from(this.switches.values());
  }

  clear(): void {
    this.switches.clear();
  }
}

/**
 * Kill switch service.
 */
export class KillSwitchService {
  constructor(private store: KillSwitchStore) {}

  /**
   * Activate a kill switch (global or per-tenant).
   */
  async activate(request: ActivateKillSwitchRequest): Promise<KillSwitch> {
    const killSwitch: KillSwitch = {
      killSwitchId: ulid(),
      tenantId: request.tenantId,
      reason: request.reason,
      activatedAt: new Date().toISOString(),
      activatedBy: request.activatedBy,
      isActive: true,
      deactivatedAt: null,
      deactivatedBy: null,
    };

    await this.store.create(killSwitch);
    return killSwitch;
  }

  /**
   * Deactivate a kill switch.
   */
  async deactivate(request: DeactivateKillSwitchRequest): Promise<KillSwitch> {
    const killSwitch = await this.store.get(request.killSwitchId);
    if (!killSwitch) {
      throw new Error(`Kill switch ${request.killSwitchId} not found`);
    }

    if (!killSwitch.isActive) {
      throw new Error(`Kill switch ${request.killSwitchId} is not active`);
    }

    killSwitch.isActive = false;
    killSwitch.deactivatedAt = new Date().toISOString();
    killSwitch.deactivatedBy = request.deactivatedBy;

    await this.store.update(killSwitch);
    return killSwitch;
  }

  /**
   * Check if any kill switch is active for a tenant.
   * Includes global kill switches.
   * Fail-closed: if check fails, assume active.
   */
  async check(tenantId: TenantId): Promise<KillSwitchCheckResult> {
    try {
      // Check global kill switches
      const globalSwitches = await this.store.getActive(null);
      if (globalSwitches.length > 0) {
        const active = globalSwitches[0]; // Most recent
        return {
          active: true,
          reason: active.reason,
          killSwitchId: active.killSwitchId,
          isGlobal: true,
        };
      }

      // Check tenant-specific kill switches
      const tenantSwitches = await this.store.getActive(tenantId);
      if (tenantSwitches.length > 0) {
        const active = tenantSwitches[0];
        return {
          active: true,
          reason: active.reason,
          killSwitchId: active.killSwitchId,
          isGlobal: false,
        };
      }

      return { active: false, isGlobal: false };
    } catch (error) {
      // Fail-closed: if we can't check, assume kill switch is active
      return {
        active: true,
        reason: `Kill switch check failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        isGlobal: true,
      };
    }
  }

  /**
   * Get all active kill switches for a tenant (including global).
   */
  async getActiveForTenant(tenantId: TenantId): Promise<KillSwitch[]> {
    const [global, tenant] = await Promise.all([
      this.store.getActive(null),
      this.store.getActive(tenantId),
    ]);
    return [...global, ...tenant];
  }

  /**
   * List all kill switches (for admin).
   */
  async listAll(): Promise<KillSwitch[]> {
    return this.store.listAll();
  }
}

// Singleton for development
export const killSwitchStore = new InMemoryKillSwitchStore();
export const killSwitchService = new KillSwitchService(killSwitchStore);

export default killSwitchService;