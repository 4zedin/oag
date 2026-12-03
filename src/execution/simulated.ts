/**
 * Simulated Executor (MVP)
 *
 * Simulates execution of authorized actions without real side effects.
 * Used for testing and development.
 */

import type {
  Executor,
  AuthorizationGrant,
  CanonicalAction,
} from '../types';

export class SimulatedExecutor implements Executor {
  private config: {
    defaultDelayMs: number;
    failureRate: number;
    unknownRate: number;
  };

  constructor(config: {
    defaultDelayMs?: number;
    failureRate?: number;
    unknownRate?: number;
  } = {}) {
    this.config = {
      defaultDelayMs: config.defaultDelayMs ?? 100,
      failureRate: config.failureRate ?? 0,
      unknownRate: config.unknownRate ?? 0,
    };
  }

  async execute(
    grant: any,
    canonicalAction: any
  ): Promise<{
    success: boolean;
    result?: unknown;
    error?: string;
    status: 'SUCCESS' | 'FAILURE' | 'UNKNOWN';
  }> {
    // Simulate execution delay
    await this.sleep(this.config.defaultDelayMs);

    // Deterministic failure/unknown based on grant ID hash
    const grantIdHash = this.hashString(grant.grantId);
    const failureThreshold = this.config.failureRate;
    const unknownThreshold = this.config.failureRate + this.config.unknownRate;

    if (grantIdHash < failureThreshold) {
      return {
        success: false,
        result: null,
        error: 'Simulated execution failure',
        status: 'FAILURE' as const,
      };
    }

    if (grantIdHash < unknownThreshold) {
      return {
        success: false,
        result: null,
        error: 'Simulated unknown result',
        status: 'UNKNOWN' as const,
      };
    }

    // Success - return simulated result
    return {
      success: true,
      result: {
        message: 'Action executed successfully (simulated)',
        grantId: grant.grantId,
        actionId: grant.actionId,
        timestamp: new Date().toISOString(),
        simulated: true,
      },
      error: undefined,
      status: 'SUCCESS' as const,
    };
  }

  private sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  private hashString(str: string): number {
    let hash = 0;
    for (let i = 0; i < str.length; i++) {
      const char = str.charCodeAt(i);
      hash = ((hash << 5) - hash) + char;
      hash = hash & hash; // Convert to 32bit integer
    }
    return Math.abs(hash) / 0xFFFFFFFF; // Normalize to 0-1
  }
}

export default SimulatedExecutor;