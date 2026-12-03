/**
 * Unit tests for Policy Engine
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { ulid } from 'ulid';

import {
  evaluateCondition,
  evaluateRule,
  resolveField,
  compilePolicy,
  evaluate,
  evaluateWithTrace,
  PolicyEngineImpl,
  clearPolicyCache,
} from '../../src/policy-engine';

import type { EvaluationContext, CanonicalPolicy, Decision } from '../../src/types';

// Test fixtures
const createContext = (overrides: Partial<EvaluationContext> = {}): EvaluationContext => ({
  tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as any,
  principalId: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as any,
  actionId: '01ARZ3NDEKTSV4RRFFQ69G5FAX' as any,
  resource: { owner: 'user-123', type: 'document', sensitivity: 'high' },
  metadata: { tags: ['finance', 'confidential'], requestId: 'req-456' },
  timestamp: new Date().toISOString(),
  correlationId: '550e8400-e29b-41d4-a716-446655440000',
  ...overrides,
});

const createCanonicalPolicy = (rules: any[] = []): CanonicalPolicy => ({
  canonicalPolicyId: ulid() as any,
  policyId: ulid() as any,
  tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as any,
  canonicalizedAt: new Date().toISOString(),
  canonicalizedBy: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as any,
  policyHash: 'a'.repeat(64),
  policySnapshot: {
    policyId: ulid() as any,
    tenantId: '01ARZ3NDEKTSV4RRFFQ69G5FAV' as any,
    name: 'Test Policy',
    version: '1.0.0',
    description: 'Test policy for unit tests',
    rules,
    createdAt: new Date().toISOString(),
    createdBy: '01ARZ3NDEKTSV4RRFFQ69G5FAW' as any,
    isActive: true,
  },
});

describe('Policy Engine - Core Functions', () => {
  beforeEach(() => {
    clearPolicyCache();
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-01T12:00:00.000Z'));
  });

  describe('resolveField', () => {
    it('resolves standard fields', () => {
      const ctx = createContext();
      expect(resolveField(ctx, 'principal.id')).toBe(ctx.principalId);
      expect(resolveField(ctx, 'principal.tenant')).toBe(ctx.tenantId);
      expect(resolveField(ctx, 'action.id')).toBe(ctx.actionId);
      expect(resolveField(ctx, 'request.timestamp')).toBe(ctx.timestamp);
    });

    it('resolves resource fields with dot notation', () => {
      const ctx = createContext();
      expect(resolveField(ctx, 'resource.owner')).toBe('user-123');
      expect(resolveField(ctx, 'resource.type')).toBe('document');
      expect(resolveField(ctx, 'resource.sensitivity')).toBe('high');
    });

    it('resolves metadata fields', () => {
      const ctx = createContext();
      expect(resolveField(ctx, 'metadata.tags')).toEqual(['finance', 'confidential']);
      expect(resolveField(ctx, 'metadata.requestId')).toBe('req-456');
    });

    it('handles array access', () => {
      const ctx = createContext({
        metadata: { tags: ['first', 'second', 'third'] },
      });
      expect(resolveField(ctx, 'metadata.tags[0]')).toBe('first');
      expect(resolveField(ctx, 'metadata.tags[1]')).toBe('second');
    });

    it('returns undefined for non-existent fields', () => {
      const ctx = createContext();
      expect(resolveField(ctx, 'resource.nonexistent')).toBeUndefined();
      expect(resolveField(ctx, 'metadata.missing')).toBeUndefined();
    });
  });

  describe('evaluateCondition', () => {
    const ctx = createContext();

    it('evaluates eq operator', () => {
      expect(evaluateCondition({ field: 'resource.type', operator: 'eq', value: 'document' }, ctx)).toBe(true);
      expect(evaluateCondition({ field: 'resource.type', operator: 'eq', value: 'image' }, ctx)).toBe(false);
    });

    it('evaluates neq operator', () => {
      expect(evaluateCondition({ field: 'resource.type', operator: 'neq', value: 'image' }, ctx)).toBe(true);
      expect(evaluateCondition({ field: 'resource.type', operator: 'neq', value: 'document' }, ctx)).toBe(false);
    });

    it('evaluates in operator', () => {
      expect(evaluateCondition({ field: 'metadata.tags', operator: 'in', value: ['finance', 'hr'] }, ctx)).toBe(true);
      expect(evaluateCondition({ field: 'resource.type', operator: 'in', value: ['doc', 'sheet'] }, ctx)).toBe(false);
    });

    it('evaluates nin operator', () => {
      expect(evaluateCondition({ field: 'resource.type', operator: 'nin', value: ['image', 'video'] }, ctx)).toBe(true);
      expect(evaluateCondition({ field: 'resource.type', operator: 'nin', value: ['document', 'sheet'] }, ctx)).toBe(false);
    });

    it('evaluates contains operator', () => {
      expect(evaluateCondition({ field: 'metadata.tags', operator: 'contains', value: 'finance' }, ctx)).toBe(true);
      expect(evaluateCondition({ field: 'resource.type', operator: 'contains', value: 'doc' }, ctx)).toBe(true);
      expect(evaluateCondition({ field: 'resource.type', operator: 'contains', value: 'img' }, ctx)).toBe(false);
    });

    it('evaluates startsWith/endsWith', () => {
      expect(evaluateCondition({ field: 'resource.owner', operator: 'startsWith', value: 'user' }, ctx)).toBe(true);
      expect(evaluateCondition({ field: 'resource.owner', operator: 'endsWith', value: '123' }, ctx)).toBe(true);
    });

    it('evaluates gt/gte/lt/lte for numbers', () => {
      const numCtx = createContext({
        resource: { ...createContext().resource, count: 10 },
      });
      expect(evaluateCondition({ field: 'resource.count', operator: 'gt', value: 5 }, numCtx)).toBe(true);
      expect(evaluateCondition({ field: 'resource.count', operator: 'gte', value: 10 }, numCtx)).toBe(true);
      expect(evaluateCondition({ field: 'resource.count', operator: 'lt', value: 15 }, numCtx)).toBe(true);
      expect(evaluateCondition({ field: 'resource.count', operator: 'lte', value: 10 }, numCtx)).toBe(true);
    });

    it('evaluates exists/notExists', () => {
      expect(evaluateCondition({ field: 'resource.owner', operator: 'exists', value: null }, ctx)).toBe(true);
      expect(evaluateCondition({ field: 'resource.missing', operator: 'notExists', value: null }, ctx)).toBe(true);
      expect(evaluateCondition({ field: 'resource.missing', operator: 'exists', value: null }, ctx)).toBe(false);
    });

    it('evaluates matches (regex)', () => {
      expect(evaluateCondition({ field: 'resource.owner', operator: 'matches', value: '^user-\\d+$' }, ctx)).toBe(true);
      expect(evaluateCondition({ field: 'resource.owner', operator: 'matches', value: '^admin-' }, ctx)).toBe(false);
    });
  });

  describe('evaluateRule', () => {
    const ctx = createContext();

    it('matches when all conditions match', () => {
      const rule = {
        ruleId: ulid(),
        name: 'Finance Access',
        conditions: [
          { field: 'metadata.tags', operator: 'contains', value: 'finance' },
          { field: 'resource.sensitivity', operator: 'eq', value: 'high' },
        ],
        decision: 'ALLOW' as Decision,
        priority: 10,
      };

      const result = evaluateRule(rule, ctx);
      expect(result.matched).toBe(true);
      expect(result.decision).toBe('ALLOW');
    });

    it('does not match when any condition fails', () => {
      const rule = {
        ruleId: ulid(),
        name: 'Finance Access',
        conditions: [
          { field: 'metadata.tags', operator: 'contains', value: 'finance' },
          { field: 'resource.sensitivity', operator: 'eq', value: 'low' }, // fails
        ],
        decision: 'ALLOW' as Decision,
        priority: 10,
      };

      const result = evaluateRule(rule, ctx);
      expect(result.matched).toBe(false);
      expect(result.decision).toBeNull();
    });
  });
});

describe('Policy Engine - Compilation & Evaluation', () => {
  beforeEach(() => {
    clearPolicyCache();
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-01T12:00:00.000Z'));
  });

  it('compiles a valid policy', () => {
    const policy = createCanonicalPolicy([
      {
        ruleId: ulid(),
        name: 'Allow Finance',
        conditions: [
          { field: 'metadata.tags', operator: 'contains', value: 'finance' },
        ],
        decision: 'ALLOW',
        priority: 10,
      },
    ]);

    const compiled = compilePolicy(policy);
    expect(compiled.canonicalPolicyId).toBe(policy.canonicalPolicyId);
    expect(compiled.ruleSet.rules).toHaveLength(1);
  });

  it('evaluates ALLOW when rule matches', () => {
    const policy = createCanonicalPolicy([
      {
        ruleId: ulid(),
        name: 'Allow Finance',
        conditions: [
          { field: 'metadata.tags', operator: 'contains', value: 'finance' },
        ],
        decision: 'ALLOW',
        priority: 10,
      },
    ]);

    const compiled = compilePolicy(policy);
    const ctx = createContext();
    const result = evaluate({ context: ctx, ruleSet: compiled.ruleSet });

    expect(result.decision).toBe('ALLOW');
    expect(result.reason).toContain('Allow Finance');
  });

  it('evaluates DENY when no rules match (default)', () => {
    const policy = createCanonicalPolicy([
      {
        ruleId: ulid(),
        name: 'Allow Finance',
        conditions: [
          { field: 'metadata.tags', operator: 'contains', value: 'hr' }, // won't match
        ],
        decision: 'ALLOW',
        priority: 10,
      },
    ]);

    const compiled = compilePolicy(policy);
    const ctx = createContext();
    const result = evaluate({ context: ctx, ruleSet: compiled.ruleSet });

    expect(result.decision).toBe('DENY');
    expect(result.reason).toContain('default decision');
  });

  it('evaluates REQUIRES_APPROVAL when rule matches with that decision', () => {
    const policy = createCanonicalPolicy([
      {
        ruleId: ulid(),
        name: 'High Sensitivity Requires Approval',
        conditions: [
          { field: 'resource.sensitivity', operator: 'eq', value: 'high' },
        ],
        decision: 'REQUIRES_APPROVAL',
        priority: 10,
      },
    ]);

    const compiled = compilePolicy(policy);
    const ctx = createContext();
    const result = evaluate({ context: ctx, ruleSet: compiled.ruleSet });

    expect(result.decision).toBe('REQUIRES_APPROVAL');
  });

  it('uses priority order (higher priority first)', () => {
    const policy = createCanonicalPolicy([
      {
        ruleId: ulid(),
        name: 'Low Priority Deny',
        conditions: [{ field: 'resource.type', operator: 'eq', value: 'document' }],
        decision: 'DENY',
        priority: 1,
      },
      {
        ruleId: ulid(),
        name: 'High Priority Allow',
        conditions: [{ field: 'resource.type', operator: 'eq', value: 'document' }],
        decision: 'ALLOW',
        priority: 100,
      },
    ]);

    const compiled = compilePolicy(policy);
    const ctx = createContext();
    const result = evaluate({ context: ctx, ruleSet: compiled.ruleSet });

    // High priority ALLOW should win
    expect(result.decision).toBe('ALLOW');
    expect(result.metadata?.ruleName).toBe('High Priority Allow');
  });

  it('produces deterministic results (same input = same output)', () => {
    const policy = createCanonicalPolicy([
      {
        ruleId: ulid(),
        name: 'Test Rule',
        conditions: [{ field: 'metadata.tags', operator: 'contains', value: 'finance' }],
        decision: 'ALLOW',
        priority: 10,
      },
    ]);

    const compiled = compilePolicy(policy);
    const ctx = createContext();

    const result1 = evaluate({ context: ctx, ruleSet: compiled.ruleSet });
    const result2 = evaluate({ context: ctx, ruleSet: compiled.ruleSet });
    const result3 = evaluate({ context: ctx, ruleSet: compiled.ruleSet });

    expect(result1.decision).toBe(result2.decision);
    expect(result2.decision).toBe(result3.decision);
    expect(result1.reason).toBe(result2.reason);
    expect(result1.evaluatedAt).toBe(result2.evaluatedAt); // frozen time
  });

  it('includes trace in detailed evaluation', () => {
    const policy = createCanonicalPolicy([
      {
        ruleId: ulid(),
        name: 'Test Rule',
        conditions: [
          { field: 'metadata.tags', operator: 'contains', value: 'finance' },
          { field: 'resource.sensitivity', operator: 'eq', value: 'high' },
        ],
        decision: 'ALLOW',
        priority: 10,
      },
    ]);

    const compiled = compilePolicy(policy);
    const ctx = createContext();
    const result = evaluateWithTrace({ context: ctx, ruleSet: compiled.ruleSet });

    expect(result.trace).toBeDefined();
    expect(result.trace!.length).toBeGreaterThan(0);
    expect(result.trace![0].conditions).toHaveLength(2);
    expect(result.trace![0].conditions[0].matched).toBe(true);
    expect(result.trace![0].conditions[1].matched).toBe(true);
  });
});

describe('PolicyEngineImpl class', () => {
  beforeEach(() => {
    clearPolicyCache();
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-01T12:00:00.000Z'));
  });

  it('evaluates using instance method', () => {
    const engine = new PolicyEngineImpl();
    const policy = createCanonicalPolicy([
      {
        ruleId: ulid(),
        name: 'Test',
        conditions: [{ field: 'metadata.tags', operator: 'contains', value: 'finance' }],
        decision: 'ALLOW',
        priority: 10,
      },
    ]);

    const compiled = engine.compile(policy);
    const ctx = createContext();
    const result = engine.evaluateCompiled(ctx, compiled);

    expect(result.decision).toBe('ALLOW');
  });

  it('returns UNKNOWN when no policy provided', () => {
    const engine = new PolicyEngineImpl();
    const ctx = createContext();
    const result = engine.evaluate({ context: ctx });

    expect(result.decision).toBe('UNKNOWN');
    expect(result.metadata?.failClosed).toBe(true);
  });
});