/**
 * Policy Engine Types
 *
 * Defines the policy rule structure and evaluation logic.
 * The Policy Engine is DETERMINISTIC - same input always produces same output.
 */

import { z } from 'zod';
import type { Decision, EvaluationContext, EvaluationResult, CanonicalPolicy } from '../types';

/**
 * Operator types for policy conditions.
 */
export const OperatorSchema = z.enum([
  'eq',           // Equal
  'neq',          // Not equal
  'gt',           // Greater than
  'gte',          // Greater than or equal
  'lt',           // Less than
  'lte',          // Less than or equal
  'in',           // In array/set
  'nin',          // Not in array/set
  'contains',     // String/array contains
  'startsWith',   // String starts with
  'endsWith',     // String ends with
  'matches',      // Regex match
  'exists',       // Field exists
  'notExists',    // Field does not exist
]);
export type Operator = z.infer<typeof OperatorSchema>;

/**
 * Policy condition - a single logical condition.
 */
export const ConditionSchema = z.object({
  field: z.string().min(1),           // Field path (e.g., "principal.role", "resource.owner")
  operator: OperatorSchema,
  value: z.unknown(),                 // Comparison value
});
export type Condition = z.infer<typeof ConditionSchema>;

/**
 * Policy rule - a set of conditions that produce a decision.
 */
export const PolicyRuleSchema = z.object({
  ruleId: z.string().ulid(),
  name: z.string().min(1).max(256),
  description: z.string().optional(),
  conditions: z.array(ConditionSchema).min(1),
  decision: z.enum(['ALLOW', 'DENY', 'REQUIRES_APPROVAL']), // UNKNOWN not allowed in rules
  priority: z.number().int().default(0), // Higher priority = evaluated first
  effect: z.enum(['permit', 'deny']).default('permit'), // For explicit deny rules
});
export type PolicyRule = z.infer<typeof PolicyRuleSchema>;

/**
 * Policy rule set - ordered collection of rules.
 */
export const PolicyRuleSetSchema = z.object({
  rules: z.array(PolicyRuleSchema),
  defaultDecision: z.enum(['ALLOW', 'DENY', 'REQUIRES_APPROVAL']).default('DENY'),
  combine: z.enum(['first-match', 'collect-all']).default('first-match'),
});
export type PolicyRuleSet = z.infer<typeof PolicyRuleSetSchema>;

/**
 * Evaluation trace entry - for debugging and audit.
 */
export const EvaluationTraceEntrySchema = z.object({
  ruleId: z.string().ulid(),
  ruleName: z.string(),
  matched: z.boolean(),
  conditions: z.array(z.object({
    field: z.string(),
    operator: z.string(),
    expected: z.unknown(),
    actual: z.unknown(),
    matched: z.boolean(),
  })),
  decision: z.enum(['ALLOW', 'DENY', 'REQUIRES_APPROVAL']).optional(),
});
export type EvaluationTraceEntry = z.infer<typeof EvaluationTraceEntrySchema>;

/**
 * Extended evaluation result with trace.
 */
export const DetailedEvaluationResultSchema = z.object({
  decision: z.enum(['ALLOW', 'DENY', 'REQUIRES_APPROVAL', 'UNKNOWN']),
  policyId: z.string().ulid().optional(),
  canonicalPolicyId: z.string().ulid().optional(),
  reason: z.string(),
  evaluatedAt: z.string().datetime(),
  expiresAt: z.string().datetime().optional(),
  trace: z.array(EvaluationTraceEntrySchema).optional(),
  metadata: z.record(z.unknown()).optional(),
});
export type DetailedEvaluationResult = z.infer<typeof DetailedEvaluationResultSchema>;

/**
 * Policy Engine interface - the core deterministic evaluator.
 */
export interface PolicyEngine {
  /**
   * Evaluate a request against a canonical policy.
   * PURE FUNCTION - no side effects, deterministic.
   */
  evaluate(request: EvaluationRequest): EvaluationResult;

  /**
   * Evaluate with detailed trace for debugging.
   */
  evaluateWithTrace(request: EvaluationRequest): DetailedEvaluationResult;
}

/**
 * Evaluation request for the Policy Engine.
 */
export const EvaluationRequestSchema = z.object({
  context: z.object({
    tenantId: z.string().ulid(),
    principalId: z.string().ulid(),
    actionId: z.string().ulid(),
    resource: z.record(z.unknown()).optional(),
    metadata: z.record(z.unknown()).optional(),
    timestamp: z.string().datetime(),
    correlationId: z.string().uuid().optional(),
  }),
  canonicalPolicyId: z.string().ulid().optional(),
  ruleSet: PolicyRuleSetSchema.optional(), // For ad-hoc evaluation
});

export type EvaluationRequest = z.infer<typeof EvaluationRequestSchema>;

/**
 * Policy compilation result - validates and compiles a policy rule set.
 */
export const CompilationResultSchema = z.object({
  success: z.boolean(),
  ruleSet: PolicyRuleSetSchema.optional(),
  errors: z.array(z.object({
    ruleId: z.string().optional(),
    message: z.string(),
    code: z.string(),
  })).optional(),
  warnings: z.array(z.object({
    ruleId: z.string().optional(),
    message: z.string(),
  })).optional(),
});
export type CompilationResult = z.infer<typeof CompilationResultSchema>;

/**
 * Policy compiler - validates and compiles policies into executable rule sets.
 */
export interface PolicyCompiler {
  compile(policy: CanonicalPolicy): CompilationResult;
  compileRuleSet(ruleSet: PolicyRuleSet): CompilationResult;
}

/**
 * Built-in field resolvers for standard context fields.
 */
export const StandardFields = {
  'principal.id': (ctx: EvaluationContext) => ctx.principalId,
  'principal.tenant': (ctx: EvaluationContext) => ctx.tenantId,
  'action.id': (ctx: EvaluationContext) => ctx.actionId,
  'request.timestamp': (ctx: EvaluationContext) => ctx.timestamp,
  'request.correlationId': (ctx: EvaluationContext) => ctx.correlationId ?? null,
} as const;

/**
 * Resolve a field path from the evaluation context.
 * Supports dot notation: "resource.owner.id", "metadata.tags[0]"
 */
export function resolveField(ctx: EvaluationContext, field: string): unknown {
  // Check standard fields first
  if (field in StandardFields) {
    return StandardFields[field as keyof typeof StandardFields](ctx);
  }

  // Check resource
  if (field.startsWith('resource.')) {
    const path = field.slice('resource.'.length);
    return resolvePath(ctx.resource ?? {}, path);
  }

  // Check metadata
  if (field.startsWith('metadata.')) {
    const path = field.slice('metadata.'.length);
    return resolvePath(ctx.metadata ?? {}, path);
  }

  return undefined;
}

function resolvePath(obj: Record<string, unknown>, path: string): unknown {
  const parts = path.split('.');
  let current: unknown = obj;

  for (const part of parts) {
    // Handle array access: tags[0]
    const arrayMatch = part.match(/^(.+)\[(\d+)\]$/);
    if (arrayMatch) {
      const [, prop, index] = arrayMatch;
      if (current && typeof current === 'object' && prop in current) {
        const arr = (current as Record<string, unknown>)[prop];
        if (Array.isArray(arr)) {
          current = arr[parseInt(index, 10)];
          continue;
        }
      }
      return undefined;
    }

    if (current && typeof current === 'object' && part in current) {
      current = (current as Record<string, unknown>)[part];
    } else {
      return undefined;
    }
  }

  return current;
}

/**
 * Evaluate a single condition against a context.
 * PURE FUNCTION - deterministic.
 */
export function evaluateCondition(condition: Condition, ctx: EvaluationContext): boolean {
  const actual = resolveField(ctx, condition.field);

  switch (condition.operator) {
    case 'eq':
      return actual === condition.value;
    case 'neq':
      return actual !== condition.value;
    case 'gt':
      return compareValues(actual, condition.value) > 0;
    case 'gte':
      return compareValues(actual, condition.value) >= 0;
    case 'lt':
      return compareValues(actual, condition.value) < 0;
    case 'lte':
      return compareValues(actual, condition.value) <= 0;
    case 'in':
      if (!Array.isArray(condition.value)) return false;
      if (Array.isArray(actual)) {
        // Check if any element of actual is in condition.value
        return actual.some(item => condition.value.includes(item));
      }
      // Check if actual (scalar) is in condition.value
      return condition.value.includes(actual);
    case 'nin':
      if (!Array.isArray(condition.value)) return false;
      if (Array.isArray(actual)) {
        // Check if NO element of actual is in condition.value
        return !actual.some(item => condition.value.includes(item));
      }
      // Check if actual (scalar) is NOT in condition.value
      return !condition.value.includes(actual);
    case 'contains':
      if (typeof actual === 'string' && typeof condition.value === 'string') {
        return actual.includes(condition.value);
      }
      if (Array.isArray(actual)) {
        return actual.includes(condition.value);
      }
      return false;
    case 'startsWith':
      return typeof actual === 'string' && typeof condition.value === 'string' && actual.startsWith(condition.value);
    case 'endsWith':
      return typeof actual === 'string' && typeof condition.value === 'string' && actual.endsWith(condition.value);
    case 'matches':
      if (typeof actual === 'string' && typeof condition.value === 'string') {
        try {
          return new RegExp(condition.value).test(actual);
        } catch {
          return false;
        }
      }
      return false;
    case 'exists':
      return actual !== undefined && actual !== null;
    case 'notExists':
      return actual === undefined || actual === null;
    default:
      return false;
  }
}

function compareValues(a: unknown, b: unknown): number {
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  if (typeof a === 'string' && typeof b === 'string') return a.localeCompare(b);
  if (a instanceof Date && b instanceof Date) return a.getTime() - b.getTime();
  return String(a).localeCompare(String(b));
}

/**
 * Evaluate a rule against a context.
 * Returns { matched: boolean, decision: Decision | null }
 */
export function evaluateRule(rule: PolicyRule, ctx: EvaluationContext): { matched: boolean; decision: Decision | null } {
  const allMatched = rule.conditions.every(cond => evaluateCondition(cond, ctx));
  return {
    matched: allMatched,
    decision: allMatched ? rule.decision : null,
  };
}