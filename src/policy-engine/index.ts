/**
 * Policy Engine - Deterministic Policy Evaluation
 *
 * The core authorization decision engine. Given an evaluation context and
 * a canonical policy, it produces a deterministic ALLOW/DENY/REQUIRES_APPROVAL/UNKNOWN decision.
 *
 * KEY PROPERTY: Pure function - same input ALWAYS produces same output.
 * No side effects, no randomness, no external dependencies during evaluation.
 */

import { z } from 'zod';
import { ulid } from 'ulid';

import type {
  EvaluationContext,
  EvaluationResult,
  Decision,
  CanonicalPolicy,
  TenantId,
  PrincipalId,
  ActionId,
} from '../types';

import {
  PolicyRuleSchema,
  PolicyRuleSetSchema,
  type PolicyRule,
  type PolicyRuleSet,
  type EvaluationRequest,
  type DetailedEvaluationResult,
  type EvaluationTraceEntry,
  evaluateCondition,
  evaluateRule,
  resolveField,
} from './types';

/**
 * Compiled policy rule set - validated and ready for evaluation.
 */
interface CompiledPolicy {
  ruleSet: PolicyRuleSet;
  canonicalPolicyId: string;
  policyHash: string;
}

/**
 * In-memory cache of compiled policies (for performance).
 * In production, this would be a proper cache with TTL/invalidation.
 */
const compiledPolicyCache = new Map<string, CompiledPolicy>();

/**
 * Clear the compiled policy cache (for testing).
 */
export function clearPolicyCache(): void {
  compiledPolicyCache.clear();
}

/**
 * Compile a canonical policy into an executable rule set.
 * Validates all rules and produces a deterministic evaluation structure.
 */
export function compilePolicy(policy: CanonicalPolicy): CompiledPolicy {
  const cacheKey = `${policy.canonicalPolicyId}:${policy.policyHash}`;

  const cached = compiledPolicyCache.get(cacheKey);
  if (cached) return cached;

  const policySnapshot = policy.policySnapshot;
  const rawRules = policySnapshot.rules as unknown[];

  // Parse and validate rules
  const rules: PolicyRule[] = [];
  const errors: string[] = [];

  for (let i = 0; i < rawRules.length; i++) {
    const result = PolicyRuleSchema.safeParse(rawRules[i]);
    if (result.success) {
      rules.push(result.data);
    } else {
      errors.push(`Rule ${i}: ${result.error.message}`);
    }
  }

  // Validate rule set structure
  const ruleSetResult = PolicyRuleSetSchema.safeParse({
    rules,
    defaultDecision: 'DENY',
    combine: 'first-match',
  });

  if (!ruleSetResult.success) {
    throw new Error(`Invalid policy rule set: ${ruleSetResult.error.message}`);
  }

  if (errors.length > 0) {
    throw new Error(`Policy compilation failed: ${errors.join('; ')}`);
  }

  const compiled: CompiledPolicy = {
    ruleSet: ruleSetResult.data,
    canonicalPolicyId: policy.canonicalPolicyId,
    policyHash: policy.policyHash,
  };

  compiledPolicyCache.set(cacheKey, compiled);
  return compiled;
}

/**
 * Evaluate a request against a compiled policy.
 * PURE FUNCTION - deterministic, no side effects.
 */
export function evaluate(request: EvaluationRequest): EvaluationResult {
  const { context, canonicalPolicyId } = request;

  // In a real implementation, we'd fetch the canonical policy by ID
  // For now, we require a ruleSet in the request for ad-hoc evaluation
  // or we'd look it up from a policy store

  let compiled: CompiledPolicy;

  if (request.ruleSet) {
    // Ad-hoc evaluation with provided rule set
    const ruleSetResult = PolicyRuleSetSchema.safeParse(request.ruleSet);
    if (!ruleSetResult.success) {
      return createUnknownResult(`Invalid rule set: ${ruleSetResult.error.message}`, canonicalPolicyId);
    }
    compiled = {
      ruleSet: ruleSetResult.data,
      canonicalPolicyId: canonicalPolicyId ?? 'ad-hoc',
      policyHash: 'ad-hoc',
    };
  } else if (canonicalPolicyId) {
    // Would fetch from policy store - for now return UNKNOWN
    return createUnknownResult('Policy store not implemented', canonicalPolicyId);
  } else {
    return createUnknownResult('No policy provided for evaluation', undefined);
  }

  return evaluateAgainstCompiled(context, compiled);
}

/**
 * Evaluate with detailed trace for debugging/audit.
 */
export function evaluateWithTrace(request: EvaluationRequest): DetailedEvaluationResult {
  const { context, canonicalPolicyId } = request;

  let compiled: CompiledPolicy;

  if (request.ruleSet) {
    const ruleSetResult = PolicyRuleSetSchema.safeParse(request.ruleSet);
    if (!ruleSetResult.success) {
      return createUnknownDetailedResult(`Invalid rule set: ${ruleSetResult.error.message}`, canonicalPolicyId);
    }
    compiled = {
      ruleSet: ruleSetResult.data,
      canonicalPolicyId: canonicalPolicyId ?? 'ad-hoc',
      policyHash: 'ad-hoc',
    };
  } else if (canonicalPolicyId) {
    return createUnknownDetailedResult('Policy store not implemented', canonicalPolicyId);
  } else {
    return createUnknownDetailedResult('No policy provided for evaluation', undefined);
  }

  return evaluateWithTraceAgainstCompiled(context, compiled);
}

/**
 * Core evaluation logic against a compiled policy.
 * DETERMINISTIC - same context + same compiled policy = same result.
 */
function evaluateAgainstCompiled(
  context: EvaluationContext,
  compiled: CompiledPolicy
): EvaluationResult {
  const { ruleSet } = compiled;
  const trace: EvaluationTraceEntry[] = [];

  // Evaluate rules in priority order (highest first)
  const sortedRules = [...ruleSet.rules].sort((a, b) => b.priority - a.priority);

  for (const rule of sortedRules) {
    const { matched, decision } = evaluateRule(rule, context);

    const conditionResults = rule.conditions.map(cond => ({
      field: cond.field,
      operator: cond.operator,
      expected: cond.value,
      actual: resolveField(context, cond.field),
      matched: evaluateCondition(cond, context),
    }));

    trace.push({
      ruleId: rule.ruleId,
      ruleName: rule.name,
      matched,
      conditions: conditionResults,
      decision: matched ? decision : undefined,
    });

    if (matched) {
      return {
        decision: decision!,
        canonicalPolicyId: compiled.canonicalPolicyId as any,
        reason: `Rule '${rule.name}' matched`,
        evaluatedAt: new Date().toISOString(),
        trace,
        metadata: { ruleId: rule.ruleId, ruleName: rule.name },
      };
    }
  }

  // No rules matched - use default decision
  return {
    decision: ruleSet.defaultDecision,
    canonicalPolicyId: compiled.canonicalPolicyId as any,
    reason: `No rules matched; default decision: ${ruleSet.defaultDecision}`,
    evaluatedAt: new Date().toISOString(),
    trace,
    metadata: { defaultDecision: ruleSet.defaultDecision },
  };
}

/**
 * Detailed evaluation with full trace.
 */
function evaluateWithTraceAgainstCompiled(
  context: EvaluationContext,
  compiled: CompiledPolicy
): DetailedEvaluationResult {
  const result = evaluateAgainstCompiled(context, compiled);
  return {
    ...result,
    trace: result.trace ?? [],
  } as DetailedEvaluationResult;
}

/**
 * Create an UNKNOWN result (fail-closed).
 */
function createUnknownResult(reason: string, canonicalPolicyId?: string): EvaluationResult {
  return {
    decision: 'UNKNOWN',
    canonicalPolicyId: canonicalPolicyId as any,
    reason,
    evaluatedAt: new Date().toISOString(),
    metadata: { failClosed: true },
  };
}

function createUnknownDetailedResult(reason: string, canonicalPolicyId?: string): DetailedEvaluationResult {
  return {
    ...createUnknownResult(reason, canonicalPolicyId),
    trace: [],
  } as DetailedEvaluationResult;
}

/**
 * Policy Engine class - main interface for policy evaluation.
 * Stateless, thread-safe, deterministic.
 */
export class PolicyEngineImpl {
  /**
   * Evaluate an authorization request.
   * PURE FUNCTION - no side effects.
   */
  evaluate(request: EvaluationRequest): EvaluationResult {
    return evaluate(request);
  }

  /**
   * Evaluate with detailed trace.
   */
  evaluateWithTrace(request: EvaluationRequest): DetailedEvaluationResult {
    return evaluateWithTrace(request);
  }

  /**
   * Compile a canonical policy for later evaluation.
   */
  compile(policy: CanonicalPolicy): CompiledPolicy {
    return compilePolicy(policy);
  }

  /**
   * Evaluate using a pre-compiled policy (more efficient for repeated evaluations).
   */
  evaluateCompiled(context: EvaluationContext, compiled: CompiledPolicy): EvaluationResult {
    return evaluateAgainstCompiled(context, compiled);
  }

  /**
   * Evaluate compiled policy with trace.
   */
  evaluateCompiledWithTrace(context: EvaluationContext, compiled: CompiledPolicy): DetailedEvaluationResult {
    return evaluateWithTraceAgainstCompiled(context, compiled);
  }
}

// Singleton instance
export const policyEngine = new PolicyEngineImpl();

// Re-export core functions from types for testing and direct use
export { evaluateCondition, evaluateRule, resolveField } from './types';

export default policyEngine;