/**
 * Unit tests for Core Types
 */

import { describe, it, expect } from 'vitest';
import { ulid } from 'ulid';

import {
  TenantIdSchema,
  PrincipalIdSchema,
  ActionIdSchema,
  PolicyIdSchema,
  GrantIdSchema,
  CanonicalPolicyIdSchema,
  DecisionSchema,
  EvaluationContextSchema,
  EvaluationResultSchema,
  ProposedActionSchema,
  AuthorizationGrantSchema,
  PolicySchema,
  CanonicalPolicySchema,
  AuditEntrySchema,
  KillSwitchSchema,
  isAllowDecision,
  isDenyDecision,
  isRequiresApprovalDecision,
  isUnknownDecision,
  isTerminalDecision,
  isGrantConsumable,
} from '../../src/types';

describe('Core Types - Schema Validation', () => {
  it('validates TenantId (ULID)', () => {
    const valid = ulid();
    expect(TenantIdSchema.safeParse(valid).success).toBe(true);

    expect(TenantIdSchema.safeParse('not-a-ulid').success).toBe(false);
    expect(TenantIdSchema.safeParse('').success).toBe(false);
  });

  it('validates PrincipalId (ULID)', () => {
    const valid = ulid();
    expect(PrincipalIdSchema.safeParse(valid).success).toBe(true);
    expect(PrincipalIdSchema.safeParse('invalid').success).toBe(false);
  });

  it('validates ActionId (ULID)', () => {
    const valid = ulid();
    expect(ActionIdSchema.safeParse(valid).success).toBe(true);
  });

  it('validates Decision enum', () => {
    expect(DecisionSchema.safeParse('ALLOW').success).toBe(true);
    expect(DecisionSchema.safeParse('DENY').success).toBe(true);
    expect(DecisionSchema.safeParse('REQUIRES_APPROVAL').success).toBe(true);
    expect(DecisionSchema.safeParse('UNKNOWN').success).toBe(true);
    expect(DecisionSchema.safeParse('INVALID').success).toBe(false);
  });

  it('validates EvaluationContext', () => {
    const valid = {
      tenantId: ulid(),
      principalId: ulid(),
      actionId: ulid(),
      resource: { key: 'value' },
      metadata: { tag: 'test' },
      timestamp: new Date().toISOString(),
      correlationId: '550e8400-e29b-41d4-a716-446655440000',
    };
    expect(EvaluationContextSchema.safeParse(valid).success).toBe(true);

    // Missing required fields
    expect(EvaluationContextSchema.safeParse({}).success).toBe(false);
    expect(EvaluationContextSchema.safeParse({ tenantId: ulid() }).success).toBe(false);
  });

  it('validates EvaluationResult', () => {
    const valid = {
      decision: 'ALLOW',
      policyId: ulid(),
      canonicalPolicyId: ulid(),
      reason: 'Test reason',
      evaluatedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 3600000).toISOString(),
      metadata: { ruleId: ulid() },
    };
    expect(EvaluationResultSchema.safeParse(valid).success).toBe(true);
  });

  it('validates ProposedAction', () => {
    const valid = {
      actionId: ulid(),
      tenantId: ulid(),
      principalId: ulid(),
      operation: 'read',
      targetResource: 'document:123',
      parameters: { key: 'value' },
      proposedAt: new Date().toISOString(),
      correlationId: '550e8400-e29b-41d4-a716-446655440000',
    };
    expect(ProposedActionSchema.safeParse(valid).success).toBe(true);

    // Empty operation should fail
    expect(ProposedActionSchema.safeParse({ ...valid, operation: '' }).success).toBe(false);
    expect(ProposedActionSchema.safeParse({ ...valid, targetResource: '' }).success).toBe(false);
  });

  it('validates AuthorizationGrant', () => {
    const valid = {
      grantId: ulid(),
      actionId: ulid(),
      tenantId: ulid(),
      principalId: ulid(),
      decision: 'ALLOW',
      canonicalPolicyId: ulid(),
      issuedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 3600000).toISOString(),
      consumedAt: null,
      consumed: false,
      version: 0,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      metadata: {},
    };
    expect(AuthorizationGrantSchema.safeParse(valid).success).toBe(true);
  });

  it('validates Policy with semver version', () => {
    const valid = {
      policyId: ulid(),
      tenantId: ulid(),
      name: 'Test Policy',
      version: '1.0.0',
      description: 'Test',
      rules: [],
      createdAt: new Date().toISOString(),
      createdBy: ulid(),
      isActive: true,
    };
    expect(PolicySchema.safeParse(valid).success).toBe(true);

    // Invalid semver
    expect(PolicySchema.safeParse({ ...valid, version: '1.0' }).success).toBe(false);
    expect(PolicySchema.safeParse({ ...valid, version: 'v1.0.0' }).success).toBe(false);
    expect(PolicySchema.safeParse({ ...valid, version: '1.0.0-beta' }).success).toBe(false);
  });

  it('validates CanonicalPolicy', () => {
    const valid = {
      canonicalPolicyId: ulid(),
      policyId: ulid(),
      tenantId: ulid(),
      canonicalizedAt: new Date().toISOString(),
      canonicalizedBy: ulid(),
      policyHash: 'a'.repeat(64),
      policySnapshot: {
        policyId: ulid(),
        tenantId: ulid(),
        name: 'Test',
        version: '1.0.0',
        rules: [],
        createdAt: new Date().toISOString(),
        createdBy: ulid(),
        isActive: true,
      },
    };
    expect(CanonicalPolicySchema.safeParse(valid).success).toBe(true);

    // Hash must be 64 chars
    expect(CanonicalPolicySchema.safeParse({ ...valid, policyHash: 'short' }).success).toBe(false);
  });

  it('validates AuditEntry', () => {
    const valid = {
      entryId: ulid(),
      tenantId: ulid(),
      principalId: ulid(),
      actionId: ulid(),
      decision: 'ALLOW',
      canonicalPolicyId: ulid(),
      evaluationResult: { decision: 'ALLOW', reason: 'Test', evaluatedAt: new Date().toISOString() },
      grantId: ulid(),
      executed: false,
      executedAt: null,
      executionResult: null,
      createdAt: new Date().toISOString(),
    };
    expect(AuditEntrySchema.safeParse(valid).success).toBe(true);
  });

  it('validates KillSwitch', () => {
    const valid = {
      killSwitchId: ulid(),
      tenantId: ulid(),
      reason: 'Emergency',
      activatedAt: new Date().toISOString(),
      activatedBy: ulid(),
      isActive: true,
      deactivatedAt: null,
      deactivatedBy: null,
    };
    expect(KillSwitchSchema.safeParse(valid).success).toBe(true);

    // Global kill switch (tenantId = null)
    const global = { ...valid, tenantId: null };
    expect(KillSwitchSchema.safeParse(global).success).toBe(true);
  });
});

describe('Type Guards', () => {
  it('isAllowDecision', () => {
    expect(isAllowDecision('ALLOW')).toBe(true);
    expect(isAllowDecision('DENY')).toBe(false);
    expect(isAllowDecision('REQUIRES_APPROVAL')).toBe(false);
    expect(isAllowDecision('UNKNOWN')).toBe(false);
  });

  it('isDenyDecision', () => {
    expect(isDenyDecision('DENY')).toBe(true);
    expect(isDenyDecision('ALLOW')).toBe(false);
    expect(isDenyDecision('REQUIRES_APPROVAL')).toBe(false);
    expect(isDenyDecision('UNKNOWN')).toBe(false);
  });

  it('isRequiresApprovalDecision', () => {
    expect(isRequiresApprovalDecision('REQUIRES_APPROVAL')).toBe(true);
    expect(isRequiresApprovalDecision('ALLOW')).toBe(false);
    expect(isRequiresApprovalDecision('DENY')).toBe(false);
    expect(isRequiresApprovalDecision('UNKNOWN')).toBe(false);
  });

  it('isUnknownDecision', () => {
    expect(isUnknownDecision('UNKNOWN')).toBe(true);
    expect(isUnknownDecision('ALLOW')).toBe(false);
    expect(isUnknownDecision('DENY')).toBe(false);
    expect(isUnknownDecision('REQUIRES_APPROVAL')).toBe(false);
  });

  it('isTerminalDecision', () => {
    expect(isTerminalDecision('ALLOW')).toBe(true);
    expect(isTerminalDecision('DENY')).toBe(true);
    expect(isTerminalDecision('REQUIRES_APPROVAL')).toBe(false);
    expect(isTerminalDecision('UNKNOWN')).toBe(false);
  });

  it('isGrantConsumable', () => {
    const now = new Date();
    const future = new Date(now.getTime() + 3600000).toISOString();
    const past = new Date(now.getTime() - 3600000).toISOString();

    const validGrant = {
      grantId: ulid(),
      actionId: ulid(),
      tenantId: ulid(),
      principalId: ulid(),
      decision: 'ALLOW' as const,
      canonicalPolicyId: ulid(),
      issuedAt: now.toISOString(),
      expiresAt: future,
      consumedAt: null,
      consumed: false,
      metadata: {},
    };

    expect(isGrantConsumable(validGrant)).toBe(true);
    expect(isGrantConsumable({ ...validGrant, consumed: true })).toBe(false);
    expect(isGrantConsumable({ ...validGrant, expiresAt: past })).toBe(false);
    expect(isGrantConsumable({ ...validGrant, consumed: true, expiresAt: past })).toBe(false);
  });
});