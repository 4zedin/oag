-- ============================================================
-- OAG v0.2.4 — POSTGRESQL SCHEMA FINAL (Validated)
-- Based on working test_half1.sql patterns
-- ============================================================

-- Extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================================
-- 1. TENANTS
-- ============================================================
CREATE TABLE tenants (
    tenant_id      UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name           VARCHAR(256) NOT NULL,
    is_active      BOOLEAN NOT NULL DEFAULT true,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================
-- 2. PRINCIPALS
-- ============================================================
CREATE TABLE principals (
    principal_id   UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id      UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    external_id    VARCHAR(256) NOT NULL,
    auth_method    VARCHAR(32) NOT NULL CHECK (auth_method IN ('JWT','MTLS','API_KEY')),
    is_active      BOOLEAN NOT NULL DEFAULT true,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, auth_method, external_id),
    UNIQUE (tenant_id, principal_id)
);

ALTER TABLE principals ENABLE ROW LEVEL SECURITY;
ALTER TABLE principals FORCE ROW LEVEL SECURITY;

CREATE POLICY principals_tenant_isolation ON principals
    USING (tenant_id = current_setting('app.current_tenant_id')::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id')::uuid);

-- ============================================================
-- 3. POLICIES
-- ============================================================
CREATE TABLE policies (
    policy_id      UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id      UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    name           VARCHAR(256) NOT NULL,
    version        VARCHAR(32) NOT NULL,
    description    TEXT,
    rules          JSONB NOT NULL,
    is_active      BOOLEAN NOT NULL DEFAULT true,
    created_by     UUID NOT NULL REFERENCES principals(principal_id) ON DELETE RESTRICT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name, version)
);

ALTER TABLE policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE policies FORCE ROW LEVEL SECURITY;

CREATE POLICY policies_tenant_isolation ON policies
    USING (tenant_id = current_setting('app.current_tenant_id')::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id')::uuid);

-- ============================================================
-- 4. CANONICAL POLICIES (Immutable)
-- ============================================================
CREATE TABLE canonical_policies (
    canonical_policy_id  UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    policy_id            UUID NOT NULL REFERENCES policies(policy_id) ON DELETE RESTRICT,
    tenant_id            UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    policy_hash          CHAR(64) NOT NULL,
    policy_snapshot      JSONB NOT NULL,
    canonicalized_by     UUID NOT NULL REFERENCES principals(principal_id) ON DELETE RESTRICT,
    canonicalized_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (policy_id, policy_hash)
);

ALTER TABLE canonical_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE canonical_policies FORCE ROW LEVEL SECURITY;

CREATE POLICY canonical_policies_tenant_isolation ON canonical_policies
    USING (tenant_id = current_setting('app.current_tenant_id')::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id')::uuid);

CREATE INDEX ON canonical_policies (policy_id, canonicalized_at DESC);

-- ============================================================
-- 5. APPROVAL REQUESTS
-- ============================================================
CREATE TYPE approval_status AS ENUM ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED');
CREATE TYPE approval_decision AS ENUM ('ALLOW', 'DENY');

CREATE TABLE approval_requests (
    approval_request_id   UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id             UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    proposed_action       JSONB NOT NULL,
    evaluation_result     JSONB NOT NULL,
    risk_assessment       JSONB NOT NULL,
    canonical_policy_id   UUID NOT NULL REFERENCES canonical_policies(canonical_policy_id) ON DELETE RESTRICT,
    canonical_action_digest CHAR(64) NOT NULL,
    policy_hash           CHAR(64) NOT NULL,
    required_approvers    INT NOT NULL DEFAULT 1 CHECK (required_approvers > 0),
    separation_of_duty    BOOLEAN NOT NULL DEFAULT false,
    requested_by          UUID NOT NULL,
    status                approval_status NOT NULL DEFAULT 'PENDING',
    decided_at            TIMESTAMPTZ,
    decided_by            UUID,
    final_decision        approval_decision,
    expires_at            TIMESTAMPTZ NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT approval_requests_requested_by_fk
        FOREIGN KEY (tenant_id, requested_by) 
        REFERENCES principals(tenant_id, principal_id) ON DELETE RESTRICT,
    UNIQUE (approval_request_id, tenant_id)
);

ALTER TABLE approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_requests FORCE ROW LEVEL SECURITY;

CREATE POLICY approval_requests_tenant_isolation ON approval_requests
    USING (tenant_id = current_setting('app.current_tenant_id')::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id')::uuid);

CREATE INDEX ON approval_requests (tenant_id, status, expires_at) WHERE status = 'PENDING';

-- ============================================================
-- 6. APPROVAL VOTES
-- ============================================================
CREATE TABLE approval_votes (
    vote_id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    approval_request_id  UUID NOT NULL,
    tenant_id            UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    approver_id          UUID NOT NULL,
    decision             approval_decision NOT NULL,
    decided_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (approval_request_id, approver_id)
);

ALTER TABLE approval_votes ADD CONSTRAINT approval_votes_request_fk
    FOREIGN KEY (approval_request_id, tenant_id) 
    REFERENCES approval_requests(approval_request_id, tenant_id) ON DELETE CASCADE;

ALTER TABLE approval_votes ADD CONSTRAINT approval_votes_approver_fk
    FOREIGN KEY (tenant_id, approver_id) 
    REFERENCES principals(tenant_id, principal_id) ON DELETE RESTRICT;

ALTER TABLE approval_votes ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_votes FORCE ROW LEVEL SECURITY;

CREATE POLICY approval_votes_tenant_isolation ON approval_votes
    USING (tenant_id = current_setting('app.current_tenant_id')::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id')::uuid);

-- ============================================================
-- 7. GRANTS
-- ============================================================
CREATE TABLE grants (
    grant_id                    UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    action_id                   UUID NOT NULL,
    tenant_id                   UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    principal_id                UUID NOT NULL,
    canonical_action_digest     CHAR(64) NOT NULL,
    canonical_policy_id         UUID NOT NULL REFERENCES canonical_policies(canonical_policy_id) ON DELETE RESTRICT,
    policy_hash                 CHAR(64) NOT NULL,
    evaluation_result_digest    CHAR(64) NOT NULL,
    risk_assessment_digest      CHAR(64),
    approval_request_id         UUID,
    decision                    VARCHAR(16) NOT NULL CHECK (decision = 'ALLOW'),
    issued_at                   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at                  TIMESTAMPTZ NOT NULL,
    consumed                    BOOLEAN NOT NULL DEFAULT false,
    consumed_at                 TIMESTAMPTZ,
    version                     INT NOT NULL DEFAULT 0,
    idempotency_key             VARCHAR(128),
    metadata                    JSONB,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT grants_consumed_consumed_at_check 
        CHECK (NOT consumed OR consumed_at IS NOT NULL),
    CONSTRAINT grants_expires_after_issued 
        CHECK (expires_at > issued_at),
    CONSTRAINT grants_version_nonneg 
        CHECK (version >= 0),
    CONSTRAINT grants_principal_fk 
        FOREIGN KEY (tenant_id, principal_id) 
        REFERENCES principals(tenant_id, principal_id) ON DELETE RESTRICT,
    CONSTRAINT grants_approval_fk 
        FOREIGN KEY (approval_request_id, tenant_id) 
        REFERENCES approval_requests(approval_request_id, tenant_id) ON DELETE SET NULL,
    UNIQUE (grant_id, tenant_id)
);

ALTER TABLE grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE grants FORCE ROW LEVEL SECURITY;

CREATE POLICY grants_tenant_isolation ON grants
    USING (tenant_id = current_setting('app.current_tenant_id')::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id')::uuid);

CREATE UNIQUE INDEX grants_idempotency_key_unique 
    ON grants (tenant_id, idempotency_key) 
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX ON grants (tenant_id, principal_id, expires_at) WHERE consumed = false;
CREATE INDEX ON grants (canonical_policy_id, policy_hash);

-- ============================================================
-- 8. EXECUTIONS
-- ============================================================
CREATE TYPE execution_state AS ENUM (
    'PENDING',
    'DISPATCHING',
    'EXECUTING',
    'COMPLETED',
    'FAILED',
    'UNKNOWN',
    'CANCELLED'
);

CREATE TABLE executions (
    execution_id      UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    grant_id          UUID NOT NULL,
    action_id         UUID NOT NULL,
    tenant_id         UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    principal_id      UUID NOT NULL,
    state             execution_state NOT NULL DEFAULT 'PENDING',
    idempotency_key   VARCHAR(128),
    dispatched_at     TIMESTAMPTZ,
    started_at        TIMESTAMPTZ,
    completed_at      TIMESTAMPTZ,
    result            JSONB,
    error             TEXT,
    retry_count       INT NOT NULL DEFAULT 0,
    version           INT NOT NULL DEFAULT 0,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    
    CONSTRAINT executions_grant_fk
        FOREIGN KEY (grant_id, tenant_id) 
        REFERENCES grants(grant_id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT executions_principal_fk
        FOREIGN KEY (tenant_id, principal_id) 
        REFERENCES principals(tenant_id, principal_id) ON DELETE RESTRICT,
    CONSTRAINT executions_state_version_check CHECK (
        (state = 'PENDING' AND version = 0) OR
        (state = 'DISPATCHING' AND version = 1 AND dispatched_at IS NOT NULL) OR
        (state = 'EXECUTING' AND version >= 2 AND started_at IS NOT NULL) OR
        (state IN ('COMPLETED','FAILED','UNKNOWN','CANCELLED') AND version >= 3 AND completed_at IS NOT NULL)
    )
);

ALTER TABLE executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE executions FORCE ROW LEVEL SECURITY;

CREATE POLICY executions_tenant_isolation ON executions
    USING (tenant_id = current_setting('app.current_tenant_id')::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id')::uuid);

CREATE INDEX ON executions (grant_id);
CREATE INDEX ON executions (tenant_id, state, updated_at) WHERE state IN ('PENDING', 'DISPATCHING', 'EXECUTING');

-- ============================================================
-- 9. KILL SWITCHES
-- ============================================================
CREATE TABLE kill_switches (
    kill_switch_id    UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id         UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    reason            TEXT NOT NULL,
    activated_by      UUID NOT NULL,
    activated_by_tenant_id UUID NOT NULL,
    is_active         BOOLEAN NOT NULL DEFAULT true,
    activated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    deactivated_at    TIMESTAMPTZ,
    deactivated_by    UUID,
    deactivated_by_tenant_id UUID,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    
    CONSTRAINT kill_switches_activated_by_fk
        FOREIGN KEY (activated_by_tenant_id, activated_by) 
        REFERENCES principals(tenant_id, principal_id) ON DELETE RESTRICT
);

ALTER TABLE kill_switches ENABLE ROW LEVEL SECURITY;
ALTER TABLE kill_switches FORCE ROW LEVEL SECURITY;

CREATE POLICY kill_switches_app_read ON kill_switches
    FOR SELECT USING (
        tenant_id IS NULL 
        OR tenant_id = current_setting('app.current_tenant_id')::uuid
    );

CREATE POLICY kill_switches_admin_write ON kill_switches
    FOR ALL USING (
        current_user = 'oag_admin'
    ) WITH CHECK (
        current_user = 'oag_admin'
    );

-- ============================================================
-- 10. RISK CONFIGS
-- ============================================================
CREATE TABLE risk_configs (
    config_id           UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    version             INT NOT NULL DEFAULT 1,
    rules               JSONB NOT NULL,
    default_level       VARCHAR(16) NOT NULL DEFAULT 'LOW' CHECK (default_level IN ('LOW','MODERATE','HIGH')),
    insufficient_data_level VARCHAR(16) NOT NULL DEFAULT 'MODERATE' CHECK (insufficient_data_level IN ('LOW','MODERATE','HIGH')),
    technical_failure_level VARCHAR(16) NOT NULL DEFAULT 'DENY' CHECK (technical_failure_level IN ('DENY')),
    is_active           BOOLEAN NOT NULL DEFAULT false,
    activated_at        TIMESTAMPTZ,
    activated_by        UUID,
    activated_by_tenant_id UUID,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by          UUID NOT NULL,
    created_by_tenant_id UUID NOT NULL,
    
    UNIQUE (tenant_id, version),
    CONSTRAINT risk_configs_activated_by_fk
        FOREIGN KEY (activated_by_tenant_id, activated_by) 
        REFERENCES principals(tenant_id, principal_id) ON DELETE SET NULL,
    CONSTRAINT risk_configs_created_by_fk
        FOREIGN KEY (created_by_tenant_id, created_by) 
        REFERENCES principals(tenant_id, principal_id) ON DELETE RESTRICT
);

ALTER TABLE risk_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_configs FORCE ROW LEVEL SECURITY;

CREATE POLICY risk_configs_tenant_isolation ON risk_configs
    USING (tenant_id = current_setting('app.current_tenant_id')::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id')::uuid);

-- ============================================================
-- 11. AUDIT LEDGER
-- ============================================================
CREATE TABLE audit_ledger (
    entry_id        UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    principal_id    UUID NOT NULL,
    action_id       UUID NOT NULL,
    event_type      VARCHAR(64) NOT NULL,
    correlation_id  UUID NOT NULL,
    causation_id    UUID REFERENCES audit_ledger(entry_id) DEFERRABLE INITIALLY DEFERRED,
    payload         JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    sequence_id     BIGINT NOT NULL,
    previous_hash   CHAR(64),
    entry_hash      CHAR(64) NOT NULL,
    
    CONSTRAINT audit_ledger_hash_format_prev CHECK (previous_hash IS NULL OR previous_hash ~ '^[a-f0-9]{64}$'),
    CONSTRAINT audit_ledger_hash_format_entry CHECK (entry_hash ~ '^[a-f0-9]{64}$'),
    CONSTRAINT audit_ledger_principal_fk
        FOREIGN KEY (tenant_id, principal_id) 
        REFERENCES principals(tenant_id, principal_id) ON DELETE RESTRICT
);

CREATE SEQUENCE audit_ledger_global_seq;

ALTER TABLE audit_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_ledger FORCE ROW LEVEL SECURITY;

CREATE POLICY audit_ledger_app_insert ON audit_ledger
    FOR INSERT WITH CHECK (
        tenant_id = current_setting('app.current_tenant_id')::uuid
    );

CREATE POLICY audit_ledger_admin_read ON audit_ledger
    FOR SELECT USING (
        current_user = 'oag_admin'
    );

CREATE INDEX ON audit_ledger (tenant_id, sequence_id);
CREATE INDEX ON audit_ledger (action_id, sequence_id);
CREATE INDEX ON audit_ledger (correlation_id, sequence_id);

-- ============================================================
-- 12. IDEMPOTENCY KEYS
-- ============================================================
CREATE TYPE idempotency_scope AS ENUM ('AUTHORIZATION', 'EXECUTION');
CREATE TYPE idempotency_state AS ENUM ('IN_PROGRESS', 'COMPLETED', 'FAILED');

CREATE TABLE idempotency_keys (
    idempotency_key  VARCHAR(128) NOT NULL,
    scope_type       idempotency_scope NOT NULL,
    tenant_id        UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    principal_id     UUID NOT NULL,
    request_digest   CHAR(64) NOT NULL,
    state            idempotency_state NOT NULL DEFAULT 'IN_PROGRESS',
    response         JSONB,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL,
    version          INT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, scope_type, idempotency_key),
    CONSTRAINT idempotency_keys_principal_fk
        FOREIGN KEY (tenant_id, principal_id) 
        REFERENCES principals(tenant_id, principal_id) ON DELETE RESTRICT
);

ALTER TABLE idempotency_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE idempotency_keys FORCE ROW LEVEL SECURITY;

CREATE POLICY idempotency_keys_tenant_isolation ON idempotency_keys
    USING (tenant_id = current_setting('app.current_tenant_id')::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id')::uuid);

CREATE INDEX ON idempotency_keys (tenant_id, expires_at);

-- ============================================================
-- FUNCTIONS
-- ============================================================

-- audit_ledger_append
CREATE OR REPLACE FUNCTION audit_ledger_append(
    p_tenant_id UUID,
    p_principal_id UUID,
    p_action_id UUID,
    p_event_type VARCHAR,
    p_correlation_id UUID,
    p_causation_id UUID,
    p_payload JSONB
) RETURNS UUID AS $$
DECLARE
    v_previous_hash CHAR(64);
    v_entry_id UUID;
    v_sequence_id BIGINT;
BEGIN
    IF p_tenant_id IS DISTINCT FROM current_setting('app.current_tenant_id')::uuid THEN
        RAISE EXCEPTION 'cross_tenant_write_forbidden';
    END IF;

    PERFORM pg_advisory_xact_lock(
        ('x' || substr(md5(p_tenant_id::text), 1, 16))::bit(64)::bigint
    );

    SELECT nextval('audit_ledger_global_seq') INTO v_sequence_id;

    SELECT entry_hash INTO v_previous_hash
    FROM audit_ledger
    WHERE tenant_id = p_tenant_id
    ORDER BY sequence_id DESC
    LIMIT 1
    FOR SHARE;

    INSERT INTO audit_ledger (
        tenant_id, principal_id, action_id, event_type,
        correlation_id, causation_id, payload, 
        sequence_id, previous_hash
    ) VALUES (
        p_tenant_id, p_principal_id, p_action_id, p_event_type,
        p_correlation_id, p_causation_id, p_payload,
        v_sequence_id, v_previous_hash
    ) RETURNING entry_id INTO v_entry_id;

    RETURN v_entry_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp;

CREATE OR REPLACE FUNCTION audit_ledger_compute_hash()
RETURNS TRIGGER AS $$
BEGIN
    NEW.entry_hash := lower(encode(
        digest(
            jsonb_build_object(
                'entryId', NEW.entry_id,
                'tenantId', NEW.tenant_id,
                'principalId', NEW.principal_id,
                'actionId', NEW.action_id,
                'eventType', NEW.event_type,
                'correlationId', NEW.correlation_id,
                'causationId', NEW.causation_id,
                'payload', NEW.payload,
                'createdAt', to_char(NEW.created_at, 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                'sequenceId', NEW.sequence_id,
                'previousHash', NEW.previous_hash
            )::text, 'sha256'
        ), 'hex'
    ));
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_ledger_compute_hash_trigger
    BEFORE INSERT ON audit_ledger
    FOR EACH ROW EXECUTE FUNCTION audit_ledger_compute_hash();

GRANT EXECUTE ON FUNCTION audit_ledger_append(UUID, UUID, UUID, VARCHAR, UUID, UUID, JSONB) TO imperium_app;

-- grant_consume_dispatch
CREATE OR REPLACE FUNCTION grant_consume_dispatch(
    p_grant_id UUID,
    p_execution_id UUID,
    p_idempotency_key VARCHAR(128)
) RETURNS TABLE(success BOOLEAN, error TEXT) AS $$
DECLARE
    v_grant_version INT;
    v_grant_expires_at TIMESTAMPTZ;
    v_grant_consumed BOOLEAN;
    v_grant_tenant UUID;
    v_grant_principal UUID;
    v_grant_action_id UUID;
    v_grant_policy_hash CHAR(64);
    v_grant_canonical_action_digest CHAR(64);
BEGIN
    SELECT version, expires_at, consumed, tenant_id, principal_id, 
           action_id, policy_hash, canonical_action_digest
    INTO v_grant_version, v_grant_expires_at, v_grant_consumed,
         v_grant_tenant, v_grant_principal, v_grant_action_id,
         v_grant_policy_hash, v_grant_canonical_action_digest
    FROM grants
    WHERE grant_id = p_grant_id
    FOR SHARE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT false, 'GRANT_NOT_FOUND';
    END IF;

    IF v_grant_consumed THEN
        RETURN QUERY SELECT false, 'GRANT_ALREADY_CONSUMED';
    END IF;

    IF v_grant_expires_at <= now() THEN
        RETURN QUERY SELECT false, 'GRANT_EXPIRED';
    END IF;

    UPDATE grants
    SET consumed = true, consumed_at = now(), version = version + 1, updated_at = now()
    WHERE grant_id = p_grant_id
      AND consumed = false
      AND version = v_grant_version
    RETURNING version INTO v_grant_version;

    IF NOT FOUND THEN
        RETURN QUERY SELECT false, 'GRANT_VERSION_MISMATCH';
    END IF;

    UPDATE executions
    SET state = 'DISPATCHING',
        dispatched_at = now(),
        version = 1,
        updated_at = now()
    WHERE execution_id = p_execution_id
      AND state = 'PENDING'
      AND version = 0;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'execution_not_found_or_invalid_state';
    END IF;

    RETURN QUERY SELECT true, NULL;
EXCEPTION WHEN OTHERS THEN
    RETURN QUERY SELECT false, SQLERRM;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp;

GRANT EXECUTE ON FUNCTION grant_consume_dispatch(UUID, UUID, VARCHAR) TO imperium_app;

-- execution_transition
CREATE OR REPLACE FUNCTION execution_transition(
    p_execution_id UUID,
    p_expected_version INT,
    p_new_state execution_state,
    p_started_at TIMESTAMPTZ DEFAULT NULL,
    p_completed_at TIMESTAMPTZ DEFAULT NULL,
    p_result JSONB DEFAULT NULL,
    p_error TEXT DEFAULT NULL
) RETURNS BOOLEAN AS $$
DECLARE
    v_current_state execution_state;
    v_grant_id UUID;
    v_current_version INT;
    v_dummy INT;
BEGIN
    -- Acquire lock FIRST, then read version under the same lock
    SELECT state, grant_id, version INTO v_current_state, v_grant_id, v_current_version
    FROM executions
    WHERE execution_id = p_execution_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    -- Version check under the same lock (no separate query)
    IF v_current_version <> p_expected_version THEN
        RETURN FALSE;
    END IF;

    IF NOT (
        (v_current_state = 'DISPATCHING' AND p_new_state = 'EXECUTING' AND p_started_at IS NOT NULL) OR
        (v_current_state = 'EXECUTING' AND p_new_state IN ('COMPLETED','FAILED','UNKNOWN') AND p_completed_at IS NOT NULL) OR
        (v_current_state = 'PENDING' AND p_new_state = 'CANCELLED' AND p_completed_at IS NOT NULL)
    ) THEN
        RAISE EXCEPTION 'invalid_state_transition: % -> %', v_current_state, p_new_state;
    END IF;

    UPDATE executions
    SET state = p_new_state,
        started_at = COALESCE(p_started_at, started_at),
        completed_at = p_completed_at,
        result = p_result,
        error = p_error,
        version = version + 1,
        updated_at = now()
    WHERE execution_id = p_execution_id
      AND version = p_expected_version
    RETURNING 1 INTO v_dummy;

    RETURN FOUND;
EXCEPTION WHEN OTHERS THEN
    RETURN FALSE;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp;

GRANT EXECUTE ON FUNCTION execution_transition(UUID, INT, execution_state, TIMESTAMPTZ, TIMESTAMPTZ, JSONB, TEXT) TO imperium_app;

-- idempotency functions
CREATE OR REPLACE FUNCTION idempotency_reserve(
    p_idempotency_key VARCHAR(128),
    p_scope_type idempotency_scope,
    p_tenant_id UUID,
    p_principal_id UUID,
    p_request_digest CHAR(64),
    p_ttl_seconds INT DEFAULT 86400
) RETURNS TABLE(
    acquired BOOLEAN, 
    existing_state idempotency_state, 
    existing_digest CHAR(64), 
    existing_response JSONB, 
    version INT
) AS $$
DECLARE
    v_expires_at TIMESTAMPTZ := now() + (p_ttl_seconds || ' seconds')::interval;
    v_rec RECORD;
BEGIN
    INSERT INTO idempotency_keys (
        idempotency_key, scope_type, tenant_id, principal_id,
        request_digest, state, expires_at
    ) VALUES (
        p_idempotency_key, p_scope_type, p_tenant_id, p_principal_id,
        p_request_digest, 'IN_PROGRESS', v_expires_at
    ) ON CONFLICT (tenant_id, scope_type, idempotency_key) DO NOTHING
    RETURNING true AS acquired, state AS existing_state, request_digest AS existing_digest, response AS existing_response, idempotency_keys.version AS version
    INTO v_rec;

    IF FOUND THEN
        RETURN QUERY SELECT v_rec.acquired, v_rec.existing_state, v_rec.existing_digest, v_rec.existing_response, v_rec.version;
    END IF;

    SELECT state, request_digest, response, idempotency_keys.version
    INTO v_rec
    FROM idempotency_keys
    WHERE tenant_id = p_tenant_id
      AND scope_type = p_scope_type
      AND idempotency_key = p_idempotency_key;

    RETURN QUERY SELECT false, v_rec.state, v_rec.request_digest, v_rec.response, v_rec.version;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp;

CREATE OR REPLACE FUNCTION idempotency_complete(
    p_idempotency_key VARCHAR(128),
    p_scope_type idempotency_scope,
    p_tenant_id UUID,
    p_expected_version INT,
    p_state idempotency_state,
    p_response JSONB
) RETURNS BOOLEAN AS $$
DECLARE
    v_dummy INT;
BEGIN
    UPDATE idempotency_keys
    SET state = p_state,
        response = p_response,
        version = version + 1,
        updated_at = now()
    WHERE tenant_id = p_tenant_id
      AND scope_type = p_scope_type
      AND idempotency_key = p_idempotency_key
      AND version = p_expected_version
    RETURNING 1 INTO v_dummy;

    RETURN FOUND;
EXCEPTION WHEN NO_DATA_FOUND THEN
    RETURN FALSE;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp;

CREATE OR REPLACE FUNCTION idempotency_retry(
    p_idempotency_key VARCHAR(128),
    p_scope_type idempotency_scope,
    p_tenant_id UUID,
    p_expected_version INT,
    p_new_request_digest CHAR(64)
) RETURNS BOOLEAN AS $$
DECLARE
    v_current_state idempotency_state;
    v_dummy INT;
BEGIN
    SELECT state INTO v_current_state
    FROM idempotency_keys
    WHERE tenant_id = p_tenant_id
      AND scope_type = p_scope_type
      AND idempotency_key = p_idempotency_key
    FOR UPDATE SKIP LOCKED;

    IF NOT FOUND OR v_current_state <> 'FAILED' THEN
        RETURN FALSE;
    END IF;

    UPDATE idempotency_keys
    SET state = 'IN_PROGRESS',
        request_digest = p_new_request_digest,
        response = NULL,
        version = version + 1,
        updated_at = now()
    WHERE tenant_id = p_tenant_id
      AND scope_type = p_scope_type
      AND idempotency_key = p_idempotency_key
      AND version = p_expected_version
    RETURNING 1 INTO v_dummy;

    RETURN FOUND;
EXCEPTION WHEN NO_DATA_FOUND THEN
    RETURN FALSE;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp;

GRANT EXECUTE ON FUNCTION idempotency_reserve(VARCHAR, idempotency_scope, UUID, UUID, CHAR, INT) TO imperium_app;
GRANT EXECUTE ON FUNCTION idempotency_complete(VARCHAR, idempotency_scope, UUID, INT, idempotency_state, JSONB) TO imperium_app;
GRANT EXECUTE ON FUNCTION idempotency_retry(VARCHAR, idempotency_scope, UUID, INT, CHAR) TO imperium_app;

-- approval_vote
CREATE OR REPLACE FUNCTION approval_vote(
    p_approval_request_id UUID,
    p_tenant_id UUID,
    p_approver_id UUID,
    p_decision approval_decision
) RETURNS TABLE(
    success BOOLEAN, 
    final_status approval_status, 
    final_decision approval_decision
) AS $$
DECLARE
    v_request RECORD;
    v_allow_count INT;
    v_status approval_status;
    v_fd approval_decision;
BEGIN
    SELECT status, required_approvers, separation_of_duty, requested_by, 
           canonical_action_digest, policy_hash, expires_at, approval_requests.final_decision AS fd_col
    INTO v_request
    FROM approval_requests
    WHERE approval_request_id = p_approval_request_id
      AND tenant_id = p_tenant_id
    FOR UPDATE;

    IF NOT FOUND THEN
        v_status := NULL::approval_status;
        v_fd := NULL::approval_decision;
        RETURN QUERY SELECT false, v_status, v_fd;
    END IF;

    IF v_request.status <> 'PENDING' THEN
        v_status := v_request.status;
        v_fd := v_request.fd_col;
        RETURN QUERY SELECT false, v_status, v_fd;
    END IF;

    IF v_request.expires_at <= now() THEN
        UPDATE approval_requests SET status = 'EXPIRED', decided_at = now(), updated_at = now()
        WHERE approval_request_id = p_approval_request_id;
        v_status := 'EXPIRED'::approval_status;
        v_fd := NULL::approval_decision;
        RETURN QUERY SELECT false, v_status, v_fd;
    END IF;

    IF p_approver_id = v_request.requested_by THEN
        v_status := NULL::approval_status;
        v_fd := NULL::approval_decision;
        RETURN QUERY SELECT false, v_status, v_fd;
    END IF;

    INSERT INTO approval_votes (approval_request_id, tenant_id, approver_id, decision)
    VALUES (p_approval_request_id, p_tenant_id, p_approver_id, p_decision)
    ON CONFLICT (approval_request_id, approver_id) DO NOTHING;

    IF NOT FOUND THEN
        v_status := v_request.status;
        v_fd := v_request.fd_col;
        RETURN QUERY SELECT false, v_status, v_fd;
    END IF;

    IF p_decision = 'DENY' THEN
        UPDATE approval_requests 
        SET status = 'REJECTED', final_decision = 'DENY', decided_at = now(), decided_by = p_approver_id, updated_at = now()
        WHERE approval_request_id = p_approval_request_id;
        v_status := 'REJECTED'::approval_status;
        v_fd := 'DENY'::approval_decision;
        RETURN QUERY SELECT true, v_status, v_fd;
    END IF;

    SELECT COUNT(DISTINCT approver_id) INTO v_allow_count
    FROM approval_votes
    WHERE approval_request_id = p_approval_request_id
      AND decision = 'ALLOW'
      AND approver_id <> v_request.requested_by;

    IF v_allow_count >= v_request.required_approvers THEN
        UPDATE approval_requests 
        SET status = 'APPROVED', final_decision = 'ALLOW', decided_at = now(), decided_by = p_approver_id, updated_at = now()
        WHERE approval_request_id = p_approval_request_id;
        v_status := 'APPROVED'::approval_status;
        v_fd := 'ALLOW'::approval_decision;
        RETURN QUERY SELECT true, v_status, v_fd;
    END IF;

    v_status := 'PENDING'::approval_status;
    v_fd := NULL::approval_decision;
    RETURN QUERY SELECT true, v_status, v_fd;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp;

GRANT EXECUTE ON FUNCTION approval_vote(UUID, UUID, UUID, approval_decision) TO imperium_app;

-- grant_issue_post_approval
CREATE OR REPLACE FUNCTION grant_issue_post_approval(
    p_approval_request_id UUID,
    p_tenant_id UUID,
    p_principal_id UUID,
    p_action_id UUID,
    p_canonical_action_digest CHAR(64),
    p_idempotency_key VARCHAR(128)
) RETURNS TABLE(grant_id UUID, success BOOLEAN, error TEXT) AS $$
DECLARE
    v_approval RECORD;
    v_grant_id UUID;
BEGIN
    SELECT status, final_decision, canonical_policy_id, canonical_action_digest, 
           policy_hash, required_approvers, separation_of_duty,
           evaluation_result, risk_assessment
    INTO v_approval
    FROM approval_requests
    WHERE approval_request_id = p_approval_request_id
      AND tenant_id = p_tenant_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT NULL, false, 'APPROVAL_NOT_FOUND';
    END IF;

    IF v_approval.status <> 'APPROVED' OR v_approval.final_decision <> 'ALLOW' THEN
        RETURN QUERY SELECT NULL, false, 'APPROVAL_NOT_APPROVED';
    END IF;

    IF v_approval.canonical_action_digest IS DISTINCT FROM p_canonical_action_digest THEN
        RETURN QUERY SELECT NULL, false, 'ACTION_DIGEST_MISMATCH';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM canonical_policies 
        WHERE canonical_policy_id = v_approval.canonical_policy_id 
        AND policy_hash = v_approval.policy_hash
    ) THEN
        RETURN QUERY SELECT NULL, false, 'POLICY_CHANGED';
    END IF;

    IF EXISTS (
        SELECT 1 FROM grants 
        WHERE action_id = p_action_id 
        AND canonical_action_digest = p_canonical_action_digest
        AND canonical_policy_id = v_approval.canonical_policy_id
    ) THEN
        RETURN QUERY SELECT NULL, false, 'GRANT_ALREADY_EXISTS';
    END IF;

    INSERT INTO grants (
        action_id, tenant_id, principal_id, canonical_action_digest,
        canonical_policy_id, policy_hash, evaluation_result_digest,
        risk_assessment_digest, approval_request_id, decision,
        expires_at, idempotency_key
    ) VALUES (
        p_action_id, p_tenant_id, p_principal_id, p_canonical_action_digest,
        v_approval.canonical_policy_id, v_approval.policy_hash,
        encode(digest(v_approval.evaluation_result::text, 'sha256'), 'hex'),
        encode(digest(v_approval.risk_assessment::text, 'sha256'), 'hex'),
        p_approval_request_id, 'ALLOW',
        now() + interval '5 minutes',
        p_idempotency_key
    ) RETURNING grants.grant_id INTO v_grant_id;

    RETURN QUERY SELECT v_grant_id, true, NULL::text;
EXCEPTION WHEN OTHERS THEN
    RETURN QUERY SELECT NULL::uuid, false, SQLERRM;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp;

GRANT EXECUTE ON FUNCTION grant_issue_post_approval(UUID, UUID, UUID, UUID, CHAR, VARCHAR) TO imperium_app;

-- ============================================================
-- PRIVILEGES (Roles)
-- ============================================================
GRANT USAGE ON SCHEMA public TO imperium_app;
GRANT SELECT, INSERT ON tenants, principals, policies, canonical_policies,
    grants, approval_requests, approval_votes, executions,
    kill_switches, risk_configs TO imperium_app;
GRANT INSERT ON audit_ledger, idempotency_keys TO imperium_app;
GRANT USAGE, SELECT ON SEQUENCE audit_ledger_global_seq TO imperium_app;