# ADR 002: Ativação de Risk Configs

## Status
Aceito

## Contexto
O OAG possui um Risk Engine que avalia o risco de ações propostas. As configurações de risco (`risk_configs`) são versionadas por tenant. É necessário definir como uma configuração torna-se ativa para uso pelo Risk Engine.

## Decisão
Adotar a **Opção A**: Ativação manual por administrador autorizado.

- Ativação manual por administrador com permissão `risk.config.activate`.
- Registrar `activated_by` e `activated_at` na tabela `risk_configs`.
- Preservar histórico de versões (tabela `risk_configs` é versionada por `tenant_id, version`).
- Garantir que a ativação de uma nova configuração não produza duas configurações ativas simultaneamente para o mesmo tenant.
- Não permitir ativação por simples inserção de uma versão (requer ação explícita de ativação).

## Consequências
### Positivas
- Controle total sobre quais regras de risco entram em produção
- Auditoria clara: quem ativou, quando, qual versão
- Prevenção de ativação acidental de configs em desenvolvimento/teste
- Auditoria completa via audit ledger (`risk.config.activated`)

### Negativas
- Processo manual pode ser lento em emergências
- Erro humano possível (ativar versão errada)
- Requer processo operacional definido

## Implementação
1. Manter colunas existentes: `is_active`, `activated_at`, `activated_by`, `activated_by_tenant_id`
2. Criar função `activate_risk_config(p_config_id, p_activated_by)` com validações:
   - Apenas uma config ativa por tenant por vez (desativar anterior)
   - Validar que `p_activated_by` tem permissão `risk.config.activate`
   - Atualizar `is_active=true`, `activated_at=now()`, `activated_by=p_activated_by`
   - Registrar evento `risk.config.activated` no audit ledger
3. Garantir que apenas uma config por tenant tenha `is_active=true` (constraint ou trigger)
4. Risk Engine resolve config ativa: `SELECT * FROM risk_configs WHERE tenant_id=$1 AND is_active=true`
5. Testes: ativação manual, tentativa de ativar sem permissão, ativação cross-tenant, versão anterior desativada

## Alternativas Consideradas
- **Opção B**: Ativação automática — Rejeitada: risco de config ruim em produção
- **Opção C**: Híbrida — Rejeitada: complexidade desnecessária para MVP

## Referências
- ADR 001 (Approval Request Cancellation)
- ADR 003 (Causation ID Chain)