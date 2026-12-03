# ADR 001: Cancelamento de Approval Requests

## Status
Aceito

## Contexto
O sistema OAG permite que usuários solicitem aprovações para ações que requerem autorização humana. Em alguns cenários, o solicitante pode querer cancelar sua própria solicitação antes que ela seja aprovada ou rejeitada. Além disso, administradores podem precisar cancelar solicitações em casos de abuso, emergência ou erro operacional.

## Decisão
Adotar a **Opção B**: 
- O solicitante (`requested_by`) pode cancelar sua própria solicitação.
- Usuários com a permissão `approval.cancel` também podem cancelar solicitações.
- Registrar `cancelled_by` e `cancelled_at` na tabela `approval_requests`.
- Toda operação deve respeitar isolamento entre tenants, autorização e audit ledger.
- Não permitir cancelamento de pedidos em estados incompatíveis (apenas `PENDING`).

## Consequências
### Positivas
- Solicitante tem autonomia para cancelar seu próprio pedido
- Administradores podem intervir em casos de abuso ou emergência
- Auditoria completa com `cancelled_by` e `cancelled_at`
- Isolamento entre tenants preservado via RLS

### Negativas
- Complexidade adicional na lógica de autorização
- Necessita gerenciar permissão `approval.cancel` no sistema de roles
- Estados terminais (`APPROVED`, `REJECTED`, `EXPIRED`, `CANCELLED`) não podem ser cancelados

## Implementação
1. Adicionar colunas `cancelled_by UUID` e `cancelled_at TIMESTAMPTZ` na tabela `approval_requests`
2. Criar função `cancel_approval_request(p_approval_request_id, p_cancelled_by)` com validações:
   - Apenas status `PENDING` pode ser cancelado
   - `cancelled_by` deve ser `requested_by` OU ter role `approval.cancel`
   - Atualizar status para `CANCELLED`, preencher `cancelled_by` e `cancelled_at`
   - Registrar evento `approval.cancelled` no audit ledger
3. Adicionar permissão `approval.cancel` no sistema de roles
4. Atualizar RLS policies se necessário
5. Testes: cancelamento por solicitante, cancelamento por admin, tentativa de cancelar estado terminal, tentativa de cancelamento cross-tenant

## Alternativas Consideradas
- **Opção A**: Apenas `requested_by` pode cancelar — Rejeitada: admin não pode intervir em abusos
- **Opção C**: Apenas admin pode cancelar — Rejeitada: solicitante perde autonomia

## Referências
- ADR 002 (Risk Config Activation)
- ADR 003 (Causation ID Chain)