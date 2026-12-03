# ADR 003: Causation ID Chain no Audit Ledger

## Status
Aceito

## Contexto
O Audit Ledger do OAG registra todos os eventos de autorização e execução. Eventos são correlacionados via `correlation_id` (agrupa fluxo completo) e `causation_id` (referência direta ao evento que causou o evento atual). Por exemplo, `execution.started` tem `causation_id` apontando para `execution.dispatched`, que por sua vez aponta para `grant.issued`.

O desafio: ao inserir eventos correlacionados na mesma transação (ex: `grant.issued` → `execution.dispatched`), a FK `causation_id REFERENCES audit_ledger(entry_id)` falha porque o evento pai ainda não foi commitado.

## Decisão
Adotar a **Opção A**: FK `DEFERRABLE INITIALLY DEFERRED`.

- FK `causation_id` definida como `DEFERRABLE INITIALLY DEFERRED`
- Documentar o uso de `SET CONSTRAINTS ALL DEFERRED` quando necessário
- Testar inserção de eventos correlacionados na mesma transação
- Confirmar que referências inexistentes são rejeitadas no commit
- Preservar a integridade do ledger e sua hash chain

## Consequências
### Positivas
- Padrão SQL nativo, sem triggers ou lógica procedural adicional
- Inserção de eventos correlacionados na mesma transação funciona nativamente
- Validação no commit garante integridade referencial
- Compatível com ferramentas ORM e migrações padrão

### Negativas
- Requer que código da aplicação use `SET CONSTRAINTS ALL DEFERRED` no início de transações que inserem eventos correlacionados
- Se esquecido, erro apenas no commit (não no statement)
- Requer documentação clara para desenvolvedores

## Implementação
1. Alterar FK na tabela `audit_ledger`:
```sql
ALTER TABLE audit_ledger 
DROP CONSTRAINT audit_ledger_causation_id_fkey,
ADD CONSTRAINT audit_ledger_causation_id_fkey 
    FOREIGN KEY (causation_id) REFERENCES audit_ledger(entry_id)
    DEFERRABLE INITIALLY DEFERRED;
```

2. Documentar padrão de uso:
```sql
BEGIN;
SET CONSTRAINTS ALL DEFERRED;
-- Insert grant.issued (entry_id = 'aaa')
SELECT audit_ledger_append(...); -- returns 'aaa'
-- Insert execution.dispatched with causation_id = 'aaa'
SELECT audit_ledger_append(..., p_causation_id := 'aaa');
COMMIT; -- FK validated here
```

3. Testes:
   - Inserção pai + filho na mesma transação (sucesso)
   - Inserção filho com causation_id inexistente (falha no commit)
   - Inserção sem SET CONSTRAINTS (falha no statement)
   - Múltiplos níveis de causação (grant → execution.dispatched → execution.started → execution.completed)

### Limitações
- Não protege contra admin malicioso com acesso direto ao DB (superuser)
- Requer disciplina da aplicação para usar `SET CONSTRAINTS ALL DEFERRED`
- Não substitui checkpoints externos assinados (WORM storage)

## Alternativas Consideradas
- **Opção B**: Trigger `AFTER INSERT` — Rejeitada: complexidade procedural, overhead
- **Opção C**: Remover FK, validar na aplicação — Rejeitada: sem integridade referencial no DB

## Referências
- ADR 001 (Approval Request Cancellation)
- ADR 002 (Risk Config Activation)