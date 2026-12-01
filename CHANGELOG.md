# Alterações

## 0.1.0 (sem versão marcada)

- Cliente inicial de verificações, fluxos e sandbox, com verificação de assinatura de webhook.
- Restrições de transporte para proteger credenciais.
- Envio de arquivo com limite próprio de 120 s e recusa local acima de 15 MiB, como a API.
- Idempotency-Key sem espaço nas pontas, de 1 a 255 caracteres, como a API exige.
- Webhooks `aml.*` com `data` próprio, sem misturar com o resumo de verificação.
- Várias linhas de `webhook-signature` valem como uma lista.
