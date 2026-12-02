<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
    <img alt="validit: verificação de identidade, com decisão e motivo." src=".github/assets/banner-light.svg" width="100%">
  </picture>
</p>

<h1 align="center">SDK Go da validit</h1>

<p align="center">
  Cliente de servidor da API da <a href="https://validit.io">validit</a>: verificações, fluxos, simulação no sandbox e conferência de webhooks.
</p>

<p align="center">
  <a href="https://github.com/validit-io/validit-go/actions/workflows/testes.yml"><img alt="testes" src="https://github.com/validit-io/validit-go/actions/workflows/testes.yml/badge.svg"></a>
  &nbsp;·&nbsp; <a href="https://validit.io/docs/">Documentação</a>
  &nbsp;·&nbsp; <a href="https://validit.io/status/">Status</a>
  &nbsp;·&nbsp; <a href="SECURITY.md">Segurança</a>
  &nbsp;·&nbsp; <a href="LICENSE">Licença</a>
</p>

> [!NOTE]
> A API v1 está em **prévia fechada** e este módulo ainda não tem versão marcada: nomes e campos podem mudar. O acesso ao sandbox é liberado pelo time em [fale conosco](https://validit.io/contato/).

## Instalar

```sh
go get github.com/validit-io/validit-go
```

Exige Go 1.23 ou mais novo.

## Início rápido

Crie uma verificação no sandbox. A chave fica numa variável de ambiente, nunca no código:

```go
client, err := validit.New(validit.WithAPIKey(os.Getenv("VALIDIT_API_KEY")))
if err != nil {
	log.Fatal(err)
}
v, err := client.Verifications.Create(ctx, validit.CreateVerificationParams{
	ExternalUserID:  "cliente-42",
	SandboxScenario: validit.ScenarioApproved,
}, validit.WithIdempotencyKey("pedido-1001"))
if err != nil {
	log.Fatal(err)
}
log.Println(v.ID, v.CaptureURL)
```

Mais exemplos que compilam, incluindo a conferência de webhook, estão em [`example_test.go`](example_test.go).

## Segurança por padrão

- Use a chave **só no servidor**, lida de `VALIDIT_API_KEY`. Nunca no navegador nem em aplicativo móvel.
- Endereços próprios exigem HTTPS (HTTP só em loopback) e redirecionamentos não são seguidos.
- Confira webhooks com o **corpo bruto** recebido, antes de interpretar o JSON. Só o formato nativo é conferido.
- Falha de segurança no SDK? Veja a [política de segurança](SECURITY.md). Não abra issue pública.

## Limites

- Cada tentativa: 60 s (`WithTimeout`); envio de arquivo: 120 s (`WithUploadTimeout`).
- Arquivos acima de 15 MiB são recusados antes do envio; respostas JSON acima de 16 MiB são recusadas.
- Nos webhooks `aml.*`, `data` tem outro formato: leia `RawData`.
- O SDK não baixa mídia.

## Testar

```sh
go test ./...
```

Os segredos em `testdata/webhook-vectors.json` são de teste, inventados para conferir a assinatura.

## Licença

Este SDK é de **código disponível, não aberto**. Você pode ler o código e usá-lo para integrar a sua aplicação à validit. **Não é permitido** modificar, redistribuir, espelhar, vender nem usar para criar serviço concorrente. O texto completo, em português e inglês, está em [LICENSE](LICENSE).

A plataforma validit é proprietária, e o nome e a marca validit pertencem ao titular e não são licenciados. Veja também [NOTICE](NOTICE) e [CONTRIBUTING.md](CONTRIBUTING.md).

<sub>© 2026 Cadu Bezerra ([@ocadubezerra](https://github.com/ocadubezerra)). Todos os direitos reservados. validit é marca de seu titular.</sub>
