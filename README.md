# SDK Go da validit

Cliente de servidor da API da [validit](https://validit.io): verificações, fluxos, simulação no sandbox e conferência de webhooks.

> A API v1 está em **prévia fechada** e este módulo ainda não tem versão marcada: nomes e campos podem mudar. O acesso ao sandbox é liberado pelo time em [fale conosco](https://validit.io/contato/).

## Instalar

```sh
go get github.com/validit-io/validit-go
```

Exige Go 1.23 ou mais novo. Exemplos que compilam estão em [`example_test.go`](example_test.go).

## Segurança

- Use a chave só no servidor, lida de uma variável de ambiente (`VALIDIT_API_KEY`). Nunca no navegador nem em aplicativo móvel.
- Endereços próprios exigem HTTPS (HTTP só em loopback) e redirecionamentos não são seguidos.
- Confira webhooks com o corpo bruto recebido, antes de interpretar o JSON. Só o formato nativo é conferido.
- Falha de segurança: veja [SECURITY.md](SECURITY.md).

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

Este SDK usa a licença [Apache-2.0](LICENSE). A plataforma validit é proprietária, e o nome e a marca validit não são licenciados.
