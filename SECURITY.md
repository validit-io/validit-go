# Política de segurança

A segurança da **validit** e dos dados de quem a usa é prioridade. Obrigado por nos ajudar a manter este SDK seguro.

## Como relatar uma falha

Use o formulário em <https://validit.io/reportar/?tipo=seguranca> (dá para enviar sem se identificar) ou escreva para **seguranca@validit.io**. O endereço também está em <https://validit.io/.well-known/security.txt>.

**Não abra issue, pull request nem discussão pública com detalhes da falha.** Se a aba **Security** deste repositório mostrar o botão **Report a vulnerability**, também pode usá-lo.

Inclua:

- o que foi encontrado e onde (arquivo, função, versão ou commit);
- os passos para reproduzir;
- o efeito possível (o que um atacante conseguiria);
- como prefere ser creditado, se quiser.

Não inclua dados pessoais de terceiros, senhas nem chaves de uso real.

## O que acontece depois

1. Confirmamos o recebimento e avaliamos a gravidade.
2. Corrigimos e testamos antes de qualquer divulgação.
3. Avisamos quando a correção estiver publicada e, se Você quiser, damos o crédito. Não há recompensa em dinheiro.

Não prometemos prazo contratual para a correção; priorizamos pela gravidade e pelo risco aos dados.

## Regras para testar

- Use somente contas e dados seus, no ambiente de testes (Sandbox).
- Não acesse, altere nem apague dados de outras pessoas ou empresas. Se isso acontecer sem querer, pare e avise.
- Não faça testes de carga, negação de serviço, engenharia social, phishing nem ataques físicos.
- Não vaze, venda nem divulgue a falha antes da correção. O prazo combinado para divulgar é de 90 dias após o relato, ou antes se a correção sair.
- Não use a falha para mais do que o necessário para demonstrá-la.

Quem segue estas regras e age de boa-fé não sofrerá ação do titular da validit por causa do teste.

## Escopo

**Dentro do escopo:** o código deste repositório e a forma como ele lida com chaves, assinaturas de webhook, transporte e dados.

**Fora do escopo:** a infraestrutura e os serviços da Plataforma (relate pelo mesmo endereço, mas fora deste repositório), ataques que exijam acesso físico ou chave já vazada, falhas de dependências sem efeito demonstrado aqui, e relatórios automáticos sem prova de efeito.

## Versões que recebem correção

Somente a versão da branch `main`. A API v1 está em prévia fechada e ainda não há versão marcada.
