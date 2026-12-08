# OxidStore plugin: Amazon SES

Plugin `email` para o [OxidStore](https://github.com/oxid-store/oxid-store) que envia os e-mails da
loja (pedidos, conta e recuperação de senha) pelo Amazon SES. Escrito em Rust com o Extism PDK.
Enquanto estiver ativo, ele substitui o SMTP.

**Requisito:** OxidStore com a Fase 13 (o núcleo passa `amz_date` e `date_stamp` ao plugin de
e-mail, para a assinatura da requisição).

## Build

Precisa só do Docker:

```bash
./build.sh
```

## Instalação

1. No SES, verifique o endereço (ou o domínio) do remetente na região que vai usar. Enquanto sua
   conta estiver no sandbox do SES, o destinatário também precisa estar verificado.
2. No IAM, crie um usuário que só possa enviar e-mail (`ses:SendEmail`) e gere uma chave de acesso.
3. No Admin, em `/admin/plugins`, envie `dist/ses.oxid`.
4. Informe a região, o ID e a chave secreta (ela fica criptografada) e ative o plugin.
5. Defina o e-mail e o nome do remetente em Configurações, na parte de e-mail, e use o envio de teste.

## O que ele não faz

Só os hosts `email.*.amazonaws.com` são permitidos, e a região é validada para não mudar o host. O
plugin não registra o conteúdo das mensagens. Se o envio falhar, o Admin mostra o motivo (chaves
recusadas, mensagem rejeitada, limite atingido ou instabilidade).
