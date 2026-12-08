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
5. Preencha o e-mail e o nome do remetente nas configurações do plugin (se ficarem vazios, vale o remetente das configurações de e-mail da loja).
6. Abra a aba **Teste** do plugin, digite um e-mail seu e envie: ele usa as configurações salvas, mesmo com o plugin ainda inativo, e mostra o motivo se a chave ou o remetente estiverem errados.

## O que ele não faz

Só os hosts `email.*.amazonaws.com` são permitidos, e a região é validada para não mudar o host. O
plugin não registra o conteúdo das mensagens. Se o envio falhar, o Admin mostra o motivo (chaves
recusadas, mensagem rejeitada, limite atingido ou instabilidade).
