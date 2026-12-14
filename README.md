# Cofre de Senhas

Aplicativo de gravação de senhas **100% estático, sem servidor**.

O frontend roda inteiro no navegador (GitHub Pages). O GitHub também faz o papel de “banco”: o cofre cifrado fica guardado como um arquivo `vault.json` num repositório privado separado, lido e gravado pela GitHub Contents API.

> **A senha-mestra nunca sai do navegador. O GitHub só vê texto cifrado.**

> **Recuperação assistida opcional (escrow) — desligada por padrão.**
> Sem você ativar, nenhum arquivo de recuperação é gerado, guardado,
> exportado ou sincronizado, e perder a senha-mestra perde o cofre,
> sem recuperação. Se você ativar dentro do app desbloqueado, depois de
> ler o aviso, o app passa a gerar junto ao cofre cifrado com a sua
> senha-mestra (`vault.json`) um arquivo de recuperação
> (`vault-recovery.json`) com as mesmas senhas, cifrado para uma chave
> do sistema. Quem guarda a chave privada desse sistema, fora do
> GitHub, **consegue abrir esse arquivo de recuperação** se você perder
> a sua senha-mestra e pedir ajuda. Com a recuperação ativada, o cofre
> não é de conhecimento zero absoluto: você está confiando no
> responsável pelo sistema e na guarda offline dessa chave. Nenhuma
> senha sua é enviada em texto claro: os arquivos só contêm dados
> cifrados. A entrega do arquivo de recuperação ao repositório central
> continua manual; ativar não envia nada sozinho para o responsável.

## Arquitetura em 2 repositórios

| Repositório | Visibilidade | Conteúdo |
|---|---|---|
| App (este) | Público | `index.html`, `styles.css`, `js/` — só código estático |
| Cofre | **Privado** | `vault.json` cifrado; `vault-recovery.json` cifrado só se você ativar a recuperação opcional |

Separar os dois é intencional: o código pode ser público e auditável, enquanto o cofre fica num repositório privado, acessível só com o seu token.

```
Navegador (GitHub Pages)
  ├─ senha-mestra ──► PBKDF2 (600.000 iterações) ──► chave AES-256-GCM
  ├─ entradas ──► cifra local (WebCrypto) ──► vault.json cifrado
  └─ GitHub Contents API ──► PUT/GET vault.json (repositório privado)
```

## Segurança (resumo)

- **Cifra:** AES-256-GCM via WebCrypto, chave derivada com PBKDF2-SHA-256 (600.000 iterações).
- **Salt:** 16 bytes aleatórios por cofre; **IV:** 12 bytes aleatórios a cada salvamento — dois salvamentos do mesmo conteúdo geram textos cifrados diferentes.
- **Formato do cofre:** `{"version":1,"salt":"base64","iv":"base64","ciphertext":"base64"}`. O `ciphertext` cifra o JSON de todas as entradas.
- **Senha-mestra local:** a senha-mestra e as senhas decifradas vivem só em memória. A senha-mestra nunca é enviada ao GitHub, nunca vai para `localStorage` e nunca é registrada em log. Sem ativar a recuperação, ninguém além de você abre o cofre; com ela ativada, vale o escrow acima.
- **Token:** Fine-grained PAT com permissão só de Contents (leitura e escrita) no repositório do cofre. Fica só em `sessionStorage` (some ao fechar a aba) — nunca em `localStorage` e nunca no repositório.
- **Recuperação assistida opcional:** desligada por padrão, inclusive para quem já usava o app. Só depois de ativar em Ferramentas, com o cofre desbloqueado e confirmação explícita, o `vault-recovery.json` passa a ser regenerado junto ao `vault.json` a cada salvamento, exportação e sync, cifrado para a chave pública do sistema (RSA-OAEP). Só a chave privada offline do responsável decifra. A preferência fica neste navegador (`senhas.recovery.optin.v1`); importar outro cofre volta ao desligado. Desativar remove o arquivo local, para de gerar/exportar/sincronizar e, se houver sync configurado na sessão, tenta apagar o `vault-recovery.json` remoto do seu repositório do cofre — mas cópias já exportadas, sincronizadas ou entregues ao repositório central não são recolhidas automaticamente, e o histórico do Git mantém versões antigas. Se o arquivo não for gerado num salvamento com a recuperação ativada, o app avisa na tela, remove qualquer arquivo antigo desencontrado e não finge proteção.

Leia o modelo de ameaças completo em [`docs/SEGURANCA.md`](docs/SEGURANCA.md) e o plano em [`docs/PLANO.md`](docs/PLANO.md).

## Funcionalidades do MVP

- Criar / abrir cofre com senha-mestra (senha errada não abre)
- CRUD completo: adicionar, editar, excluir (com confirmação)
- Busca por site/usuário, filtro por categoria, favoritos
- Mostrar/ocultar senha e copiar senha
- Gerador de senhas fortes (`crypto.getRandomValues`, tamanho e conjuntos configuráveis)
- Bloqueio automático após 5 minutos sem atividade, limpando a chave da memória
- Recuperação assistida opcional (opt-in, desligada por padrão), com ativação só no app desbloqueado
- Exportar o cofre cifrado (`vault.json`, mais o `vault-recovery.json` só se a recuperação estiver ativada) e importar arquivo cifrado
- Trocar senha-mestra (re-cifra tudo com salt novo)
- Sync com o GitHub: testar conexão, enviar e baixar o cofre cifrado

## Como usar localmente

Não precisa de servidor nem de build. Basta abrir o arquivo:

1. Abra `index.html` no navegador (duplo clique, ou `python3 -m http.server` na pasta e acesse `http://localhost:8000`).
2. Crie uma senha-mestra com pelo menos 8 caracteres.
3. Adicione as suas senhas. O cofre cifrado fica em `localStorage`, na chave `senhas.vault.v1`.

> Abrir por `file://` funciona, mas servir por HTTP local é mais fiel ao GitHub Pages (regras de módulo ES e CSP).

## Como publicar no GitHub Pages

1. Crie o repositório do app (público) e envie estes arquivos.
2. Em **Settings → Pages → Build and deployment**, escolha **Deploy from a branch**, branch `main`, pasta `/ (root)`.
3. Aguarde a publicação e acesse `https://<seu-usuario>.github.io/<repo-do-app>/`.

Não há nada em `.github/workflows/` neste projeto — o Pages publica direto da branch.

## Como configurar o sync com o GitHub

1. Crie um repositório **privado separado** só para o cofre (ex.: `cofre-senhas`). Não coloque o app nele.
2. No GitHub, crie um **Fine-grained Personal Access Token**:
   - **Repository access:** Only select repositories → escolha só o repositório do cofre.
   - **Permissions → Contents:** Read and write.
   - Validade curta (ex.: 90 dias) e regenere quando expirar.
3. No app, abra a seção **Sync com o GitHub** e preencha owner, repositório do cofre e token.
4. Clique em **Testar conexão** e depois em **Sincronizar agora (enviar)**.

Comportamento:

- **404 ao ler:** tratado como “ainda não há cofre no GitHub” — o primeiro envio cria o `vault.json`.
- **Enviar com a recuperação desligada (padrão):** só o `vault.json` cifrado é enviado.
- **Enviar com a recuperação ativada:** `vault-recovery.json` e `vault.json` cifrados são enviados como par, recuperação primeiro, com aviso se o par não completar. A entrega ao repositório central de recuperação continua manual; o sync aqui é só para o repositório privado do próprio usuário.
- **Baixar:** lê o `vault.json` remoto e decifra com a senha-mestra atual; se a senha for outra, falha sem expor nada.
- **Sem configuração:** o app mostra “Modo local” e funciona só com o `localStorage`.

## Estrutura

```
.
├── index.html          # Página única do app
├── styles.css          # CSS próprio, sem CDN
├── .nojekyll           # Desativa o Jekyll no GitHub Pages
├── js/
│   ├── crypto.js       # PBKDF2 + AES-256-GCM, exportável e testável no Node
│   ├── github.js       # Contents API: ler, gravar, apagar recovery e testar conexão
│   ├── recovery.js     # Arquivo de recuperação opt-in, só cifragem p/ chave pública
│   └── app.js          # Interface, CRUD, gerador, bloqueio, opt-in, sync
├── docs/
│   ├── PLANO.md        # Plano completo
│   └── SEGURANCA.md    # Modelo de ameaças
└── README.md
```

## Avisos

- **Nunca** coloque `vault.json`, senhas em texto claro ou o token num repositório, issue, print ou commit.
- O GitHub não é um banco de dados: cada salvamento reescreve o arquivo inteiro e não há sincronização em tempo real. Editar o cofre em dois aparelhos ao mesmo tempo pode gerar conflito (o app avisa com HTTP 409 — baixe a versão mais recente antes de enviar).
- O histórico de commits do repositório do cofre guarda versões antigas do cofre cifrado — útil como backup, mas lembre-se de que versões antigas continuam lá.
- Este é um MVP pessoal. Antes de confiar nele como único cofre, faça o teste de recuperação: exporte o `vault.json`, apague o cofre local e reimporte com a senha-mestra.
