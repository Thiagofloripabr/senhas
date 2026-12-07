# Cofre de Senhas

Aplicativo de gravação de senhas **100% estático, sem servidor**.

O frontend roda inteiro no navegador (GitHub Pages). O GitHub também faz o papel de “banco”: o cofre cifrado fica guardado como um arquivo `vault.json` num repositório privado separado, lido e gravado pela GitHub Contents API.

> **A senha-mestra nunca sai do navegador. O GitHub só vê texto cifrado.**

## Arquitetura em 2 repositórios

| Repositório | Visibilidade | Conteúdo |
|---|---|---|
| App (este) | Público | `index.html`, `styles.css`, `js/` — só código estático |
| Cofre | **Privado** | Só `vault.json` — o cofre cifrado |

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
- **Zero-knowledge:** a senha-mestra e as senhas decifradas vivem só em memória. A senha-mestra nunca é enviada ao GitHub, nunca vai para `localStorage` e nunca é registrada em log.
- **Token:** Fine-grained PAT com permissão só de Contents (leitura e escrita) no repositório do cofre. Fica só em `sessionStorage` (some ao fechar a aba) — nunca em `localStorage` e nunca no repositório.
- **Sem recuperação:** se perder a senha-mestra, perde o cofre. Não há “esqueci a senha”. Exporte backups cifrados com frequência.

Leia o modelo de ameaças completo em [`docs/SEGURANCA.md`](docs/SEGURANCA.md) e o plano em [`docs/PLANO.md`](docs/PLANO.md).

## Funcionalidades do MVP

- Criar / abrir cofre com senha-mestra (senha errada não abre)
- CRUD completo: adicionar, editar, excluir (com confirmação)
- Busca por site/usuário, filtro por categoria, favoritos
- Mostrar/ocultar senha e copiar senha
- Gerador de senhas fortes (`crypto.getRandomValues`, tamanho e conjuntos configuráveis)
- Bloqueio automático após 5 minutos sem atividade, limpando a chave da memória
- Exportar cofre cifrado (`vault.json`) e importar arquivo cifrado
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
- **Enviar:** cifra o cofre local e faz `PUT` no `vault.json` (com o `sha` atual quando o arquivo já existe).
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
│   ├── github.js       # Contents API: ler, gravar e testar conexão
│   └── app.js          # Interface, CRUD, gerador, bloqueio, sync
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
