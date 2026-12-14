# Segurança — Cofre de Senhas

## 1. Modelo de ameaças

O que este app protege — e contra quem:

| Ameaça | Protegido? | Como |
|---|---|---|
| GitHub, ou quem ler o repositório do cofre, vê as senhas | Sim | O `vault.json` só contém texto cifrado (AES-256-GCM). Sem a senha-mestra, não dá para ler |
| Interceptação na rede (Wi-Fi, MITM) | Sim | HTTPS do GitHub Pages/API + conteúdo já cifrado antes de sair do navegador |
| Alguém abre o navegador depois de você | Parcial | Bloqueio automático em 5 min e botão Bloquear; mas se o aparelho estiver desbloqueado e o cofre aberto, as entradas estão em memória |
| Roubo do token do GitHub | Parcial | O atacante pode ler/sobrescrever o cofre **cifrado**, mas não decifrá-lo sem a senha-mestra. Revogue o token imediatamente |
| Senha-mestra fraca + roubo do `vault.json` | Não, se a senha for fraca | Ataque offline de força bruta é possível. Use frase longa e única; PBKDF2 com 600.000 iterações só atrasa o ataque |
| Malware / extensão maliciosa no navegador | Não | Nada protege a senha-mestra digitada num navegador comprometido. Use aparelho e navegador confiáveis |
| Perda da senha-mestra | Só com recuperação ativada pelo usuário | Desligada por padrão: sem ativar, perde o cofre. Ativada: com o `vault-recovery.json` atual e a chave privada offline do responsável. Veja a seção 5 |
| Responsável pelo sistema lê as senhas | **Só se o usuário ativou a recuperação** | É o desenho do escrow opt-in, divulgado antes de ativar. Sem ativar, nenhum arquivo de recuperação existe |

## 2. O que é cifrado

Tudo o que é sensível — site, URL, usuário, senha, categoria, notas — vai dentro de um único JSON, cifrado como um todo com AES-256-GCM. O GitHub não vê nem os nomes dos serviços guardados.

Formato guardado (local e remoto):

```json
{
  "version": 1,
  "salt": "base64",
  "iv": "base64",
  "ciphertext": "base64"
}
```

- `salt` (16 bytes) e `iv` (12 bytes) são aleatórios e **não são segredos** — precisam ser guardados junto para decifrar.
- Salt novo a cada criação/troca de senha-mestra; IV novo a cada salvamento.
- A autenticação do AES-GCM deteta qualquer alteração no `ciphertext`: decifrar um arquivo adulterado falha.

Parâmetros (`js/crypto.js`):

- Derivação: PBKDF2, SHA-256, **600.000 iterações** (recomendação OWASP para PBKDF2-HMAC-SHA-256).
- Cifra: AES-256-GCM, chave de 256 bits, IV de 96 bits.
- Aleatoriedade: `crypto.getRandomValues` (salt, IV, gerador de senhas e IDs).

## 3. O que nunca é enviado nem guardado

- **A senha-mestra:** nunca sai do navegador, nunca vai para o GitHub, nunca vai para `localStorage`/`sessionStorage`, nunca aparece em log. Vive só numa variável em memória e é apagada no bloqueio.
- **As senhas decifradas:** só existem em memória enquanto o cofre está aberto. No disco (`localStorage`) e no GitHub, só existe o blob cifrado.
- **O token do GitHub:** guardado só em `sessionStorage` (some ao fechar a aba). Nunca em `localStorage`, nunca em arquivo, nunca em commit.
- **Logs:** o código não faz `console.log` de senha, senha-mestra ou token.

## 4. Token (Fine-grained PAT)

Crie em GitHub → Settings → Developer settings → Personal access tokens → Fine-grained tokens:

- **Repository access:** Only select repositories → **só** o repositório privado do cofre.
- **Permissions → Contents:** Read and write. Nada mais.
- **Validade:** a mais curta que fizer sentido (ex.: 90 dias). Ao expirar, o sync falha com 401 — basta gerar outro e colar no app.
- **Se vazar:** revogue imediatamente em GitHub → Settings → Developer settings → Personal access tokens. Depois gere outro. O cofre continua seguro sem a senha-mestra, mas o atacante poderia apagar/sobrescrever o arquivo remoto — por isso existe o backup local cifrado (exportação).

Futuro (Fase 3): trocar o PAT digitado pelo OAuth Device Flow do GitHub, para não haver token de longa duração colado manualmente.

## 5. Recuperação assistida opcional (escrow, opt-in)

Não existe “esqueci a senha-mestra” automático, e a senha-mestra não é
guardada em lugar nenhum. A recuperação é uma opção do usuário,
**desligada por padrão** para usuários novos e existentes:

- sem ativação explícita dentro do app desbloqueado, nenhum arquivo de
  recuperação é gerado, guardado localmente, exportado ou
  sincronizado, qualquer recovery local antigo é removido no próximo
  salvamento/abertura, e perder a senha-mestra perde o cofre;
- a ativação exige ler a divulgação de escrow e confirmar. A
  preferência fica neste navegador (`senhas.recovery.optin.v1`, só um
  booleano) e não aparece na tela de bloqueio; importar outro cofre
  volta ao desligado e exige nova ativação consciente;
- com a recuperação ativada, a cada salvamento, exportação e sync o
  app regenera o `vault-recovery.json` junto ao `vault.json`,
  cifrando as entradas para a **chave pública** do sistema
  (RSA-OAEP-4096 + AES-256-GCM, `js/recovery.js`, módulo só de
  cifragem);
- só a **chave privada** correspondente, guardada offline pelo
  responsável pelo sistema, decifra esse arquivo. Ela nunca entra no
  app, em repositório, em chat ou em serviço online;
- logo, com a recuperação ativada, o responsável **consegue abrir os
  arquivos de recuperação** — o cofre não é de conhecimento zero
  absoluto. Isso é divulgado na tela inicial, antes de ativar, no
  README e aqui. Sem ativar, não há arquivo para abrir;
- desativar remove o arquivo local, para de gerar/exportar/sincronizar
  e, se houver sync configurado na sessão, tenta apagar o
  `vault-recovery.json` remoto do repositório do próprio usuário
  (nunca o `vault.json`), avisando se falhar. Cópias já exportadas,
  sincronizadas ou entregues ao repositório central não são recolhidas
  automaticamente, e o histórico do Git mantém versões antigas;
- a entrega do arquivo ao repositório central continua manual; ativar
  a recuperação não envia nada sozinho para o responsável;
- a recuperação é manual: verificação de identidade fora do app,
  decifragem offline e entrega de um cofre novo cifrado com uma
  senha-mestra nova. A senha-mestra antiga nunca é revelada;
- se o arquivo de recuperação estiver desatualizado, ausente ou a
  chave privada offline se perder, a recuperação não funciona. O app
  mostra o estado da recuperação e, se um salvamento com o opt-in
  ligado não gerar o arquivo, remove o antigo e mostra erro para ele
  não fingir cobertura atual.

Mitigações práticas:

1. Escolha uma frase-mestra longa, única e memorável (ex.: 4–5 palavras aleatórias).
2. Guarde-a num lugar físico seguro (papel em casa), separada do aparelho.
3. Exporte o `vault.json` cifrado com regularidade e guarde-o noutro lugar (outro aparelho, pen drive).

## 6. Boas práticas do navegador

- **CSP:** o `index.html` define `Content-Security-Policy` restritiva (`default-src 'self'`, scripts e estilos só locais, conexão só com `api.github.com`). Não há CDN nem scripts de terceiros.
- **Dados do usuário na tela:** o app usa `textContent`/`createElement`, nunca `innerHTML` com dados das entradas — reduz o risco de XSS via um nome de site malicioso.
- **Cópia local:** o cofre em `localStorage` (`senhas.vault.v1`) já está cifrado; mesmo assim, não use o app num computador partilhado sem bloquear ao terminar.
- **Área de transferência:** “Copiar senha” coloca a senha na área de transferência — limpe-a depois se o sistema não o fizer.
- **Antes de confiar senhas reais ao app:** faça o teste de recuperação do checklist em `docs/PLANO.md` (exportar → apagar local → reimportar).
