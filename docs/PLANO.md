# Plano — Cofre de Senhas (app estático + GitHub como “banco”)

## 1. Visão

Um aplicativo pessoal de gravação de senhas que:

- roda **completamente no navegador**, sem servidor, sem banco tradicional e sem custo;
- é hospedado no **GitHub Pages** (arquivos estáticos);
- usa o **GitHub como armazenamento versionado**: um único arquivo `vault.json` cifrado num repositório privado separado;
- é **zero-knowledge**: só quem tem a senha-mestra consegue ler o conteúdo.

Público-alvo: uso pessoal (um usuário, poucos aparelhos). Não é um produto multiusuário nem um substituto de gerenciadores com servidor dedicado.

## 2. Arquitetura

### 2.1 Dois repositórios

| Repositório | Visibilidade | Papel |
|---|---|---|
| App | Público | Código estático, publicado no GitHub Pages |
| Cofre | Privado | Só `vault.json`, o cofre cifrado |

### 2.2 Fluxo

```
Usuário
  │ senha-mestra (só em memória)
  ▼
PBKDF2-SHA-256 (600.000 iterações, salt 16 B)
  │ chave AES-256-GCM
  ▼
Entradas (JSON) ──cifra──► vault.json cifrado
  │                                │
  ├─ localStorage (chave senhas.vault.v1)
  └─ GitHub Contents API ──► PUT/GET /repos/{owner}/{repo}/contents/vault.json
```

### 2.3 Por que não é um banco de dados de verdade

O GitHub guarda um arquivo versionado, não faz consultas nem sincronização em tempo real:

- **Prós:** gratuito, versionado (cada salvamento é um commit, dá para restaurar), sem servidor para manter, auditável.
- **Contras:** cada salvamento reescreve o arquivo inteiro; sem busca no servidor; sem resolução automática de conflito; limite de 100 MB por arquivo e de 5.000 requisições/hora na API autenticada.

Para um cofre pessoal (centenas de entradas, poucos KB), isso é suficiente.

## 3. Stack

| Camada | Escolha | Motivo |
|---|---|---|
| Frontend | HTML + CSS + JavaScript puro (ES modules) | Roda 100% no GitHub Pages; sem build, sem dependências, fácil de auditar |
| Estilo | CSS próprio | Sem CDN externo (menos superfície de ataque e sem dependência de terceiro) |
| Criptografia | WebCrypto: PBKDF2-SHA-256 + AES-256-GCM | API nativa do navegador, sem biblioteca externa |
| Armazenamento local | `localStorage` (cofre cifrado) + `sessionStorage` (config do sync) | O cofre em disco já está cifrado; o token some ao fechar a aba |
| Armazenamento remoto | GitHub Contents API (`GET`/`PUT` de `vault.json`) | Sem servidor próprio |
| Hospedagem | GitHub Pages (deploy from a branch) | Estático, gratuito; `.nojekyll` desativa o Jekyll |

**Decisão explícita:** não usar React/Vue no MVP. Um framework traria build, dependências e mais código para auditar, sem ganho para um CRUD com uma tela. Se o app crescer (extensão, multiusuário), reavaliar com TypeScript + Vite — que ainda gera saída estática compatível com o Pages.

## 4. Modelo de dados

### 4.1 Arquivo no GitHub / exportado

```json
{
  "version": 1,
  "salt": "base64 (16 bytes)",
  "iv": "base64 (12 bytes)",
  "ciphertext": "base64"
}
```

O `ciphertext` é o JSON das entradas cifrado com AES-256-GCM. Salt e IV são públicos por desenho (não são segredos), mas nunca reutilizados: salt novo ao criar/trocar a senha-mestra, IV novo a cada salvamento.

### 4.2 Entrada (dentro do texto cifrado)

```json
{
  "id": "uuid",
  "site": "Gmail",
  "url": "https://mail.google.com",
  "usuario": "usuario@exemplo.com",
  "senha": "senha da conta (só existe aqui dentro, cifrada)",
  "categoria": "E-mail",
  "notas": "texto livre",
  "favorito": false,
  "criadoEm": "2026-12-07T17:00:00.000Z",
  "atualizadoEm": "2026-12-07T17:00:00.000Z"
}
```

O campo `senha` nunca aparece fora do `ciphertext`. Nem o nome do site vaza: como o cofre inteiro é cifrado num só blob, o GitHub não vê nem os nomes dos serviços.

## 5. Criptografia

Detalhe completo em [`SEGURANCA.md`](SEGURANCA.md). Resumo:

- Derivação: PBKDF2, SHA-256, **600.000 iterações**, salt aleatório de 16 bytes.
- Cifra: AES-256-GCM, IV aleatório de 12 bytes por salvamento, autenticação integrada (adulteração é detectada na decifragem).
- Senha errada → decifragem falha → “senha-mestra incorreta ou cofre corrompido”.
- Dois ciframentos do mesmo conteúdo geram `ciphertext` diferentes (IV aleatório).
- Implementação em `js/crypto.js`, com `globalThis.crypto.subtle` — o mesmo código roda no navegador e no Node, o que permite testar a criptografia fora do navegador.

## 6. Funcionalidades

### 6.1 MVP (feito)

- [x] Criar cofre com senha-mestra + confirmação; abrir cofre existente
- [x] CRUD completo de entradas, com confirmação ao excluir
- [x] Busca por site/usuário, filtro por categoria, só favoritos
- [x] Mostrar/ocultar senha, copiar senha
- [x] Gerador de senhas fortes (`crypto.getRandomValues`; tamanho 8–64; A–Z, a–z, 0–9, símbolos)
- [x] Bloqueio automático após 5 min sem atividade
- [x] Exportar `vault.json` cifrado e importar arquivo cifrado
- [x] Trocar senha-mestra (re-cifra tudo com salt novo)
- [x] Sync GitHub: testar conexão, enviar, baixar; 404 = “ainda não há cofre”; 409 = conflito
- [x] Modo local por padrão, sem configuração de sync
- [x] CSP restritiva no `index.html`, sem CDN, sem `console.log` de segredos

### 6.2 Fase 2

- [ ] Indicador de força da senha-mestra e das senhas guardadas
- [ ] Senhas duplicadas / reutilizadas (detecção local, após decifrar)
- [ ] Verificação de vazamento por k-anonimato (só o prefixo do hash SHA-1 sai do navegador)
- [ ] Anexos? Não — fora do escopo: aumentam o tamanho do arquivo e o risco
- [ ] PWA: manifesto + service worker para uso offline instalado
- [ ] Histórico local de versões (guardar os últimos N cofres cifrados no navegador)

### 6.3 Fase 3

- [ ] Resolução de conflito por mesclagem (comparar entradas por `id` + `atualizadoEm` em vez de “último vence”)
- [ ] OAuth Device Flow do GitHub no lugar do PAT digitado (sem segredo de cliente no frontend)
- [ ] TOTP (códigos 2FA) gerados localmente
- [ ] Extensão de navegador (preenchimento) — projeto separado, reutilizando `crypto.js`
- [ ] Compartilhamento familiar: fora do escopo sem servidor; exigiria cifragem por destinatário

## 7. Fases e cronograma (estimado)

| Fase | Trabalho | Duração |
|---|---|---|
| 0 | Repositórios (app público + cofre privado), Pages, teste de leitura/escrita de um arquivo via API | 2 dias |
| 1 | Módulo de criptografia isolado + teste em Node (cifrar/decifrar, senha errada, IV aleatório) | 3–4 dias |
| 2 | CRUD, busca, gerador, bloqueio automático | 4–5 dias |
| 3 | Exportar/importar, trocar senha-mestra, sync GitHub | 2–3 dias |
| 4 | Revisão de segurança, CSP, teste de recuperação (exportar → apagar local → reimportar) | 2 dias |

Total estimado: **2 a 3 semanas** em ritmo parcial.

## 8. Riscos

| Risco | Impacto | Mitigação |
|---|---|---|
| Perda da senha-mestra | Perda total do cofre | Aviso explícito; exportar backup cifrado; guardar a senha-mestra num lugar físico seguro |
| Token vazado | Alguém pode ler/sobrescrever o cofre cifrado (mas não decifrar sem a senha-mestra) | Token fino, só no repositório do cofre, validade curta, revogar e regenerar; nunca commitar o token |
| Senha-mestra fraca | Ataque de força bruta offline contra o `vault.json` | Exigir 8+ caracteres; recomendar frase longa; PBKDF2 com 600.000 iterações atrasa o ataque |
| Edição em 2 aparelhos | Conflito, uma versão sobrescreve a outra | `sha` obrigatório no `PUT`; HTTP 409 avisa; baixar antes de enviar; mesclagem na Fase 3 |
| XSS / extensão maliciosa | Roubo da senha-mestra em memória | CSP restritiva, sem CDN, sem `innerHTML` com dados do usuário, sem dependências |
| Apagar o repositório do cofre | Perda do backup remoto | Exportar `vault.json` cifrado regularmente; o `localStorage` é outra cópia (também cifrada) |
| GitHub Pages em repositório privado | Pages de repo privado exige plano pago | Por isso o app fica em repositório **público** e só o cofre é privado |

## 9. Checklist de lançamento

- [ ] Teste de criptografia em Node passa (cifrar/decifrar, senha errada falha, IV aleatório, nada em texto claro no vault)
- [ ] `index.html` referencia `styles.css` e os módulos JS; nenhum link para CDN
- [ ] Abrir o app, criar cofre, adicionar 3 entradas, recarregar, abrir com a senha-mestra
- [ ] Senha-mestra errada não abre o cofre
- [ ] Bloqueio automático após 5 minutos (ou simular fechando e reabrindo)
- [ ] Exportar `vault.json`, apagar o cofre local, reimportar e abrir — recuperação funciona
- [ ] Criar o repositório privado do cofre e o token fino; testar conexão; enviar; baixar em outro navegador/perfil
- [ ] Confirmar que nenhum arquivo com senha em texto claro ou token foi enviado ao GitHub
- [ ] Revisar `docs/SEGURANCA.md` antes de colocar senhas reais no cofre
