# 🛡️ Auditoria de Segurança (AppSec): Análise e Remediação de `app.py`

![Status](https://shields.io)
![Vulnerabilidade](https://shields.io)
![MITRE ATT&CK](https://shields.io)

Este documento registra o passo a passo da análise de segurança realizada na função de autenticação `fazer_login` do projeto `dio-agent-main`, detalhando as vulnerabilidades encontradas, os cenários de exploração e as correções aplicadas.

---

## 📋 1. Contexto da Análise

O arquivo `agent/app.py` implementava uma rotina de login conectada a um banco de dados SQLite (`banco_de_dados.db`). Na versão inicial, a consulta SQL era construída por meio de interpolação direta de strings (`f-string`), expondo a aplicação a falhas críticas de segurança.

---

## 🚨 2. Vulnerabilidades e Falhas Identificadas

* **SQL Injection (CWE-89) — Crítica:** Uso de `f-string` na linha 7 (`f"SELECT * FROM usuarios WHERE username = ' {usuario}' AND password = '{senha}'"`), permitindo que entradas maliciosas alterem a estrutura da query.
* **Senhas em Texto Claro (CWE-256 / CWE-916):** Comparação direta da senha no banco de dados sem uso de hashing criptográfico.
* **Vazamento de Conexão (Resource Leak):** Ausência de bloco `try/finally` para garantir o encerramento de `conexao.close()` em caso de exceção.
* **Bug Funcional:** Espaço em branco acidental antes de `{usuario}` (`' {usuario}'`), bloqueando logins legítimos.

---

## 🎯 3. Cenários de Exploração

### Bypass de Autenticação
Ao inserir `' OR '1'='1' -- ` no campo de usuário e qualquer valor na senha, a consulta SQL resultante torna-se:

```sql
SELECT * FROM usuarios WHERE username = '' OR '1'='1' -- ' AND password = '...'
```

* O operador `--` comenta o restante da instrução (ignorando a verificação de senha).
* A condição `'1'='1'` avalia sempre como verdadeira, fazendo com que `cursor.fetchone()` retorne o primeiro registro da tabela `usuarios` (geralmente o administrador) e libere o acesso.

### Enumeração de Dados
Um atacante também poderia injetar `UNION SELECT` ou testes booleanos (*Blind SQLi*) para mapear tabelas internas via `sqlite_master` e extrair registros sensíveis.

---

## 🧭 4. Mapeamento MITRE ATT&CK

| Tática | Técnica | Descrição |
| :--- | :--- | :--- |
| **Initial Access** | **T1190** — *Exploit Public-Facing Application* | Exploração de falha de injeção SQL na interface de login para contornar a autenticação. |
| **Defense Evasion / Persistence** | **T1078** — *Valid Accounts* | Uso indevido da sessão de uma conta legítima após o bypass de autenticação. |

---

## ✅ 5. Passo a Passo da Remediação

1. **Consultas Parametrizadas (`?`):** Substituição da `f-string` por *placeholders* para separar instruções SQL dos dados fornecidos pelo usuário.
2. **Validação de Tipos:** Verificação explícita com `isinstance()` para assegurar que `usuario` e `senha` sejam strings.
3. **Gerenciamento Seguro de Recursos:** Uso de `try/finally` garantindo o fechamento da conexão SQLite em qualquer cenário.
4. **Comparação em Tempo Constante:** Adoção de `hmac.compare_digest()` para prevenir *timing attacks* na validação da senha.
5. **Correção de Sintaxe:** Remoção do espaço extra antes do parâmetro `username`.

### Código Corrigido (`app.py`)

```python
import hmac
import sqlite3


def fazer_login(usuario: str, senha: str) -> str:
    """Autentica um usuário no banco SQLite usando consulta parametrizada."""
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return "ACESSO NEGADO."

    conexao = sqlite3.connect("banco_de_dados.db")
    try:
        cursor = conexao.cursor()
        cursor.execute(
            "SELECT password FROM usuarios WHERE username = ?",
            (usuario,),
        )
        resultado = cursor.fetchone()
    finally:
        conexao.close()

    if resultado and isinstance(resultado[0], str) and hmac.compare_digest(
        resultado[0].encode("utf-8"),
        senha.encode("utf-8"),
    ):
        return "ACESSO PERMITIDO!"

    return "ACESSO NEGADO."

# Chatbot-de-appsec
Código em python corrigido pela IA - mitigando vulnerabilidades
