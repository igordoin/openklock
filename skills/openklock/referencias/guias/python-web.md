---
id: python-web
titulo: API em Python (Flask, FastAPI, Starlette)
aplica: frameworks=Flask,FastAPI,Starlette,Streamlit,Gradio
---
Em Flask e FastAPI, a autenticação costuma ser uma dependência ou um decorador. A falha
mais comum é a rota que esqueceu dele.

- **Rotas sem dependência de usuário.** No FastAPI, rotas sensíveis declaram `Depends(get_current_user)` ou equivalente. No Flask, `@login_required` ou checagem explícita. Rota sem isso merece conferência.
- **SQL com f-string.** `cursor.execute(f"... {valor}")`, `%` ou `.format` montando SQL abre injeção. Use parâmetros (`%s` com tupla) ou o ORM. Em SQLAlchemy, `text()` com f-string tem o mesmo problema.
- **Execução de comando.** `os.system`, `subprocess` com `shell=True` e `eval` ou `exec` com dados da requisição.
- **Desserialização insegura.** `pickle.loads`, `yaml.load` sem `SafeLoader` e `marshal` com dados externos executam código.
- **Templates montados com dado do usuário.** `render_template_string` com entrada externa abre SSTI. Mantenha o template fixo e passe os dados como variáveis.
- **Modo debug ligado.** `app.run(debug=True)` ou `DEBUG=True` em produção expõe o console interativo do Werkzeug, que executa código.
- **SECRET_KEY fraca ou no código.** A chave que assina sessões e cookies vem do ambiente e é longa e aleatória.
- **CORS amplo com credenciais.** `allow_origins=["*"]` junto com `allow_credentials=True`.
- **Arquivos enviados.** `secure_filename`, limite de tamanho e lista de extensões permitidas; nunca salvar com o nome original em pasta servida.
- **Requisições para URL do usuário.** `requests.get(url)` com URL vinda do cliente precisa de lista de destinos permitidos (SSRF).
- **Modelos de resposta que expõem campos.** No FastAPI, devolver o objeto do ORM sem `response_model` pode incluir hash de senha e campos internos.
