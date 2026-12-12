# Regras do OpenKlock para o Opengrep

Pacote de regras próprio do OpenKlock, distribuído sob a mesma licença do projeto (PolyForm Shield 1.0.0).
Ele cobre as falhas mais comuns em Python, JavaScript, TypeScript, PHP, Java, Go, C# e Ruby,
e complementa a busca por padrões do catálogo, que é mais forte em aplicações web
JavaScript, TypeScript e Python.

Cada regra traz, em `metadata`:

| Campo | Uso |
| --- | --- |
| `titulo` | Título do achado em português |
| `categoria` | Número da categoria do catálogo (1 a 14) |
| `cwe`, `owasp` | Classificação |
| `confianca` | `alta` vira achado confirmado; `media` vira indício a revisar |
| `correcao` | Recomendação de correção |

O formato é o mesmo do Semgrep e do Opengrep. Para acrescentar regras suas, aponte
`OPENKLOCK_OPENGREP_RULES` para outra pasta ou arquivo; as deste pacote continuam valendo.
