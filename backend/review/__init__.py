"""OpenKlock: auditoria de código com foco em segurança.

Metodologia para transformar um repositório ou um diff em achados de segurança
priorizados. Três camadas:

  1. Motor automatizado (open-code-review, binário `ocr`), quando instalado.
  2. Catálogo de verificações de segurança web, calibrado para o que mais aparece em
     aplicações geradas com IA (vibecoding): busca de indícios por padrões e confirmação
     pela IA, que lê o código arquivo a arquivo.
  3. Fecho: os achados viram um findings.json e um relatório em HTML, PDF e DOCX.

O módulo não ataca sistemas: ele lê e avalia código cuja análise foi autorizada.
"""
