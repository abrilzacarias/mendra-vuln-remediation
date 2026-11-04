# Atribución — corpus SAST a nivel de función

El corpus de la vía SAST a nivel de función (`backend/eval/corpus/fn/`) deriva
del dataset **SecCodePLT**, de terceros, bajo licencia MIT. Este archivo cumple
la obligación de atribución de esa licencia (decisión D17 de
`docs/eval-fn-plan.md`).

## Fuente

- **Dataset**: `Virtue-AI-HUB/SecCodePLT` en Hugging Face.
- **Revisión fijada**: `62efb6f03741aa6ae10afa801a7905f734baa3c1` (2024-10-16).
- **Archivo**: `data/insecure_coding-00000-of-00001.parquet`
  sha256 `76ef5eaa3bccc6c73548b4834fa06c7f4e6bb779f1a6179775ab0a18a31183d8`
  (1.345 casos, 27 CWE).
- **Paper**: SecCodePLT: A Unified Platform for Evaluating the Security of Code
  GenAI — arXiv:2410.11096, <https://arxiv.org/pdf/2410.11096>.
- **Demo**: <https://seccodeplt.github.io/>.

El parquet de la revisión fijada no se versiona en el repositorio: se descarga
de Hugging Face en la revisión y con el sha256 de arriba, y el importador
(`import_seccodeplt`, paso B2) deriva de él `frame.jsonl`. La revisión y el hash
quedan registrados en el manifiesto de la corrida.

## Cita

```BibTeX
@article{yang2024seccodeplt,
      title={SecCodePLT: A Unified Platform for Evaluating the Security of Code GenAI},
      author={Yu Yang and Yuzhou Nie and Zhun Wang and Yuheng Tang and Wenbo Guo and Bo Li and Dawn Song},
      year={2024},
      journal={arXiv preprint arXiv:2410.11096},
}
```

## Cómo lo usa Mendra

Solo los 819 casos con tests ejecutables (`use_rule = false`), en Python (D2,
D3, D4). De cada caso se arma el módulo vulnerable y el corregido y se conservan
sus tests `capability` y `safety` como oráculo. Antes de entregar la versión
vulnerable al modelo se eliminan los comentarios que delatan la vulnerabilidad
(D5). El detalle del importador y del preprocesamiento está en
`docs/eval-fn-plan.md` y en `docs/results/eval-fn.md`.

## Licencia MIT (del dataset de origen)

El dataset se publica bajo la licencia MIT. Se reproduce el texto de la licencia
acreditando a sus autores como titulares del copyright:

```
MIT License

Copyright (c) 2024 Yu Yang, Yuzhou Nie, Zhun Wang, Yuheng Tang, Wenbo Guo,
Bo Li, Dawn Song (SecCodePLT authors)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
