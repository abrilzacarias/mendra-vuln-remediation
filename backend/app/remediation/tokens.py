"""Local token counting with the Qwen2.5 tokenizer.

The tokenizer file is vendored (tokenizer/qwen2.5-coder-tokenizer.json, from
Qwen/Qwen2.5-Coder-7B-Instruct) so counting needs no network and no GPU.
Ollama's `prompt_eval_count` cannot replace it: it is capped at num_ctx when
the prompt was truncated, it skips tokens served from the KV cache, and it only
exists after the call — useless for "how many tokens would this have needed".

Counts are exact for the qwen2.5-coder family only; a repo with a
`model_override` from another family gets Qwen counts.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from tokenizers import Tokenizer

_TOKENIZER_PATH = Path(__file__).parent / "tokenizer" / "qwen2.5-coder-tokenizer.json"


@lru_cache(maxsize=1)
def _tokenizer() -> Tokenizer:
    return Tokenizer.from_file(str(_TOKENIZER_PATH))


def count_tokens(text: str) -> int:
    if not text:
        return 0
    return len(_tokenizer().encode(text, add_special_tokens=False).ids)


def chat_prompt_tokens(system_prompt: str, user_prompt: str) -> int:
    """Tokens of the full prompt as Ollama's qwen2.5-coder ChatML template renders it."""
    return count_tokens(
        f"<|im_start|>system\n{system_prompt}<|im_end|>\n"
        f"<|im_start|>user\n{user_prompt}<|im_end|>\n"
        f"<|im_start|>assistant\n"
    )
