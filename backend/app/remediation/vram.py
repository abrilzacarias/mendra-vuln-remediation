"""Peak GPU memory during one LLM invocation, sampled with `nvidia-smi`.

Ollama runs outside the worker container, so per-process accounting is not
available: the figure is the whole GPU's `memory.used`. With worker
concurrency > 1, overlapping invocations share the same peak. When
`nvidia-smi` is missing (no GPU passed to the container, see
docker-compose.gpu.yml) every field stays None and the invocation proceeds.
"""

from __future__ import annotations

import shutil
import subprocess
import threading
from types import TracebackType

import structlog

log = structlog.get_logger()

_SAMPLE_INTERVAL_MS = 100


class VramSampler:
    """Context manager: `with VramSampler() as vram: ...; vram.peak_mib`."""

    def __init__(self) -> None:
        self.baseline_mib: int | None = None
        self.peak_mib: int | None = None
        self.total_mib: int | None = None
        self._proc: subprocess.Popen[str] | None = None
        self._reader: threading.Thread | None = None

    def __enter__(self) -> VramSampler:
        exe = shutil.which("nvidia-smi")
        if exe is None:
            return self
        try:
            self._proc = subprocess.Popen(
                [exe, "--query-gpu=memory.used,memory.total", "--format=csv,noheader,nounits",
                 f"-lms={_SAMPLE_INTERVAL_MS}"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
        except OSError as exc:
            log.warning("vram.sampler_unavailable", error=str(exc))
            return self
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()
        return self

    def _read(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        for line in self._proc.stdout:
            try:
                used, total = (int(float(v)) for v in line.split(",")[:2])
            except ValueError:
                continue
            if self.baseline_mib is None:
                self.baseline_mib = used
            self.peak_mib = used if self.peak_mib is None else max(self.peak_mib, used)
            self.total_mib = total

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._proc is None:
            return
        self._proc.terminate()
        try:
            self._proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self._proc.kill()
        if self._reader is not None:
            self._reader.join(timeout=2)

    def as_dict(self) -> dict[str, int | None]:
        return {
            "vram_baseline_mib": self.baseline_mib,
            "vram_peak_mib": self.peak_mib,
            "vram_total_mib": self.total_mib,
        }
