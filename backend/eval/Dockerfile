# Evaluation image: the backend image plus what date-pinned environments need.
#   docker build -f eval/Dockerfile -t mendra-eval:eval-v2 backend
# The base tag is fixed (mendra-eval:eval-v2-base) so a rebuild of the backend
# image cannot swap the Trivy database under a run.
ARG BASE=mendra-eval:eval-v2-base
FROM ${BASE}

# Packages pinned to a 2017-2022 cutoff often have no wheel for the chosen
# interpreter and build from sdist: a C toolchain and the usual headers.
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential pkg-config \
    libffi-dev libssl-dev zlib1g-dev libjpeg-dev \
    libxml2-dev libxslt1-dev libyaml-dev \
    && rm -rf /var/lib/apt/lists/*

ARG UV_VERSION=0.11.32
RUN pip install --no-cache-dir "uv==${UV_VERSION}"

# Interpreters are baked in so a run never downloads one; the venvs point here.
ENV UV_PYTHON_INSTALL_DIR=/opt/uv-python \
    UV_PYTHON_DOWNLOADS=never \
    UV_CACHE_DIR=/uvcache
RUN UV_PYTHON_DOWNLOADS=automatic uv python install 3.8 3.9 3.10 3.11
