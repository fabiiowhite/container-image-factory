FROM node:22-bookworm-slim AS frontend
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM docker:29-cli AS docker_cli
FROM aquasec/trivy:latest AS trivy

FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CIF_DATA=/var/lib/cif \
    TRIVY_CACHE_DIR=/var/cache/trivy
WORKDIR /app/backend
COPY backend/pyproject.toml ./
RUN pip install --no-cache-dir .
COPY --from=docker_cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker_cli /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
RUN docker --version && docker buildx version && trivy --version
COPY backend/app.py ./
COPY --from=frontend /build/dist /app/frontend/dist
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
