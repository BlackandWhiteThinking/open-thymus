FROM python:3.12-slim
WORKDIR /srv/open-thymus
COPY requirements.txt .
RUN pip install --no-cache-dir fastapi "uvicorn[standard]" cryptography
COPY registry/ registry/
ENV THYMUS_REGISTRY_DB=/var/lib/thymus/registry.db
VOLUME /var/lib/thymus
EXPOSE 8080
CMD ["uvicorn", "registry.app:app", "--host", "0.0.0.0", "--port", "8080"]
