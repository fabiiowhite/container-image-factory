# Dracarys CIF

Container Image Factory is a local workspace for importing public container images, scanning them with Trivy, rebuilding or patching them with Docker, and publishing approved images to a private registry.

## Run locally

Start Docker Desktop or Docker Engine with the Compose plugin, then run from this directory:

```sh
docker compose up --build -d
```

Open http://127.0.0.1:8000. Compose builds the UI and includes Python, the Docker CLI, Buildx and Trivy in the application image. Set `CIF_PORT` to use a different host port. Use `docker compose logs -f cif` to follow server logs and `docker compose down` to stop the app. Named volumes retain inventory, scans, policy, publication history and the Trivy database between runs.

CIF uses the Docker daemon socket to pull, build, validate and push images. The default is `/var/run/docker.sock` on the Docker daemon host. Set `CIF_DOCKER_SOCKET` if your engine exposes its socket at another path. Treat the loopback-only app as a trusted local operator with Docker access. It runs operator-supplied Dockerfiles and validation commands. Retain the daemon's `dracarys-cif-local` tags to keep image versions available.

## Image workflow

1. Import a repository and tag from Docker Hub or Quay.io. Open its inventory row to run subsequent operations.
2. Scan for CVEs and other vulnerability advisories. Filter by severity and fix availability.
3. Auto-patch fixable Alpine, Debian and Ubuntu OS packages, or edit a Dockerfile to rebuild. Use `FROM cif-current` to extend the current local image. CIF supplies an empty local build context. Each candidate is scanned before it replaces the current image.
4. Validate with a short command such as `/bin/sh -c 'test -r /etc/os-release'`. Validation runs with no container networking and a 60-second limit. CIF checks the exit status and shows command output in the execution log.
5. Configure a destination in **Registries**. For Sonatype Nexus use the hosted Docker repository connector hostname and port, or the reverse-proxy hostname serving that connector. The Docker daemon must trust the endpoint's TLS certificate. Enter the registry password or token at publication time. CIF does not save it in SQLite.
6. Publish from the image detail page. CIF checks the current image ID against its scan and validation results before pushing. Settings control per-severity limits and whether missing validation blocks publication. A failed validation always blocks publication of that image ID.

CIF follows CAASM's React, TypeScript, Vite and FastAPI stack, and reuses the Dracarys mark, Geist typography, Lucide icons and sidebar layout. Its local data store uses SQLite.
