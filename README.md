# Container Image Factory

Container Image Factory is a local workspace for importing public container images from Docker Hub, GitHub Container Registry, Quay or IBM Cloud Container Registry, scanning them with Trivy, rebuilding or patching them with Docker, and publishing approved images to a private registry.

## Run locally

Full step-by-step guide, settings and troubleshooting: [RUNNING_LOCALLY.md](RUNNING_LOCALLY.md).

Start Docker Desktop or Docker Engine with the Compose plugin, then run from this directory:

```sh
docker compose up --build -d
```

Open http://127.0.0.1:8000. Compose builds the UI and includes Python, the Docker CLI, Buildx and Trivy in the application image. Set `CIF_PORT` to use a different host port. Use `docker compose logs -f cif` to follow server logs and `docker compose down` to stop the app. Named volumes retain inventory, scans, publication history and the Trivy database between runs.

CIF uses the Docker daemon socket to pull, build, validate and push images. The default is `/var/run/docker.sock` on the Docker daemon host. Set `CIF_DOCKER_SOCKET` if your engine exposes its socket at another path. Treat the loopback-only app as a trusted local operator with Docker access. It runs operator-supplied Dockerfiles and validation commands. Retain the daemon's `dracarys-cif-local` tags to keep image versions available.

## Image workflow

1. **Import** an image from Docker Hub or Quay.io.
2. **Fix vulnerabilities** with one click. CIF runs these steps:
   - scans the image with Trivy;
   - looks for a newer tag in the same release line (`3.19.0` → `3.19.9`, `16.2` → `16.6`) and switches if it is cleaner;
   - patches fixable OS packages with [Copacetic](https://github.com/project-copacetic/copacetic), falling back to `apk`/`apt` for Alpine, Debian and Ubuntu, repeating until nothing fixable is left;
   - optionally asks Gemini what to try next (see below);
   - checks the image still works.
   Every change is rescanned and checked, and kept as a new version only if it lowers the findings and passes the check. The check is the image's own test command when one is set, otherwise a test that the entrypoint is still present.
3. **Publish** to a registry configured in **Integrations → Registries**. For Sonatype Nexus use the hosted Docker repository connector hostname and port, or its reverse-proxy hostname. Enter the password or token at publication time. CIF does not save it.

Findings with no released fix can't be patched away; **Find safer versions** is the way forward for those. The publishing rules are fixed: no critical, high or unrated findings, a passing image check, and no accepted risks.

**Unused tooling.** Official images ship tools the app does not need at runtime, and these often carry their own vulnerabilities (for example npm's bundled `tar` in every Node image). After patching, Fix tries updating npm, yarn or corepack; if that does not clear them, it removes them. Either change is kept only when the rescan improves and the image check still passes. If your container runs npm or yarn at startup, set a test command that exercises it (under Details) so the check catches the removal.

**Find safer versions** compares the image with other variants of the same release line in its registry (for example `node:26` as slim, alpine and full Debian). It reads the line from the tag, the image's `*_VERSION` variables, or its OS release. Each variant is scanned with Trivy straight from the registry, so nothing is pulled until you choose. Results show vulnerabilities, change, size and whether each meets your publishing rules. **Switch** pulls the chosen tag, rescans it, and runs the same image check; if the check fails, the current version stays. A switch is a new version, so it can be rolled back. It stays on the same major version.

**Fix** runs the same search on its own whenever vulnerabilities would remain after patching. It ranks the variants by what patching and tooling cleanup cannot remove, and switches to the best one if it passes the image check. The rest of Fix then runs on that variant. The search is reused for 6 hours and is shown under **Safer versions**. For example, `node:26-bookworm` goes from 5,224 vulnerabilities to 0 in one Fix: it switches to `26.x-alpine` and npm is removed.

Each image's sidebar holds every finding, the other versions found by Find safer versions, all versions (roll back with **Use this**), operation history with full logs, custom Dockerfile builds (`FROM cif-current` is the selected version), and the test command.

### Google Gemini (optional)

In **Integrations → Google**, paste a Google AI Studio API key, click **Test connection**, then **Save**. Or set `GEMINI_API_KEY` for Compose. The integration is on whenever a key is present, and uses `gemini-3.1-flash-lite` (override with `CIF_GEMINI_MODEL=models/<id>`).

With Gemini connected, the **Rebuild with Gemini** step of Fix (also **Custom build → Generate with Gemini**, or the button on the overview when no package fix exists) aims for zero vulnerabilities. Gemini receives the image's OS, entrypoint, user, environment, the run check, the scanned variants of the same release, and every remaining finding with its package, installed and fixed versions, file path and CVE titles. It writes a complete Dockerfile on top of the current version to remove them: upgrading libraries in place, removing packages and tools the app does not need at runtime (such as pip or npm), or moving the app onto a cleaner base of the same OS family. CIF then builds it, rescans it with Trivy, and runs the check. The result goes back to Gemini for up to 5 attempts: build errors, the vulnerabilities still present, a failed check, or a rejection. If two attempts in a row don't help, Gemini is told to remove components instead of upgrading them. Only a version that lowers the vulnerabilities and still works is kept, and its Dockerfile appears in **Custom build**.

Gemini's Dockerfiles are restricted:
- Allowed instructions: `FROM`, `RUN`, `COPY --from`, `ENV`, `ARG`, `USER`, `WORKDIR`, `LABEL`, `ENTRYPOINT`, `CMD`, `EXPOSE` and `STOPSIGNAL`.
- Not allowed: `ADD`, parser directives, `RUN --mount/--network/--security`, and copying from the build context.
- Base images come only from `cif-current` or public Docker Hub, GHCR, Quay or IBM Cloud images with a tag.

`RUN` steps still execute with network access inside the Docker build. Review the Dockerfile shown in the log or under **Custom build** before publishing. The key is stored in the local database and never returned to the browser.

Operations stream their output and can be cancelled. Different images run in parallel (`CIF_WORKERS`, default 3). Removing an image deletes its records and local `dracarys-cif-local` tags.

## Development

```sh
cd backend && uv run --python 3.12 --with-editable '.[test]' pytest   # backend tests
cd frontend && npm ci && npm run dev                                  # UI on :5173, proxied to the API on :8000
```

Records from the first CIF release are migrated on startup.

CIF follows CAASM's React, TypeScript, Vite and FastAPI stack, and uses its own container mark, Geist typography, Lucide icons and sidebar layout. Its local data store uses SQLite.
