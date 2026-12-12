# Running Container Image Factory locally

Container Image Factory (CIF) runs as one Docker container on your own machine. It needs no cloud account, and only listens on `127.0.0.1`.

## 1. Requirements

| Need | Notes |
| --- | --- |
| Docker Desktop (macOS, Windows) or Docker Engine (Linux) | With the Compose plugin (`docker compose version` should work). |
| About 4 GB free disk | For the app image, the Trivy vulnerability database and the images you import. |
| Internet access | To pull images from Docker Hub, GHCR, Quay or IBM Cloud, and to download the Trivy database. |

Everything else (Python, Node, Trivy, Copacetic, Buildx) is built into the app image. You don't install them yourself.

## 2. Start it

```sh
git clone <this repository> container-image-factory
cd container-image-factory
docker compose up --build -d
```

The first build takes a few minutes. Then open **http://127.0.0.1:8000**.

Check it is up:

```sh
docker compose ps          # STATUS should say "healthy"
docker compose logs -f cif # follow the server log (Ctrl+C to stop following)
```

## 3. Use it

1. **Images → Import.** Pick a registry (Docker Hub, GitHub Container Registry, Quay or an IBM Cloud region), then the image and tag, for example `nginx` / `latest`.
2. Open the image and click **Fix**. CIF scans it, moves to a newer patch tag if one exists, switches to a cleaner variant of the same release (slim, alpine, distroless…) when that leaves less to fix, patches OS packages, updates or removes unused tooling (npm, yarn, corepack), and checks the image still starts. Every change is kept as a version you can roll back to.
3. If vulnerabilities remain because no fix exists yet, open **Safer versions** to compare slim, alpine and other variants of the same release, then **Switch**. With Google connected under **Integrations**, Fix also has Gemini write a custom Dockerfile for what is left. CIF builds, rescans and checks each attempt, up to 5 times, until the image reaches zero.
4. **Publish** pushes a clean image to a registry you add under **Integrations → Registries** (any OCI registry, Sonatype Nexus or IBM Cloud Container Registry).

The rules are fixed: an image can be published only with zero critical and high vulnerabilities and a passing check. No risks can be accepted.

## 4. Optional settings

Set these in your shell or in a `.env` file next to `compose.yaml` (`.env` is git-ignored), then run `docker compose up -d` again.

| Variable | Default | Purpose |
| --- | --- | --- |
| `CIF_PORT` | `8000` | Host port for the app. |
| `GEMINI_API_KEY` | (empty) | Google AI Studio key for AI suggestions. You can also paste it in **Integrations → Google**. |
| `CIF_GEMINI_MODEL` | `models/gemini-3.1-flash-lite` | Another Gemini model. |
| `CIF_WORKERS` | `3` | How many images can be worked on at once. |
| `CIF_DOCKER_SOCKET` | `/var/run/docker.sock` | Where your Docker engine's socket lives, if not the default (for example Colima or rootless Docker). |

Keys and registry passwords are never shown back in the browser. Registry passwords and IBM Cloud API keys are asked for at publish time and never stored.

## 5. Stop, update, reset

```sh
docker compose down                 # stop (your images and history are kept)
git pull && docker compose up --build -d   # update to the latest version
docker compose down -v              # stop and DELETE all CIF data (inventory, scans, history)
```

CIF tags its image versions as `dracarys-cif-local:*` in your Docker engine. To free disk space after removing CIF:

```sh
docker images --format '{{.Repository}}:{{.Tag}}' | grep '^dracarys-cif-local:' | xargs -r docker rmi
```

## 6. Troubleshooting

| Problem | Fix |
| --- | --- |
| `Cannot connect to the Docker daemon` | Start Docker Desktop, or set `CIF_DOCKER_SOCKET` to your engine's socket. |
| Port 8000 already in use | `CIF_PORT=8080 docker compose up -d`, then open http://127.0.0.1:8080. |
| First scan is slow | Trivy downloads its database once (a few hundred MB). Later scans are fast. |
| "The registry is rate limiting requests" | Docker Hub limits anonymous pulls. Wait, or sign in with `docker login` on the host. |
| "Gemini usage limit" | The free Google tier has per-minute limits. Try again shortly. |
| An action failed | Open the image, then **Activity** (or **Log**) for the full output. |

## Security note

CIF controls your Docker engine through its socket: it pulls, builds and runs images, including Dockerfiles and test commands you enter. Keep it bound to `127.0.0.1` (the default) and don't expose it to other machines.

## Development

```sh
cd backend && uv run --python 3.12 --with-editable '.[test]' pytest   # backend tests
cd frontend && npm ci && npm run dev                                  # UI on :5173, proxied to the API on :8000
```
