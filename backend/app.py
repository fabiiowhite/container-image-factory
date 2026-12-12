import json
import os
import re
import shlex
import sqlite3
import subprocess
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field, SecretStr

DATA = Path(os.environ.get("CIF_DATA", Path(__file__).resolve().parent / "data"))
NAME = r"^[a-z0-9]+(?:[._-]+[a-z0-9]+)*(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)*$"
TAG = r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
BUSY = threading.Lock()
executor = ThreadPoolExecutor(max_workers=1)


def now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def db():
    with closing(sqlite3.connect(DATA / "cif.sqlite3", timeout=10)) as connection, connection:
        yield connection


def records(table):
    with db() as connection:
        return [json.loads(row[0]) for row in connection.execute(
            f"SELECT data FROM {table} ORDER BY rowid DESC"
        )]


def save(table, record):
    with db() as connection:
        connection.execute(
            f"INSERT INTO {table} VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
            (record["id"], json.dumps(record)),
        )


def get(table, key):
    with db() as connection:
        row = connection.execute(f"SELECT data FROM {table} WHERE id=?", (key,)).fetchone()
    if not row:
        raise HTTPException(404, "Record not found")
    return json.loads(row[0])


class Policy(BaseModel):
    critical: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)
    medium: int = Field(default=9999, ge=0)
    low: int = Field(default=9999, ge=0)
    unknown: int = Field(default=0, ge=0)
    require_validation: bool = True


@asynccontextmanager
async def lifespan(_):
    DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
    with db() as connection:
        for table in ("images", "registries", "settings"):
            connection.execute(f"CREATE TABLE IF NOT EXISTS {table} (id TEXT PRIMARY KEY, data TEXT NOT NULL)")
        connection.execute("INSERT OR IGNORE INTO settings VALUES (?, ?)",
                           ("policy", json.dumps({"id": "policy", **Policy().model_dump()})))
    for image in records("images"):
        if image["job"] and image["job"]["state"] == "running":
            image["job"].update(state="failed", finished=now())
            image["job"]["logs"].append("Interrupted by server shutdown.")
            save("images", image)
    yield


app = FastAPI(title="Dracarys CIF", lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]"])


@app.middleware("http")
async def browser_origin(request: Request, call_next):
    if request.method in {"POST", "PUT", "DELETE"}:
        origin = request.headers.get("origin")
        if origin and origin not in {f"http://{request.headers.get('host')}", f"https://{request.headers.get('host')}"}:
            return JSONResponse({"detail": "Cross-origin writes are disabled."}, status_code=403)
    return await call_next(request)


class Import(BaseModel):
    registry: Literal["docker.io", "quay.io"]
    name: str = Field(min_length=1, max_length=200, pattern=NAME)
    tag: str = Field(default="latest", pattern=TAG)


class Registry(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    host: str = Field(max_length=255, pattern=r"^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?(?::[0-9]{1,5})?$")
    kind: Literal["OCI", "Nexus"]
    username: str = Field(default="", max_length=150)


class Action(BaseModel):
    action: Literal["import", "scan", "patch", "build", "validate", "publish"]
    dockerfile: str = Field(default="", max_length=65536)
    command: str = Field(default="", max_length=2048)
    registry: str = ""
    name: str = Field(default="", max_length=200)
    tag: str = Field(default="latest", pattern=TAG)
    password: SecretStr | None = None


def findings(report):
    output = {}
    for result in report.get("Results") or []:
        target = result.get("Target", "")
        for row in result.get("Vulnerabilities") or []:
            finding = {
                "cve": row["VulnerabilityID"], "package": row["PkgName"],
                "severity": row.get("Severity", "UNKNOWN"),
                "installed": row.get("InstalledVersion", ""), "fixed": row.get("FixedVersion") or "",
                "target": target, "type": result.get("Type", ""), "class": result.get("Class", ""),
            }
            key = (finding["cve"], finding["package"], finding["installed"], target)
            output[key] = finding
    return sorted(output.values(), key=lambda row: (
        SEVERITIES.index(row["severity"]) if row["severity"] in SEVERITIES else 4,
        row["cve"], row["package"],
    ))


def gate(image, policy):
    reasons = []
    scan = image["scan"]
    if not scan or scan["image_id"] != image["current_id"]:
        reasons.append("Scan the current image.")
    else:
        counts = dict.fromkeys(SEVERITIES, 0)
        for finding in scan["findings"]:
            severity = finding["severity"]
            counts[severity if severity in counts else "UNKNOWN"] += 1
        reasons.extend(f"{level.title()} findings exceed the limit ({counts[level]}/{policy[level.lower()]})."
                       for level in SEVERITIES if counts[level] > policy[level.lower()])
    validation = image["validation"]
    if validation and validation["image_id"] == image["current_id"] and validation["state"] == "failed":
        reasons.append("Functional validation failed.")
    elif policy["require_validation"] and not (
        validation and validation["image_id"] == image["current_id"] and validation["state"] == "passed"
    ):
        reasons.append("Pass functional validation on the current image.")
    return reasons


def execute(image, action, registry):
    job = image["job"]

    def log(message):
        job["logs"].extend(message.splitlines())
        job["logs"] = job["logs"][-500:]
        save("images", image)

    def run(*args, stdin=None, quiet=False, timeout=900):
        log("$ " + shlex.join(args[2:] if args[:2] == ("docker", "--config") else args))
        try:
            result = subprocess.run(args, input=stdin, text=True, stdin=None if stdin is not None else subprocess.DEVNULL,
                                    capture_output=True, timeout=timeout, check=False)
        except FileNotFoundError as error:
            raise RuntimeError(f"{args[0]} is unavailable on PATH.") from error
        except subprocess.TimeoutExpired as error:
            raise RuntimeError(f"{args[0]} timed out.") from error
        if not quiet:
            log((result.stdout + result.stderr)[-18000:])
        if result.returncode:
            raise RuntimeError(f"{args[0]} exited with code {result.returncode}.")
        return result.stdout.strip()

    def scan(image_id):
        with tempfile.TemporaryDirectory() as work:
            archive = Path(work) / "image.tar"
            report = Path(work) / "report.json"
            run("docker", "save", "-o", str(archive), image_id)
            run("trivy", "image", "--scanners", "vuln", "--timeout", "12m",
                "--input", str(archive), "--format", "json", "--output", str(report))
            parsed = json.loads(report.read_text())
            if not parsed.get("Results"):
                raise RuntimeError("Trivy returned no analyzable targets for this image.")
            rows = findings(parsed)
            log(f"Scan complete · {len(rows)} findings")
            return {"image_id": image_id, "at": now(), "findings": rows}

    try:
        current = image["current_id"]
        pin = f"dracarys-cif-local:{image['id']}-{job['id']}"
        if action.action == "import":
            run("docker", "pull", image["source"])
            current = run("docker", "image", "inspect", "--format", "{{.Id}}", image["source"])
            run("docker", "tag", current, pin)
            image.update(original_id=current, current_id=current)
        elif action.action == "scan":
            result = scan(current)
            if current == image["original_id"]:
                image["baseline"] = result
            image["scan"] = result
        elif action.action in {"patch", "build"}:
            dockerfile = action.dockerfile
            if action.action == "patch":
                fixes = [f for f in image["scan"]["findings"] if f["fixed"] and f["class"] == "os-pkgs"]
                if not fixes:
                    raise RuntimeError("No fixable OS packages in the current scan.")
                packages = sorted({f["package"] for f in fixes})
                if any(not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.+_-]*", pkg) for pkg in packages):
                    raise RuntimeError("A reported package name is unsupported.")
                distros = {f["type"] for f in fixes}
                quoted = shlex.join(packages)
                if distros == {"alpine"}:
                    upgrade = f"apk upgrade --no-cache {quoted}"
                elif distros and distros <= {"debian", "ubuntu"}:
                    upgrade = f"apt-get update && apt-get install -y --only-upgrade {quoted} && rm -rf /var/lib/apt/lists/*"
                else:
                    raise RuntimeError("Automatic patching supports Alpine, Debian and Ubuntu OS packages.")
                user = run("docker", "image", "inspect", "--format", "{{.Config.User}}", current) or "0"
                if not re.fullmatch(r"[a-zA-Z0-9_.-]+(?::[a-zA-Z0-9_.-]+)?", user):
                    raise RuntimeError("The image user cannot be restored automatically.")
                dockerfile = f"FROM cif-current\nUSER 0\nRUN {upgrade}\nUSER {user}\n"
            base = f"dracarys-cif-local:{image['id']}-base"
            run("docker", "tag", current, base)
            with tempfile.TemporaryDirectory() as work:
                resolved = re.sub(r"(?im)^(\s*FROM\s+(?:--platform=\S+\s+)?)cif-current(?=\s|$)",
                                  lambda match: match[1] + base, dockerfile)
                path = Path(work) / "Dockerfile"
                path.write_text(resolved)
                run("docker", "build", "--progress", "plain", "-t", pin, "-f", str(path), work)
            candidate = run("docker", "image", "inspect", "--format", "{{.Id}}", pin)
            result = scan(candidate)
            validation = image.get("validation_by_image", {}).get(candidate)
            image.update(current_id=candidate, scan=result, validation=validation, dockerfile=dockerfile)
        elif action.action == "validate":
            image["validation"] = {"image_id": current, "state": "failed", "at": now(), "command": action.command}
            image.setdefault("validation_by_image", {})[current] = image["validation"]
            name = f"cif-check-{job['id']}"
            program, *arguments = shlex.split(action.command)
            try:
                run("docker", "run", "--rm", "--name", name, "--network", "none",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "128",
                    "--memory", "512m", "--cpus", "1", "--entrypoint", program, current, *arguments, timeout=60)
            finally:
                subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=15, check=False)
            image["validation"]["state"] = "passed"
        elif action.action == "publish":
            reasons = gate(image, get("settings", "policy"))
            if reasons:
                raise RuntimeError(" ".join(reasons))
            destination = f"{registry['host']}/{action.name}:{action.tag}"
            with tempfile.TemporaryDirectory() as config:
                # Reuse the selected daemon context while isolating registry credentials.
                docker_config = Path(os.environ.get("DOCKER_CONFIG", Path.home() / ".docker"))
                contexts = docker_config / "contexts"
                if contexts.is_dir():
                    (Path(config) / "contexts").symlink_to(contexts, target_is_directory=True)
                context = run("docker", "context", "show", quiet=True)
                options = {"auths": {registry["host"]: {}}, "currentContext": context}
                (Path(config) / "config.json").write_text(json.dumps(options))
                if registry["username"]:
                    run("docker", "--config", config, "login", "--username", registry["username"],
                        "--password-stdin", registry["host"], stdin=action.password.get_secret_value() + "\n", quiet=True)
                run("docker", "tag", current, destination)
                run("docker", "--config", config, "push", destination)
            image["publications"].insert(0, {"destination": destination, "image_id": current, "at": now()})
        job["state"] = "succeeded"
    except Exception as error:
        log(str(error))
        job["state"] = "failed"
    finally:
        job["finished"] = now()
        save("images", image)
        BUSY.release()


def start(image, action, registry=None):
    if not BUSY.acquire(blocking=False):
        raise HTTPException(409, "A factory operation is already running.")
    try:
        if image["job"]:
            latest = get("images", image["id"])["job"]
            if latest["id"] != image["job"]["id"] or latest["state"] != image["job"]["state"] or latest["state"] == "running":
                raise HTTPException(409, "Image state changed. Refresh and retry.")
        elif any(record["source"] == image["source"] for record in records("images")):
            raise HTTPException(409, "This image is already in inventory.")
        image["job"] = {"id": uuid4().hex[:12], "action": action.action, "state": "running",
                        "started": now(), "finished": None, "logs": []}
        save("images", image)
        executor.submit(execute, image, action, registry)
    except Exception:
        BUSY.release()
        raise
    return {"id": image["id"]}


@app.get("/api/images")
def list_images():
    return [{**image, "job": {**image["job"], "logs": []} if image["job"] else None}
            for image in records("images")]


@app.post("/api/images", status_code=202)
def import_image(body: Import):
    name = body.name
    if body.registry == "docker.io" and "/" not in name:
        name = "library/" + name
    if body.registry == "quay.io" and "/" not in name:
        raise HTTPException(422, "Quay images need a namespace, for example quay/busybox.")
    source = f"{body.registry}/{name}:{body.tag}"
    image = {"id": uuid4().hex[:16], "name": body.name, "tag": body.tag,
             "registry": body.registry, "source": source, "created": now(),
             "original_id": None, "current_id": None, "baseline": None, "scan": None,
             "validation": None, "publications": [], "dockerfile": "FROM cif-current\n", "job": None}
    return start(image, Action(action="import"))


@app.get("/api/images/{key}")
def image_detail(key: str):
    image = get("images", key)
    return {**image, "blockers": gate(image, get("settings", "policy"))}


@app.post("/api/images/{key}/actions", status_code=202)
def action_image(key: str, body: Action):
    image = get("images", key)
    if body.action == "import":
        if image["current_id"]:
            raise HTTPException(409, "Image is already imported.")
    elif not image["current_id"]:
        raise HTTPException(409, "Import the image first.")
    if body.action in {"patch", "build"} and not image["baseline"]:
        raise HTTPException(409, "Scan the original image first.")
    if body.action == "build" and not body.dockerfile.strip():
        raise HTTPException(422, "Enter a Dockerfile.")
    if body.action == "validate":
        try:
            arguments = shlex.split(body.command)
        except ValueError:
            arguments = []
        if not arguments or not arguments[0] or arguments[0].startswith("-"):
            raise HTTPException(422, "Enter an executable and optional arguments.")
    registry = None
    if body.action == "publish":
        reasons = gate(image, get("settings", "policy"))
        if reasons:
            raise HTTPException(409, " ".join(reasons))
        if not re.fullmatch(NAME, body.name):
            raise HTTPException(422, "Enter a valid destination image name.")
        registry = get("registries", body.registry)
        if registry["username"] and (not body.password or not body.password.get_secret_value()):
            raise HTTPException(422, "Enter the registry password or token.")
    return start(image, body, registry)


@app.get("/api/registries")
def list_registries():
    return records("registries")


@app.post("/api/registries", status_code=201)
def add_registry(body: Registry):
    host = body.host.lower()
    hostname, _, port = host.partition(":")
    if hostname != "localhost" and "." not in hostname and not port:
        raise HTTPException(422, "Use a fully qualified registry hostname or include a port.")
    if port and not 1 <= int(port) <= 65535:
        raise HTTPException(422, "The port must be between 1 and 65535.")
    record = {**body.model_dump(), "id": uuid4().hex[:12], "host": host}
    save("registries", record)
    return record


@app.delete("/api/registries/{key}")
def remove_registry(key: str):
    with db() as connection:
        connection.execute("DELETE FROM registries WHERE id=?", (key,))
    return {"removed": True}


@app.get("/api/settings")
def settings():
    return get("settings", "policy")


@app.put("/api/settings")
def update_settings(policy: Policy):
    record = {"id": "policy", **policy.model_dump()}
    if not BUSY.acquire(blocking=False):
        raise HTTPException(409, "Wait for the current factory operation before changing policy.")
    try:
        save("settings", record)
    finally:
        BUSY.release()
    return record


distribution = Path(__file__).resolve().parent.parent / "frontend" / "dist"
if distribution.is_dir():
    from fastapi.responses import FileResponse

    app.mount("/assets", StaticFiles(directory=distribution / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def frontend(path: str):
        if path == "api" or path.startswith("api/"):
            raise HTTPException(404)
        return FileResponse(distribution / "index.html")
