# cloudflared-ui

A small web UI that sits next to your `cloudflared` container and manages it:

- **Tunnel token**: paste, rotate, reveal or copy it. It's decoded into `credentials.json` + `tunnel:` in `config.yml`.
- **Services (ingress rules)**: add, edit, reorder, enable/disable and duplicate. Each rule can carry origin options (no TLS verify, Host header, SNI, timeouts, HTTP/2, Access JWT enforcement).
- **DNS**: optionally creates the proxied `CNAME → <tunnel-id>.cfargotunnel.com` for each hostname.
- **Apply**: validates, writes `config.yml`, and restarts cloudflared (or pushes to Cloudflare in remote mode).
- **Status and logs**: container state, edge connections (via the cloudflared metrics endpoint), live logs.
- **Settings**: catch-all service, log level, protocol, WARP routing, default origin options.

![Overview: tunnel status, edge connections and a health check for each service](docs/screenshots/overview.png)

| Services | Logs |
|---|---|
| ![Services: ingress rules with DNS status](docs/screenshots/services.png) | ![Logs: live cloudflared output with level filters](docs/screenshots/logs.png) |

| Tunnel & token |
|---|
| ![Tunnel & token: current tunnel and token rotation](docs/screenshots/tunnel.png) |

<sub>Screenshots use example hostnames and a demo tunnel.</sub>

## Run

The UI restarts cloudflared and reads its logs through the Docker API. It never gets the Docker socket itself:
`compose.yml` puts a [socket proxy](https://github.com/wollomatic/socket-proxy) in front of it that only allows
reading the `cloudflared` container's state and logs and restarting it. The proxy needs your host's `docker` group id:

```sh
echo "DOCKER_GID=$(getent group docker | cut -d: -f3)" > .env
```

### Option A: build locally

```sh
docker compose up -d --build
```

### Option B: use the prebuilt image from GitHub Container Registry


**docker compose**: use `compose.yml` as is, minus the `build: .` line, so it always pulls the published image.

```sh
docker compose pull && docker compose up -d
```

**plain docker run**: the UI and cloudflared share a network (for `cloudflared:2000`); the UI and the socket
proxy share an internal one that cloudflared isn't on:

```sh
docker network create cloudflared
docker network create --internal cloudflared-docker

docker run -d --name cloudflared --network cloudflared --restart unless-stopped \
  -v /opt/cloudflared:/etc/cloudflared:ro \
  dhi.io/cloudflared:2026 tunnel --no-autoupdate --config /etc/cloudflared/config.yml run

docker run -d --name cloudflared-docker-proxy --network cloudflared-docker --restart unless-stopped \
  --user "65534:$(getent group docker | cut -d: -f3)" --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  wollomatic/socket-proxy:1.14.0 \
  -listenip=0.0.0.0 -allowfrom=cloudflared-ui \
  '-allowGET=/containers/cloudflared/(json|logs)' '-allowPOST=/containers/cloudflared/restart'

docker run -d --name cloudflared-ui --network cloudflared --restart unless-stopped \
  -p 8080:8080 \
  -e UI_PASSWORD=change-me \
  -e DOCKER_HOST=tcp://cloudflared-docker-proxy:2375 \
  -v /opt/cloudflared:/etc/cloudflared \
  -v cloudflared-ui-data:/data \
  ghcr.io/renato-silva/cloudflared-ui:latest
docker network connect cloudflared-docker cloudflared-ui
```

Open `http://<host>:8080` and log in with `UI_PASSWORD`. On first start, any existing
`/opt/cloudflared/config.yml` and its credentials file are imported. Options the UI doesn't manage (for example
`originRequest.proxyAddress` or top-level `retries`) are not imported; the log lists them, because the first apply
rewrites config.yml without them.

If `/data/state.json` is ever unreadable, the UI doesn't crash-loop: it moves the file to `state.json.corrupt-<time>`,
logs an error, and imports `config.yml` again as on first start. The Cloudflare API token, notes and disabled services
then have to be re-entered (or copied from the moved file).

To update: `docker compose pull && docker compose up -d` (or `docker pull` + recreate the container).

## Publishing the image to ghcr.io

### Automatically with GitHub Actions (recommended)

The repo includes `.github/workflows/docker.yml`. It builds `linux/amd64` + `linux/arm64` images and pushes them to
`ghcr.io/<owner>/<repo>`:

| Trigger | Tags |
|---|---|
| push to `main` | `latest`, `sha-abc1234` |
| push a tag `v1.2.3` | `1.2.3`, `1.2`, `sha-abc1234` |

```sh
git init && git add . && git commit -m "Initial commit"
git remote add origin git@github.com:Renato-Silva/cloudflared-ui.git
git push -u origin main
# release a version:
git tag v1.0.0 && git push --tags
```

No secrets are needed, because it uses the built-in `GITHUB_TOKEN`. After the first run, the package appears under
**your profile → Packages**. It's **private by default**. Either make it public (Package settings → Change visibility),
or log in on the server before pulling:

```sh
# token: GitHub → Settings → Developer settings → Personal access tokens, scope: read:packages
echo "$GHCR_TOKEN" | docker login ghcr.io -u Renato-Silva --password-stdin
```

### Manually from your machine

```sh
# token needs the write:packages scope
echo "$GHCR_TOKEN" | docker login ghcr.io -u Renato-Silva --password-stdin

docker build -t ghcr.io/renato-silva/cloudflared-ui:latest .
docker push ghcr.io/renato-silva/cloudflared-ui:latest
```

This builds for your machine's architecture only. For a Raspberry Pi / ARM server from an x86 PC, use the
Actions workflow, or `docker buildx build --platform linux/amd64,linux/arm64 --push -t … .` (requires the buildx plugin).

## Local vs remote mode

| Tunnel created with | Mode | How changes apply |
|---|---|---|
| `cloudflared tunnel create` (credentials JSON) | **Local** | `config.yml` is rewritten, then cloudflared restarts |
| Zero Trust dashboard (token) | **Remote** | Ingress is pushed via the API and applies live, with no restart |

Dashboard tunnels ignore local ingress, so they need remote mode plus an API token.
**Settings → Verify** tells you which kind your tunnel is.

API token permissions: `Account · Cloudflare Tunnel · Edit`, `Zone · DNS · Edit`, `Zone · Zone · Read`.

## Environment

| Variable | Default | |
|---|---|---|
| `UI_PASSWORD` | *(empty = no login)* | Set this. The UI holds your tunnel secret. Login sessions last 7 days but live in memory only, so every restart of the UI container (including an image update) logs everyone out |
| `UI_ALLOWED_HOSTS` | *(empty)* | Host names the UI is reached under, e.g. `nas.lan,ui.example.com,*.home.arpa` (`*` = any). Blocks DNS rebinding. Enforced when set, and always when `UI_PASSWORD` is empty (then only IPs and `localhost` work by default) |
| `CLOUDFLARED_CONTAINER` | `cloudflared` | Container to restart / read logs from |
| `METRICS_URL` | `http://cloudflared:2000` | cloudflared metrics (`metrics: 0.0.0.0:2000` is written into config.yml) |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | `compose.yml` sets `tcp://docker-proxy:2375` (the socket proxy) |
| `DOCKER_TLS_VERIFY` / `DOCKER_TLS` / `DOCKER_CERT_PATH` | *(unset)* / *(unset)* / `~/.docker` | For a remote daemon over TLS (`tcp://host:2376`), same meaning as for the docker CLI: `DOCKER_TLS_VERIFY=1` verifies the daemon against `ca.pem` and sends `cert.pem`/`key.pem`; `DOCKER_TLS=1` skips verification |
| `CLOUDFLARED_UID` / `GID` | `65532` | Owner of generated files (non-root user of the hardened image) |
| `PORT` | `8080` | |

## Security notes

- Access to the Docker socket is root-equivalent on the host, so the UI only talks to Docker through the socket
  proxy, which allows three calls for one container. If you rename the cloudflared container, update both
  `CLOUDFLARED_CONTAINER` and the proxy's `-allowGET`/`-allowPOST` regexes.
- Avoid `tecnativa/docker-socket-proxy` for this: restarting needs `POST=1`, and its `CONTAINERS=1` then also allows
  `POST /containers/create`, so a compromised UI could still start a privileged container.
- Mounting `/var/run/docker.sock` straight into the UI (`DOCKER_HOST` unset) still works, but gives it root on the host.
- Without `UI_PASSWORD`, the UI only answers requests addressed to an IP or `localhost` (plus `UI_ALLOWED_HOSTS`), so a
  malicious website can't use DNS rebinding to drive it from your browser.
- Don't expose the UI publicly without a password. Better: publish it only through the tunnel itself, behind Cloudflare Access.
