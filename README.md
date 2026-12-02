# cloudflared-ui

A small web UI that sits next to your `cloudflared` container and manages it:

- **Tunnel token**: paste, rotate, reveal or copy it. It's decoded into `credentials.json` + `tunnel:` in `config.yml`.
- **Services (ingress rules)**: add, edit, reorder, enable/disable and duplicate. Each rule can carry origin options (no TLS verify, Host header, SNI, timeouts, HTTP/2, Access JWT enforcement).
- **DNS**: optionally creates the proxied `CNAME → <tunnel-id>.cfargotunnel.com` for each hostname.
- **Apply**: validates, writes `config.yml`, and restarts cloudflared (or pushes to Cloudflare in remote mode).
- **Status and logs**: container state, edge connections (via the cloudflared metrics endpoint), live logs.
- **Settings**: catch-all service, log level, protocol, WARP routing, default origin options.

## Run

### Option A: build locally

```sh
docker compose up -d --build
```

### Option B: use the prebuilt image from GitHub Container Registry

In the examples below, replace `YOUR_GITHUB_USER` with your GitHub user or org.

**docker compose**: replace `build: .` in `compose.yml` with the image:

```yaml
services:
  cloudflared:
    container_name: cloudflared
    image: dhi.io/cloudflared:2026
    restart: unless-stopped
    command: tunnel --no-autoupdate --config /etc/cloudflared/config.yml run
    volumes:
      - /opt/cloudflared:/etc/cloudflared:ro

  cloudflared-ui:
    container_name: cloudflared-ui
    image: ghcr.io/YOUR_GITHUB_USER/cloudflared-ui:latest
    restart: unless-stopped
    depends_on: [cloudflared]
    ports:
      - "8080:8080"
    environment:
      UI_PASSWORD: change-me
    volumes:
      - /opt/cloudflared:/etc/cloudflared
      - ./data:/data
      - /var/run/docker.sock:/var/run/docker.sock
```

```sh
docker compose pull && docker compose up -d
```

**plain docker run**: both containers must share a network so the UI can reach `cloudflared:2000`:

```sh
docker network create cloudflared

docker run -d --name cloudflared --network cloudflared --restart unless-stopped \
  -v /opt/cloudflared:/etc/cloudflared:ro \
  dhi.io/cloudflared:2026 tunnel --no-autoupdate --config /etc/cloudflared/config.yml run

docker run -d --name cloudflared-ui --network cloudflared --restart unless-stopped \
  -p 8080:8080 \
  -e UI_PASSWORD=change-me \
  -v /opt/cloudflared:/etc/cloudflared \
  -v cloudflared-ui-data:/data \
  -v /var/run/docker.sock:/var/run/docker.sock \
  ghcr.io/YOUR_GITHUB_USER/cloudflared-ui:latest
```

Open `http://<host>:8080` and log in with `UI_PASSWORD`. On first start, any existing
`/opt/cloudflared/config.yml` and its credentials file are imported.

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
git remote add origin git@github.com:YOUR_GITHUB_USER/cloudflared-ui.git
git push -u origin main
# release a version:
git tag v1.0.0 && git push --tags
```

No secrets are needed, because it uses the built-in `GITHUB_TOKEN`. After the first run, the package appears under
**your profile → Packages**. It's **private by default**. Either make it public (Package settings → Change visibility),
or log in on the server before pulling:

```sh
# token: GitHub → Settings → Developer settings → Personal access tokens, scope: read:packages
echo "$GHCR_TOKEN" | docker login ghcr.io -u YOUR_GITHUB_USER --password-stdin
```

### Manually from your machine

```sh
# token needs the write:packages scope
echo "$GHCR_TOKEN" | docker login ghcr.io -u YOUR_GITHUB_USER --password-stdin

docker build -t ghcr.io/YOUR_GITHUB_USER/cloudflared-ui:latest .
docker push ghcr.io/YOUR_GITHUB_USER/cloudflared-ui:latest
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
| `UI_PASSWORD` | *(empty = no login)* | Set this. The UI holds your tunnel secret |
| `CLOUDFLARED_CONTAINER` | `cloudflared` | Container to restart / read logs from |
| `METRICS_URL` | `http://cloudflared:2000` | cloudflared metrics (`metrics: 0.0.0.0:2000` is written into config.yml) |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | Also accepts `tcp://socket-proxy:2375` |
| `CLOUDFLARED_UID` / `GID` | `65532` | Owner of generated files (non-root user of the hardened image) |
| `PORT` | `8080` | |

## Security notes

- Mounting the Docker socket gives this container root-equivalent access to the host. To narrow that, put a
  socket proxy (e.g. `tecnativa/docker-socket-proxy` with `CONTAINERS=1 POST=1`) in front of it and set `DOCKER_HOST`.
- Don't expose the UI publicly without a password. Better: publish it only through the tunnel itself, behind Cloudflare Access.
