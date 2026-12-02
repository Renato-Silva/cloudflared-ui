# cloudflared-ui

A small web UI that sits next to your `cloudflared` container and manages it:

- **Tunnel token**: paste, rotate, reveal or copy it. It's decoded into `credentials.json` + `tunnel:` in `config.yml`.
- **Services (ingress rules)**: add, edit, reorder, enable/disable and duplicate. Each rule can carry origin options (no TLS verify, Host header, SNI, timeouts, HTTP/2, Access JWT enforcement).
- **DNS**: optionally creates the proxied `CNAME → <tunnel-id>.cfargotunnel.com` for each hostname.
- **Apply**: validates, writes `config.yml`, and restarts cloudflared (or pushes to Cloudflare in remote mode).
- **Status and logs**: container state, edge connections (via the cloudflared metrics endpoint), live logs.
- **Settings**: catch-all service, log level, protocol, WARP routing, default origin options.

## Run

```sh
docker compose up -d --build
```

Open `http://<host>:8080` and log in with `UI_PASSWORD`. On first start, any existing
`/opt/cloudflared/config.yml` and its credentials file are imported.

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
