# Cloudflare Tunnel Support (Shared by Lite and Standard Modes)

Both `deployment/lite/docker-compose.yml` and `deployment/standard/docker-compose.yml` support Cloudflare Tunnels so Synora exposes a secure HTTPS endpoint without requiring manual firewall/TLS setup:

- **Quick Tunnel (`COMPOSE_PROFILES=quick`)**:
  Starts `cloudflared tunnel --no-autoupdate --url http://api:3000` and generates an ephemeral `https://<random>.trycloudflare.com` URL. Ideal for fast testing or single-session trials (note that Quick Tunnel URLs change if the tunnel container is recreated).
- **Permanent Cloudflare Tunnel (`COMPOSE_PROFILES=named`)**:
  Starts `cloudflared tunnel --no-autoupdate run --token "${CLOUDFLARE_TUNNEL_TOKEN}"` using a persistent Cloudflare Zero Trust tunnel token and your stable `https://sync.example.com` hostname.

Standard Mode additionally includes an optional `caddy` profile (`COMPOSE_PROFILES=caddy`) using `../shared/configuration/Caddyfile` for direct Let's Encrypt HTTPS on ports 80/443.
