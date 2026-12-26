# WG-Easy Port Manager (Advanced Fork)

[![Build and publish image](https://github.com/ydtoloza/wg-easy-port-manager/actions/workflows/deploy.yml/badge.svg)](https://github.com/ydtoloza/wg-easy-port-manager/actions/workflows/deploy.yml)
[![License: CC BY-NC-SA 4.0](https://img.shields.io/badge/License-CC%20BY--NC--SA%204.0-lightgrey.svg)](https://creativecommons.org/licenses/by-nc-sa/4.0/)
![GitHub repo size](https://img.shields.io/github/repo-size/ydtoloza/wg-easy-port-manager)
![GitHub last commit](https://img.shields.io/github/last-commit/ydtoloza/wg-easy-port-manager)


### 📸 UI Preview (Admin Panel)
<p align="center">
  <img src="assets/ui_preview.png" alt="WG-Easy Port Manager UI" width="600" />
</p>

---

[🇺🇸 English](#english) | [🇪🇸 Español](#español)

---

<a name="español"></a>
## 🇪🇸 Español

Versión estable actual: `2.6.0`. Consulta [Despliegue en VPS](docs/vps-deployment.md), [CI y releases](docs/ci-and-releases.md) y las [notas de versión](docs/releases/).

> **Aviso**: Este proyecto es un fork especializado del [wg-easy](https://github.com/wg-easy/wg-easy) original de Weejewel. Este fork introduce características avanzadas de red y mejoras en la interfaz que no están presentes en el repositorio original, diseñadas específicamente para usuarios avanzados que requieren una gestión profesional de redireccionamiento de puertos.

### 🚀 Características Principales y Mejoras

Este fork mantiene la simplicidad de la interfaz original de WireGuard e introduce potentes capacidades nuevas:

*   **Gestor de Puertos por Cliente (DNAT/Port Forwarding)**: Una interfaz totalmente integrada para gestionar el redireccionamiento de puertos por cada cliente de WireGuard. Puedes mapear dinámicamente puertos externos del servidor a las IPs internas de los clientes (Soporta IPv4 e IPv6).
*   **Soporte Completo IPv6 (Dual-Stack)**: Conectividad nativa IPv6. El servidor asigna automáticamente direcciones IPv6 a nuevos clientes y migra de forma transparente los clientes existentes.
*   **Soporte para Protocolo "Ambos" (TCP + UDP)**: Capacidad de abrir puertos tanto en TCP como en UDP con una sola regla, ideal para juegos y servicios complejos.
*   **Integración Automatizada con `nftables`**: El backend provisiona, sincroniza y limpia automáticamente las reglas DNAT de `nftables` para IPv4 e IPv6 basándose en la configuración de la interfaz.
*   **Políticas de Red por Cliente**: Aislamiento IPv4/IPv6 por defecto, excepciones simétricas entre peers y bloqueo saliente mediante presets de protocolos o rangos TCP/UDP personalizados.
*   **Validación en Tiempo Real**: La interfaz te avisa instantáneamente si intentas usar un puerto que ya está ocupado o reservado.
*   **Estabilidad Mejorada**: Se corrigieron condiciones de carrera (race conditions) durante la inicialización de WireGuard, asegurando un arranque mucho más estable.
*   **Gestión de Sesiones Robusta**: Se resolvieron problemas de bloqueos silenciosos durante el inicio de sesión y caídas de tokens de autenticación en entornos con proxy inverso o alta latencia.
*   **Soporte para Modo de Red Host**: Optimizado para ejecutarse con `network_mode: "host"` para obtener el máximo rendimiento.
*   **Optimizado para Seeding qBittorrent**: `WG_MTU` ahora se aplica al servidor `wg0` (`MTU=`), `txqueuelen 5000`, `masquerade` atómico via `nft` (`WG_NFT_MASQUERADE`), `BBR/fq` y buffers `16M` + `conntrack_max 262144` via `scripts/host-tune.sh`. Ver `docs/qbittorrent-seed.md`.
*   **Panel de Administración Rediseñado**: Tema oscuro por defecto, gráfico de tráfico de `wg0` (2m / 1h / 24h / 30d, agrupado en intervalos) con tasa actual, promedio, pico y total; CPU/RAM y tasas de `wg0` y WAN; tabla de clientes con búsqueda y filtro de estado junto al detalle del cliente elegido (`#/client/<id>`); secciones de tráfico (`#/traffic`), puertos (`#/ports`), usuarios (`#/users`) y servidor (`#/server`); adaptado a móvil.
*   **Usuarios y Portal de Autoservicio (2.5)**: Pestaña **Usuarios** para crear personas con un código de acceso (sin cuentas) y vincularles perfiles. En `/portal.html` el usuario ve sus perfiles y puertos abiertos, descarga el `.conf` o su QR y, si se le permite, crea un perfil IPv4 y uno IPv6 con un puerto elegido entre 5 libres.
*   **Indicadores de Alcanzabilidad y Notificaciones**: Punto de estado por regla (verde, ámbar, rojo, gris) mediante sondeos automáticos, centro de notificaciones persistente y generador de puerto aleatorio libre para seeding.
*   **Estadísticas y Backups Persistentes**: El historial de tráfico sobrevive a reinicios y el estado (`wg0.json`, `server-settings.json`, `webhook.json`) se respalda automáticamente en `/etc/wireguard/backups/` (`WG_BACKUP_ENABLED`, `WG_BACKUP_INTERVAL_HOURS=24`, `WG_BACKUP_RETENTION=7`).

> **Portal público**: para publicar solo el portal, usa un proxy inverso que reenvíe únicamente `/portal.html`, `/js/portal.js`, `/css/`, `/img/` y `/api/portal/`, y define `TRUSTED_PROXY_IP`. Mantén el panel de administración en una red privada.

### 🛠 Instalación y Despliegue

Desplegar este fork es tan sencillo como ejecutar un archivo `docker-compose.yml`.

#### Requisitos Previos

Asegúrate de que tu sistema cumple con lo siguiente:
* Docker y Docker Compose instalados.
* `nftables` e `iptables` disponibles en el sistema host.
* Módulo del kernel de WireGuard cargado.
* Un proxy HTTPS o una red administrativa privada. No expongas el puerto 51821 directamente a Internet.

#### Ejemplo de `docker-compose.yml`

```yaml
volumes:
  etc_wireguard:

services:
  wg-easy-port-manager:
    image: ghcr.io/ydtoloza/wg-easy-port-manager:${IMAGE_TAG:-2.6.0}
    container_name: wg-easy-port-manager
    env_file: .env
    environment:
      - LANG=es # Idioma de la interfaz
      - WG_HOST=${WG_HOST} # Cambia por la IP pública de tu servidor
      - PASSWORD_HASH=${PASSWORD_HASH} # Genera tu propio hash bcrypt (ver abajo)
      - SESSION_SECRET=${SESSION_SECRET} # Mínimo 32 bytes aleatorios
      - WG_PERSISTENT_KEEPALIVE=25
      - WG_DEVICE=eth0 # Cambia si tu interfaz principal no es eth0
      - WG_DEFAULT_ADDRESS_V6=fd42:42:42::x # Rango IPv6 opcional
    volumes:
      - etc_wireguard:/etc/wireguard
    restart: unless-stopped
    network_mode: "host" # Modo de red de alto rendimiento
    cap_add:
      - NET_ADMIN
      - NET_RAW
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
```

> **Configuración obligatoria**: No uses contraseñas en texto plano y **nunca subas tu hash real al repositorio**. Copia `.env.example` a `.env`, genera `PASSWORD_HASH` con `wgpw` y `SESSION_SECRET` con `openssl rand -hex 32`. Escribe el hash entre comillas simples en `.env` para que Compose no interprete sus símbolos `$`.

Consulta [Despliegue en VPS](docs/vps-deployment.md) para instalación, actualización y rollback, y [Security and Operations](docs/security-and-operations.md) para TLS, backups y limitaciones operativas.

---

<a name="english"></a>
## 🇺🇸 English

Current stable version: `2.6.0`. See [VPS deployment](docs/vps-deployment.md), [CI and releases](docs/ci-and-releases.md) and the [release notes](docs/releases/).

> **Disclaimer**: This project is a specialized fork of the original [wg-easy](https://github.com/wg-easy/wg-easy) by Weejewel. This fork introduces advanced networking features and interface enhancements not present in the upstream repository, specifically tailored for power users requiring advanced port forwarding management.

### 🚀 Key Features & Enhancements

This fork maintains the simplicity of the original WireGuard UI while injecting powerful new capabilities:

*   **Peer Port Manager (DNAT/Port Forwarding)**: A fully integrated UI to manage port forwarding per WireGuard peer. You can dynamically map external server ports to internal peer IPs (Supports IPv4 & IPv6).
*   **Full IPv6 Support (Dual-Stack)**: Native IPv6 connectivity. The server automatically assigns IPv6 addresses to new peers and transparently migrates existing ones.
*   **"Both" Protocol Support (TCP + UDP)**: Ability to open both TCP and UDP ports with a single rule, perfect for games and complex services.
*   **Automated `nftables` Integration**: The backend automatically provisions, syncs, and flushes `nftables` DNAT rules for both IPv4 and IPv6 based on the UI configuration.
*   **Per-Client Network Policies**: Default IPv4/IPv6 peer isolation, symmetric peer exceptions, and outbound blocking through protocol presets or custom TCP/UDP ranges.
*   **Real-Time Validation**: The UI instantly warns you if you try to use a port that is already occupied or reserved.
*   **Enhanced Stability**: Fixed underlying race conditions during WireGuard initialization, ensuring a smoother startup sequence.
*   **Robust Session Management**: Resolved silent hanging issues during login and authentication token drops in reverse-proxy or high-latency environments.
*   **Host Network Mode Support**: Optimized to run with `network_mode: "host"` for maximum performance and reduced overhead.
*   **Optimized for qBittorrent Seeding**: Server `MTU` applied to `wg0`, `txqueuelen 5000`, atomic `nft` masquerade (`WG_NFT_MASQUERADE`), `BBR/fq` and `16M` buffers + `conntrack_max 262144` via `scripts/host-tune.sh`. See `docs/qbittorrent-seed.md`.
*   **Redesigned Admin Panel**: Dark theme by default, a `wg0` traffic chart (2m / 1h / 24h / 30d, averaged into time buckets) with current rate, average, peak and total; CPU/RAM plus `wg0` and WAN rates; a clients table with search and status filter next to the selected client's detail (`#/client/<id>`); traffic (`#/traffic`), ports (`#/ports`), users (`#/users`) and server (`#/server`) sections; phone layout.
*   **Users & Self-Service Portal (2.5)**: A **Users** tab creates people with an access code (no accounts) and links profiles to them. At `/portal.html` a user sees their profiles and open ports, downloads the `.conf` or its QR code and, when allowed, creates one IPv4 and one IPv6 profile with a port picked from 5 free ones.
*   **Reachability Indicators & Notifications**: Per-rule status dots (green, amber, red, gray) from automatic probes, a persistent notification center and a random free port generator for seeding.
*   **Persistent Stats & Backups**: Traffic history survives restarts, and state (`wg0.json`, `server-settings.json`, `webhook.json`) is backed up automatically into `/etc/wireguard/backups/` (`WG_BACKUP_ENABLED`, `WG_BACKUP_INTERVAL_HOURS=24`, `WG_BACKUP_RETENTION=7`).

> **Public portal**: to publish only the portal, put a reverse proxy in front that forwards just `/portal.html`, `/js/portal.js`, `/css/`, `/img/` and `/api/portal/`, and set `TRUSTED_PROXY_IP`. Keep the admin panel on a private network.

### 🛠 Installation & Deployment

Deploying this fork is as simple as running a `docker-compose.yml` file.

#### Prerequisites

Ensure your host system meets the following requirements:
* Docker & Docker Compose installed.
* `nftables` and `iptables` available on the host system (required for port forwarding and Docker routing compatibility).
* WireGuard kernel module loaded.
* An HTTPS reverse proxy or private administrative network. Do not expose port 51821 directly to the Internet.

#### Example `docker-compose.yml`

```yaml
volumes:
  etc_wireguard:

services:
  wg-easy-port-manager:
    image: ghcr.io/ydtoloza/wg-easy-port-manager:${IMAGE_TAG:-2.6.0}
    container_name: wg-easy-port-manager
    env_file: .env
    environment:
      - LANG=en # Set UI Language
      - WG_HOST=${WG_HOST} # Change to your server's public IP
      - PASSWORD_HASH=${PASSWORD_HASH} # Replace with your own bcrypt hash (see below)
      - SESSION_SECRET=${SESSION_SECRET} # At least 32 random bytes
      - WG_PERSISTENT_KEEPALIVE=25
      - WG_DEVICE=eth0 # Change if your main interface is not eth0
      - WG_DEFAULT_ADDRESS_V6=fd42:42:42::x # Optional IPv6 range
    volumes:
      - etc_wireguard:/etc/wireguard
    restart: unless-stopped
    network_mode: "host"
    cap_add:
      - NET_ADMIN
      - NET_RAW
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
```

> **Required configuration**: Never use plain-text passwords and **never commit your real hash**. Copy `.env.example` to `.env`, generate `PASSWORD_HASH` with `wgpw`, and generate `SESSION_SECRET` with `openssl rand -hex 32`. Put the hash in single quotes in `.env` so Compose does not interpret its `$` characters.

See [VPS deployment](docs/vps-deployment.md) for installation, upgrades and rollback, and [Security and Operations](docs/security-and-operations.md) for TLS, backups and operational limitations.

---

## 🤝 Credits & Upstream

All credit for the original design and core application architecture goes to [Weejewel](https://github.com/weejewel/wg-easy). Developed and maintained as a fork by [ydtoloza](https://github.com/ydtoloza/wg-easy-port-manager).
