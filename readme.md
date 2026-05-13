# Minecraft RCON Client

A single-file, web-based Minecraft RCON client written in PHP. Drop `index.php` on a PHP-capable webserver, log in with your RCON host, port and password, and manage your Minecraft server from a browser.

The app is intentionally self-contained: backend, RCON protocol handling, HTML, CSS and JavaScript all live in one file.

## Screenshots

![Login screen](screenshots/login.png)

![Dashboard connected to a Minecraft server](screenshots/dashboard.png)

## Features

- **RCON command execution**  
  Send Minecraft server commands from the browser.

- **Server status dashboard**  
  Shows online/offline state, player count, latency and the last status check.

- **Online player management**  
  View online players and run quick actions such as message, kick, ban, op/deop, whitelist and teleport.

- **Command presets**  
  Includes quick buttons for common commands such as `say`, `save-all`, `time set day`, `weather clear`, `list` and `stop`.

- **Console history**  
  Shows commands sent through this client and their RCON responses with timestamps. This is not a full live Minecraft server log stream.

- **Console tools**  
  Filter, pause/resume, copy, clear and fullscreen controls.

- **Command history**  
  Use the up/down arrow keys in the command input to recall previous commands.

- **Safer session handling**  
  The RCON password is stored in the PHP session, not in a persistent browser cookie. Host and port can be remembered for convenience.

- **CSRF protection**  
  Login, logout, command execution and destructive console actions use a CSRF token.

- **Docker host fallback**  
  If the client runs on the same host as a Dockerized Minecraft server, it can fall back from the host LAN IP to `127.0.0.1`/`localhost` when the Docker-published RCON port is only reachable through loopback.

- **iOS web app support**  
  iOS users get a one-time Add to Home Screen prompt for app-like usage.

## Requirements

- PHP 8.0 or newer
- PHP sockets/streams enabled
- A Minecraft server with RCON enabled

Example `server.properties` values:

```properties
enable-rcon=true
rcon.port=25575
rcon.password=change-this-password
```

If Minecraft runs in Docker, publish the RCON port:

```yaml
ports:
  - "25565:25565"
  - "25575:25575"
```

## Installation

Copy `index.php` to a PHP-capable webserver:

```text
/var/services/web/rcon/index.php
```

Then open the URL in your browser and log in with:

- RCON host
- RCON port, usually `25575`
- RCON password

No database, build step or separate asset files are required.

## Troubleshooting

### The server shows offline, but Minecraft is running

Open this while logged in:

```text
?action=diagnostics
```

The diagnostics response includes TCP probes for the configured target and any local fallback candidates.

If your PHP webserver and Dockerized Minecraft server run on the same host, the LAN IP may time out while `127.0.0.1:25575` works. In that case, either log in with `127.0.0.1` as the RCON host or rely on the built-in fallback.

### The console does not show the whole server log

That is expected. RCON returns responses to commands; it does not stream the full Minecraft server terminal. The console in this app records commands sent through the client and their responses.

### A preset command fails

Minecraft server variants and plugins can change command syntax. For example, some servers expect:

```text
weather <world> <storm/sun> [duration]
```

instead of vanilla-style:

```text
weather clear
```

Adjust the preset command in `index.php` if your server has different command syntax.
