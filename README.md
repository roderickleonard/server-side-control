# Server Side Control

Server Side Control is a Go-based Ubuntu control panel for single-server operations. The current implementation now includes session-based login, Linux user provisioning, MySQL schema bootstrap, MySQL database/user provisioning, Nginx site generation with validation and reload, Certbot-based TLS automation, Git-based deploy execution under a selected Linux user, PM2 process inspection with start/stop/restart/reload/log access, PHP-FPM version switching for managed sites, audit logging, helper-based privilege separation, helper action hardening, basic automated tests, HTTP service startup, and live Linux metrics on the dashboard.

## Current implementation status

Implemented now:
- Go HTTP panel with graceful shutdown
- Interactive installer that writes an env file
- Login with three methods: username + password, passkey (usernameless), or username + password + authenticator code (TOTP, with recovery codes)
- Admin password change from Settings without re-entering the old one (stored as a bcrypt hash in MySQL; `PANEL_BOOTSTRAP_PASSWORD` only applies until the first change); Linux users confirm their current password and change it through the helper
- Forgotten admin password: run `sudo server-side-control reset-admin-password` on the server (add `--disable-2fa` if the authenticator is lost too)
- Read-only API for the Android app (`/api/v1/overview`, `live`, `sites`, `pm2`, `updates`, `audit`): GET only, authenticated with `Authorization: Bearer sscro_…` tokens that the panel admin creates and revokes in Settings → Mobile app access. Only a SHA-256 hash of each token is stored, the token is shown once, failed attempts share the login rate limiter, and a token stops working if its owner is no longer the admin. Deploy webhook secrets are never returned
- Android app (`android/`, Kotlin + Jetpack Compose, minSdk 29): connects with the panel address and a read-only token and shows server status with live CPU/memory, sites, PM2 processes, package/security updates and the audit log, in English and Turkish. The token is encrypted with an Android Keystore key and excluded from backups; release builds allow HTTPS only and block screenshots. Build a debug APK with `cd android && ./gradlew assembleDebug`
- PAM-backed Linux sign-in, off by default: only the Linux accounts listed in `PANEL_PAM_ALLOWED_USERS` can sign in (with their password or a passkey they registered). Every panel action runs as root through the helper, so a listed account can change the whole server; only the panel admin can run maintenance and migration. Removing a name ends that account's sessions on its next request
- Automatic MySQL migration runner on startup
- Live dashboard: CPU, memory and network sampled every 2 seconds into a five-minute history, drawn as SVG charts, plus a PM2 table for every site owner linked to its site or subdomain
- Linux user creation with optional home directory provisioning
- MySQL database and scoped user provisioning
- Nginx site generation for reverse proxy, static, and PHP-FPM modes with validation and reload
- Step-by-step new-site wizard: basics, stack (Node.js version with nvm/PM2 install, or a PHP version that can be installed on the spot), then an optional certificate
- Subdomain roots must not overlap the parent site or another subdomain; `.env` files that are symbolic links are refused by the helper
- Certbot-based TLS issuance from the Sites screen
- Git clone/update deploy flow with optional post-deploy command execution under the selected Linux user
- Deploy rollback to a recorded commit with release history metadata
- PM2 process listing, start, stop, restart, reload, and bounded log viewing under the owning Linux user
- PHP-FPM version switching for managed sites via stored Nginx config paths
- Audit log history page for recent privileged operations and outcomes
- Maintenance page (`/maintenance`): running vs. installed kernel, reboot-required packages, upgradable packages with the CVEs each update fixes (read from the Ubuntu changelogs), Livepatch, services waiting for a restart, unattended-upgrades state, and whether every PM2 user's apps come back after a reboot. The panel admin can install security or all updates (packages on the unattended-upgrades blacklist, such as `mysql-`, are skipped by default), fix PM2 boot services, and reboot now or at a set time; a reboot that would leave PM2 apps down needs an explicit confirmation
- Background jobs: long operations run as transient systemd units (`ssc-job-<id>`, state in `/var/lib/server-side-control/jobs`), so they survive a closed browser or a panel restart; one job runs at a time and its output is followed live on the page
- Server migration (`/migration`): lists what moves and the new server's requirements, checks the new server over SSH with the panel's own key (OS and architecture match, disk, memory, root access, empty server, apt access, UID and GID clashes, hand-installed packages that are not moved) and shows the SSH host key fingerprint to compare. It then copies Linux accounts with the same IDs, homes and site roots, MySQL databases and users with their grants, the panel's MySQL settings, nginx, TLS certificates, PHP, Redis, Supervisor, cron, PM2 and the panel itself. Only the web services start at first; every site is probed on the new IP and must answer as it does here. The PM2 apps are then paused, files and databases are synced a final time, cron, queue workers and the panel start, and the sites are probed again before Route 53 is switched (TTLs are lowered to 60 s first and put back if the migration stops). Only A records of sites nginx serves move: mail hosts (MX targets) and other names that point here keep their IP and are listed. "Switch DNS" works only for a migration that finished its final sync, and once DNS points to the new server a new migration to it is refused, so its data is not overwritten. This server is never changed, so going back is the "Roll back DNS" button. Services the panel does not manage are listed and not moved; a site whose app is such a service can be ticked under "Sites that stay on this server": its files are still copied, but the new server does not serve it, it is not probed there and its DNS is left alone (a moved site that uses an upstream block declared in a kept file is refused at the check, since nginx would not start without it). Only the panel admin account (not PAM users) can run maintenance and migration actions
- Dedicated root helper binary with sudoers-based privilege delegation while the panel service runs as a non-root user
- Helper action whitelist and payload-size validation in the root helper
- Basic automated tests for helper validation and Nginx config rendering

Planned next:
- Richer Nginx editing flows
- Per-user PHP profile defaults beyond site-specific switching
- Audit filtering and role-based authorization

## Project layout

- `cmd/panel`: main HTTP service
- `cmd/installer`: interactive bootstrap CLI
- `internal/config`: env-backed configuration loader
- `internal/store`: MySQL connectivity and migrations
- `internal/system`: system-facing adapters and Linux metrics
- `internal/web`: HTTP handlers, templates, middleware, static assets
- `deploy/systemd`: unit file for Ubuntu deployment
- `scripts/install.sh`: root installer entrypoint for Ubuntu
- `scripts/update.sh`: repo-based updater that pulls from git and re-runs install without re-asking config questions

## Quick start on Ubuntu

1. Clone the repository.
2. Run `sudo ./scripts/install.sh`.
3. Let the installer auto-install missing Ubuntu packages, Go, and PM2.
4. Answer the installer questions.
5. Open the configured base URL and log in with the bootstrap credentials.

If `/etc/server-side-control/panel.env` already exists on the server, rerunning `sudo ./scripts/install.sh` reuses the saved configuration and skips the installer questions automatically. Use `SSC_FORCE_INSTALLER=1 sudo ./scripts/install.sh` if you need to answer them again.

## Updating on Ubuntu

After the first install, you can update the panel directly from the cloned repository source:

1. Run `sudo /usr/local/bin/server-side-control-update`
2. The updater reads the saved install state, fetches the latest code from the same git branch, runs `git pull --ff-only`, rebuilds the binaries, and restarts the service.
3. Existing panel configuration in `/etc/server-side-control/panel.env` is reused, so the installer does not ask the setup questions again during updates.

## Environment variables

The installer writes these values to `panel.env`:
- `PANEL_APP_NAME`
- `PANEL_ENV`
- `PANEL_LISTEN_ADDR`
- `PANEL_BASE_URL`
- `PANEL_DATABASE_DSN`
- `PANEL_BOOTSTRAP_USER`
- `PANEL_BOOTSTRAP_PASSWORD`
- `PANEL_PAM_SERVICE`
- `PANEL_PAM_ALLOWED_USERS` (comma-separated Linux accounts that may sign in; empty means only the admin)
- `PANEL_SESSION_COOKIE_NAME`
- `PANEL_MYSQL_ADMIN_DEFAULTS_FILE`
- `PANEL_NGINX_BINARY`
- `PANEL_NGINX_AVAILABLE_DIR`
- `PANEL_NGINX_ENABLED_DIR`
- `PANEL_CERTBOT_BINARY`
- `PANEL_HELPER_BINARY`

## Notes

- The panel systemd unit now runs as the dedicated `server-side-control` user. Privileged operations are delegated to `/usr/local/bin/server-side-control-helper` through `/etc/sudoers.d/server-side-control-helper`.
- The panel systemd unit uses `KillMode=process` so restarting `server-side-control` does not terminate PM2 processes that were started for site owners.
- The install script is idempotent for dependency bootstrap: it skips apt packages, Go, and PM2 when they are already installed.
- When exposing the panel through Nginx, keep `PANEL_BASE_URL` on `http://panel.example.com` until the panel certificate is enabled, then switch it to `https://panel.example.com`.
- Ubuntu build dependencies include `libpam0g-dev` so the PAM-backed login package can compile on the target host.
- The install script writes `/etc/server-side-control/install-state.env` so the updater knows which repository path and branch to pull from later.
- The installer now asks for MySQL root/admin access, creates the panel database and panel MySQL user automatically, writes the panel DSN into `panel.env`, and stores the MySQL admin credentials in a root-only defaults file.
- On Ubuntu hosts where MySQL `root` uses `auth_socket`, leaving the MySQL root password blank allows the installer to fall back to the local MySQL socket automatically.
- PAM support depends on the Ubuntu target host exposing libpam and a working PAM service such as `login`.
- MySQL tables are created automatically during startup if the DSN is reachable.
- Database provisioning from the panel runs through the privileged helper and the saved MySQL admin defaults file instead of assuming the panel DSN has global MySQL privileges.
- The Databases page can also rotate the saved MySQL admin password; when left blank, it generates a new secret, updates MySQL through the helper, and rewrites the root-only defaults file.
- Read-only helper calls (runtime, repository, PM2, PHP, Linux user and DNS listings) are cached for a few seconds to a few minutes and cleared on every form post, so page loads do not wait on `sudo` round trips. Static assets are served with a content-hash `?v=` and long-lived cache headers; icons are self-hosted (no CDN), which the panel's Content-Security-Policy requires.
- Nginx site application writes the vhost, runs `nginx -t`, and reloads only if validation succeeds; otherwise it rolls back the attempted change.
- TLS automation uses `certbot --nginx` through the privileged helper and then re-validates Nginx before reload.
- Deploy actions run through `sudo -u <user>` for git operations; optional post-deploy commands currently run via `sh -lc` under that user and should be treated as privileged operator input.
- Successful deploys and rollbacks are written into `deployment_releases` with current and previous commit metadata for history tracking.
- PM2 actions also run under `sudo -u <user>`; log viewing uses `pm2 logs --nostream --lines <n>` to keep responses bounded.
- PHP switching edits the managed site's stored Nginx config, validates the config, and reloads Nginx only on success.
- Audit logs are stored in MySQL and exposed through the `Logs` page when `PANEL_DATABASE_DSN` is configured.
