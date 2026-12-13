<div align="center">

# DataDock

**Single-file PHP database manager for shared hosting, VPS, and local servers.**

[![PHP 7.4–8.x](https://badgen.net/badge/PHP/7.4-8.x/4F5B93)](https://www.php.net/)
[![Zero Dependencies](https://badgen.net/badge/Dependencies/Zero/0F766E)](#why-datadock)
[![Single File](https://badgen.net/badge/Single-File/~670%20KB/111317)](#quick-start)
[![MIT License](https://badgen.net/badge/License/MIT/646B78)](LICENSE)

<img width="100%" alt="DataDock workspace preview" src="https://github.com/user-attachments/assets/9d09123e-9e7e-4b74-b99a-0a98457f320a" />

</div>

---

## Why DataDock

Many single-file PHP database tools get flagged on upload by **Imunify360**, **CXS**, or **ClamAV** because they rely on `eval()`, `base64_decode()`, or obfuscated blobs, get blocked by **ModSecurity** OWASP CRS rules on raw SQL `POST` bodies, or hit `post_max_size` and `max_execution_time` limits during imports.

DataDock is written in strict-typed PHP 7.4–8.x (`declare(strict_types=1);`) using native `mysqli` and `PDO` drivers, a stateful `SqlLexer`, and hex-encoded SQL transport, with all HTML, CSS, JavaScript, and SVG icons self-contained in one readable `datadock.php` file and zero external requests.

---

## Key Features

- **Multi-Engine Drivers:** Native prepared statements (`ATTR_EMULATE_PREPARES => false`) and dialect-safe `SqlDialect` quoting for **MySQL / MariaDB** (`mysqli` primary, `pdo_mysql` fallback, TCP and Unix socket), **PostgreSQL** (`pdo_pgsql`, schema-aware), and **SQLite 3** (`pdo_sqlite`, `PathGuard`-jailed, `WAL` mode, `PRAGMA foreign_keys = ON`).
- **Workspace & Navigation:** Breadcrumb Connection and Database switcher, collapsible sidebar (`/` filter, `+` Create Table, Tables/Views/Routines/Triggers/Events tree), contextual Database (`Tables`, `SQL`, `Search`, `Import`, `Export`, `Schema`) and Table (`Data`, `Structure`, `Operations`) tabs, topbar tools (`SQL Console`, `Server Monitor`, `Privileges`, `Environment`), and a right-hand **Cell Inspector** drawer (JSON format/minify, wrap toggle, `Set NULL`, BLOB hex/download).
- **Data Grid & Inline Editor:** Paginated browsing (`25`–`500` rows), single-click and `Shift+Click` multi-column sorting (`aria-sort`), structured `WHERE` filter builder, distinct `NULL` pills, `[BLOB · <size>]` badges, clickable Foreign Key jumps, double-click/`Enter` inline editing, and Insert/Edit/Clone/Bulk-Edit modals.
- **Structure Designer & SQLite Table Swap:** Visual table, column, index, and foreign-key editor with live DDL preview and transactional SQLite table-swap rebuilds (`PRAGMA foreign_keys = OFF`, `BEGIN IMMEDIATE`, temp copy, swap, index/trigger/view recreation, `PRAGMA foreign_key_check`, `COMMIT`).
- **SQL Console:** Line-numbered gutter, `Tab` 4-space indentation, `Ctrl+Space` autocomplete, `EXPLAIN` plan highlighting (`ALL` / `Seq Scan` / `filesort` / `SCAN`), `localStorage` history/bookmarks, and WAF-safe `TextEncoder` hex transport (`hex2bin()`).
- **Chunked Import & Streaming Export:** `File.slice()` chunked upload (`min(1 MB, 50% post_max_size, 75% upload_max_filesize)`, `64 KB` floor), resumable `SqlLexer` (`DELIMITER`, `$tag$`, `/*!...*/`), `.sql` / `.sql.gz` / `.sql.zip` import, and unbuffered streaming export in **SQL, CSV, TSV, JSON, XML, YAML, Markdown, and PHP Array** (plain, `.gz`, `.zip`).
- **Administration & ER Diagram:** Users & Privileges management (DDL preview without password hashes), `ServerMonitorService` (KPIs, processlist kill, filterable variables, restricted-host notices), and an interactive pan/drag/zoom (`35%`–`250%`) SVG ER diagram with inferred-relation toggle and `.svg` download.
- **Responsive UI:** Baseline `light-dark()` Auto/Light/Dark themes without FOUC and full keyboard navigation.

---

## Quick Start

1. **Get `datadock.php`:** Upload `datadock.php` to your web root (e.g., `public_html/`), or fetch it directly via terminal:

   ```bash
   curl -fsSLO https://raw.githubusercontent.com/mahyardyn/data-dock/main/datadock.php
   ```

2. **Open in Browser:** Visit `https://your-domain.com/datadock.php` (or run `php -S 127.0.0.1:8080 datadock.php` locally).

3. **First-Run Setup:** On your first visit (when `.datadock-auth.php` does not exist yet), DataDock presents an **Initial Setup** screen. Create a strong administrator password (minimum 8 characters) — DataDock stores its bcrypt hash in `.datadock-auth.php` (`0600`) and signs you in automatically.

---

## Custom Filename & Configuration

You can rename `datadock.php` to any filename (such as `db-ops.php` or `db-8f2a.php`) without changing any configuration; URLs are resolved from `$_SERVER['SCRIPT_NAME']`, while `datadock.php` and `.datadock-auth.php` remain blocked by `PathGuard`.

Settings can be overridden via environment variables (`DATADOCK_*`) or `$CONFIG` at the top of `datadock.php`:

| `$CONFIG` Key | Environment Variable | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `APP_AUTH_ENABLED` | `DATADOCK_APP_AUTH` | `true` / `1` | Set to `0` behind a trusted auth proxy (e.g., `NGINX auth_request`) |
| `SQLITE_ENABLED` | `DATADOCK_SQLITE_ENABLED` | `true` / `1` | Set to `0` to disable SQLite browsing and connections |
| `SQLITE_ROOT_DIR` | `DATADOCK_SQLITE_ROOT` | `__DIR__` | Root directory enforced by `PathGuard` for SQLite files |
| `LOCAL_IMPORT_ENABLED` | `DATADOCK_LOCAL_IMPORT_ENABLED` | `false` / `0` | Set to `1` to allow importing `.sql` files from disk |
| `IMPORT_ROOT_DIR` | `DATADOCK_LOCAL_IMPORT_DIR` | `__DIR__` | Root directory enforced by `PathGuard` for local `.sql` imports |
| `TIMEZONE` | `DATADOCK_TIMEZONE` | `UTC` | Default PHP timezone (`date_default_timezone_set`) |
| `TEMP_DIR` | *(none)* | `''` | Optional temp directory override (`sys_get_temp_dir()` / `__DIR__` fallback) |
| `SSO_SECRET` | `DATADOCK_SSO_SECRET` | `''` | Shared secret for signed `AES-256-GCM` `?sso=` tokens (`DATADOCK_APP_AUTH=0`) |
| `SSO_SECRET_FILE` | `DATADOCK_SSO_SECRET_FILE` | `''` | Readable file containing the SSO shared secret |

---

## Security Overview

- **`AuthManager` Hardening:** Uses `password_verify()` (bcrypt) with `.datadock-auth.php` (`0600`, `403` header guard), a 5-attempt / 300-second lockout (`429 Retry-After`), `DD_SESSID` cookies (`HttpOnly`, `SameSite=Lax`, `Secure` on HTTPS, `session.use_strict_mode = 1`), and `session_regenerate_id(true)`.
- **Split-Key `CredentialVault`:** Encrypts saved database passwords with `aes-256-gcm` (or HMAC-SHA256 XOR fallback) using a key split between the PHP session and the `DD_KEY` `HttpOnly` cookie.
- **Signed SSO & `locked_db` Isolation:** `SsoManager` validates `AES-256-GCM` tokens (`120s` max TTL, single-use `jti` lockfile replay check) and enforces single-database `locked_db` isolation (`403` on database switching, database DDL, Server Monitor, and Privileges).
- **`PathGuard`, CSRF & SQL Safety:** Enforces `realpath()` root jailing, Zip-Slip archive checks, 64-character `hash_equals()` CSRF validation, parameterized queries, and `X-Frame-Options: DENY` / `X-Content-Type-Options: nosniff` / `Referrer-Policy: no-referrer` headers.
- **No Shell Execution Functions:** Zero `eval`, `exec`, `shell_exec`, `system`, `passthru`, `popen`, `proc_open`, `base64_decode`, `base64_encode`, `gzinflate`, or `$_REQUEST`.

> [!WARNING]
> Delete `datadock.php` and `.datadock-auth.php` when maintenance is finished, or restrict access by IP / upstream authentication.

---

## Keyboard Shortcuts

| Shortcut | Context | Action |
| :--- | :--- | :--- |
| <kbd>/</kbd> | Workspace | Focus sidebar object filter |
| <kbd>Ctrl</kbd> + <kbd>&#96;</kbd> / <kbd>Alt</kbd> + <kbd>Q</kbd> | Workspace | Switch to SQL Console and focus editor |
| <kbd>Ctrl</kbd> + <kbd>Enter</kbd> / <kbd>Cmd</kbd> + <kbd>Enter</kbd> | SQL Console | Execute selected SQL or full editor buffer |
| <kbd>Tab</kbd> | SQL Console | Insert 4 spaces |
| <kbd>Ctrl</kbd> + <kbd>Space</kbd> | SQL Console | Open contextual autocomplete |
| <kbd>Double-click</kbd> / <kbd>Enter</kbd> | Data Grid | Start inline cell edit |
| <kbd>Ctrl</kbd> + <kbd>S</kbd> / <kbd>Cmd</kbd> + <kbd>S</kbd> | Cell Inspector | Save modified cell value |
| <kbd>Enter</kbd> / <kbd>Esc</kbd> | Inline Edit / Global | Commit inline edit / close active modal, drawer, or menu |

---

## License

[MIT](LICENSE) © 2026 Mahyar Dayani

---

## Changelog

### v1.0.0

- **Core & Drivers:** Initial release of DataDock (`datadock.php`) with `ConfigResolver`, `PathGuard`, `AuthManager`, `CredentialVault`, `SsoManager`, `SqlDialect`, `DriverFactory`, `MySqlDriver` (`mysqli` / `pdo_mysql`), `PostgresDriver` (`pdo_pgsql`), and `SqliteDriver` (`pdo_sqlite`).
- **Data Grid & Schema Designer:** Paginated browsing, multi-column sorting, structured `WHERE` filtering, inline editing, Cell Inspector drawer, Foreign Key jumps, visual DDL Structure Designer, and 12-step transactional SQLite table-swap rebuilds.
- **SQL Console & Streaming I/O:** Line-numbered SQL editor with autocomplete, `EXPLAIN` highlighting, and WAF-safe hex transport, plus `ChunkedImportService` (`SqlLexer`, `.sql`/`.gz`/`.zip`) and `StreamingExportService` (SQL, CSV, TSV, JSON, XML, YAML, Markdown, PHP Array).
- **Administration & Visuals:** `ServerMonitorService`, Users & Privileges management, interactive pan/drag/zoom SVG ER diagram, Auto/Light/Dark `light-dark()` theming, and signed `AES-256-GCM` SSO with `locked_db` isolation.
