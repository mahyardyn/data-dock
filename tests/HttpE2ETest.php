<?php
declare(strict_types=1);

/**
 * Gate 3: live HTTP end-to-end tests. Spawns `PHP_BINARY -S 127.0.0.1:<port>`
 * against a throwaway copy of datadock.php and drives it with the curl binary.
 * Covers First-Run Setup, Login, CSRF 403, change_password, Lockout, Logout,
 * DATADOCK_APP_AUTH=0 (Aura Panel) mode, the FileDock UI shell markers
 * (zero-FOUC dd_theme, CSRF, zero external assets), and the SQLite
 * connect -> list_objects -> switch_connection -> disconnect_connection flow.
 */
final class HttpE2ETest
{
    public static function run(TestContext $ctx, string $rootDir): void
    {
        $ctx->assertSame(0, self::curlExitCode(), 'curl binary available for E2E');
        self::runSharedHostingScenario($ctx, $rootDir);
        self::runAuraScenario($ctx, $rootDir);
        self::runAuraSandboxSubpathScenario($ctx, $rootDir);
        self::runAuraSsoLockedDbScenario($ctx, $rootDir);
    }

    private static function runSharedHostingScenario(TestContext $ctx, string $rootDir): void
    {
        [$work, $docroot, $port, $proc] = self::spawnServer($rootDir, null);
        $base = 'http://127.0.0.1:' . $port . '/datadock.php';
        $jar = $work . DIRECTORY_SEPARATOR . 'jar-a.txt';
        try {
            $r = self::request('GET', $base, $jar, null);
            $ctx->assertSame(200, $r['code'], 'GET setup page returns 200');
            $ctx->assertContains('Create Administrator Password', $r['body'], 'first-run setup screen rendered');
            $ctx->assertContains('X-Frame-Options: DENY', $r['headers'], 'security header X-Frame-Options');
            $ctx->assertContains('X-Content-Type-Options: nosniff', $r['headers'], 'security header X-Content-Type-Options');
            $ctx->assertContains('X-Robots-Tag: noindex, nofollow, noarchive', $r['headers'], 'security header X-Robots-Tag');
            $ctx->assertContains('Referrer-Policy: no-referrer', $r['headers'], 'security header Referrer-Policy');
            $csrf = self::extractCsrf($r['body']);
            $ctx->assertTrue($csrf !== '', 'setup form carries 64-char CSRF token');
            self::assertCleanHtml($ctx, $r['body'], 'setup');
            $ctx->assertContains("localStorage.getItem('dd_theme')", $r['body'], 'setup page has dd_theme zero-FOUC script');
            $ctx->assertContains('<meta name="datadock-self-url" content="/datadock.php">', $r['body'], 'setup page derives self URL from SCRIPT_NAME');
            $ctx->assertContains('action="/datadock.php"', $r['body'], 'setup form action uses derived self URL');

            $r = self::request('POST', $base, $jar, ['action' => 'setup', 'password' => 'test-password-1', 'confirm' => 'test-password-1']);
            $ctx->assertSame(403, $r['code'], 'POST setup without CSRF rejected with 403');

            $r = self::request('POST', $base, $jar, ['action' => 'setup', 'password' => 'test-password-1', 'confirm' => 'mismatch-999', 'csrf_token' => $csrf]);
            $ctx->assertSame(400, $r['code'], 'POST setup mismatched confirmation returns 400');

            $r = self::request('POST', $base, $jar, ['action' => 'setup', 'password' => 'test-password-1', 'confirm' => 'test-password-1', 'csrf_token' => $csrf]);
            $ctx->assertSame(200, $r['code'], 'POST setup succeeds');
            $ctx->assertContains('"state":"workspace"', $r['body'], 'setup transitions to workspace state');
            $ctx->assertContains('DD_KEY=', $r['headers'], 'DD_KEY cookie issued on setup');
            $csrf = self::extractJsonCsrf($r['body']);

            $r = self::request('GET', $base, $jar, null);
            $ctx->assertContains('DataDock Ready', $r['body'], 'workspace shell rendered after setup');
            self::assertCleanHtml($ctx, $r['body'], 'workspace');
            $ctx->assertContains("localStorage.getItem('dd_theme')", $r['body'], 'workspace has dd_theme zero-FOUC script');
            $ctx->assertContains('name="csrf-token"', $r['body'], 'workspace carries CSRF meta token');
            $ctx->assertContains('id="connect-dialog"', $r['body'], 'workspace renders connection dialog');
            $ctx->assertContains('class="sheet-mobile"', $r['body'], 'dialogs use sheet-mobile styling');
            $ctx->assertContains('popover="manual"', $r['body'], 'toasts use Popover API');
            $ctx->assertContains('id="crumb-switcher-btn"', $r['body'], 'workspace renders breadcrumb connection switcher');
            $ctx->assertContains('id="crumb-popover"', $r['body'], 'workspace renders connection/db popover');
            $ctx->assertContains('id="db-nav-bar"', $r['body'], 'workspace renders DB-context tab bar');
            $ctx->assertContains('id="table-nav-bar"', $r['body'], 'workspace renders Table-context tab bar');
            $ctx->assertContains('id="cell-inspector-dialog" class="dialog-drawer"', $r['body'], 'workspace renders Cell Inspector drawer');
            $ctx->assertContains('id="conn-engine-seg"', $r['body'], 'Connect modal renders segmented engine control');
            $ctx->assertContains('class="modal-footer"', $r['body'], 'modals use standardized modal-footer');
            $ctx->assertContains('id="preset-select"', $r['body'], 'connection dialog renders preset select');
            $ctx->assertContains('dd_presets', $r['body'], 'presets persisted under dd_presets key');
            $ctx->assertNotContains('preset.password', $r['body'], 'presets never store passwords');
            $ctx->assertContains('role="tablist"', $r['body'], 'workspace renders tab list');
            $ctx->assertContains('data-view-panel="browse"', $r['body'], 'browse view panel rendered');
            $ctx->assertContains('id="runtime-btn"', $r['body'], 'topbar Runtime Info action rendered');
            $ctx->assertContains(':focus-visible', $r['body'], 'visible focus ring CSS present');
            $ctx->assertContains('prefers-reduced-motion', $r['body'], 'reduced-motion CSS present');
            $ctx->assertContains('tabular-nums', $r['body'], 'tabular-nums CSS present');
            $ctx->assertContains('--bg: light-dark(#f6f7f9, #0c0e11)', $r['body'], 'FileDock monochrome ink bg token present');
            $ctx->assertContains('--accent: light-dark(#181c22, #f0f2f5)', $r['body'], 'FileDock monochrome ink accent token present');
            $ctx->assertContains('--radius: 10px', $r['body'], 'FileDock 10px radius token present');
            $ctx->assertContains('.btn-sm', $r['body'], 'FileDock btn-sm class present');
            $ctx->assertContains('kbd-hint', $r['body'], 'FileDock kbd-hint shortcut badge present');
            $ctx->assertContains('id="insert-tab-form"', $r['body'], 'Insert tab renders interactive form');
            $ctx->assertContains('id="db-nav-back-chip"', $r['body'], 'workspace renders DB-context back chip');
            $ctx->assertContains('id="server-nav-bar"', $r['body'], 'workspace renders Server-context nav bar');
            $ctx->assertContains('function closeAllPopovers(', $r['body'], 'workspace defines centralized closeAllPopovers manager');
            $ctx->assertNotContains('id="overview-refresh-btn"', $r['body'], 'Tables overview removes redundant Refresh button');
            $ctx->assertNotContains('id="ttab-insert"', $r['body'], 'Table context removes redundant Insert tab');
            $ctx->assertContains('id="ops-table-scope"', $r['body'], 'Operations renders table-scoped view');
            $ctx->assertContains('id="create-db-dialog"', $r['body'], 'Switcher renders Create Database dialog');
            $ctx->assertContains('id="cell-inspector-format-badge"', $r['body'], 'Cell Inspector renders format badge');
            $ctx->assertContains('id="cell-inspector-wrap"', $r['body'], 'Cell Inspector renders Wrap toggle');
            $ctx->assertContains('id="grid-top-pagination"', $r['body'], 'Data grid renders top pagination controls');
            $ctx->assertContains('id="sql-clear-btn"', $r['body'], 'SQL Console renders Clear button');
            $ctx->assertContains('id="mon-restricted-wrap"', $r['body'], 'Server Monitor renders collapsible restricted notice');
            $ctx->assertContains('id="i-edit"', $r['body'], 'SVG sprite includes i-edit symbol');
            $ctx->assertContains('id="i-copy"', $r['body'], 'SVG sprite includes i-copy symbol');
            $ctx->assertContains('id="i-sliders"', $r['body'], 'SVG sprite includes i-sliders symbol');
            $ctx->assertContains('id="i-expand"', $r['body'], 'SVG sprite includes i-expand symbol');
            $ctx->assertContains('function parseColumnTypeSpec(', $r['body'], 'Structure Designer includes column type parser');
            $ctx->assertContains('function openConnectDialog(', $r['body'], 'Connect dialog opener function is present');
            $ctx->assertContains("byId('new-connection-btn')", $r['body'], 'New Connection button listener is present');
            $ctx->assertContains("byId('crumb-switcher-btn')", $r['body'], 'Breadcrumb switcher button listener is present');
            $ctx->assertNotContains('window.prompt(', $r['body'], 'zero window.prompt calls in workspace');
            $ctx->assertNotContains('csrfToken()', $r['body'], 'zero csrfToken() function calls in workspace JS');
            $ctx->assertContains('id="conn-password" type="password" name="password" autocomplete="new-password"', $r['body'], 'DB password disables site login autofill');
            $ctx->assertContains('aria-expanded', $r['body'], 'ARIA expanded attributes present');
            $ctx->assertContains('/run/mysqld/mysqld.sock', $r['body'], 'Unix socket pre-hint rendered');
            $ctx->assertContains('id="account-btn"', $r['body'], 'account menu rendered when app auth enabled');
            $ctx->assertContains('id="change-password-dialog"', $r['body'], 'change password dialog rendered');
            $ctx->assertContains('id="ops-select-all"', $r['body'], 'operations overview renders select-all checkbox');
            $ctx->assertContains("byId('ops-select-all').addEventListener('change'", $r['body'], 'operations select-all checkbox has change listener');
            $ctx->assertContains("document.querySelectorAll('input[data-ops-table]')", $r['body'], 'operations select-all toggles data-ops-table checkboxes');
            $ctx->assertContains('id="runtime-dialog" class="dialog-drawer"', $r['body'], 'runtime dialog uses FileDock right-side dialog-drawer class');
            $ctx->assertContains('dialog.dialog-drawer', $r['body'], 'CSS defines dialog.dialog-drawer right-side drawer');
            $ctx->assertContains('width: min(380px, 100vw)', $r['body'], 'dialog-drawer uses 380px FileDock drawer width');
            $ctx->assertContains('id="er-show-inferred"', $r['body'], 'ER diagram renders inferred-relations toggle');
            $ctx->assertContains('function inferErEdges(', $r['body'], 'ER diagram defines inferErEdges for implicit relations');
            $ctx->assertContains('function renderErSvg(', $r['body'], 'ER diagram defines renderErSvg renderer');
            $ctx->assertContains('er-arrow-inferred', $r['body'], 'ER diagram defines inferred arrow marker');

            $r = self::request('POST', $base, $jar, ['action' => 'health', 'csrf_token' => $csrf]);
            $ctx->assertSame(200, $r['code'], 'POST health succeeds when authenticated');
            $ctx->assertContains('"ok":true', $r['body'], 'health payload ok');

            $r = self::request('POST', $base, $jar, [
                'action' => 'change_password', 'csrf_token' => $csrf,
                'current_password' => 'test-password-1', 'new_password' => 'test-password-2', 'confirm' => 'test-password-2',
            ]);
            $ctx->assertSame(200, $r['code'], 'POST change_password succeeds');

            $r = self::request('POST', $base, $jar, ['action' => 'logout', 'csrf_token' => $csrf]);
            $ctx->assertSame(200, $r['code'], 'POST logout succeeds');

            $r = self::request('GET', $base, $jar, null);
            $ctx->assertContains('Sign In to DataDock', $r['body'], 'login screen rendered after logout');
            self::assertCleanHtml($ctx, $r['body'], 'login');
            $ctx->assertContains('class="login-card"', $r['body'], 'login uses FileDock login-card');
            $ctx->assertContains('data-password-toggle', $r['body'], 'login has password show/hide toggle');
            $ctx->assertContains('name="remember_me"', $r['body'], 'login has remember-me option');
            $ctx->assertContains('autocomplete="username"', $r['body'], 'login form includes hidden username autocomplete input');
            $ctx->assertContains('interactive-widget=resizes-content', $r['body'], 'viewport meta includes interactive-widget=resizes-content');
            $ctx->assertContains("fill='%23181c22'", $r['body'], 'favicon uses dark-tab-safe solid background');
            $csrf = self::extractCsrf($r['body']);

            $r = self::request('POST', $base, $jar, ['action' => 'login', 'password' => 'test-password-2', 'csrf_token' => str_repeat('0', 64)]);
            $ctx->assertSame(403, $r['code'], 'POST login with invalid CSRF rejected with 403');

            $r = self::request('POST', $base, $jar, ['action' => 'login', 'password' => 'test-password-1', 'csrf_token' => $csrf]);
            $ctx->assertSame(401, $r['code'], 'POST login with old password returns 401');

            $r = self::request('POST', $base, $jar, ['action' => 'login', 'password' => 'test-password-2', 'csrf_token' => $csrf]);
            $ctx->assertSame(200, $r['code'], 'POST login with current password succeeds');
            $csrf = self::extractJsonCsrf($r['body']);

            $r = self::request('POST', $base, $jar, ['action' => 'logout', 'csrf_token' => $csrf]);
            $ctx->assertSame(200, $r['code'], 'POST logout after login succeeds');

            // Lockout: 4 x 401, 5th locks (429), correct password while locked also 429.
            $r = self::request('GET', $base, $jar, null);
            $csrf = self::extractCsrf($r['body']);
            $codes = [];
            for ($i = 0; $i < 5; $i++) {
                $attempt = self::request('POST', $base, $jar, ['action' => 'login', 'password' => 'wrong-password', 'csrf_token' => $csrf]);
                $codes[] = $attempt['code'];
            }
            $ctx->assertSame([401, 401, 401, 401, 429], $codes, 'lockout after 5 failed logins (401 x4 then 429)');
            $r = self::request('POST', $base, $jar, ['action' => 'login', 'password' => 'test-password-2', 'csrf_token' => $csrf]);
            $ctx->assertSame(429, $r['code'], 'correct password rejected while locked out');
            $ctx->assertContains('"retry_after":', $r['body'], 'lockout payload carries retry_after');
        } finally {
            self::stopServer($proc, $work);
        }
    }

    private static function runAuraScenario(TestContext $ctx, string $rootDir): void
    {
        [$work, $docroot, $port, $proc] = self::spawnServer($rootDir, '0');
        $base = 'http://127.0.0.1:' . $port . '/datadock.php';
        $jar = $work . DIRECTORY_SEPARATOR . 'jar-b.txt';
        try {
            $r = self::request('GET', $base, $jar, null);
            $ctx->assertSame(200, $r['code'], 'Aura mode GET returns 200');
            $ctx->assertContains('DataDock Ready', $r['body'], 'Aura mode goes straight to workspace');
            $ctx->assertContains('Trusted Proxy Mode (DATADOCK_APP_AUTH=0)', $r['body'], 'Aura mode labels trusted proxy mode');
            $ctx->assertNotContains('Sign In to DataDock', $r['body'], 'Aura mode skips app login screen');
            $ctx->assertNotContains('Create Administrator Password', $r['body'], 'Aura mode skips first-run setup');
            $ctx->assertContains('id="btn-more"', $r['body'], 'Workspace renders mobile #btn-more toggle');
            $ctx->assertContains('class="secondary-tools"', $r['body'], 'Workspace renders .secondary-tools container');
            $ctx->assertContains('class="upload-zone"', $r['body'], 'Import tab renders FileDock .upload-zone');
            $ctx->assertContains('id="grid-bulk-clear"', $r['body'], 'Bulk bar includes Clear button');
            $ctx->assertContains('.btn.btn-danger', $r['body'], 'Workspace includes high-specificity .btn.btn-danger rule');
            $ctx->assertContains('row.rows_estimate', $r['body'], 'Workspace sidebar renders row.rows_estimate badges');
            $ctx->assertContains('.tree-section ul { list-style: none; margin: 2px 0 6px; padding: 0; display: grid; grid-template-columns: minmax(0, 1fr);', $r['body'], 'Sidebar tree list constrains grid track to minmax(0, 1fr) so badges are never clipped');
            $ctx->assertNotContains('.tree-item .badge { display: none', $r['body'], 'No CSS rule hides .tree-item .badge');
            $ctx->assertNotContains('.sidebar .badge { display: none', $r['body'], 'No CSS rule hides .sidebar .badge');
            $ctx->assertNotContains('id="grid-pagination"', $r['body'], 'Duplicate bottom pagination bar removed');
            $ctx->assertNotContains('id="conn-banner"', $r['body'], 'Duplicate disconnected banner removed');
            self::assertCleanHtml($ctx, $r['body'], 'aura workspace');
            $ctx->assertContains("localStorage.getItem('dd_theme')", $r['body'], 'Aura workspace has dd_theme zero-FOUC script');
            $ctx->assertContains('data-engine-seg="sqlite"', $r['body'], 'Aura workspace offers SQLite engine when enabled');
            $ctx->assertNotContains('id="account-btn"', $r['body'], 'Aura mode hides account menu');
            $ctx->assertNotContains('id="change-password-dialog"', $r['body'], 'Aura mode hides change password dialog');

            $r = self::request('GET', $base . '?format=json', $jar, null);
            $ctx->assertSame(200, $r['code'], 'Aura mode JSON state returns 200');
            $ctx->assertContains('"state":"workspace"', $r['body'], 'Aura mode JSON state is workspace');
            $ctx->assertContains('"app_auth_enabled":false', $r['body'], 'Aura mode JSON reports app auth disabled');
            $csrf = self::extractJsonCsrf($r['body']);

            $ctx->assertFalse(is_file($docroot . DIRECTORY_SEPARATOR . '.datadock-auth.php'), 'Aura mode never creates .datadock-auth.php');

            $r = self::request('POST', $base, $jar, ['action' => 'health', 'csrf_token' => $csrf]);
            $ctx->assertSame(200, $r['code'], 'Aura mode POST health succeeds with CSRF');
            $csrf = self::extractJsonCsrf($r['body']);
            if ($csrf === '') {
                $csrf = self::extractCsrf(self::request('GET', $base, $jar, null)['body']);
            }

            self::runAuraSqliteLifecycle($ctx, $base, $jar, $docroot, $csrf);
        } finally {
            self::stopServer($proc, $work);
        }
    }

    private static function runAuraSandboxSubpathScenario(TestContext $ctx, string $rootDir): void
    {
        $work = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'datadock-aura-' . bin2hex(random_bytes(6));
        $subDir = $work . DIRECTORY_SEPARATOR . 'subpath';
        $tmpDir = $work . DIRECTORY_SEPARATOR . 'tmp';
        if (!mkdir($subDir, 0755, true) || !mkdir($tmpDir, 0700, true)) {
            throw new RuntimeException('Unable to create Aura sandbox temp dirs.');
        }
        copy($rootDir . DIRECTORY_SEPARATOR . 'datadock.php', $subDir . DIRECTORY_SEPARATOR . 'index.php');

        $port = self::freePort();
        $env = [
            'PATH' => (string) getenv('PATH'),
            'TMPDIR' => $tmpDir,
            'DATADOCK_APP_AUTH' => '0',
            'DATADOCK_SQLITE_ENABLED' => '0',
        ];
        $cmd = [
            PHP_BINARY,
            '-d', 'open_basedir=' . $work,
            '-d', 'disable_functions=exec,passthru,shell_exec,system,proc_open,popen,php_uname',
            '-S', '127.0.0.1:' . $port,
            '-t', $work,
        ];
        $proc = proc_open($cmd, [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes, $work, $env);
        if (!is_resource($proc)) {
            throw new RuntimeException('Failed to spawn Aura sandbox server.');
        }
        fclose($pipes[0]);
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);
        usleep(300000);

        $base = 'http://127.0.0.1:' . $port . '/subpath/index.php';
        $jar = $work . DIRECTORY_SEPARATOR . 'jar-aura.txt';
        try {
            $r = self::request('GET', $base, $jar, null);
            $ctx->assertSame(200, $r['code'], 'Aura sandbox subpath GET returns 200');
            self::assertCleanHtml($ctx, $r['body'], 'aura sandbox subpath');
            $ctx->assertNotContains('open_basedir restriction', $r['body'], 'Aura sandbox emits zero open_basedir warnings');
            $ctx->assertContains('/subpath/index.php', $r['body'], 'Aura sandbox derives subpath selfUrl');
            $ctx->assertNotContains('<option value="sqlite">SQLite 3</option>', $r['body'], 'Aura sandbox hides SQLite when DATADOCK_SQLITE_ENABLED=0');

            $csrf = self::extractCsrf($r['body']);
            $r = self::request('POST', $base, $jar, ['action' => 'health']);
            $ctx->assertSame(403, $r['code'], 'Aura sandbox rejects POST without CSRF');

            $r = self::request('POST', $base, $jar, ['action' => 'health', 'csrf_token' => $csrf]);
            $ctx->assertSame(200, $r['code'], 'Aura sandbox POST health succeeds with CSRF');

            $r = self::request('POST', $base, $jar, ['action' => 'sqlite_browse', 'csrf_token' => $csrf]);
            $ctx->assertSame(400, $r['code'], 'Aura sandbox blocks sqlite_browse when disabled');

            $r = self::request('POST', $base, $jar, ['action' => 'runtime_info', 'csrf_token' => $csrf]);
            $ctx->assertSame(200, $r['code'], 'Aura sandbox runtime_info succeeds when php_uname disabled');
            $rtJson = json_decode($r['body'], true);
            $ctx->assertSame(PHP_OS, $rtJson['os'] ?? '', 'Aura sandbox runtime_info falls back to PHP_OS when php_uname disabled');
        } finally {
            foreach ([$pipes[1], $pipes[2]] as $p) {
                if (is_resource($p)) {
                    fclose($p);
                }
            }
            self::stopServer($proc, $work);
        }
    }

    private static function runAuraSsoLockedDbScenario(TestContext $ctx, string $rootDir): void
    {
        $work = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'datadock-sso-' . bin2hex(random_bytes(6));
        if (!mkdir($work, 0755, true)) {
            throw new RuntimeException('Unable to create SSO test dir.');
        }
        copy($rootDir . DIRECTORY_SEPARATOR . 'datadock.php', $work . DIRECTORY_SEPARATOR . 'datadock.php');
        if (extension_loaded('pdo_sqlite')) {
            $pdo = new PDO('sqlite:' . $work . DIRECTORY_SEPARATOR . 'app.sqlite');
            $pdo->exec('CREATE TABLE widgets (id INTEGER PRIMARY KEY, name TEXT NOT NULL)');
            $pdo->exec("INSERT INTO widgets (name) VALUES ('SSO-Row')");
            $pdo = null;
        }

        $secret = bin2hex(random_bytes(32));
        $port = self::freePort();
        $env = [
            'PATH' => (string) getenv('PATH'),
            'TMPDIR' => $work,
            'DATADOCK_APP_AUTH' => '0',
            'DATADOCK_SSO_SECRET' => $secret,
            'DATADOCK_SQLITE_ROOT' => $work,
        ];
        $proc = proc_open(
            [PHP_BINARY, '-S', '127.0.0.1:' . $port, '-t', $work],
            [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
            $pipes,
            $work,
            $env
        );
        if (!is_resource($proc)) {
            throw new RuntimeException('Failed to spawn SSO E2E server.');
        }
        fclose($pipes[0]);
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);
        usleep(300000);

        $base = 'http://127.0.0.1:' . $port . '/datadock.php';
        $jar = $work . DIRECTORY_SEPARATOR . 'jar-sso.txt';
        try {
            $sso = new SsoManager();
            $token = $sso->encryptToken([
                'engine' => 'sqlite',
                'database' => 'app.sqlite',
                'username' => 'aura_tenant',
                'password' => '',
                'locked_db' => 'app.sqlite',
                'exp' => time() + 60,
                'jti' => 'e2e_' . bin2hex(random_bytes(8)),
            ], $secret);

            $r = self::request('GET', $base . '?sso=' . urlencode($token), $jar, null);
            $ctx->assertSame(303, $r['code'], 'SSO GET ?sso= redirects with 303 See Other');
            $ctx->assertContains('Location: /datadock.php', $r['headers'], 'SSO redirect strips ?sso= query parameter');

            $r = self::request('GET', $base, $jar, null);
            $ctx->assertSame(200, $r['code'], 'Workspace after SSO redirect returns 200');
            $ctx->assertContains('Scoped to app.sqlite', $r['body'], 'Workspace renders Scoped to locked_db badge');
            $ctx->assertContains('id="topbar-monitor-btn" title="Server Monitor" aria-label="Server Monitor" hidden', $r['body'], 'Workspace hides Monitor topbar button under locked_db');
            $ctx->assertContains('id="topbar-privileges-btn" title="Users &amp; Privileges" aria-label="Users &amp; Privileges" hidden', $r['body'], 'Workspace hides Privileges topbar button under locked_db');
            $csrf = self::extractCsrf($r['body']);

            $r = self::request('POST', $base, $jar, ['action' => 'create_database', 'csrf_token' => $csrf, 'name' => 'other.sqlite']);
            $ctx->assertSame(403, $r['code'], 'create_database blocked under locked_db with 403');

            foreach (['monitor_snapshot', 'monitor_kill', 'monitor_set_var', 'manage_privileges'] as $serverAction) {
                $r = self::request('POST', $base, $jar, [
                    'action' => $serverAction,
                    'csrf_token' => $csrf,
                    'pid' => '1',
                    'name' => 'max_connections',
                    'value' => '100',
                    'op' => 'list',
                ]);
                $ctx->assertSame(403, $r['code'], $serverAction . ' blocked under locked_db with 403');
            }

            if (extension_loaded('pdo_sqlite')) {
                $r = self::request('POST', $base, $jar, ['action' => 'list_databases', 'csrf_token' => $csrf]);
                $ctx->assertSame(200, $r['code'], 'list_databases under locked_db returns 200');
                $ctx->assertContains('"name":"app.sqlite"', $r['body'], 'list_databases returns locked_db');

                $r = self::request('POST', $base, $jar, [
                    'action' => 'run_sql', 'csrf_token' => $csrf,
                    'sql_hex' => bin2hex('USE other_db;'),
                ]);
                $ctx->assertSame(403, $r['code'], 'USE other_db blocked under locked_db with 403');

                foreach (['list_objects', 'table_overview', 'db_search', 'export_stream', 'schema_graph', 'table_op', 'browse_rows', 'import_execute_step'] as $lockedAction) {
                    $r = self::request('POST', $base, $jar, [
                        'action' => $lockedAction,
                        'csrf_token' => $csrf,
                        'database' => 'other.sqlite',
                        'table' => 'widgets',
                        'op' => 'analyze',
                        'job_id' => '0000000000000000',
                        'pattern' => 'test',
                    ]);
                    $ctx->assertSame(403, $r['code'], $lockedAction . ' cross-database blocked under locked_db with 403');
                }
            }

            $r = self::request('GET', $base . '?sso=' . urlencode($token), $jar, null);
            $ctx->assertSame(403, $r['code'], 'Replaying redeemed SSO token rejected with 403');
        } finally {
            foreach ([$pipes[1], $pipes[2]] as $p) {
                if (is_resource($p)) {
                    fclose($p);
                }
            }
            self::stopServer($proc, $work);
        }
    }

    private static function runAuraSqliteLifecycle(TestContext $ctx, string $base, string $jar, string $docroot, string $csrf): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            $r = self::request('POST', $base, $jar, [
                'action' => 'connect', 'csrf_token' => $csrf,
                'engine' => 'sqlite', 'database' => 'e2e.sqlite',
            ]);
            $ctx->assertSame(400, $r['code'], 'Aura SQLite connect fails explicitly when pdo_sqlite missing');
            $ctx->assertContains('pdo_sqlite', $r['body'], 'missing pdo_sqlite error is surfaced');
            return;
        }

        $dbPath = $docroot . DIRECTORY_SEPARATOR . 'e2e.sqlite';
        $pdo = new PDO('sqlite:' . $dbPath);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->exec('CREATE TABLE widgets (id INTEGER PRIMARY KEY, name TEXT NOT NULL)');
        $pdo->exec("INSERT INTO widgets (name) VALUES ('alpha')");
        $pdo->exec('CREATE VIEW widget_names AS SELECT id, name FROM widgets');
        $pdo->exec('CREATE TRIGGER widgets_ai AFTER INSERT ON widgets BEGIN SELECT 1; END');
        $pdo = null;

        $r = self::request('POST', $base, $jar, [
            'action' => 'connect',
            'engine' => 'sqlite', 'database' => 'e2e.sqlite', 'label' => 'E2E SQLite',
        ]);
        $ctx->assertSame(403, $r['code'], 'Aura connect without CSRF rejected with 403');

        $r = self::request('POST', $base, $jar, [
            'action' => 'connect', 'csrf_token' => $csrf,
            'engine' => 'sqlite', 'database' => 'e2e.sqlite', 'label' => 'E2E SQLite',
            'connection_id' => 'e2e-main', 'password' => 'unused-sqlite-secret-9',
        ]);
        $ctx->assertSame(200, $r['code'], 'Aura SQLite connect succeeds');
        $ctx->assertContains('"connection_id":"e2e-main"', $r['body'], 'connect returns connection_id');
        $ctx->assertContains('"active_connection":"e2e-main"', $r['body'], 'connect sets active connection');
        $ctx->assertContains('"engine":"sqlite"', $r['body'], 'connect reports sqlite engine');
        $ctx->assertContains('"database":"e2e.sqlite"', $r['body'], 'connect reports sqlite database');
        $ctx->assertContains('"server_version":"', $r['body'], 'connect reports server version');
        $ctx->assertNotContains('unused-sqlite-secret-9', $r['body'], 'connect never echoes the password');
        $nextCsrf = self::extractJsonCsrf($r['body']);
        if ($nextCsrf !== '') {
            $csrf = $nextCsrf;
        }

        $r = self::request('POST', $base, $jar, ['action' => 'list_databases', 'csrf_token' => $csrf]);
        $ctx->assertSame(200, $r['code'], 'list_databases succeeds for active connection');
        $ctx->assertContains('"name":"e2e.sqlite"', $r['body'], 'list_databases includes sqlite file');
        $ctx->assertContains('"schemas":["main"]', $r['body'], 'list_databases reports main schema');

        $r = self::request('POST', $base, $jar, ['action' => 'list_objects', 'csrf_token' => $csrf]);
        $ctx->assertSame(200, $r['code'], 'list_objects succeeds for active connection');
        $ctx->assertContains('"name":"widgets"', $r['body'], 'list_objects includes seeded table');
        $ctx->assertContains('"name":"widget_names"', $r['body'], 'list_objects includes seeded view');
        $ctx->assertContains('"name":"widgets_ai"', $r['body'], 'list_objects includes seeded trigger');
        $ctx->assertContains('"tables":1', $r['body'], 'list_objects counts one table');
        $ctx->assertContains('"views":1', $r['body'], 'list_objects counts one view');
        $ctx->assertContains('"triggers":1', $r['body'], 'list_objects counts one trigger');

        $r = self::request('POST', $base, $jar, ['action' => 'sqlite_browse', 'csrf_token' => $csrf, 'path' => '']);
        $ctx->assertSame(200, $r['code'], 'sqlite_browse succeeds');
        $ctx->assertContains('"path":"e2e.sqlite"', $r['body'], 'sqlite_browse lists seeded file');
        $ctx->assertContains('"sqlite_candidate":true', $r['body'], 'sqlite_browse marks sqlite candidates');

        $r = self::request('POST', $base, $jar, [
            'action' => 'switch_connection', 'csrf_token' => $csrf, 'connection_id' => 'e2e-main',
        ]);
        $ctx->assertSame(200, $r['code'], 'switch_connection to active profile succeeds');
        $ctx->assertContains('"active_connection":"e2e-main"', $r['body'], 'switch_connection keeps active connection');

        $r = self::request('POST', $base, $jar, [
            'action' => 'switch_connection', 'csrf_token' => $csrf, 'connection_id' => 'missing-id',
        ]);
        $ctx->assertSame(404, $r['code'], 'switch_connection to unknown profile returns 404');

        $r = self::request('POST', $base, $jar, ['action' => 'runtime_info', 'csrf_token' => $csrf]);
        $ctx->assertSame(200, $r['code'], 'runtime_info succeeds');
        $ctx->assertContains('"upload_max_filesize":', $r['body'], 'runtime_info includes PHP limits');
        $ctx->assertContains('"open_basedir":', $r['body'], 'runtime_info includes open_basedir status');
        $ctx->assertContains('"pdo_sqlite":true', $r['body'], 'runtime_info reports pdo_sqlite loaded');
        $ctx->assertContains('"db_server":{"engine":"sqlite"', $r['body'], 'runtime_info includes connected db_server metadata');

        // browse_rows, structured filters, inline_update, insert_row, update_row, delete_rows
        $r = self::request('POST', $base, $jar, [
            'action' => 'browse_rows', 'csrf_token' => $csrf, 'table' => 'widgets', 'page' => '1', 'limit' => '25',
            'order_by' => json_encode([['column' => 'id', 'dir' => 'ASC']]),
            'filters' => json_encode([]),
        ]);
        $ctx->assertSame(200, $r['code'], 'browse_rows succeeds');
        $ctx->assertContains('"table":"widgets"', $r['body'], 'browse_rows returns table name');
        $ctx->assertContains('"sql_preview":"SELECT * FROM', $r['body'], 'browse_rows includes sql_preview');

        $r = self::request('POST', $base, $jar, [
            'action' => 'browse_rows', 'csrf_token' => $csrf, 'table' => 'widgets',
            'filters' => json_encode([['column' => 'nonexistent_col', 'operator' => '=', 'value' => 'x']]),
        ]);
        $ctx->assertSame(400, $r['code'], 'browse_rows rejects unknown filter column');

        $r = self::request('POST', $base, $jar, [
            'action' => 'browse_rows', 'csrf_token' => $csrf, 'table' => 'widgets',
            'filters' => json_encode([['column' => 'id', 'operator' => 'EXEC_SQL', 'value' => '1']]),
        ]);
        $ctx->assertSame(400, $r['code'], 'browse_rows rejects invalid filter operator');

        $r = self::request('POST', $base, $jar, [
            'action' => 'insert_row', 'csrf_token' => $csrf, 'table' => 'widgets',
            'data' => json_encode(['name' => 'Alpha']),
            'nulls' => json_encode([]),
            'functions' => json_encode([]),
        ]);
        $ctx->assertSame(200, $r['code'], 'insert_row succeeds');
        $insertData = json_decode($r['body'], true);
        $newId = (int) ($insertData['insert_id'] ?? 1);

        $r = self::request('POST', $base, $jar, [
            'action' => 'inline_update', 'csrf_token' => $csrf, 'table' => 'widgets',
            'column' => 'name', 'key' => json_encode(['id' => $newId]), 'is_null' => '0', 'value' => 'Beta',
        ]);
        $ctx->assertSame(200, $r['code'], 'inline_update value succeeds');
        $ctx->assertContains('"value":"Beta"', $r['body'], 'inline_update echoes updated value');

        $r = self::request('POST', $base, $jar, [
            'action' => 'update_row', 'csrf_token' => $csrf, 'table' => 'widgets',
            'key' => json_encode(['id' => $newId]),
            'data' => json_encode(['name' => 'Gamma']),
            'nulls' => json_encode([]),
            'functions' => json_encode([]),
        ]);
        $ctx->assertSame(200, $r['code'], 'update_row succeeds');

        $r = self::request('POST', $base, $jar, [
            'action' => 'delete_rows', 'csrf_token' => $csrf, 'table' => 'widgets',
            'keys' => json_encode([['id' => $newId]]),
        ]);
        $ctx->assertSame(200, $r['code'], 'delete_rows succeeds');
        $ctx->assertContains('"affected":1', $r['body'], 'delete_rows reports 1 affected row');

        // create_table, get_ddl, alter_table (12-step swap), db_search, table_op, create/drop database
        $r = self::request('POST', $base, $jar, [
            'action' => 'create_table', 'csrf_token' => $csrf, 'table' => 'notes',
            'columns' => json_encode([
                ['name' => 'id', 'type' => 'INTEGER', 'primary_key' => true, 'auto_increment' => true, 'nullable' => false],
                ['name' => 'widget_id', 'type' => 'INTEGER', 'nullable' => false],
                ['name' => 'body', 'type' => 'TEXT', 'nullable' => true],
            ]),
            'options' => json_encode([
                'indexes' => [['name' => 'idx_notes_widget', 'type' => 'INDEX', 'columns' => [['column' => 'widget_id', 'direction' => 'ASC']]]],
                'foreign_keys' => [['column' => 'widget_id', 'ref_table' => 'widgets', 'ref_column' => 'id', 'on_delete' => 'CASCADE']],
            ]),
        ]);
        $ctx->assertSame(200, $r['code'], 'create_table succeeds');

        $r = self::request('POST', $base, $jar, [
            'action' => 'insert_row', 'csrf_token' => $csrf, 'table' => 'notes',
            'data' => json_encode(['widget_id' => 1, 'body' => 'searchable-needle']),
            'nulls' => json_encode([]), 'functions' => json_encode([]),
        ]);
        $ctx->assertSame(200, $r['code'], 'insert_row into notes succeeds');

        $r = self::request('POST', $base, $jar, [
            'action' => 'alter_table', 'csrf_token' => $csrf, 'table' => 'notes',
            'spec' => json_encode([
                'op' => 'rebuild',
                'columns' => [
                    ['name' => 'id', 'type' => 'INTEGER', 'primary_key' => true, 'auto_increment' => true, 'nullable' => false],
                    ['name' => 'widget_id', 'type' => 'INTEGER', 'nullable' => false],
                    ['name' => 'body', 'type' => 'TEXT', 'nullable' => false, 'default' => ''],
                ],
            ]),
        ]);
        $ctx->assertSame(200, $r['code'], 'alter_table SQLite 12-step swap succeeds');

        $r = self::request('POST', $base, $jar, [
            'action' => 'get_ddl', 'csrf_token' => $csrf, 'table' => 'notes',
        ]);
        $ctx->assertSame(200, $r['code'], 'get_ddl succeeds');
        $ctx->assertContains('idx_notes_widget', $r['body'], 'get_ddl preserves index after swap');

        $r = self::request('POST', $base, $jar, [
            'action' => 'db_search', 'csrf_token' => $csrf, 'pattern' => 'needle', 'mode' => 'text',
        ]);
        $ctx->assertSame(200, $r['code'], 'db_search succeeds');
        $ctx->assertContains('"table":"notes"', $r['body'], 'db_search finds match in notes');

        $r = self::request('POST', $base, $jar, [
            'action' => 'table_op', 'csrf_token' => $csrf, 'table' => 'notes', 'op' => 'analyze',
        ]);
        $ctx->assertSame(200, $r['code'], 'table_op analyze succeeds');

        $r = self::request('POST', $base, $jar, [
            'action' => 'table_op', 'csrf_token' => $csrf, 'table' => 'notes', 'op' => 'drop',
        ]);
        $ctx->assertSame(200, $r['code'], 'table_op drop succeeds');

        $r = self::request('POST', $base, $jar, [
            'action' => 'create_database', 'csrf_token' => $csrf, 'name' => 'extra.sqlite',
        ]);
        $ctx->assertSame(200, $r['code'], 'create_database succeeds');

        $r = self::request('POST', $base, $jar, [
            'action' => 'drop_database', 'csrf_token' => $csrf, 'name' => 'extra.sqlite', 'confirm_name' => 'wrong.sqlite',
        ]);
        $ctx->assertSame(400, $r['code'], 'drop_database rejects mismatched confirmation');

        $r = self::request('POST', $base, $jar, [
            'action' => 'drop_database', 'csrf_token' => $csrf, 'name' => 'extra.sqlite', 'confirm_name' => 'extra.sqlite',
        ]);
        $ctx->assertSame(200, $r['code'], 'drop_database succeeds with exact confirmation');

        // WAF-safe hex run_sql, explain_sql, chunked import (.sql + .sql.gz), streaming export
        $r = self::request('POST', $base, $jar, [
            'action' => 'run_sql', 'csrf_token' => $csrf,
            'sql_hex' => bin2hex('SELECT id, name FROM widgets UNION SELECT 99, \'union-ok\';'),
        ]);
        $ctx->assertSame(200, $r['code'], 'run_sql with WAF-safe hex succeeds');
        $ctx->assertContains('union-ok', $r['body'], 'run_sql decodes hex UNION query');

        $r = self::request('POST', $base, $jar, [
            'action' => 'explain_sql', 'csrf_token' => $csrf,
            'sql_hex' => bin2hex('SELECT * FROM widgets'),
        ]);
        $ctx->assertSame(200, $r['code'], 'explain_sql succeeds');
        $ctx->assertContains('"plan":', $r['body'], 'explain_sql returns plan rows');

        $r = self::request('POST', $base, $jar, [
            'action' => 'import_init', 'csrf_token' => $csrf, 'filename' => 'batch.sql',
        ]);
        $ctx->assertSame(200, $r['code'], 'import_init succeeds');
        $impData = json_decode($r['body'], true);
        $jobId = (string) ($impData['job_id'] ?? '');
        $sqlPart1 = "CREATE TABLE imp_test (id INTEGER PRIMARY KEY, val TEXT);\n";
        $sqlPart2 = "INSERT INTO imp_test (val) VALUES ('from-chunk');\n";
        $r = self::request('POST', $base, $jar, [
            'action' => 'import_upload_chunk', 'csrf_token' => $csrf, 'job_id' => $jobId, 'chunk_hex' => bin2hex($sqlPart1),
        ]);
        $ctx->assertSame(200, $r['code'], 'import_upload_chunk 1 succeeds');
        $r = self::request('POST', $base, $jar, [
            'action' => 'import_upload_chunk', 'csrf_token' => $csrf, 'job_id' => $jobId, 'chunk_hex' => bin2hex($sqlPart2),
        ]);
        $ctx->assertSame(200, $r['code'], 'import_upload_chunk 2 succeeds');
        $r = self::request('POST', $base, $jar, [
            'action' => 'import_execute_step', 'csrf_token' => $csrf, 'job_id' => $jobId,
        ]);
        $ctx->assertSame(200, $r['code'], 'import_execute_step succeeds');
        $ctx->assertContains('"done":true', $r['body'], 'import_execute_step completes');
        $ctx->assertContains('"statements_ok":2', $r['body'], 'import_execute_step executed 2 statements');

        // .sql.gz import
        $r = self::request('POST', $base, $jar, [
            'action' => 'import_init', 'csrf_token' => $csrf, 'filename' => 'batch.sql.gz',
        ]);
        $gzJob = (string) (json_decode($r['body'], true)['job_id'] ?? '');
        $gzBytes = gzencode("INSERT INTO imp_test (val) VALUES ('from-gz');\n");
        self::request('POST', $base, $jar, [
            'action' => 'import_upload_chunk', 'csrf_token' => $csrf, 'job_id' => $gzJob, 'chunk_hex' => bin2hex((string) $gzBytes),
        ]);
        $r = self::request('POST', $base, $jar, [
            'action' => 'import_execute_step', 'csrf_token' => $csrf, 'job_id' => $gzJob,
        ]);
        $ctx->assertSame(200, $r['code'], 'import_execute_step .sql.gz succeeds');
        $ctx->assertContains('"statements_ok":1', $r['body'], 'import_execute_step .sql.gz executed 1 statement');

        foreach (['sql', 'csv', 'json'] as $fmt) {
            $r = self::request('POST', $base, $jar, [
                'action' => 'export_stream', 'csrf_token' => $csrf, 'format' => $fmt, 'tables' => json_encode(['imp_test']),
            ]);
            $ctx->assertSame(200, $r['code'], 'export_stream ' . $fmt . ' succeeds');
            $ctx->assertContains('from-chunk', $r['body'], 'export_stream ' . $fmt . ' contains row data');
        }
        $r = self::request('POST', $base, $jar, [
            'action' => 'export_stream', 'csrf_token' => $csrf, 'format' => 'sql', 'compression' => 'zip', 'tables' => json_encode(['imp_test']),
        ]);
        $ctx->assertSame(200, $r['code'], 'export_stream zip succeeds');
        $ctx->assertSame('PK', substr($r['body'], 0, 2), 'export_stream zip starts with PK signature');

        // manage_object (Views/Triggers), manage_privileges, monitor_snapshot, schema_graph
        $r = self::request('POST', $base, $jar, [
            'action' => 'manage_object', 'csrf_token' => $csrf, 'object_type' => 'view', 'op' => 'create',
            'name' => 'v_widgets', 'definition' => 'SELECT id, name FROM widgets',
        ]);
        $ctx->assertSame(200, $r['code'], 'manage_object create view succeeds');

        $r = self::request('POST', $base, $jar, [
            'action' => 'manage_object', 'csrf_token' => $csrf, 'object_type' => 'view', 'op' => 'list',
        ]);
        $ctx->assertSame(200, $r['code'], 'manage_object list view succeeds');
        $ctx->assertContains('v_widgets', $r['body'], 'manage_object lists created view');

        $r = self::request('POST', $base, $jar, [
            'action' => 'manage_object', 'csrf_token' => $csrf, 'object_type' => 'view', 'op' => 'drop', 'name' => 'v_widgets',
        ]);
        $ctx->assertSame(200, $r['code'], 'manage_object drop view succeeds');

        $r = self::request('POST', $base, $jar, [
            'action' => 'manage_object', 'csrf_token' => $csrf, 'object_type' => 'trigger', 'op' => 'create',
            'name' => 'tr_widgets_ins', 'table' => 'widgets', 'timing' => 'AFTER', 'event' => 'INSERT',
            'definition' => 'BEGIN SELECT 1; END',
        ]);
        $ctx->assertSame(200, $r['code'], 'manage_object create trigger succeeds');

        $r = self::request('POST', $base, $jar, [
            'action' => 'manage_object', 'csrf_token' => $csrf, 'object_type' => 'trigger', 'op' => 'drop', 'name' => 'tr_widgets_ins',
        ]);
        $ctx->assertSame(200, $r['code'], 'manage_object drop trigger succeeds');

        $r = self::request('POST', $base, $jar, [
            'action' => 'manage_privileges', 'csrf_token' => $csrf, 'op' => 'list',
        ]);
        $ctx->assertSame(200, $r['code'], 'manage_privileges degrades gracefully for SQLite');
        $ctx->assertContains('"restricted":true', $r['body'], 'manage_privileges reports restricted notice');

        $r = self::request('POST', $base, $jar, [
            'action' => 'monitor_snapshot', 'csrf_token' => $csrf,
        ]);
        $ctx->assertSame(200, $r['code'], 'monitor_snapshot succeeds');
        $ctx->assertContains('"page_size":', $r['body'], 'monitor_snapshot returns SQLite PRAGMA KPIs');

        self::request('POST', $base, $jar, [
            'action' => 'create_table', 'csrf_token' => $csrf, 'table' => 'widget_tags',
            'columns' => json_encode([
                ['name' => 'id', 'type' => 'INTEGER', 'primary_key' => true, 'auto_increment' => true, 'nullable' => false],
                ['name' => 'widget_id', 'type' => 'INTEGER', 'nullable' => false],
            ]),
            'options' => json_encode([
                'foreign_keys' => [['column' => 'widget_id', 'ref_table' => 'widgets', 'ref_column' => 'id', 'on_delete' => 'CASCADE']],
            ]),
        ]);
        $r = self::request('POST', $base, $jar, [
            'action' => 'schema_graph', 'csrf_token' => $csrf,
        ]);
        $ctx->assertSame(200, $r['code'], 'schema_graph succeeds');
        $ctx->assertContains('"from_table":"widget_tags"', $r['body'], 'schema_graph includes FK source table');
        $ctx->assertContains('"to_table":"widgets"', $r['body'], 'schema_graph includes FK target table');
        self::request('POST', $base, $jar, [
            'action' => 'table_op', 'csrf_token' => $csrf, 'table' => 'widget_tags', 'op' => 'drop',
        ]);

        $r = self::request('POST', $base, $jar, [
            'action' => 'disconnect_connection', 'csrf_token' => $csrf, 'connection_id' => 'e2e-main',
        ]);
        $ctx->assertSame(200, $r['code'], 'disconnect_connection succeeds');
        $ctx->assertContains('"active_connection":null', $r['body'], 'disconnect clears active connection');
        $ctx->assertContains('"connections":[]', $r['body'], 'disconnect removes stored profile');

        $r = self::request('POST', $base, $jar, ['action' => 'list_objects', 'csrf_token' => $csrf]);
        $ctx->assertSame(400, $r['code'], 'list_objects without connection returns 400');
        $ctx->assertContains('No active connection selected.', $r['body'], 'list_objects explains missing connection');
    }

    private static function assertCleanHtml(TestContext $ctx, string $body, string $label): void
    {
        $ctx->assertNotContains('PHP Notice', $body, $label . ' HTML has no PHP notices');
        $ctx->assertNotContains('PHP Warning', $body, $label . ' HTML has no PHP warnings');
        $ctx->assertNotContains('PHP Deprecated', $body, $label . ' HTML has no PHP deprecations');
        $ctx->assertNotContains('Fatal error', $body, $label . ' HTML has no fatal errors');
        $ctx->assertNotContains('<script src', $body, $label . ' HTML loads no external scripts');
        $ctx->assertNotContains('<link rel="stylesheet"', $body, $label . ' HTML loads no external stylesheets');
        $ctx->assertSame(0, preg_match('/<link(?![^>]*href="data:image\/svg\+xml)/i', $body), $label . ' HTML has no external <link> tags');
        $ctx->assertContains('<meta name="robots" content="noindex, nofollow, noarchive">', $body, $label . ' HTML has noindex robots meta');
        $ctx->assertContains('<meta name="referrer" content="no-referrer">', $body, $label . ' HTML has no-referrer meta');
        $ctx->assertContains('<noscript>', $body, $label . ' HTML has noscript banner');
        $ctx->assertNotContains('src="http', $body, $label . ' HTML has no external src URLs');
        $ctx->assertNotContains("src='http", $body, $label . ' HTML has no external src URLs (single quotes)');
        $ctx->assertNotContains('href="http', $body, $label . ' HTML has no external href URLs');
        $ctx->assertNotContains('url(http', $body, $label . ' HTML has no external CSS URLs');
    }

    /**
     * @param array<string, string>|null $data
     * @return array{code: int, headers: string, body: string}
     */
    private static function request(string $method, string $url, string $jar, ?array $data): array
    {
        $args = ['curl', '-s', '-S', '-i', '-H', 'Expect:', '--max-time', '10', '-b', $jar, '-c', $jar];
        if ($method === 'POST') {
            $args[] = '-X';
            $args[] = 'POST';
            $args[] = '-d';
            $args[] = http_build_query($data === null ? [] : $data);
        }
        $args[] = $url;

        $proc = proc_open($args, [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
        if (!is_resource($proc)) {
            return ['code' => 0, 'headers' => '', 'body' => 'curl spawn failed'];
        }
        fclose($pipes[0]);
        $raw = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($proc);

        $splitAt = strpos($raw, "\r\n\r\n");
        if ($splitAt === false) {
            return ['code' => 0, 'headers' => '', 'body' => $raw];
        }
        $headers = substr($raw, 0, $splitAt);
        $body = substr($raw, $splitAt + 4);
        $code = 0;
        if (preg_match('/^HTTP\/[0-9.]+ (\d+)/m', $headers, $m) === 1) {
            $code = (int) $m[1];
        }
        return ['code' => $code, 'headers' => $headers, 'body' => $body];
    }

    /**
     * @return array{0: string, 1: string, 2: int, 3: resource}
     */
    private static function spawnServer(string $rootDir, ?string $appAuthEnv): array
    {
        $work = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'datadock-e2e-' . bin2hex(random_bytes(6));
        $docroot = $work . DIRECTORY_SEPARATOR . 'app';
        mkdir($docroot, 0700, true);
        copy($rootDir . DIRECTORY_SEPARATOR . 'datadock.php', $docroot . DIRECTORY_SEPARATOR . 'datadock.php');

        $port = self::freePort();
        $env = getenv();
        if (!is_array($env)) {
            $env = [];
        }
        unset($env['DATADOCK_APP_AUTH']);
        if ($appAuthEnv !== null) {
            $env['DATADOCK_APP_AUTH'] = $appAuthEnv;
        }

        $log = $work . DIRECTORY_SEPARATOR . 'server.log';
        $proc = proc_open(
            [PHP_BINARY, '-S', '127.0.0.1:' . $port, '-t', $docroot],
            [['file', $log, 'ab'], ['file', $log, 'ab'], ['file', $log, 'ab']],
            $pipes,
            $docroot,
            $env
        );
        if (!is_resource($proc)) {
            throw new RuntimeException('Unable to spawn php -S process.');
        }

        $url = 'http://127.0.0.1:' . $port . '/datadock.php';
        $jar = $work . DIRECTORY_SEPARATOR . 'warmup.txt';
        $ready = false;
        for ($i = 0; $i < 50; $i++) {
            $r = self::request('GET', $url, $jar, null);
            if ($r['code'] === 200) {
                $ready = true;
                break;
            }
            usleep(200000);
        }
        if (!$ready) {
            proc_terminate($proc);
            proc_close($proc);
            throw new RuntimeException('php -S did not become ready on port ' . $port);
        }

        return [$work, $docroot, $port, $proc];
    }

    /**
     * @param resource $proc
     */
    private static function stopServer($proc, string $work): void
    {
        if (is_resource($proc)) {
            proc_terminate($proc);
            proc_close($proc);
        }
        TestContext::removeTree($work);
    }

    private static function freePort(): int
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        if ($socket === false) {
            throw new RuntimeException('Unable to reserve a free TCP port.');
        }
        $name = (string) stream_socket_get_name($socket, false);
        fclose($socket);
        $colonAt = strrpos($name, ':');
        return (int) substr($name, $colonAt === false ? 0 : $colonAt + 1);
    }

    private static function curlExitCode(): int
    {
        $proc = proc_open(['curl', '--version'], [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
        if (!is_resource($proc)) {
            return 1;
        }
        fclose($pipes[0]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        return proc_close($proc);
    }

    private static function extractCsrf(string $body): string
    {
        if (preg_match('/name="csrf_token" value="([0-9a-f]{64})"/', $body, $m) === 1) {
            return $m[1];
        }
        return '';
    }

    private static function extractJsonCsrf(string $body): string
    {
        if (preg_match('/"csrf_token":"([0-9a-f]{64})"/', $body, $m) === 1) {
            return $m[1];
        }
        return '';
    }
}
