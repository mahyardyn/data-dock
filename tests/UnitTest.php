<?php
declare(strict_types=1);

/**
 * Gate 2: unit tests for ConfigResolver, PathGuard, AuthManager and
 * CredentialVault from datadock.php (loaded in CLI mode, controller inert).
 */
final class UnitTest
{
    public static function run(TestContext $ctx, string $rootDir): void
    {
        require_once $rootDir . DIRECTORY_SEPARATOR . 'datadock.php';

        self::testConfigResolver($ctx, $rootDir);
        self::testPathGuard($ctx, $rootDir);
        self::testAuthManager($ctx, $rootDir);
        self::testCredentialVault($ctx);
        self::testDrivers($ctx);
        self::testHardeningRegressions($ctx, $rootDir);
    }

    private static function defaultConfig(string $rootDir): array
    {
        return [
            'APP_AUTH_ENABLED' => true,
            'SQLITE_ENABLED' => true,
            'SQLITE_ROOT_DIR' => $rootDir,
            'LOCAL_IMPORT_ENABLED' => false,
            'IMPORT_ROOT_DIR' => $rootDir,
            'TIMEZONE' => 'UTC',
            'TEMP_DIR' => '',
        ];
    }

    private static function testConfigResolver(TestContext $ctx, string $rootDir): void
    {
        putenv('DATADOCK_APP_AUTH');
        putenv('DATADOCK_SQLITE_ENABLED');

        $resolver = new ConfigResolver(self::defaultConfig($rootDir));
        $ctx->assertTrue($resolver->isAppAuthEnabled(), 'ConfigResolver: app auth enabled by default');
        $ctx->assertTrue($resolver->isSqliteEnabled(), 'ConfigResolver: sqlite enabled by default');
        $ctx->assertFalse($resolver->isLocalImportEnabled(), 'ConfigResolver: local import disabled by default');
        $ctx->assertSame('UTC', $resolver->getTimezone(), 'ConfigResolver: timezone default UTC');

        $ctx->assertSame(2097152, $resolver->parseIniBytes('2M'), 'parseIniBytes 2M');
        $ctx->assertSame(524288, $resolver->parseIniBytes('512K'), 'parseIniBytes 512K');
        $ctx->assertSame(1073741824, $resolver->parseIniBytes('1G'), 'parseIniBytes 1G');
        $ctx->assertSame(1024, $resolver->parseIniBytes('1024'), 'parseIniBytes plain bytes');
        $ctx->assertSame(-1, $resolver->parseIniBytes('-1'), 'parseIniBytes -1 (unlimited)');
        $ctx->assertSame(0, $resolver->parseIniBytes(''), 'parseIniBytes empty');

        $limits = $resolver->getRuntimeLimits();
        foreach (['upload_max_filesize', 'post_max_size', 'memory_limit', 'max_execution_time', 'max_input_vars', 'open_basedir', 'temp_dir', 'extensions'] as $key) {
            $ctx->assertTrue(array_key_exists($key, $limits), 'getRuntimeLimits exposes ' . $key);
        }
        $ctx->assertTrue(is_dir($resolver->resolveTempDir()), 'resolveTempDir returns existing directory');
        $ctx->assertTrue($resolver->isAllowedByOpenBasedir($rootDir), 'isAllowedByOpenBasedir allows app dir under default policy');

        putenv('DATADOCK_APP_AUTH=0');
        $ctx->assertFalse($resolver->isAppAuthEnabled(), 'env DATADOCK_APP_AUTH=0 disables app auth');
        putenv('DATADOCK_APP_AUTH');
        $ctx->assertTrue($resolver->isAppAuthEnabled(), 'app auth restored after env unset');

        putenv('DATADOCK_SQLITE_ENABLED=0');
        $ctx->assertFalse($resolver->isSqliteEnabled(), 'env DATADOCK_SQLITE_ENABLED=0 disables sqlite');
        putenv('DATADOCK_SQLITE_ENABLED');

        putenv('DATADOCK_SQLITE_ROOT=/var/db/sqlite-custom');
        putenv('DATADOCK_LOCAL_IMPORT_ENABLED=1');
        putenv('DATADOCK_LOCAL_IMPORT_DIR=/var/db/imports');
        putenv('DATADOCK_TIMEZONE=America/New_York');
        $ctx->assertSame('/var/db/sqlite-custom', $resolver->getSqliteRootDir(), 'env DATADOCK_SQLITE_ROOT overrides SQLITE_ROOT_DIR');
        $ctx->assertTrue($resolver->isLocalImportEnabled(), 'env DATADOCK_LOCAL_IMPORT_ENABLED=1 enables local import');
        $ctx->assertSame('/var/db/imports', $resolver->getImportRootDir(), 'env DATADOCK_LOCAL_IMPORT_DIR overrides IMPORT_ROOT_DIR');
        $ctx->assertSame('America/New_York', $resolver->getTimezone(), 'env DATADOCK_TIMEZONE overrides TIMEZONE');
        putenv('DATADOCK_SQLITE_ROOT');
        putenv('DATADOCK_LOCAL_IMPORT_ENABLED');
        putenv('DATADOCK_LOCAL_IMPORT_DIR');
        putenv('DATADOCK_TIMEZONE');
    }

    private static function testPathGuard(TestContext $ctx, string $rootDir): void
    {
        $base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'datadock-unit-' . bin2hex(random_bytes(6));
        $inside = $base . DIRECTORY_SEPARATOR . 'inside';
        $outside = $base . DIRECTORY_SEPARATOR . 'outside';
        mkdir($inside, 0700, true);
        mkdir($outside, 0700, true);
        file_put_contents($inside . DIRECTORY_SEPARATOR . 'ok.sqlite', 'x');
        file_put_contents($outside . DIRECTORY_SEPARATOR . 'secret.txt', 'x');
        file_put_contents($inside . DIRECTORY_SEPARATOR . '.datadock-auth.php', 'x');

        try {
            $ctx->assertThrows(function () use ($base) {
                new PathGuard($base . DIRECTORY_SEPARATOR . 'missing-root');
            }, 'PathGuard rejects nonexistent root');

            $guard = new PathGuard($inside);
            $ctx->assertTrue($guard->isValidBasename('data.sqlite'), 'isValidBasename accepts normal name');
            $ctx->assertFalse($guard->isValidBasename(''), 'isValidBasename rejects empty');
            $ctx->assertFalse($guard->isValidBasename('.'), 'isValidBasename rejects .');
            $ctx->assertFalse($guard->isValidBasename('..'), 'isValidBasename rejects ..');
            $ctx->assertFalse($guard->isValidBasename('a/b.sqlite'), 'isValidBasename rejects slash');
            $ctx->assertFalse($guard->isValidBasename('a\\b.sqlite'), 'isValidBasename rejects backslash');
            $ctx->assertFalse($guard->isValidBasename("a\0b.sqlite"), 'isValidBasename rejects null byte');

            $ctx->assertTrue($guard->isWithinRoot($inside . DIRECTORY_SEPARATOR . 'ok.sqlite'), 'isWithinRoot true for child file');
            $ctx->assertFalse($guard->isWithinRoot($outside . DIRECTORY_SEPARATOR . 'secret.txt'), 'isWithinRoot false for outside file');
            $ctx->assertFalse($guard->isWithinRoot('../outside/secret.txt'), 'isWithinRoot false for traversal');
            $ctx->assertFalse($guard->isWithinRoot(''), 'isWithinRoot false for empty path');

            $ctx->assertSame(
                realpath($inside) . DIRECTORY_SEPARATOR . 'ok.sqlite',
                $guard->resolveExisting('ok.sqlite'),
                'resolveExisting resolves file inside root'
            );
            $ctx->assertThrows(function () use ($guard, $outside) {
                $guard->resolveExisting($outside . DIRECTORY_SEPARATOR . 'secret.txt');
            }, 'resolveExisting rejects absolute outside path');
            $ctx->assertThrows(function () use ($guard) {
                $guard->resolveExisting('../outside/secret.txt');
            }, 'resolveExisting rejects traversal');
            $ctx->assertThrows(function () use ($guard) {
                $guard->resolveExisting('missing.sqlite');
            }, 'resolveExisting rejects missing file');
            $ctx->assertThrows(function () use ($guard) {
                $guard->resolveExisting('.datadock-auth.php');
            }, 'resolveExisting blocks .datadock-auth.php');
            $ctx->assertThrows(function () use ($guard) {
                $guard->resolveTarget('.datadock-auth.php');
            }, 'resolveTarget blocks .datadock-auth.php');
            $ctx->assertSame(
                realpath($inside) . DIRECTORY_SEPARATOR . 'new.sqlite',
                $guard->resolveTarget('new.sqlite'),
                'resolveTarget allows new file inside root'
            );
            $ctx->assertThrows(function () use ($guard) {
                $guard->resolveTarget('../evil.sqlite');
            }, 'resolveTarget rejects traversal');
            $ctx->assertThrows(function () use ($guard) {
                $guard->resolveTarget("evil\0.sqlite");
            }, 'resolveTarget rejects null byte');

            // Symlink escape: link inside root pointing outside must be rejected.
            $link = $inside . DIRECTORY_SEPARATOR . 'escape.sqlite';
            if (symlink($outside . DIRECTORY_SEPARATOR . 'secret.txt', $link)) {
                $ctx->assertThrows(function () use ($guard, $link) {
                    $guard->resolveExisting($link);
                }, 'resolveExisting rejects symlink escaping root');
                $ctx->assertFalse($guard->isWithinRoot($link), 'isWithinRoot false for escaping symlink');
            } else {
                $ctx->recordFailure('symlink fixture could be created');
            }

            // Self-protection: the running datadock.php itself is never a valid target.
            $repoGuard = new PathGuard($rootDir);
            $ctx->assertTrue($repoGuard->isProtectedFile($rootDir . DIRECTORY_SEPARATOR . 'datadock.php'), 'isProtectedFile true for datadock.php itself');
            $ctx->assertThrows(function () use ($repoGuard) {
                $repoGuard->resolveTarget('datadock.php');
            }, 'resolveTarget blocks self (datadock.php)');

            $ctx->assertTrue(PathGuard::isSafeZipEntry('folder/data.sql'), 'isSafeZipEntry accepts nested sql');
            $ctx->assertTrue(PathGuard::isSafeZipEntry('data.sql'), 'isSafeZipEntry accepts plain name');
            $ctx->assertFalse(PathGuard::isSafeZipEntry('../evil.sql'), 'isSafeZipEntry rejects ../');
            $ctx->assertFalse(PathGuard::isSafeZipEntry('a/../../evil.sql'), 'isSafeZipEntry rejects embedded traversal');
            $ctx->assertFalse(PathGuard::isSafeZipEntry('/abs.sql'), 'isSafeZipEntry rejects absolute path');
            $ctx->assertFalse(PathGuard::isSafeZipEntry('a\\b.sql'), 'isSafeZipEntry rejects backslash');
            $ctx->assertFalse(PathGuard::isSafeZipEntry('C:/evil.sql'), 'isSafeZipEntry rejects drive path');
            $ctx->assertFalse(PathGuard::isSafeZipEntry(''), 'isSafeZipEntry rejects empty');
            $ctx->assertFalse(PathGuard::isSafeZipEntry("a\0b.sql"), 'isSafeZipEntry rejects null byte');
            $ctx->assertFalse(PathGuard::isSafeZipEntry('./data.sql'), 'isSafeZipEntry rejects ./ segment');
            $ctx->assertFalse(PathGuard::isSafeZipEntry('a//b.sql'), 'isSafeZipEntry rejects empty segment');
        } finally {
            TestContext::removeTree($base);
        }
    }

    private static function testAuthManager(TestContext $ctx, string $rootDir): void
    {
        putenv('DATADOCK_APP_AUTH');
        $_SESSION = [];

        $base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'datadock-auth-' . bin2hex(random_bytes(6));
        mkdir($base, 0700, true);
        $authFile = $base . DIRECTORY_SEPARATOR . '.datadock-auth.php';

        try {
            $resolver = new ConfigResolver(self::defaultConfig($rootDir));
            $auth = new AuthManager($resolver, $authFile);

            $ctx->assertTrue($auth->needsSetup(), 'needsSetup true when auth file missing');
            $ctx->assertThrows(function () use ($auth) {
                $auth->setup('short', 'short');
            }, 'setup rejects password under 8 chars');
            $ctx->assertThrows(function () use ($auth) {
                $auth->setup('longenough1', 'different1');
            }, 'setup rejects mismatched confirmation');

            $auth->setup('correct horse battery', 'correct horse battery');
            $ctx->assertTrue(is_file($authFile), 'setup creates auth file');
            $ctx->assertFalse($auth->needsSetup(), 'needsSetup false after setup');

            $content = (string) file_get_contents($authFile);
            $ctx->assertSame(0, strpos($content, "<?php http_response_code(403); exit; ?>"), 'auth file guarded by 403 header line');
            if (DIRECTORY_SEPARATOR === '/') {
                $perms = fileperms($authFile);
                $ctx->assertSame(0600, $perms !== false ? ($perms & 0777) : -1, 'auth file permissions are 0600');
            }

            $ctx->assertThrows(function () use ($auth) {
                $auth->setup('anotherpass1', 'anotherpass1');
            }, 'setup rejected once already configured');

            // Lockout: 4 failures free, 5th locks for 300s, correct password still locked.
            for ($i = 1; $i <= 4; $i++) {
                $r = $auth->verifyLogin('wrong-password');
                $ctx->assertFalse($r['ok'], 'verifyLogin wrong attempt ' . $i . ' rejected');
                $ctx->assertSame(0, $r['retry_after'], 'verifyLogin attempt ' . $i . ' not yet locked');
            }
            $r = $auth->verifyLogin('wrong-password');
            $ctx->assertFalse($r['ok'], 'verifyLogin 5th wrong attempt rejected');
            $ctx->assertSame(300, $r['retry_after'], 'verifyLogin 5th attempt locks for 300s');
            $r = $auth->verifyLogin('correct horse battery');
            $ctx->assertFalse($r['ok'], 'verifyLogin correct password still locked out');
            $ctx->assertTrue($r['retry_after'] > 0, 'lockout reports retry_after > 0');

            // Expire the lockout on disk, then the correct password must pass.
            self::rewriteAuthState($authFile, function (array $state) {
                $state['failed_attempts'] = 5;
                $state['lockout_until'] = time() - 1;
                return $state;
            });
            $r = $auth->verifyLogin('correct horse battery');
            $ctx->assertTrue($r['ok'], 'verifyLogin succeeds after lockout expiry');

            $ctx->assertThrows(function () use ($auth) {
                $auth->changePassword('not-the-password', 'newpassword1', 'newpassword1');
            }, 'changePassword rejects wrong current password');
            $auth->changePassword('correct horse battery', 'newpassword1', 'newpassword1');
            $ctx->assertFalse($auth->verifyLogin('correct horse battery')['ok'], 'old password no longer verifies after change');
            $ctx->assertTrue($auth->verifyLogin('newpassword1')['ok'], 'new password verifies after change');

            // Session + CSRF (CLI mode uses $_SESSION directly).
            $_SESSION = [];
            $auth->startSession(false);
            $token = $auth->getCsrfToken();
            $ctx->assertSame(64, strlen($token), 'CSRF token is 64 chars');
            $ctx->assertTrue(ctype_xdigit($token), 'CSRF token is hex');
            $ctx->assertTrue($auth->validateCsrf($token), 'validateCsrf accepts session token');
            $ctx->assertFalse($auth->validateCsrf(''), 'validateCsrf rejects empty token');
            $ctx->assertFalse($auth->validateCsrf(null), 'validateCsrf rejects null token');
            $ctx->assertFalse($auth->validateCsrf(str_repeat('0', 64)), 'validateCsrf rejects wrong token');

            $ctx->assertFalse($auth->isAuthenticated(), 'not authenticated before markAuthenticated');
            $auth->markAuthenticated();
            $ctx->assertTrue($auth->isAuthenticated(), 'authenticated after markAuthenticated');
            $ctx->assertTrue(isset($_SESSION['dd_last_rotated_at']), 'rotation timestamp recorded');

            $_SESSION['dd_last_rotated_at'] = time() - 1801;
            $auth->startSession(false);
            $ctx->assertTrue((int) $_SESSION['dd_last_rotated_at'] >= time() - 5, 'startSession slides rotation timestamp after 30 minutes');

            $auth->logout();
            $ctx->assertFalse($auth->isAuthenticated(), 'logout clears authentication');
        } finally {
            TestContext::removeTree($base);
        }

        // Disabled mode: DATADOCK_APP_AUTH=0 skips the gate entirely.
        putenv('DATADOCK_APP_AUTH=0');
        try {
            $_SESSION = [];
            $disabled = new AuthManager(new ConfigResolver(self::defaultConfig($rootDir)), $base . DIRECTORY_SEPARATOR . 'never-created.php');
            $ctx->assertFalse($disabled->needsSetup(), 'DATADOCK_APP_AUTH=0: needsSetup always false');
            $ctx->assertTrue($disabled->isAuthenticated(), 'DATADOCK_APP_AUTH=0: authenticated without login');
            $ctx->assertTrue($disabled->verifyLogin('anything')['ok'], 'DATADOCK_APP_AUTH=0: verifyLogin passes');
            $ctx->assertThrows(function () use ($disabled) {
                $disabled->setup('longenough1', 'longenough1');
            }, 'DATADOCK_APP_AUTH=0: setup rejected');
        } finally {
            putenv('DATADOCK_APP_AUTH');
            $_SESSION = [];
        }
    }

    private static function testCredentialVault(TestContext $ctx): void
    {
        $vault = new CredentialVault();
        unset($_COOKIE[CredentialVault::KEY_COOKIE]);
        $_SESSION = [];

        $ctx->assertThrows(function () use ($vault) {
            $vault->encrypt('secret');
        }, 'encrypt without DD_KEY fails explicitly');
        $ctx->assertThrows(function () use ($vault) {
            $vault->decrypt('gcm:00:00:00');
        }, 'decrypt without DD_KEY fails explicitly');

        $key = $vault->ensureKeyCookie(false);
        $ctx->assertSame(64, strlen($key), 'ensureKeyCookie returns 64-char hex key');
        $ctx->assertTrue(ctype_xdigit($key), 'ensureKeyCookie key is hex');
        $ctx->assertSame($key, $vault->ensureKeyCookie(false), 'ensureKeyCookie reuses existing valid key');

        $payload = $vault->encrypt('db-password-123!@#');
        $ctx->assertSame('db-password-123!@#', $vault->decrypt($payload), 'encrypt/decrypt round-trip via cookie key');
        $ctx->assertSame('', $vault->decrypt($vault->encrypt('')), 'empty plaintext round-trip');

        $explicitKey = bin2hex(random_bytes(32));
        $p2 = $vault->encrypt('explicit-key-secret', $explicitKey);
        $ctx->assertSame('explicit-key-secret', $vault->decrypt($p2, $explicitKey), 'round-trip with explicit key');
        $ctx->assertThrows(function () use ($vault, $p2) {
            $vault->decrypt($p2, bin2hex(random_bytes(32)));
        }, 'decrypt with wrong key rejected');

        // Tamper with the ciphertext segment: last hex char flipped.
        $parts = explode(':', $p2);
        $last = $parts[3];
        $parts[3] = substr($last, 0, -1) . (substr($last, -1) === '0' ? '1' : '0');
        $tampered = implode(':', $parts);
        $ctx->assertThrows(function () use ($vault, $tampered, $explicitKey) {
            $vault->decrypt($tampered, $explicitKey);
        }, 'decrypt of tampered ciphertext rejected');
        $ctx->assertThrows(function () use ($vault, $explicitKey) {
            $vault->decrypt('not-a-valid-payload', $explicitKey);
        }, 'decrypt of malformed payload rejected');
        $ctx->assertThrows(function () use ($vault, $explicitKey) {
            $vault->decrypt('gcm:zz:zz:zz', $explicitKey);
        }, 'decrypt of corrupt hex rejected');

        // Pure-PHP HMAC fallback branch: build a payload with the vault keystream.
        $method = new ReflectionMethod(CredentialVault::class, 'xorKeystream');
        $method->setAccessible(true);
        $binKey = (string) hex2bin($explicitKey);
        $nonce = random_bytes(16);
        $plainH = 'hmac-fallback-secret';
        $cipherH = (string) $method->invoke($vault, $plainH, $binKey, $nonce);
        $macH = hash_hmac('sha256', 'hmac:' . $nonce . $cipherH, $binKey, true);
        $hmacPayload = 'hmac:' . bin2hex($nonce) . ':' . bin2hex($macH) . ':' . bin2hex($cipherH);
        $ctx->assertSame($plainH, $vault->decrypt($hmacPayload, $explicitKey), 'HMAC fallback payload decrypts');
        $badMac = 'hmac:' . bin2hex($nonce) . ':' . bin2hex(str_repeat("\0", 32)) . ':' . bin2hex($cipherH);
        $ctx->assertThrows(function () use ($vault, $badMac, $explicitKey) {
            $vault->decrypt($badMac, $explicitKey);
        }, 'HMAC fallback tampered MAC rejected');

        // Session-backed connection profiles.
        $_SESSION = [];
        $_COOKIE[CredentialVault::KEY_COOKIE] = $key;
        $vault->storeConnection('main', ['engine' => 'sqlite', 'database' => 'app'], 'profile-password');
        $ctx->assertSame('profile-password', $vault->getConnectionPassword('main'), 'storeConnection/getConnectionPassword round-trip');
        $listed = $vault->listConnections();
        $ctx->assertTrue(isset($listed['main']), 'listConnections includes stored profile');
        $ctx->assertFalse(isset($listed['main']['encrypted_password']), 'listConnections hides encrypted_password');
        $ctx->assertThrows(function () use ($vault) {
            $vault->getConnectionPassword('missing');
        }, 'getConnectionPassword unknown id fails explicitly');
        $vault->removeConnection('main');
        $ctx->assertSame([], $vault->listConnections(), 'removeConnection drops profile');

        unset($_COOKIE[CredentialVault::KEY_COOKIE]);
        $_SESSION = [];
    }

    private static function testDrivers(TestContext $ctx): void
    {
        // Pure dialect quoting (all runtimes, no connection needed)
        $ctx->assertSame('`users`', SqlDialect::quoteMysqlIdentifier('users'), 'MySQL identifier quoting');
        $ctx->assertSame('`a``b`', SqlDialect::quoteMysqlIdentifier('a`b'), 'MySQL identifier quoting escapes embedded backtick');
        $ctx->assertSame('"users"', SqlDialect::quoteStandardIdentifier('users'), 'standard identifier quoting');
        $ctx->assertSame('"a""b"', SqlDialect::quoteStandardIdentifier('a"b'), 'standard identifier quoting escapes embedded quote');
        $ctx->assertSame('`db`.`users`', SqlDialect::quoteQualifiedIdentifier(['db', 'users'], 'mysql'), 'MySQL qualified identifier');
        $ctx->assertSame('"public"."users"', SqlDialect::quoteQualifiedIdentifier(['public', 'users'], 'postgresql'), 'PostgreSQL qualified identifier');
        $ctx->assertThrows(function () {
            SqlDialect::quoteMysqlIdentifier('');
        }, 'MySQL identifier quoting rejects empty');
        $ctx->assertThrows(function () {
            SqlDialect::quoteStandardIdentifier("a\0b");
        }, 'standard identifier quoting rejects null byte');
        $ctx->assertThrows(function () {
            SqlDialect::normalizeEngine('oracle');
        }, 'normalizeEngine rejects unknown engine');
        $ctx->assertSame('mysql', SqlDialect::normalizeEngine('MariaDB'), 'normalizeEngine maps MariaDB to mysql');
        $ctx->assertSame('postgresql', SqlDialect::normalizeEngine('pgsql'), 'normalizeEngine maps pgsql to postgresql');

        // Operator / direction / function allowlists (pure builders)
        $ctx->assertSame('LIKE', SqlDialect::normalizeOperator(' like ', 'mysql'), 'normalizeOperator uppercases LIKE');
        $ctx->assertSame('<>', SqlDialect::normalizeOperator('<>', 'sqlite'), 'normalizeOperator accepts <>');
        $ctx->assertSame('REGEXP', SqlDialect::normalizeOperator('REGEXP', 'mysql'), 'REGEXP allowed for MySQL');
        $ctx->assertThrows(function () {
            SqlDialect::normalizeOperator('REGEXP', 'sqlite');
        }, 'REGEXP rejected for SQLite');
        $ctx->assertThrows(function () {
            SqlDialect::normalizeOperator('REGEXP', 'postgresql');
        }, 'REGEXP rejected for PostgreSQL');
        $ctx->assertThrows(function () {
            SqlDialect::normalizeOperator('= 1; DROP TABLE users; --', 'mysql');
        }, 'operator injection rejected');
        $ctx->assertThrows(function () {
            SqlDialect::normalizeDirection('DESC; DROP TABLE users');
        }, 'sort direction injection rejected');
        $ctx->assertSame('DESC', SqlDialect::normalizeDirection('desc'), 'normalizeDirection accepts desc');

        $params = [];
        $ctx->assertSame('NOW()', SqlDialect::buildSqlFunctionExpression('NOW', [], 'mysql', $params), 'MySQL NOW() expression');
        $ctx->assertSame([], $params, 'NOW() binds no params');
        $ctx->assertSame('UUID()', SqlDialect::buildSqlFunctionExpression('uuid()', [], 'mysql', $params), 'MySQL UUID() expression');
        $ctx->assertSame('gen_random_uuid()', SqlDialect::buildSqlFunctionExpression('UUID', [], 'postgresql', $params), 'PostgreSQL UUID maps to gen_random_uuid()');
        $ctx->assertSame('CURRENT_TIMESTAMP()', SqlDialect::buildSqlFunctionExpression('CURRENT_TIMESTAMP', [], 'mysql', $params), 'MySQL CURRENT_TIMESTAMP() expression');
        $ctx->assertSame('CURRENT_TIMESTAMP', SqlDialect::buildSqlFunctionExpression('CURRENT_TIMESTAMP', [], 'sqlite', $params), 'SQLite CURRENT_TIMESTAMP expression');
        $md5Params = [];
        $ctx->assertSame('MD5(?)', SqlDialect::buildSqlFunctionExpression('MD5', ['abc'], 'postgresql', $md5Params), 'PostgreSQL MD5(?) expression');
        $ctx->assertSame(['abc'], $md5Params, 'MD5 argument stays a bound param');
        $shaParams = [];
        $ctx->assertSame('SHA2(?,256)', SqlDialect::buildSqlFunctionExpression('SHA2', ['abc'], 'mysql', $shaParams), 'MySQL SHA2 defaults to 256 bits');
        $ctx->assertSame('SHA2(?,512)', SqlDialect::buildSqlFunctionExpression('SHA2', ['abc', 512], 'mysql', $shaParams), 'MySQL SHA2 accepts 512 bits');
        $ctx->assertThrows(function () use (&$shaParams) {
            SqlDialect::buildSqlFunctionExpression('SHA2', ['abc', 123], 'mysql', $shaParams);
        }, 'SHA2 rejects non-allowlisted bit length');
        $ctx->assertThrows(function () use (&$params) {
            SqlDialect::buildSqlFunctionExpression('SLEEP', [], 'mysql', $params);
        }, 'non-allowlisted SQL function rejected');
        $ctx->assertThrows(function () use (&$params) {
            SqlDialect::buildSqlFunctionExpression('UUID', [], 'sqlite', $params);
        }, 'UUID rejected for SQLite dialect');
        $ctx->assertThrows(function () use (&$params) {
            SqlDialect::buildSqlFunctionExpression('UNHEX', ['41'], 'postgresql', $params);
        }, 'UNHEX rejected for PostgreSQL dialect');
        $ctx->assertThrows(function () use (&$params) {
            SqlDialect::buildSqlFunctionExpression('MD5', ['abc'], 'sqlite', $params);
        }, 'MD5 rejected for SQLite dialect');

        $blobParams = [];
        $ctx->assertSame("X'00ff'", SqlDialect::resolveValueExpression(['__blob' => "\x00\xFF"], 'sqlite', $blobParams), 'BLOB marker becomes hex literal');
        $ctx->assertSame([], $blobParams, 'BLOB literal binds no params');
        $ctx->assertSame("'\\x00ff'::bytea", SqlDialect::blobLiteral("\x00\xFF", 'postgresql'), 'PostgreSQL blob literal');
        $ctx->assertSame("'o''clock'", SqlDialect::quoteValue("o'clock", 'sqlite'), 'quoteValue escapes single quotes');
        $ctx->assertSame('NULL', SqlDialect::quoteValue(null, 'mysql'), 'quoteValue NULL');
        $ctx->assertSame('TRUE', SqlDialect::quoteValue(true, 'postgresql'), 'quoteValue PostgreSQL TRUE');
        $ctx->assertSame('1', SqlDialect::quoteValue(true, 'mysql'), 'quoteValue MySQL boolean 1');

        $built = SqlDialect::buildSelectSql('mysql', '`db`.`users`', [
            'columns' => ['id', 'name'],
            'filters' => [['column' => 'name', 'operator' => 'LIKE', 'value' => '%a%']],
            'order_by' => [['column' => 'id', 'direction' => 'DESC']],
            'limit' => 25,
            'offset' => 50,
        ]);
        $ctx->assertContains('SELECT `id`, `name` FROM `db`.`users` WHERE `name` LIKE ? ORDER BY `id` DESC LIMIT 25 OFFSET 50', $built['sql'], 'buildSelectSql MySQL shape');
        $ctx->assertSame(['%a%'], $built['params'], 'buildSelectSql keeps filter value as param');
        $ctx->assertContains('COUNT(*) AS total_count', $built['count_sql'], 'buildSelectSql count query');
        $builtIn = SqlDialect::buildSelectSql('sqlite', '"users"', [
            'filters' => [['column' => 'id', 'operator' => 'IN', 'value' => [1, 2, 3]]],
        ]);
        $ctx->assertContains('WHERE "id" IN (?,?,?)', $builtIn['sql'], 'buildSelectSql IN placeholders');
        $ctx->assertThrows(function () {
            SqlDialect::buildSelectSql('sqlite', '"users"', [
                'filters' => [['column' => 'id', 'operator' => 'RLIKE', 'value' => 1]],
            ]);
        }, 'buildSelectSql rejects bad operator');
        $ctx->assertThrows(function () {
            SqlDialect::buildSelectSql('sqlite', '"users"', [
                'filters' => [['column' => 'id', 'operator' => 'IN', 'value' => []]],
            ]);
        }, 'buildSelectSql rejects empty IN list');
        $ctx->assertThrows(function () {
            SqlDialect::buildDeleteSql('sqlite', '"users"', []);
        }, 'buildDeleteSql refuses empty WHERE');

        // Lazy driver instances: quoting/allowlist without a live server
        $base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'datadock-drivers-' . bin2hex(random_bytes(6));
        $root = $base . DIRECTORY_SEPARATOR . 'root';
        $outside = $base . DIRECTORY_SEPARATOR . 'outside';
        mkdir($root, 0700, true);
        mkdir($outside, 0700, true);
        try {
            $ctx->assertSame('null', SqliteDriver::storageTypeOf(null), 'storageTypeOf null');
            $ctx->assertSame('integer', SqliteDriver::storageTypeOf(42), 'storageTypeOf integer');
            $ctx->assertSame('real', SqliteDriver::storageTypeOf(1.5), 'storageTypeOf real');
            $ctx->assertSame('text', SqliteDriver::storageTypeOf('abc'), 'storageTypeOf text');
            $ctx->assertSame('blob', SqliteDriver::storageTypeOf(['__blob' => "\x00"]), 'storageTypeOf blob marker');

            $mysql = new MySqlDriver(['engine' => 'mysql', 'host' => '127.0.0.1', 'database' => 'app']);
            $ctx->assertSame('mysql', $mysql->getEngine(), 'MySqlDriver engine');
            $ctx->assertSame('`a``b`', $mysql->quoteIdentifier('a`b'), 'MySqlDriver quoteIdentifier');
            $ctx->assertSame("'o''clock'", $mysql->quoteValue("o'clock"), 'MySqlDriver quoteValue');

            $pg = new PostgresDriver(['engine' => 'postgresql', 'host' => '127.0.0.1', 'database' => 'app']);
            $ctx->assertSame('postgresql', $pg->getEngine(), 'PostgresDriver engine');
            $ctx->assertSame('"a""b"', $pg->quoteIdentifier('a"b'), 'PostgresDriver quoteIdentifier');

            $guard = new PathGuard($root);
            $sqliteLazy = new SqliteDriver(['engine' => 'sqlite', 'database' => 'lazy.sqlite'], $guard);
            $ctx->assertSame('sqlite', $sqliteLazy->getEngine(), 'SqliteDriver engine (lazy)');
            $ctx->assertSame('"a""b"', $sqliteLazy->quoteIdentifier('a"b'), 'SqliteDriver quoteIdentifier');
            $ctx->assertThrows(function () {
                new SqliteDriver(['engine' => 'sqlite', 'database' => 'x.sqlite'], null);
            }, 'SqliteDriver requires PathGuard');
            $ctx->assertThrows(function () use ($guard) {
                new SqliteDriver(['engine' => 'sqlite', 'database' => '../outside/evil.sqlite'], $guard);
            }, 'SqliteDriver rejects traversal path');
            $ctx->assertThrows(function () use ($guard, $outside) {
                new SqliteDriver(['engine' => 'sqlite', 'database' => $outside . DIRECTORY_SEPARATOR . 'evil.sqlite'], $guard);
            }, 'SqliteDriver rejects absolute outside path');

            putenv('DATADOCK_SQLITE_ENABLED=0');
            try {
                $ctx->assertThrows(function () use ($guard) {
                    DriverFactory::connect(['engine' => 'sqlite', 'database' => 'off.sqlite'], $guard);
                }, 'DriverFactory honours DATADOCK_SQLITE_ENABLED=0');
            } finally {
                putenv('DATADOCK_SQLITE_ENABLED');
            }

            $ctx->assertThrows(function () {
                DriverFactory::connect(['engine' => 'oracle']);
            }, 'DriverFactory rejects unknown engine');
            $ctx->assertThrows(function () {
                DriverFactory::connect(['engine' => 'sqlite', 'database' => 'noguard.sqlite']);
            }, 'DriverFactory sqlite requires guard');
            $ctx->assertThrows(function () {
                DriverFactory::connect(['engine' => 'mysql', 'host' => '127.0.0.1', 'port' => 1, 'database' => 'app']);
            }, 'DriverFactory mysql connect fails explicitly without server/extension');
            $ctx->assertThrows(function () {
                DriverFactory::connect(['engine' => 'postgresql', 'host' => '127.0.0.1', 'port' => 1, 'database' => 'app']);
            }, 'DriverFactory postgresql connect fails explicitly without server/extension');

            if (extension_loaded('pdo_sqlite')) {
                self::testSqliteLifecycle($ctx, $guard, $root, $outside);
            } else {
                $ctx->assertThrows(function () use ($guard) {
                    DriverFactory::connect(['engine' => 'sqlite', 'database' => 'app.sqlite'], $guard);
                }, 'DriverFactory sqlite fails explicitly when pdo_sqlite missing');
            }
        } finally {
            TestContext::removeTree($base);
        }
    }

    private static function testSqliteLifecycle(TestContext $ctx, PathGuard $guard, string $root, string $outside): void
    {
        $driver = DriverFactory::connect(['engine' => 'sqlite', 'database' => 'app.sqlite'], $guard);
        $ctx->assertTrue($driver instanceof SqliteDriver, 'DriverFactory returns SqliteDriver');
        $ctx->assertSame('sqlite', $driver->getEngine(), 'SqliteDriver engine name');
        $ctx->assertTrue($driver->getServerVersion() !== '', 'SqliteDriver server version non-empty');
        $caps = $driver->getCapabilities();
        $ctx->assertSame('sqlite', $caps['engine'], 'SqliteDriver capability engine');
        $ctx->assertTrue($caps['foreign_keys_enforced'], 'SqliteDriver capabilities report FK enforcement');
        $ctx->assertSame('wal', $caps['journal_mode'], 'SqliteDriver journal_mode is WAL');
        $ctx->assertTrue(is_file($root . DIRECTORY_SEPARATOR . 'app.sqlite'), 'SqliteDriver created database file inside root');

        $databases = $driver->listDatabases();
        $ctx->assertSame('app.sqlite', $databases[0]['name'], 'SqliteDriver listDatabases name');
        $ctx->assertSame(['main'], $driver->listSchemas(), 'SqliteDriver listSchemas is [main]');

        $created = $driver->executeRawQuery(
            'CREATE TABLE authors (id INTEGER PRIMARY KEY, name TEXT NOT NULL, bio BLOB, score REAL, created_at TEXT)'
        );
        $ctx->assertSame([], $created['columns'], 'executeRawQuery CREATE TABLE has no columns');
        $driver->executeRawQuery(
            'CREATE TABLE books (id INTEGER PRIMARY KEY, author_id INTEGER NOT NULL REFERENCES authors(id) ON DELETE CASCADE, title TEXT NOT NULL)'
        );
        $driver->executeRawQuery('CREATE INDEX idx_books_author ON books (author_id)');

        $id1 = $driver->insertRow('app.sqlite', 'authors', [
            'name' => 'Ada',
            'bio' => ['__blob' => "\x00\xFFhello"],
            'score' => 1.5,
            'created_at' => ['__function' => 'CURRENT_TIMESTAMP'],
        ]);
        $ctx->assertSame('1', $id1, 'insertRow returns last insert id');
        $id2 = $driver->insertRow('app.sqlite', 'authors', [
            'name' => 'Alan',
            'bio' => null,
            'score' => null,
            'created_at' => null,
        ]);
        $ctx->assertSame('2', $id2, 'insertRow second id');
        $bigId = $driver->insertRow('app.sqlite', 'authors', [
            'id' => '9223372036854775807',
            'name' => 'BigInt',
            'bio' => null,
            'score' => 2.5,
            'created_at' => null,
        ]);
        $ctx->assertSame('9223372036854775807', $bigId, 'insertRow preserves bigint id string');

        $row1 = $driver->selectRows('app.sqlite', 'authors', [
            'filters' => [['column' => 'id', 'operator' => '=', 'value' => 1]],
        ]);
        $ctx->assertSame(1, $row1['total'], 'selectRows filters by id');
        $ctx->assertSame('Ada', $row1['rows'][0]['name'], 'selectRows returns inserted name');
        $ctx->assertTrue(strlen((string) $row1['rows'][0]['created_at']) > 0, 'CURRENT_TIMESTAMP function marker stored a value');

        $bigRow = $driver->selectRows('app.sqlite', 'authors', [
            'filters' => [['column' => 'id', 'operator' => '=', 'value' => '9223372036854775807']],
        ]);
        $ctx->assertSame(1, $bigRow['total'], 'selectRows finds bigint row by string value');
        $ctx->assertSame('9223372036854775807', (string) $bigRow['rows'][0]['id'], 'bigint primary key round-trips exactly');

        $page = $driver->selectRows('app.sqlite', 'authors', [
            'filters' => [['column' => 'name', 'operator' => 'LIKE', 'value' => 'A%']],
            'order_by' => [['column' => 'id', 'direction' => 'DESC']],
            'limit' => 1,
            'offset' => 0,
        ]);
        $ctx->assertSame(2, $page['total'], 'selectRows LIKE total counts all matches');
        $ctx->assertSame('Alan', $page['rows'][0]['name'], 'selectRows sorts DESC and limits to 1');

        $types = $driver->executeRawQuery(
            'SELECT typeof(id) AS t_id, typeof(name) AS t_name, typeof(bio) AS t_bio, '
            . 'typeof(score) AS t_score, typeof(created_at) AS t_created FROM authors WHERE id = 1'
        );
        $ctx->assertSame('integer', $types['rows'][0]['t_id'], 'typeof(id) is integer');
        $ctx->assertSame('text', $types['rows'][0]['t_name'], 'typeof(name) is text');
        $ctx->assertSame('blob', $types['rows'][0]['t_bio'], 'typeof(bio) is blob');
        $ctx->assertSame('real', $types['rows'][0]['t_score'], 'typeof(score) is real');
        $ctx->assertSame('text', $types['rows'][0]['t_created'], 'typeof(created_at) is text');
        $nullTypes = $driver->executeRawQuery(
            'SELECT typeof(bio) AS t_bio, typeof(score) AS t_score FROM authors WHERE id = 2'
        );
        $ctx->assertSame('null', $nullTypes['rows'][0]['t_bio'], 'typeof(NULL bio) is null');
        $ctx->assertSame('null', $nullTypes['rows'][0]['t_score'], 'typeof(NULL score) is null');

        $affected = $driver->updateRow('app.sqlite', 'authors', ['name' => 'Ada Lovelace'], ['id' => 1]);
        $ctx->assertSame(1, $affected, 'updateRow affects one row');
        $updated = $driver->executeRawQuery('SELECT name FROM authors WHERE id = 1');
        $ctx->assertSame('Ada Lovelace', $updated['rows'][0]['name'], 'updateRow persisted');
        $ctx->assertThrows(function () use ($driver) {
            $driver->updateRow('app.sqlite', 'authors', ['created_at' => ['__function' => 'MD5', 'value' => 'x']], ['id' => 1]);
        }, 'SQLite updateRow rejects dialect-unsupported MD5 function');
        $ctx->assertThrows(function () use ($driver) {
            $driver->insertRow('app.sqlite', 'authors', ['name' => ['__function' => 'EVIL']]);
        }, 'insertRow rejects non-allowlisted function');
        $ctx->assertThrows(function () use ($driver) {
            $driver->selectRows('app.sqlite', 'authors', [
                'filters' => [['column' => 'name', 'operator' => 'RLIKE', 'value' => 'x']],
            ]);
        }, 'selectRows rejects bad operator on live driver');
        $ctx->assertThrows(function () use ($driver) {
            $driver->deleteRows('app.sqlite', 'authors', []);
        }, 'deleteRows refuses empty WHERE');

        $tables = $driver->listTables('app.sqlite');
        $tableNames = [];
        foreach ($tables as $table) {
            $tableNames[] = $table['name'];
        }
        $ctx->assertTrue(in_array('authors', $tableNames, true), 'listTables includes authors');
        $ctx->assertTrue(in_array('books', $tableNames, true), 'listTables includes books');

        $columns = $driver->getTableColumns('app.sqlite', 'authors');
        $columnsByName = [];
        foreach ($columns as $column) {
            $columnsByName[$column['name']] = $column;
        }
        $ctx->assertSame('BLOB', $columnsByName['bio']['type'], 'getTableColumns bio type BLOB');
        $ctx->assertTrue($columnsByName['id']['primary_key'], 'getTableColumns id is primary key');
        $ctx->assertTrue($columnsByName['id']['auto_increment'], 'getTableColumns INTEGER PK is auto_increment');

        $indexes = $driver->getTableIndexes('app.sqlite', 'books');
        $ctx->assertSame(1, count($indexes), 'getTableIndexes finds one books index');
        $ctx->assertSame('idx_books_author', $indexes[0]['name'], 'getTableIndexes index name');
        $ctx->assertSame(['author_id'], $indexes[0]['columns'], 'getTableIndexes index columns');

        $foreignKeys = $driver->getTableForeignKeys('app.sqlite', 'books');
        $ctx->assertSame(1, count($foreignKeys), 'getTableForeignKeys finds one books FK');
        $ctx->assertSame('authors', $foreignKeys[0]['referenced_table'], 'FK referenced table');
        $ctx->assertSame(['author_id'], $foreignKeys[0]['columns'], 'FK local columns');
        $ctx->assertSame(['id'], $foreignKeys[0]['referenced_columns'], 'FK referenced columns');
        $ctx->assertSame('CASCADE', $foreignKeys[0]['on_delete'], 'FK on_delete CASCADE');

        $ddl = $driver->getTableDdl('app.sqlite', 'authors');
        $ctx->assertContains('CREATE TABLE authors', $ddl, 'getTableDdl returns CREATE TABLE');
        $ctx->assertContains('bio BLOB', $ddl, 'getTableDdl includes BLOB column');

        $plan = $driver->explainQuery('SELECT name FROM authors');
        $ctx->assertTrue($plan !== [], 'explainQuery returns plan rows');
        $details = '';
        foreach ($plan as $planRow) {
            $details .= (string) ($planRow['detail'] ?? '') . "\n";
        }
        $ctx->assertContains('SCAN authors', $details, 'EXPLAIN QUERY PLAN shows SCAN');

        $ctx->assertThrows(function () use ($driver) {
            $driver->insertRow('app.sqlite', 'books', ['author_id' => 999, 'title' => 'Orphan']);
        }, 'foreign key enforcement rejects orphan book');
        $bookId = $driver->insertRow('app.sqlite', 'books', ['author_id' => 1, 'title' => 'Notes']);
        $ctx->assertSame('1', $bookId, 'insertRow book with valid FK');

        $ctx->assertSame(1, $driver->deleteRows('app.sqlite', 'authors', ['id' => 2]), 'deleteRows removes Alan');
        $ctx->assertSame(1, $driver->deleteRows('app.sqlite', 'authors', ['id' => 1]), 'deleteRows removes Ada');
        $books = $driver->selectRows('app.sqlite', 'books');
        $ctx->assertSame(0, $books['total'], 'ON DELETE CASCADE removed orphaned books');

        $ctx->assertSame("'o''clock'", $driver->quoteValue("o'clock"), 'connected SqliteDriver quoteValue');
        $ctx->assertSame("X'00ff'", $driver->quoteValue(['__blob' => "\x00\xFF"]), 'connected SqliteDriver quoteValue blob');

        $driver->close();
        $afterClose = $driver->selectRows('app.sqlite', 'authors', [
            'filters' => [['column' => 'name', 'operator' => '=', 'value' => 'BigInt']],
        ]);
        $ctx->assertSame(1, $afterClose['total'], 'driver reconnects lazily after close');

        // DDL builders, SQLite 12-step swap, and tableOperation
        $mysqlDdl = SqlDialect::buildCreateTableDdl('mysql', 'orders', [
            ['name' => 'id', 'type' => 'BIGINT', 'unsigned' => true, 'primary_key' => true, 'auto_increment' => true, 'nullable' => false],
            ['name' => 'total', 'type' => 'DECIMAL', 'length' => '10,2', 'nullable' => false, 'default' => '0.00'],
        ], ['engine' => 'InnoDB', 'collation' => 'utf8mb4_unicode_ci']);
        $ctx->assertContains('ENGINE=InnoDB', $mysqlDdl, 'MySQL DDL defaults to InnoDB');
        $ctx->assertContains('AUTO_INCREMENT', $mysqlDdl, 'MySQL DDL includes AUTO_INCREMENT');

        $sqliteDdl = SqlDialect::buildCreateTableDdl('sqlite', 'orders', [
            ['name' => 'id', 'type' => 'INTEGER', 'primary_key' => true, 'auto_increment' => true, 'nullable' => false],
            ['name' => 'author_id', 'type' => 'INTEGER', 'nullable' => false],
        ], ['strict' => true, 'foreign_keys' => [['column' => 'author_id', 'ref_table' => 'authors', 'ref_column' => 'id', 'on_delete' => 'CASCADE']]]);
        $ctx->assertContains('STRICT', $sqliteDdl, 'SQLite DDL supports STRICT');
        $ctx->assertContains('ON DELETE CASCADE', $sqliteDdl, 'SQLite DDL includes FK action');

        $driver->createTable('app.sqlite', 'orders', [
            ['name' => 'id', 'type' => 'INTEGER', 'primary_key' => true, 'auto_increment' => true, 'nullable' => false],
            ['name' => 'author_id', 'type' => 'INTEGER', 'nullable' => false],
            ['name' => 'note', 'type' => 'TEXT', 'nullable' => true],
        ], [
            'indexes' => [['name' => 'idx_orders_author', 'type' => 'INDEX', 'columns' => [['column' => 'author_id', 'direction' => 'ASC']]]],
            'foreign_keys' => [['column' => 'author_id', 'ref_table' => 'authors', 'ref_column' => 'id', 'on_delete' => 'CASCADE', 'on_update' => 'RESTRICT']],
        ]);
        $authId = (int) $driver->insertRow('app.sqlite', 'authors', ['name' => 'Grace']);
        $driver->insertRow('app.sqlite', 'orders', ['author_id' => $authId, 'note' => 'keep-me']);

        // Trigger 12-step swap: make note NOT NULL DEFAULT ''
        $driver->alterTable('app.sqlite', 'orders', [
            'op' => 'rebuild',
            'columns' => [
                ['name' => 'id', 'type' => 'INTEGER', 'primary_key' => true, 'auto_increment' => true, 'nullable' => false],
                ['name' => 'author_id', 'type' => 'INTEGER', 'nullable' => false],
                ['name' => 'note', 'type' => 'TEXT', 'nullable' => false, 'default' => ''],
            ],
        ]);
        $swappedRows = $driver->selectRows('app.sqlite', 'orders');
        $ctx->assertSame(1, $swappedRows['total'], 'SQLite 12-step swap preserves rows');
        $ctx->assertSame('keep-me', $swappedRows['rows'][0]['note'], 'SQLite 12-step swap preserves row values');
        $swappedIdx = $driver->getTableIndexes('app.sqlite', 'orders');
        $ctx->assertSame(1, count($swappedIdx), 'SQLite 12-step swap preserves indexes');
        $swappedFks = $driver->getTableForeignKeys('app.sqlite', 'orders');
        $ctx->assertSame(1, count($swappedFks), 'SQLite 12-step swap preserves foreign keys');

        $driver->tableOperation('app.sqlite', 'orders', 'analyze');
        $driver->tableOperation('app.sqlite', 'orders', 'copy', ['new_name' => 'orders_copy', 'with_data' => true]);
        $copied = $driver->selectRows('app.sqlite', 'orders_copy');
        $ctx->assertSame(1, $copied['total'], 'tableOperation copy duplicates rows');
        $driver->tableOperation('app.sqlite', 'orders_copy', 'drop');
        $driver->close();

        // SqlLexer unit tests (DELIMITER, $tag$, /*!40101 ... */, escapes, small-buffer chunk resumption)
        $lexer = new SqlLexer(true);
        $delimSql = "DELIMITER $$\nCREATE TRIGGER tr1 AFTER INSERT ON t FOR EACH ROW BEGIN INSERT INTO log VALUES ('a;b'); END$$\nDELIMITER ;\nSELECT 1;";
        $stmts = $lexer->lexString($delimSql);
        $ctx->assertSame(2, count($stmts), 'SqlLexer handles DELIMITER $$ and ;');
        $ctx->assertContains('INSERT INTO log', $stmts[0], 'SqlLexer keeps semicolon inside DELIMITER $$');
        $ctx->assertSame('SELECT 1', $stmts[1], 'SqlLexer restores semicolon after DELIMITER ;');

        $pgSql = 'CREATE FUNCTION f() RETURNS text AS $body$ SELECT \'x;y\'; $body$ LANGUAGE sql; SELECT 2;';
        $pgStmts = $lexer->lexString($pgSql);
        $ctx->assertSame(2, count($pgStmts), 'SqlLexer handles PgSQL $body$ dollar-quoting');
        $ctx->assertContains('$body$', $pgStmts[0], 'SqlLexer preserves dollar-quoted body');

        $condSql = "/* normal comment */ /*!40101 SET NAMES utf8mb4 */; SELECT 'it\\'s ''ok''' AS v;";
        $condStmts = $lexer->lexString($condSql);
        $ctx->assertSame(2, count($condStmts), 'SqlLexer keeps /*!40101 ... */ conditional comment');
        $ctx->assertContains('/*!40101', $condStmts[0], 'SqlLexer preserves conditional comment');
        $ctx->assertContains("it\\'s ''ok''", $condStmts[1], 'SqlLexer preserves escaped quotes');

        // Artificial 17-byte buffer chunk resumption
        $fp = fopen('php://temp', 'r+b');
        fwrite($fp, "INSERT INTO a VALUES ('1;2');\nINSERT INTO b VALUES ('3;4');\nSELECT 9;");
        rewind($fp);
        $all = [];
        $off = 0;
        $del = ';';
        do {
            $chunk = $lexer->lexFileChunk($fp, $off, 1, 17, $del);
            foreach ($chunk['statements'] as $s) {
                $all[] = $s;
            }
            $off = $chunk['nextOffset'];
            $del = $chunk['delimiter'];
        } while (!$chunk['eof']);
        fclose($fp);
        $ctx->assertSame(3, count($all), 'SqlLexer resumes across 17-byte buffer boundaries');
        $ctx->assertSame('SELECT 9', $all[2], 'SqlLexer final statement intact after chunked resume');

        // ServerMonitorService SQLite PRAGMA diagnostics
        $driver->connect();
        $monitor = new ServerMonitorService();
        $snap = $monitor->getSnapshot($driver, 'app.sqlite');
        $ctx->assertSame('sqlite', $snap['engine'], 'ServerMonitorService reports sqlite engine');
        $ctx->assertTrue(isset($snap['kpis']['page_size']) && $snap['kpis']['page_size'] > 0, 'ServerMonitorService reports real SQLite page_size');
        $ctx->assertTrue(count($snap['variables']) >= 5, 'ServerMonitorService collects SQLite PRAGMA variables');
        $driver->close();

        // SsoManager & locked_db SQL guard unit tests
        $sso = new SsoManager();
        $secret = 'test-sso-secret-key-0123456789abcdef';
        $replayDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'dd_sso_unit_' . bin2hex(random_bytes(4));
        mkdir($replayDir, 0700, true);
        try {
            $token = $sso->encryptToken([
                'engine' => 'sqlite',
                'database' => 'app.sqlite',
                'username' => 'aura_user',
                'password' => 'secret123',
                'locked_db' => 'app.sqlite',
                'exp' => time() + 60,
                'jti' => 'jti_' . bin2hex(random_bytes(8)),
            ], $secret);
            $ctx->assertSame('v1:', substr($token, 0, 3), 'SsoManager produces v1 hex token');

            $decoded = $sso->redeemToken($token, $secret, $replayDir);
            $ctx->assertSame('app.sqlite', $decoded['locked_db'], 'SsoManager decrypts locked_db payload');

            $ctx->assertThrows(function () use ($sso, $token, $replayDir, $secret) {
                $sso->redeemToken($token, $secret, $replayDir);
            }, 'SsoManager rejects replayed jti');

            $ctx->assertThrows(function () use ($sso, $token, $replayDir) {
                $sso->redeemToken($token, 'wrong-secret', $replayDir);
            }, 'SsoManager rejects wrong secret');

            $parts = explode(':', $token);
            $parts[2] = str_repeat('0', 32);
            $tampered = implode(':', $parts);
            $ctx->assertThrows(function () use ($sso, $tampered, $secret, $replayDir) {
                $sso->redeemToken($tampered, $secret, $replayDir);
            }, 'SsoManager rejects tampered GCM tag');

            $expired = $sso->encryptToken([
                'database' => 'app.sqlite',
                'username' => 'u',
                'exp' => time() - 10,
                'jti' => 'jti_' . bin2hex(random_bytes(8)),
            ], $secret);
            $ctx->assertThrows(function () use ($sso, $expired, $secret, $replayDir) {
                $sso->redeemToken($expired, $secret, $replayDir);
            }, 'SsoManager rejects expired token');

            SsoManager::assertSqlAllowedWhenLocked('SELECT * FROM widgets', 'app.sqlite');
            $ctx->assertThrows(function () {
                SsoManager::assertSqlAllowedWhenLocked('USE other_db', 'app.sqlite');
            }, 'locked_db blocks USE other_db');
            $ctx->assertThrows(function () {
                SsoManager::assertSqlAllowedWhenLocked('DROP DATABASE app', 'app.sqlite');
            }, 'locked_db blocks DROP DATABASE');
        } finally {
            foreach ((array) @scandir($replayDir) as $f) {
                if ($f !== '.' && $f !== '..') {
                    @unlink($replayDir . DIRECTORY_SEPARATOR . $f);
                }
            }
            @rmdir($replayDir);
        }
    }

    /**
     * @param callable(array): array $mutator
     */
    private static function rewriteAuthState(string $authFile, callable $mutator): void
    {
        $raw = (string) file_get_contents($authFile);
        $state = [];
        foreach (explode("\n", $raw) as $line) {
            $decoded = json_decode(trim($line), true);
            if (is_array($decoded)) {
                $state = $decoded;
                break;
            }
        }
        $state = $mutator($state);
        file_put_contents(
            $authFile,
            "<?php http_response_code(403); exit; ?>\n" . json_encode($state) . "\n"
        );
    }

    private static function testHardeningRegressions(TestContext $ctx, string $rootDir): void
    {
        $rm = new ReflectionMethod(MySqlDriver::class, 'bindMysqliParams');
        $ctx->assertTrue($rm->isPrivate(), 'MySqlDriver::bindMysqliParams exists');
        $src = (string) file_get_contents($rootDir . DIRECTORY_SEPARATOR . 'datadock.php');
        $start = $rm->getStartLine();
        $end = $rm->getEndLine();
        $lines = array_slice(explode("\n", $src), $start - 1, $end - $start + 1);
        $methodBody = implode("\n", $lines);
        $ctx->assertNotContains('max 20', $methodBody, 'MySqlDriver::bindMysqliParams has no 20-param cap');
        $ctx->assertContains('...$refs', $methodBody, 'MySqlDriver::bindMysqliParams unpacks reference array');

        $pgIdx = new ReflectionMethod(PostgresDriver::class, 'manageIndex');
        $pgLines = array_slice(explode("\n", $src), $pgIdx->getStartLine() - 1, $pgIdx->getEndLine() - $pgIdx->getStartLine() + 1);
        $pgBody = implode("\n", $pgLines);
        $ctx->assertNotContains("array_column(\$cols, 'column')", $pgBody, 'PostgresDriver::manageIndex handles string column arrays');

        $cfg = new ConfigResolver(self::defaultConfig($rootDir));
        $svc = new ChunkedImportService($cfg);
        $init = $svc->initJob('regression.sql');
        $limits = $cfg->getRuntimeLimits();
        $expectedMax = 1048576;
        if ((int) $limits['post_max_size'] > 0) {
            $expectedMax = min($expectedMax, (int) floor((int) $limits['post_max_size'] * 0.5));
        }
        if ((int) $limits['upload_max_filesize'] > 0) {
            $expectedMax = min($expectedMax, (int) floor((int) $limits['upload_max_filesize'] * 0.75));
        }
        $expectedMax = max(65536, $expectedMax);
        $ctx->assertSame($expectedMax, $init['chunk_size'], 'ChunkedImportService::initJob honors runtime limits');
        $svc->abortJob($init['job_id']);

        if (!extension_loaded('pdo_sqlite')) {
            return;
        }

        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'datadock-hardening-' . bin2hex(random_bytes(5));
        mkdir($tmpDir, 0755, true);
        try {
            $dbFile = $tmpDir . DIRECTORY_SEPARATOR . 'fk_and_import.sqlite';
            $pdo = new PDO('sqlite:' . $dbFile);
            $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
            $pdo->exec('CREATE TABLE users (id INTEGER PRIMARY KEY)');
            $pdo->exec('CREATE TABLE orgs (id INTEGER PRIMARY KEY)');
            $pdo->exec('CREATE TABLE memberships (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, org_id INTEGER NOT NULL)');
            $pdo = null;

            $driver = new SqliteDriver([
                'engine' => 'sqlite',
                'database' => $dbFile,
            ], new PathGuard($tmpDir));
            $driver->connect();
            try {
                $driver->manageForeignKey($dbFile, 'memberships', [
                    'action' => 'create',
                    'column' => 'org_id',
                    'ref_table' => 'orgs',
                    'ref_column' => 'id',
                    'on_delete' => 'RESTRICT',
                    'on_update' => 'CASCADE',
                ]);
                $fksAfterAdd = $driver->getTableForeignKeys($dbFile, 'memberships');
                $ctx->assertSame(2, count($fksAfterAdd), 'SqliteDriver::manageForeignKey preserves existing FK when adding second FK');

                $driver->manageForeignKey($dbFile, 'memberships', [
                    'action' => 'drop',
                    'column' => 'user_id',
                ]);
                $fksAfterDrop = $driver->getTableForeignKeys($dbFile, 'memberships');
                $ctx->assertSame(1, count($fksAfterDrop), 'SqliteDriver::manageForeignKey preserves remaining FK when dropping one FK');
                $ctx->assertSame('orgs', $fksAfterDrop[0]['referenced_table'], 'SqliteDriver::manageForeignKey kept orgs FK');

                $importInit = $svc->initJob('multi.sql');
                $sqlPayload = "CREATE TABLE imp_items (id INTEGER PRIMARY KEY, val TEXT);\n"
                    . "INSERT INTO imp_items (val) VALUES ('one');\n"
                    . "INSERT INTO imp_items (val) VALUES ('two');\n"
                    . "INSERT INTO imp_items (val) VALUES ('three');\n";
                $svc->appendChunk($importInit['job_id'], $sqlPayload);

                $step1 = $svc->executeStep($driver, $importInit['job_id'], ['time_budget_ms' => 0.0]);
                $ctx->assertFalse($step1['done'], 'ChunkedImportService::executeStep pauses mid-batch when time budget exceeded');
                $ctx->assertSame(1, $step1['statements_ok'], 'ChunkedImportService::executeStep executes 1 statement before pausing');

                $steps = 0;
                $last = $step1;
                while (!$last['done'] && $steps < 10) {
                    $last = $svc->executeStep($driver, $importInit['job_id'], ['time_budget_ms' => 0.0]);
                    $steps++;
                }
                $ctx->assertTrue($last['done'], 'ChunkedImportService::executeStep completes after resuming');
                $ctx->assertSame(4, $last['statements_ok'], 'ChunkedImportService::executeStep executes all 4 statements without drops');
                $rows = $driver->executeRawQuery('SELECT COUNT(*) AS cnt FROM imp_items')['rows'];
                $ctx->assertSame(3, (int) ($rows[0]['cnt'] ?? 0), 'ChunkedImportService inserted all 3 rows across resumed steps');
            } finally {
                $driver->close();
            }
        } finally {
            TestContext::removeTree($tmpDir);
        }

        // OS deduplication + MySqlDriver data_free/auto_increment exposure
        $ctx->assertSame('Linux', DataDockController::formatOsName('Linux', 'Linux'), 'formatOsName deduplicates identical release');
        $ctx->assertSame('Linux', DataDockController::formatOsName('Linux', 'linux'), 'formatOsName deduplicates case-insensitively');
        $ctx->assertSame('Linux 6.8.0', DataDockController::formatOsName('Linux', '6.8.0'), 'formatOsName appends distinct release');
        $ctx->assertSame(PHP_OS, DataDockController::formatOsName('', ''), 'formatOsName falls back to PHP_OS when empty');

        $rm = new ReflectionMethod(MySqlDriver::class, 'listTablesByType');
        $srcLines = file($rm->getFileName());
        $methodSrc = implode('', array_slice($srcLines, $rm->getStartLine() - 1, $rm->getEndLine() - $rm->getStartLine() + 1));
        $ctx->assertContains('COALESCE(DATA_FREE, 0) AS data_free', $methodSrc, 'MySqlDriver::listTablesByType selects data_free');
        $ctx->assertContains('AUTO_INCREMENT AS auto_increment', $methodSrc, 'MySqlDriver::listTablesByType selects auto_increment');
        $ctx->assertContains("'data_free' =>", $methodSrc, 'MySqlDriver::listTablesByType returns data_free key');
        $ctx->assertContains("'auto_increment' =>", $methodSrc, 'MySqlDriver::listTablesByType returns auto_increment key');

        // MariaDB COLUMN_DEFAULT normalization
        $ctx->assertSame(null, MySqlDriver::normalizeColumnDefault(null, true), 'normalizeColumnDefault preserves null for MariaDB');
        $ctx->assertSame(null, MySqlDriver::normalizeColumnDefault('NULL', true), 'normalizeColumnDefault maps MariaDB NULL string to null');
        $ctx->assertSame(null, MySqlDriver::normalizeColumnDefault('null', true), 'normalizeColumnDefault maps MariaDB lowercase null string to null');
        $ctx->assertSame('', MySqlDriver::normalizeColumnDefault("''", true), 'normalizeColumnDefault unquotes MariaDB empty string default');
        $ctx->assertSame('yes', MySqlDriver::normalizeColumnDefault("'yes'", true), 'normalizeColumnDefault unquotes MariaDB string default');
        $ctx->assertSame("it's", MySqlDriver::normalizeColumnDefault("'it''s'", true), 'normalizeColumnDefault unescapes doubled single quotes');
        $ctx->assertSame("it's\\path", MySqlDriver::normalizeColumnDefault("'it\\'s\\\\path'", true), 'normalizeColumnDefault unescapes backslash escapes');
        $ctx->assertSame('current_timestamp()', MySqlDriver::normalizeColumnDefault('current_timestamp()', true), 'normalizeColumnDefault keeps SQL expressions untouched');
        $ctx->assertSame("'yes'", MySqlDriver::normalizeColumnDefault("'yes'", false), 'normalizeColumnDefault leaves non-MariaDB strings unchanged');
        $ctx->assertSame('NULL', MySqlDriver::normalizeColumnDefault('NULL', false), 'normalizeColumnDefault leaves non-MariaDB NULL string unchanged');

        // MySqlDriver::alterTable() full column attributes, change_collation charset, and empty resolveTempDir() guard
        $addSql = MySqlDriver::buildAlterTableSql('wp_posts', [
            'op' => 'add_column',
            'column' => [
                'name' => 'post_views',
                'type' => 'BIGINT',
                'length' => '20',
                'unsigned' => true,
                'nullable' => false,
                'default' => '0',
                'comment' => "View's count",
                'after' => 'post_status',
            ],
        ]);
        $ctx->assertSame(
            "ALTER TABLE `wp_posts` ADD COLUMN `post_views` BIGINT(20) UNSIGNED NOT NULL DEFAULT 0 COMMENT 'View''s count' AFTER `post_status`",
            $addSql,
            'buildAlterTableSql add_column preserves length, UNSIGNED, NOT NULL, DEFAULT, COMMENT, and AFTER'
        );

        $inlineUnsignedSql = MySqlDriver::buildAlterTableSql('wp_posts', [
            'op' => 'modify_column',
            'column' => [
                'name' => 'post_author',
                'type' => 'BIGINT UNSIGNED',
                'length' => '20',
                'nullable' => false,
                'default' => '0',
            ],
        ]);
        $ctx->assertSame(
            'ALTER TABLE `wp_posts` MODIFY COLUMN `post_author` BIGINT(20) UNSIGNED NOT NULL DEFAULT 0',
            $inlineUnsignedSql,
            'buildAlterTableSql injects length after leading base type token before UNSIGNED'
        );

        $colsRm = new ReflectionMethod(MySqlDriver::class, 'getTableColumns');
        $colsSrc = implode('', array_slice(file($colsRm->getFileName()), $colsRm->getStartLine() - 1, $colsRm->getEndLine() - $colsRm->getStartLine() + 1));
        $ctx->assertContains('COLUMN_COMMENT AS comment', $colsSrc, 'MySqlDriver::getTableColumns selects COLUMN_COMMENT');
        $ctx->assertContains("'comment' =>", $colsSrc, 'MySqlDriver::getTableColumns returns comment key');

        $modSql = MySqlDriver::buildAlterTableSql('wp_posts', [
            'op' => 'modify_column',
            'column' => [
                'name' => 'updated_at',
                'type' => 'TIMESTAMP',
                'nullable' => true,
                'default' => 'CURRENT_TIMESTAMP',
                'on_update' => true,
                'first' => true,
            ],
        ]);
        $ctx->assertSame(
            'ALTER TABLE `wp_posts` MODIFY COLUMN `updated_at` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP FIRST',
            $modSql,
            'buildAlterTableSql modify_column preserves NULL, DEFAULT CURRENT_TIMESTAMP, ON UPDATE CURRENT_TIMESTAMP, and FIRST'
        );

        $aiSql = MySqlDriver::buildAlterTableSql('wp_posts', [
            'op' => 'modify_column',
            'column' => [
                'name' => 'ID',
                'type' => 'BIGINT(20)',
                'unsigned' => true,
                'nullable' => false,
                'auto_increment' => true,
                'default' => '',
            ],
        ]);
        $ctx->assertSame(
            'ALTER TABLE `wp_posts` MODIFY COLUMN `ID` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT',
            $aiSql,
            'buildAlterTableSql modify_column preserves AUTO_INCREMENT and skips unset empty default'
        );

        $emptyDefSql = MySqlDriver::buildAlterTableSql('wp_posts', [
            'op' => 'modify_column',
            'column' => [
                'name' => 'post_title',
                'type' => 'TEXT',
                'nullable' => false,
                'default' => '',
                'default_empty_string' => true,
            ],
        ]);
        $ctx->assertSame(
            "ALTER TABLE `wp_posts` MODIFY COLUMN `post_title` TEXT NOT NULL DEFAULT ''",
            $emptyDefSql,
            'buildAlterTableSql modify_column emits explicit empty string default when flagged'
        );

        $renameSql = MySqlDriver::buildAlterTableSql('wp_posts', [
            'op' => 'rename_column',
            'from' => 'old`col',
            'to' => 'new_col',
        ]);
        $ctx->assertSame(
            'ALTER TABLE `wp_posts` RENAME COLUMN `old``col` TO `new_col`',
            $renameSql,
            'buildAlterTableSql rename_column validates and quotes identifiers'
        );

        $ctx->assertSame(
            'ALTER TABLE `wp_posts` CONVERT TO CHARACTER SET latin1 COLLATE latin1_swedish_ci',
            MySqlDriver::buildChangeCollationSql('wp_posts', 'latin1_swedish_ci'),
            'buildChangeCollationSql extracts latin1 charset from collation'
        );
        $ctx->assertSame(
            'ALTER TABLE `wp_posts` CONVERT TO CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci',
            MySqlDriver::buildChangeCollationSql('wp_posts', 'utf8mb3_general_ci'),
            'buildChangeCollationSql extracts utf8mb3 charset from collation'
        );
        $ctx->assertSame(
            'ALTER TABLE `wp_posts` CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci',
            MySqlDriver::buildChangeCollationSql('wp_posts', 'utf8mb4_unicode_ci'),
            'buildChangeCollationSql handles utf8mb4 collation'
        );
        $ctx->assertThrows(function (): void {
            MySqlDriver::buildChangeCollationSql('wp_posts', 'bad collation!');
        }, 'buildChangeCollationSql rejects invalid collation');

        // Empty resolveTempDir() guard tested in isolated PHP subprocess with read-only dir + open_basedir
        $roDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'datadock-ro-tmp-' . bin2hex(random_bytes(5));
        mkdir($roDir, 0755, true);
        $roDatadock = $roDir . DIRECTORY_SEPARATOR . 'datadock.php';
        copy($rootDir . DIRECTORY_SEPARATOR . 'datadock.php', $roDatadock);
        chmod($roDir, 0555);
        try {
            $probeCode = 'require ' . var_export($roDatadock, true) . '; '
                . '$cfg = new ConfigResolver(["TEMP_DIR" => ""]); '
                . 'if ($cfg->resolveTempDir() !== "") { exit(11); } '
                . '$imp = new ChunkedImportService($cfg); '
                . 'try { $imp->initJob("t.sql"); exit(12); } catch (RuntimeException $e) { '
                . 'if (strpos($e->getMessage(), "No writable temporary directory") === false) { exit(13); } } '
                . 'if (class_exists("ZipArchive") && extension_loaded("pdo_sqlite")) { '
                . '$exp = new StreamingExportService($cfg); '
                . '$drv = new SqliteDriver(["engine" => "sqlite", "database" => ":memory:"], new PathGuard(' . var_export($roDir, true) . ')); '
                . 'try { $exp->streamExport($drv, "mem", [], ["compression" => "zip"]); exit(14); } catch (RuntimeException $e) { '
                . 'if (strpos($e->getMessage(), "No writable temporary directory") === false) { exit(15); } } } '
                . 'echo "OK";';
            $proc = proc_open(
                [PHP_BINARY, '-d', 'open_basedir=' . $roDir, '-r', $probeCode],
                [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
                $pipes
            );
            $ctx->assertTrue(is_resource($proc), 'spawned isolated subprocess for empty resolveTempDir() check');
            if (is_resource($proc)) {
                fclose($pipes[0]);
                $stdout = stream_get_contents($pipes[1]);
                fclose($pipes[1]);
                fclose($pipes[2]);
                $code = proc_close($proc);
                $ctx->assertSame(0, $code, 'empty resolveTempDir() subprocess exited cleanly');
                $ctx->assertSame('OK', trim((string) $stdout), 'ChunkedImportService and StreamingExportService throw RuntimeException when resolveTempDir() is empty');
            }
        } finally {
            chmod($roDir, 0755);
            TestContext::removeTree($roDir);
        }
    }
}
