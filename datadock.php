<?php
declare(strict_types=1);

/**
 * DataDock — Single-File Zero-Dependency Database Management Tool.
 *
 * PHP 7.4+ through 8.x+ compatible. Shared-hosting anti-malware & WAF compliant.
 */

$CONFIG = [
    'APP_AUTH_ENABLED' => true,
    'SQLITE_ENABLED' => true,
    'SQLITE_ROOT_DIR' => __DIR__,
    'LOCAL_IMPORT_ENABLED' => false,
    'IMPORT_ROOT_DIR' => __DIR__,
    'TIMEZONE' => 'UTC',
    'TEMP_DIR' => '',
];

/**
 * Resolves configuration, server-side environment overrides, and PHP runtime limits.
 */
final class ConfigResolver
{
    /** @var array */
    private array $config;

    /**
     * @param array $config
     */
    public function __construct(array $config)
    {
        $this->config = $config;
    }

    public function isAppAuthEnabled(): bool
    {
        $env = getenv('DATADOCK_APP_AUTH');
        if ($env === '0') {
            return false;
        }
        return (bool) ($this->config['APP_AUTH_ENABLED'] ?? true);
    }

    public function isSqliteEnabled(): bool
    {
        $env = getenv('DATADOCK_SQLITE_ENABLED');
        if ($env === '0') {
            return false;
        }
        return (bool) ($this->config['SQLITE_ENABLED'] ?? true);
    }

    public function isLocalImportEnabled(): bool
    {
        $env = getenv('DATADOCK_LOCAL_IMPORT_ENABLED');
        if (is_string($env) && trim($env) !== '') {
            $norm = strtolower(trim($env));
            if ($norm === '1' || $norm === 'true' || $norm === 'yes' || $norm === 'on') {
                return true;
            }
            if ($norm === '0' || $norm === 'false' || $norm === 'no' || $norm === 'off') {
                return false;
            }
        }
        return (bool) ($this->config['LOCAL_IMPORT_ENABLED'] ?? false);
    }

    public function getSqliteRootDir(): string
    {
        $env = getenv('DATADOCK_SQLITE_ROOT');
        if (is_string($env) && trim($env) !== '') {
            return trim($env);
        }
        $dir = (string) ($this->config['SQLITE_ROOT_DIR'] ?? __DIR__);
        return $dir !== '' ? $dir : __DIR__;
    }

    public function getImportRootDir(): string
    {
        $env = getenv('DATADOCK_LOCAL_IMPORT_DIR');
        if (is_string($env) && trim($env) !== '') {
            return trim($env);
        }
        $dir = (string) ($this->config['IMPORT_ROOT_DIR'] ?? __DIR__);
        return $dir !== '' ? $dir : __DIR__;
    }

    public function getTimezone(): string
    {
        $env = getenv('DATADOCK_TIMEZONE');
        if (is_string($env) && trim($env) !== '') {
            return trim($env);
        }
        $tz = (string) ($this->config['TIMEZONE'] ?? 'UTC');
        return $tz !== '' ? $tz : 'UTC';
    }

    public function getSsoSecret(): string
    {
        $envSecret = getenv('DATADOCK_SSO_SECRET');
        if (is_string($envSecret) && trim($envSecret) !== '') {
            return trim($envSecret);
        }
        $cfgSecret = (string) ($this->config['SSO_SECRET'] ?? '');
        if (trim($cfgSecret) !== '') {
            return trim($cfgSecret);
        }
        $envFile = getenv('DATADOCK_SSO_SECRET_FILE');
        $filePath = is_string($envFile) && trim($envFile) !== ''
            ? trim($envFile)
            : trim((string) ($this->config['SSO_SECRET_FILE'] ?? ''));
        if ($filePath !== '' && is_file($filePath) && is_readable($filePath)) {
            $raw = @file_get_contents($filePath);
            if (is_string($raw) && trim($raw) !== '') {
                return trim($raw);
            }
        }
        return '';
    }

    public function parseIniBytes(string $value): int
    {
        $trimmed = trim($value);
        if ($trimmed === '') {
            return 0;
        }
        if ($trimmed === '-1') {
            return -1;
        }

        $unit = strtolower(substr($trimmed, -1));
        $number = (int) $trimmed;
        switch ($unit) {
            case 'g':
                return $number * 1024 * 1024 * 1024;
            case 'm':
                return $number * 1024 * 1024;
            case 'k':
                return $number * 1024;
            default:
                return $number;
        }
    }

    public function isAllowedByOpenBasedir(string $path): bool
    {
        $openBasedir = (string) ini_get('open_basedir');
        if ($openBasedir === '') {
            return true;
        }

        $realTarget = realpath($path);
        $checkPath = $realTarget !== false ? $realTarget : $path;
        $roots = explode(PATH_SEPARATOR, $openBasedir);
        foreach ($roots as $root) {
            $root = trim($root);
            if ($root === '') {
                continue;
            }
            $realRoot = realpath($root);
            $normalizedRoot = $realRoot !== false ? $realRoot : rtrim($root, DIRECTORY_SEPARATOR);
            if ($normalizedRoot === DIRECTORY_SEPARATOR) {
                return true;
            }
            if (
                $checkPath === $normalizedRoot
                || strpos($checkPath, $normalizedRoot . DIRECTORY_SEPARATOR) === 0
            ) {
                return true;
            }
        }

        return false;
    }

    public function resolveTempDir(): string
    {
        $candidates = [];
        $configured = trim((string) ($this->config['TEMP_DIR'] ?? ''));
        if ($configured !== '') {
            $candidates[] = $configured;
        }
        $sysTmp = sys_get_temp_dir();
        if ($sysTmp !== '') {
            $candidates[] = $sysTmp;
        }
        $candidates[] = __DIR__;

        foreach ($candidates as $candidate) {
            $real = realpath($candidate);
            if ($real === false || !is_dir($real)) {
                continue;
            }
            if (!$this->isAllowedByOpenBasedir($real)) {
                continue;
            }
            if (is_writable($real)) {
                return $real;
            }
        }

        return '';
    }

    /**
     * @return array
     */
    public function getRuntimeLimits(): array
    {
        $uploadRaw = (string) ini_get('upload_max_filesize');
        $postRaw = (string) ini_get('post_max_size');
        $memoryRaw = (string) ini_get('memory_limit');

        return [
            'upload_max_filesize' => $this->parseIniBytes($uploadRaw),
            'upload_max_filesize_raw' => $uploadRaw,
            'post_max_size' => $this->parseIniBytes($postRaw),
            'post_max_size_raw' => $postRaw,
            'memory_limit' => $this->parseIniBytes($memoryRaw),
            'memory_limit_raw' => $memoryRaw,
            'max_execution_time' => (int) ini_get('max_execution_time'),
            'max_input_vars' => (int) ini_get('max_input_vars'),
            'open_basedir' => (string) ini_get('open_basedir'),
            'temp_dir' => $this->resolveTempDir(),
            'extensions' => [
                'mysqli' => extension_loaded('mysqli'),
                'pdo_mysql' => extension_loaded('pdo_mysql'),
                'pdo_pgsql' => extension_loaded('pdo_pgsql'),
                'pdo_sqlite' => extension_loaded('pdo_sqlite'),
                'openssl' => extension_loaded('openssl'),
                'zip' => class_exists('ZipArchive'),
                'zlib' => extension_loaded('zlib'),
                'mbstring' => extension_loaded('mbstring'),
            ],
        ];
    }
}

/**
 * Root-jails SQLite database paths, local imports, and archive entries.
 */
final class PathGuard
{
    private const AUTH_FILENAME = '.datadock-auth.php';

    private string $rootDir;

    public function __construct(string $rootDir)
    {
        $real = realpath($rootDir);
        if ($real === false || !is_dir($real)) {
            throw new InvalidArgumentException('Invalid PathGuard root directory.');
        }
        $this->rootDir = $real === DIRECTORY_SEPARATOR
            ? DIRECTORY_SEPARATOR
            : rtrim($real, DIRECTORY_SEPARATOR);
    }

    public function getRootDir(): string
    {
        return $this->rootDir;
    }

    public function isValidBasename(string $name): bool
    {
        if ($name === '' || $name === '.' || $name === '..') {
            return false;
        }
        if (
            strpos($name, '/') !== false
            || strpos($name, '\\') !== false
            || strpos($name, "\0") !== false
        ) {
            return false;
        }
        return true;
    }

    public function isProtectedFile(string $path): bool
    {
        if (strpos($path, "\0") !== false) {
            return true;
        }
        $base = basename($path);
        if ($base === self::AUTH_FILENAME) {
            return true;
        }
        $realSelf = realpath(__FILE__);
        $realPath = realpath($path);
        if ($realSelf !== false && $realPath !== false && $realPath === $realSelf) {
            return true;
        }
        $selfDir = dirname(__FILE__);
        $targetDir = dirname($path);
        $realTargetDir = realpath($targetDir);
        if (
            $realSelf !== false
            && $realTargetDir !== false
            && $realTargetDir === $selfDir
            && $base === basename(__FILE__)
        ) {
            return true;
        }
        return false;
    }

    public function isWithinRoot(string $path): bool
    {
        if ($path === '' || strpos($path, "\0") !== false) {
            return false;
        }

        $real = realpath($path);
        if ($real !== false) {
            return $this->matchesRootPrefix($real);
        }

        $parent = dirname($path);
        $base = basename($path);
        if (!$this->isValidBasename($base)) {
            return false;
        }

        $realParent = realpath($parent);
        if ($realParent === false || !is_dir($realParent)) {
            return false;
        }

        return $this->matchesRootPrefix($realParent);
    }

    public function resolveExisting(string $path): string
    {
        $candidate = $this->toCandidatePath($path);
        if ($this->isProtectedFile($candidate)) {
            throw new InvalidArgumentException('Access to protected file is denied.');
        }
        $real = realpath($candidate);
        if ($real === false) {
            throw new InvalidArgumentException('Target path does not exist.');
        }
        if (!$this->matchesRootPrefix($real)) {
            throw new InvalidArgumentException('Path escapes allowed root directory.');
        }
        return $real;
    }

    public function resolveTarget(string $path): string
    {
        $candidate = $this->toCandidatePath($path);
        if ($this->isProtectedFile($candidate)) {
            throw new InvalidArgumentException('Access to protected file is denied.');
        }

        $real = realpath($candidate);
        if ($real !== false) {
            if (!$this->matchesRootPrefix($real)) {
                throw new InvalidArgumentException('Path escapes allowed root directory.');
            }
            return $real;
        }

        $base = basename($candidate);
        if (!$this->isValidBasename($base)) {
            throw new InvalidArgumentException('Invalid target filename.');
        }

        $realParent = realpath(dirname($candidate));
        if ($realParent === false || !is_dir($realParent) || !$this->matchesRootPrefix($realParent)) {
            throw new InvalidArgumentException('Parent directory escapes allowed root directory.');
        }

        return ($realParent === DIRECTORY_SEPARATOR ? '' : $realParent) . DIRECTORY_SEPARATOR . $base;
    }

    public static function isSafeZipEntry(string $entryName): bool
    {
        if ($entryName === '' || strpos($entryName, "\0") !== false) {
            return false;
        }
        if ($entryName[0] === '/' || $entryName[0] === '\\') {
            return false;
        }
        if (strpos($entryName, '\\') !== false) {
            return false;
        }
        if (preg_match('/^[A-Za-z]:/', $entryName) === 1) {
            return false;
        }

        $segments = explode('/', rtrim($entryName, '/'));
        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') {
                return false;
            }
        }
        return true;
    }

    private function toCandidatePath(string $path): string
    {
        if ($path === '' || strpos($path, "\0") !== false) {
            throw new InvalidArgumentException('Invalid path.');
        }
        if ($path[0] === '/') {
            return $path;
        }
        if (preg_match('/^[A-Za-z]:[\\\\\\/]/', $path) === 1) {
            return $path;
        }
        return ($this->rootDir === DIRECTORY_SEPARATOR ? '' : $this->rootDir) . DIRECTORY_SEPARATOR . $path;
    }

    private function matchesRootPrefix(string $canonicalPath): bool
    {
        if ($this->rootDir === DIRECTORY_SEPARATOR) {
            return strpos($canonicalPath, DIRECTORY_SEPARATOR) === 0;
        }
        return $canonicalPath === $this->rootDir
            || strpos($canonicalPath, $this->rootDir . DIRECTORY_SEPARATOR) === 0;
    }
}

/**
 * Hybrid authentication gate, hardened session lifecycle, and CSRF validation.
 */
final class AuthManager
{
    public const MAX_ATTEMPTS = 5;
    public const LOCKOUT_SECONDS = 300;
    public const MIN_PASSWORD_LENGTH = 8;
    public const REMEMBER_LIFETIME_SECONDS = 604800;
    private const SESSION_COOKIE = 'DD_SESSID';
    private const SESSION_ROTATE_SECONDS = 1800;
    private const AUTH_HEADER = "<?php http_response_code(403); exit; ?>\n";

    private ConfigResolver $config;
    private string $authFilePath;

    public function __construct(ConfigResolver $config, ?string $authFilePath = null)
    {
        $this->config = $config;
        $this->authFilePath = $authFilePath !== null && $authFilePath !== ''
            ? $authFilePath
            : __DIR__ . DIRECTORY_SEPARATOR . '.datadock-auth.php';
    }

    public function isAppAuthEnabled(): bool
    {
        return $this->config->isAppAuthEnabled();
    }

    public function getAuthFilePath(): string
    {
        return $this->authFilePath;
    }

    public function needsSetup(): bool
    {
        if (!$this->isAppAuthEnabled()) {
            return false;
        }
        return !is_file($this->authFilePath);
    }

    public function setup(string $password, string $confirm): void
    {
        if (!$this->isAppAuthEnabled()) {
            throw new RuntimeException('App authentication is disabled.');
        }
        if (!$this->needsSetup()) {
            throw new RuntimeException('Initial setup has already been completed.');
        }
        $this->assertValidPasswordPair($password, $confirm);

        $hash = password_hash($password, PASSWORD_BCRYPT);
        if ($hash === '') {
            throw new RuntimeException('Unable to hash password.');
        }

        $this->writeAuthState([
            'hash' => $hash,
            'failed_attempts' => 0,
            'lockout_until' => 0,
        ]);
    }

    /**
     * @return array{ok: bool, error: ?string, retry_after: int}
     */
    public function verifyLogin(string $password): array
    {
        if (!$this->isAppAuthEnabled()) {
            return ['ok' => true, 'error' => null, 'retry_after' => 0];
        }
        if (!is_file($this->authFilePath)) {
            return ['ok' => false, 'error' => 'Initial setup required.', 'retry_after' => 0];
        }

        $fp = fopen($this->authFilePath, 'c+b');
        if ($fp === false) {
            throw new RuntimeException('Unable to open auth file.');
        }

        try {
            if (!flock($fp, LOCK_EX)) {
                throw new RuntimeException('Unable to lock auth file.');
            }

            $state = $this->readStateFromHandle($fp);
            $now = time();
            $lockoutUntil = (int) ($state['lockout_until'] ?? 0);
            if ($lockoutUntil > 0 && $lockoutUntil <= $now) {
                $state['failed_attempts'] = 0;
                $state['lockout_until'] = 0;
                $lockoutUntil = 0;
            }
            if ($lockoutUntil > $now) {
                $retryAfter = $lockoutUntil - $now;
                return [
                    'ok' => false,
                    'error' => 'Too many failed attempts. Try again later.',
                    'retry_after' => $retryAfter,
                ];
            }

            $hash = (string) ($state['hash'] ?? '');
            if ($hash !== '' && password_verify($password, $hash)) {
                $state['failed_attempts'] = 0;
                $state['lockout_until'] = 0;
                $this->writeStateToHandle($fp, $state);
                return ['ok' => true, 'error' => null, 'retry_after' => 0];
            }

            $attempts = ((int) ($state['failed_attempts'] ?? 0)) + 1;
            $state['failed_attempts'] = $attempts;
            $retryAfter = 0;
            if ($attempts >= self::MAX_ATTEMPTS) {
                $state['lockout_until'] = $now + self::LOCKOUT_SECONDS;
                $retryAfter = self::LOCKOUT_SECONDS;
            }
            $this->writeStateToHandle($fp, $state);

            return [
                'ok' => false,
                'error' => $retryAfter > 0
                    ? 'Too many failed attempts. Account locked for 300 seconds.'
                    : 'Invalid password.',
                'retry_after' => $retryAfter,
            ];
        } finally {
            flock($fp, LOCK_UN);
            fclose($fp);
        }
    }

    public function changePassword(string $currentPassword, string $newPassword, string $confirm): void
    {
        if (!$this->isAppAuthEnabled()) {
            throw new RuntimeException('App authentication is disabled.');
        }
        if ($this->needsSetup()) {
            throw new RuntimeException('Initial setup required.');
        }
        $this->assertValidPasswordPair($newPassword, $confirm);

        $fp = fopen($this->authFilePath, 'c+b');
        if ($fp === false) {
            throw new RuntimeException('Unable to open auth file.');
        }

        try {
            if (!flock($fp, LOCK_EX)) {
                throw new RuntimeException('Unable to lock auth file.');
            }
            $state = $this->readStateFromHandle($fp);
            $hash = (string) ($state['hash'] ?? '');
            if ($hash === '' || !password_verify($currentPassword, $hash)) {
                throw new InvalidArgumentException('Current password is incorrect.');
            }
            $newHash = password_hash($newPassword, PASSWORD_BCRYPT);
            if ($newHash === '') {
                throw new RuntimeException('Unable to hash password.');
            }
            $state['hash'] = $newHash;
            $state['failed_attempts'] = 0;
            $state['lockout_until'] = 0;
            $this->writeStateToHandle($fp, $state);
        } finally {
            flock($fp, LOCK_UN);
            fclose($fp);
        }
    }

    public function startSession(bool $isHttps = false): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            if (PHP_SAPI !== 'cli' && !headers_sent()) {
                ini_set('session.use_strict_mode', '1');
                ini_set('session.use_only_cookies', '1');
                ini_set('session.gc_maxlifetime', (string) self::REMEMBER_LIFETIME_SECONDS);
                session_name(self::SESSION_COOKIE);
                session_set_cookie_params([
                    'lifetime' => 0,
                    'path' => '/',
                    'secure' => $isHttps,
                    'httponly' => true,
                    'samesite' => 'Lax',
                ]);
                session_start();
            } else {
                if (!isset($_SESSION) || !is_array($_SESSION)) {
                    $_SESSION = [];
                }
            }
        }

        if (!isset($_SESSION['dd_csrf']) || !is_string($_SESSION['dd_csrf']) || strlen($_SESSION['dd_csrf']) !== 64) {
            $_SESSION['dd_csrf'] = bin2hex(random_bytes(32));
        }

        $now = time();
        $remember = ($_SESSION['dd_remember'] ?? false) === true;
        $lastRotated = (int) ($_SESSION['dd_last_rotated_at'] ?? 0);
        if ($lastRotated === 0) {
            $_SESSION['dd_last_rotated_at'] = $now;
        } elseif (($now - $lastRotated) >= self::SESSION_ROTATE_SECONDS) {
            if (session_status() === PHP_SESSION_ACTIVE && PHP_SAPI !== 'cli' && !headers_sent()) {
                if ($remember) {
                    ini_set('session.gc_maxlifetime', (string) self::REMEMBER_LIFETIME_SECONDS);
                }
                session_regenerate_id(true);
            }
            $_SESSION['dd_last_rotated_at'] = $now;
        }
        if ($remember && session_status() === PHP_SESSION_ACTIVE && PHP_SAPI !== 'cli' && !headers_sent()) {
            ini_set('session.gc_maxlifetime', (string) self::REMEMBER_LIFETIME_SECONDS);
            $this->issueSessionCookie($isHttps, self::REMEMBER_LIFETIME_SECONDS);
        }
    }

    public function markAuthenticated(bool $remember = false, bool $isHttps = false): void
    {
        if (session_status() === PHP_SESSION_ACTIVE && PHP_SAPI !== 'cli' && !headers_sent()) {
            if ($remember) {
                ini_set('session.gc_maxlifetime', (string) self::REMEMBER_LIFETIME_SECONDS);
            }
            session_regenerate_id(true);
            if ($remember) {
                $this->issueSessionCookie($isHttps, self::REMEMBER_LIFETIME_SECONDS);
            }
        }
        $_SESSION['dd_authenticated'] = true;
        $_SESSION['dd_remember'] = $remember;
        $_SESSION['dd_last_rotated_at'] = time();
    }

    private function issueSessionCookie(bool $isHttps, int $lifetimeSeconds): void
    {
        $sid = session_id();
        if ($sid === '') {
            return;
        }
        setcookie(self::SESSION_COOKIE, $sid, [
            'expires' => $lifetimeSeconds > 0 ? time() + $lifetimeSeconds : 0,
            'path' => '/',
            'secure' => $isHttps,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    public function isAuthenticated(): bool
    {
        if (!$this->isAppAuthEnabled()) {
            return true;
        }
        return ($_SESSION['dd_authenticated'] ?? false) === true;
    }

    public function logout(): void
    {
        $_SESSION = [];
        unset($_COOKIE[self::SESSION_COOKIE], $_COOKIE[CredentialVault::KEY_COOKIE]);
        if (session_status() === PHP_SESSION_ACTIVE && PHP_SAPI !== 'cli' && !headers_sent()) {
            $params = session_get_cookie_params();
            $expired = [
                'expires' => time() - 3600,
                'path' => (string) ($params['path'] ?? '/'),
                'secure' => (bool) ($params['secure'] ?? false),
                'httponly' => true,
                'samesite' => 'Lax',
            ];
            setcookie(self::SESSION_COOKIE, '', $expired);
            setcookie(CredentialVault::KEY_COOKIE, '', $expired);
            session_destroy();
        }
    }

    public function getCsrfToken(): string
    {
        $token = $_SESSION['dd_csrf'] ?? '';
        if (!is_string($token) || strlen($token) !== 64) {
            $token = bin2hex(random_bytes(32));
            $_SESSION['dd_csrf'] = $token;
        }
        return $token;
    }

    public function validateCsrf(?string $token): bool
    {
        if ($token === null || $token === '') {
            return false;
        }
        return hash_equals($this->getCsrfToken(), $token);
    }

    private function assertValidPasswordPair(string $password, string $confirm): void
    {
        if (strlen($password) < self::MIN_PASSWORD_LENGTH) {
            throw new InvalidArgumentException('Password must be at least 8 characters.');
        }
        if (!hash_equals($password, $confirm)) {
            throw new InvalidArgumentException('Password confirmation does not match.');
        }
    }

    /**
     * @param array $state
     */
    private function writeAuthState(array $state): void
    {
        $fp = fopen($this->authFilePath, 'c+b');
        if ($fp === false) {
            throw new RuntimeException('Unable to create auth file.');
        }
        try {
            if (!flock($fp, LOCK_EX)) {
                throw new RuntimeException('Unable to lock auth file.');
            }
            $this->writeStateToHandle($fp, $state);
        } finally {
            flock($fp, LOCK_UN);
            fclose($fp);
        }
        @chmod($this->authFilePath, 0600);
    }

    /**
     * @param resource $fp
     * @return array
     */
    private function readStateFromHandle($fp): array
    {
        rewind($fp);
        $raw = stream_get_contents($fp);
        if ($raw === false || $raw === '') {
            return [];
        }
        $lines = explode("\n", str_replace("\r\n", "\n", $raw));
        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || strpos($trimmed, '<?php') === 0) {
                continue;
            }
            $decoded = json_decode($trimmed, true);
            if (is_array($decoded)) {
                return $decoded;
            }
        }
        return [];
    }

    /**
     * @param resource $fp
     * @param array $state
     */
    private function writeStateToHandle($fp, array $state): void
    {
        $encoded = json_encode($state, JSON_UNESCAPED_SLASHES);
        if ($encoded === false) {
            throw new RuntimeException('Failed to encode auth state.');
        }
        rewind($fp);
        ftruncate($fp, 0);
        fwrite($fp, self::AUTH_HEADER . $encoded . "\n");
        fflush($fp);
    }
}

/**
 * Split-key encrypted credential storage for database connection profiles.
 */
final class CredentialVault
{
    public const KEY_COOKIE = 'DD_KEY';
    private const CIPHER = 'aes-256-gcm';

    public function ensureKeyCookie(bool $isHttps = false, bool $remember = false): string
    {
        $existing = (string) ($_COOKIE[self::KEY_COOKIE] ?? '');
        $hexKey = $this->isValidHexKey($existing) ? $existing : bin2hex(random_bytes(32));
        $_COOKIE[self::KEY_COOKIE] = $hexKey;
        if ((!$this->isValidHexKey($existing) || $remember) && PHP_SAPI !== 'cli' && !headers_sent()) {
            setcookie(self::KEY_COOKIE, $hexKey, [
                'expires' => $remember ? time() + AuthManager::REMEMBER_LIFETIME_SECONDS : 0,
                'path' => '/',
                'secure' => $isHttps,
                'httponly' => true,
                'samesite' => 'Lax',
            ]);
        }
        return $hexKey;
    }

    public function encrypt(string $plaintext, ?string $hexKey = null): string
    {
        $key = $this->resolveBinaryKey($hexKey);

        if ($this->supportsAesGcm()) {
            $iv = random_bytes(12);
            $tag = '';
            $ciphertext = openssl_encrypt($plaintext, self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
            if ($ciphertext === false || strlen($tag) !== 16) {
                throw new RuntimeException('Credential encryption failed.');
            }
            return 'gcm:' . bin2hex($iv) . ':' . bin2hex($tag) . ':' . bin2hex($ciphertext);
        }

        $nonce = random_bytes(16);
        $ciphertext = $this->xorKeystream($plaintext, $key, $nonce);
        $mac = hash_hmac('sha256', 'hmac:' . $nonce . $ciphertext, $key, true);
        return 'hmac:' . bin2hex($nonce) . ':' . bin2hex($mac) . ':' . bin2hex($ciphertext);
    }

    public function decrypt(string $payload, ?string $hexKey = null): string
    {
        $key = $this->resolveBinaryKey($hexKey);
        $parts = explode(':', $payload);
        if (count($parts) !== 4) {
            throw new RuntimeException('Malformed encrypted credential payload.');
        }

        $mode = $parts[0];
        foreach ([$parts[1], $parts[2], $parts[3]] as $hexPart) {
            if (($hexPart !== '' && !ctype_xdigit($hexPart)) || strlen($hexPart) % 2 !== 0) {
                throw new RuntimeException('Corrupted hex encoding in credential payload.');
            }
        }
        $ivOrNonce = hex2bin($parts[1]);
        $tagOrMac = hex2bin($parts[2]);
        $ciphertext = hex2bin($parts[3]);
        if ($ivOrNonce === false || $tagOrMac === false || $ciphertext === false) {
            throw new RuntimeException('Corrupted hex encoding in credential payload.');
        }

        switch ($mode) {
            case 'gcm':
                if (!$this->supportsAesGcm()) {
                    throw new RuntimeException('OpenSSL AES-256-GCM is unavailable.');
                }
                if (strlen($ivOrNonce) !== 12 || strlen($tagOrMac) !== 16) {
                    throw new RuntimeException('Invalid GCM metadata length.');
                }
                $plaintext = openssl_decrypt($ciphertext, self::CIPHER, $key, OPENSSL_RAW_DATA, $ivOrNonce, $tagOrMac);
                if ($plaintext === false) {
                    throw new RuntimeException('Credential authentication failed.');
                }
                return $plaintext;

            case 'hmac':
                if (strlen($ivOrNonce) !== 16 || strlen($tagOrMac) !== 32) {
                    throw new RuntimeException('Invalid HMAC metadata length.');
                }
                $expectedMac = hash_hmac('sha256', 'hmac:' . $ivOrNonce . $ciphertext, $key, true);
                if (!hash_equals($expectedMac, $tagOrMac)) {
                    throw new RuntimeException('Credential integrity check failed.');
                }
                return $this->xorKeystream($ciphertext, $key, $ivOrNonce);

            default:
                throw new RuntimeException('Unsupported credential cipher mode.');
        }
    }

    /**
     * @param array $profile
     */
    public function storeConnection(string $id, array $profile, string $password, bool $isHttps = false): void
    {
        $hexKey = $this->ensureKeyCookie($isHttps);
        if (!isset($_SESSION['dd_connections']) || !is_array($_SESSION['dd_connections'])) {
            $_SESSION['dd_connections'] = [];
        }
        $profile['encrypted_password'] = $this->encrypt($password, $hexKey);
        $_SESSION['dd_connections'][$id] = $profile;
    }

    public function getConnectionPassword(string $id): string
    {
        $connections = $_SESSION['dd_connections'] ?? [];
        if (!is_array($connections) || !isset($connections[$id]) || !is_array($connections[$id])) {
            throw new RuntimeException('Connection profile not found.');
        }
        $encrypted = (string) ($connections[$id]['encrypted_password'] ?? '');
        if ($encrypted === '') {
            return '';
        }
        return $this->decrypt($encrypted);
    }

    /**
     * @return array<string, array>
     */
    public function listConnections(): array
    {
        $connections = $_SESSION['dd_connections'] ?? [];
        if (!is_array($connections)) {
            return [];
        }
        $safe = [];
        foreach ($connections as $id => $profile) {
            if (!is_array($profile)) {
                continue;
            }
            unset($profile['encrypted_password']);
            $safe[(string) $id] = $profile;
        }
        return $safe;
    }

    public function removeConnection(string $id): void
    {
        if (isset($_SESSION['dd_connections']) && is_array($_SESSION['dd_connections'])) {
            unset($_SESSION['dd_connections'][$id]);
        }
    }

    private function isValidHexKey(string $hex): bool
    {
        return strlen($hex) === 64 && ctype_xdigit($hex);
    }

    private function resolveBinaryKey(?string $hexKey): string
    {
        $candidate = $hexKey !== null ? $hexKey : (string) ($_COOKIE[self::KEY_COOKIE] ?? '');
        if (!$this->isValidHexKey($candidate)) {
            throw new RuntimeException('Missing or invalid DD_KEY encryption cookie.');
        }
        $bin = hex2bin($candidate);
        if ($bin === false || strlen($bin) !== 32) {
            throw new RuntimeException('Invalid binary encryption key.');
        }
        return $bin;
    }

    private function supportsAesGcm(): bool
    {
        return function_exists('openssl_encrypt')
            && function_exists('openssl_decrypt')
            && in_array(self::CIPHER, openssl_get_cipher_methods(), true);
    }

    private function xorKeystream(string $data, string $key, string $nonce): string
    {
        $length = strlen($data);
        if ($length === 0) {
            return '';
        }
        $out = '';
        $counter = 0;
        $offset = 0;
        while ($offset < $length) {
            $block = hash_hmac('sha256', $nonce . pack('N', $counter), $key, true);
            $chunk = substr($data, $offset, 32);
            $out .= ($chunk ^ substr($block, 0, strlen($chunk)));
            $offset += 32;
            $counter++;
        }
        return $out;
    }
}

/**
 * Thrown when an operation attempts to access or modify a database outside the
 * active single-database lock (`locked_db`).
 */
final class LockedDatabaseException extends RuntimeException
{
}

/**
 * Signed & encrypted single-use SSO token manager for Aura Panel drop-in mode.
 * Uses hex-encoded AES-256-GCM (v1:<nonce-hex>:<tag-hex>:<cipher-hex>) and
 * atomic file-based jti replay protection (zero base64_decode).
 */
final class SsoManager
{
    private const CIPHER = 'aes-256-gcm';
    private const MAX_TTL_SECONDS = 120;

    /**
     * @param array $payload
     */
    public function encryptToken(array $payload, string $secret): string
    {
        if ($secret === '') {
            throw new InvalidArgumentException('SSO secret cannot be empty.');
        }
        $json = json_encode($payload, JSON_UNESCAPED_SLASHES);
        if (!is_string($json) || $json === '') {
            throw new RuntimeException('Unable to encode SSO payload.');
        }
        $key = hash('sha256', $secret, true);
        $nonce = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($json, self::CIPHER, $key, OPENSSL_RAW_DATA, $nonce, $tag);
        if (!is_string($cipher) || strlen($tag) !== 16) {
            throw new RuntimeException('Unable to encrypt SSO token.');
        }
        return 'v1:' . bin2hex($nonce) . ':' . bin2hex($tag) . ':' . bin2hex($cipher);
    }

    /**
     * @return array
     */
    public function redeemToken(string $token, string $secret, string $replayDir, ?int $now = null): array
    {
        if ($secret === '') {
            throw new RuntimeException('SSO authentication is not configured.');
        }
        $trimmed = trim($token);
        if (preg_match('/^v1:([0-9a-fA-F]{24}):([0-9a-fA-F]{32}):([0-9a-fA-F]+)$/', $trimmed, $m) !== 1) {
            throw new InvalidArgumentException('Malformed SSO token.');
        }
        if (strlen($m[3]) % 2 !== 0) {
            throw new InvalidArgumentException('Malformed SSO ciphertext.');
        }
        $nonce = @hex2bin($m[1]);
        $tag = @hex2bin($m[2]);
        $cipher = @hex2bin($m[3]);
        if (!is_string($nonce) || !is_string($tag) || !is_string($cipher)) {
            throw new InvalidArgumentException('Invalid hex encoding in SSO token.');
        }

        $key = hash('sha256', $secret, true);
        $plain = @openssl_decrypt($cipher, self::CIPHER, $key, OPENSSL_RAW_DATA, $nonce, $tag);
        if (!is_string($plain)) {
            throw new RuntimeException('SSO token verification failed.');
        }

        $payload = json_decode($plain, true);
        if (!is_array($payload)) {
            throw new RuntimeException('Invalid SSO token payload.');
        }

        $current = $now !== null ? $now : time();
        $exp = isset($payload['exp']) ? (int) $payload['exp'] : 0;
        if ($exp < $current || ($exp - $current) > self::MAX_TTL_SECONDS) {
            throw new RuntimeException('SSO token expired or TTL exceeds allowed window.');
        }

        $jti = isset($payload['jti']) ? trim((string) $payload['jti']) : '';
        if (preg_match('/^[A-Za-z0-9_-]{8,128}$/', $jti) !== 1) {
            throw new RuntimeException('Invalid SSO token nonce (jti).');
        }

        $this->consumeJti($jti, $replayDir, $current);
        return $payload;
    }

    public static function assertSqlAllowedWhenLocked(string $sql, string $lockedDb): void
    {
        if ($lockedDb === '') {
            return;
        }
        $clean = preg_replace('/^\s*(?:--[^\n]*\n|\#[^\n]*\n|\/\*[\s\S]*?\*\/\s*)*/', '', $sql);
        if (!is_string($clean)) {
            $clean = $sql;
        }
        if (preg_match('/^\s*(?:USE|CREATE\s+DATABASE|DROP\s+DATABASE|ALTER\s+DATABASE|CREATE\s+SCHEMA|DROP\s+SCHEMA)\b/i', $clean) === 1) {
            throw new LockedDatabaseException('Database switching and database-level DDL are blocked in single-database locked mode.');
        }
    }

    private function consumeJti(string $jti, string $replayDir, int $now): void
    {
        if ($replayDir === '' || !is_dir($replayDir)) {
            throw new RuntimeException('SSO replay directory unavailable.');
        }
        $this->pruneStaleJti($replayDir, $now);
        $lockFile = rtrim($replayDir, '/\\') . DIRECTORY_SEPARATOR . 'dd_sso_' . hash('sha256', $jti) . '.lock';
        $fp = @fopen($lockFile, 'x');
        if ($fp === false) {
            throw new RuntimeException('SSO token has already been redeemed.');
        }
        fwrite($fp, (string) $now);
        fclose($fp);
    }

    private function pruneStaleJti(string $replayDir, int $now): void
    {
        $entries = @scandir($replayDir);
        if (!is_array($entries)) {
            return;
        }
        $cutoff = $now - 300;
        foreach ($entries as $entry) {
            if (strpos($entry, 'dd_sso_') !== 0 || substr($entry, -5) !== '.lock') {
                continue;
            }
            $full = rtrim($replayDir, '/\\') . DIRECTORY_SEPARATOR . $entry;
            if (is_file($full) && (int) @filemtime($full) < $cutoff) {
                @unlink($full);
            }
        }
    }
}

/**
 * Pure dialect helpers: identifier quoting, value literals, operator and
 * SQL-function allowlists, and prepared-statement SQL builders shared by all
 * drivers. Builders return SQL with `?` placeholders plus a parameter list;
 * data values are never interpolated, identifiers are always quoted here.
 */
final class SqlDialect
{
    public const ENGINE_MYSQL = 'mysql';
    public const ENGINE_POSTGRESQL = 'postgresql';
    public const ENGINE_SQLITE = 'sqlite';

    /** @var string[] */
    private const ALLOWED_FUNCTIONS = ['NOW', 'UUID', 'MD5', 'SHA1', 'SHA2', 'UNHEX', 'CURRENT_TIMESTAMP'];

    /** @var int[] */
    private const SHA2_BITS = [224, 256, 384, 512];

    public static function normalizeEngine(string $engine): string
    {
        $normalized = strtolower(trim($engine));
        switch ($normalized) {
            case 'mysql':
            case 'mariadb':
                return self::ENGINE_MYSQL;
            case 'postgresql':
            case 'postgres':
            case 'pgsql':
                return self::ENGINE_POSTGRESQL;
            case 'sqlite':
            case 'sqlite3':
                return self::ENGINE_SQLITE;
            default:
                throw new InvalidArgumentException('Unsupported database engine: ' . $engine);
        }
    }

    public static function quoteMysqlIdentifier(string $ident): string
    {
        self::assertValidIdentifier($ident);
        return '`' . str_replace('`', '``', $ident) . '`';
    }

    public static function quoteStandardIdentifier(string $ident): string
    {
        self::assertValidIdentifier($ident);
        return '"' . str_replace('"', '""', $ident) . '"';
    }

    public static function quoteIdentifier(string $ident, string $engine): string
    {
        $normalized = self::normalizeEngine($engine);
        if ($normalized === self::ENGINE_MYSQL) {
            return self::quoteMysqlIdentifier($ident);
        }
        return self::quoteStandardIdentifier($ident);
    }

    /**
     * @param string[] $parts
     */
    public static function quoteQualifiedIdentifier(array $parts, string $engine): string
    {
        if ($parts === []) {
            throw new InvalidArgumentException('Qualified identifier requires at least one part.');
        }
        $quoted = [];
        foreach ($parts as $part) {
            $quoted[] = self::quoteIdentifier((string) $part, $engine);
        }
        return implode('.', $quoted);
    }

    public static function normalizeOperator(string $operator, string $engine): string
    {
        $collapsed = preg_replace('/\s+/', ' ', trim($operator));
        $op = strtoupper((string) ($collapsed ?? ''));
        switch ($op) {
            case '=':
            case '!=':
            case '<>':
            case '<':
            case '<=':
            case '>':
            case '>=':
            case 'LIKE':
            case 'NOT LIKE':
            case 'IN':
            case 'NOT IN':
            case 'IS NULL':
            case 'IS NOT NULL':
            case 'BETWEEN':
            case 'NOT BETWEEN':
                return $op;
            case 'REGEXP':
                $normalized = self::normalizeEngine($engine);
                if ($normalized !== self::ENGINE_MYSQL) {
                    throw new InvalidArgumentException('REGEXP filters are only supported for MySQL/MariaDB.');
                }
                return $op;
            default:
                throw new InvalidArgumentException('Unsupported filter operator: ' . $operator);
        }
    }

    public static function normalizeDirection(string $direction): string
    {
        $dir = strtoupper(trim($direction));
        if ($dir === 'DESC') {
            return 'DESC';
        }
        if ($dir === 'ASC' || $dir === '') {
            return 'ASC';
        }
        throw new InvalidArgumentException('Unsupported sort direction: ' . $direction);
    }

    public static function validateSqlFunction(string $name): string
    {
        $normalized = strtoupper(trim($name));
        if (substr($normalized, -2) === '()') {
            $normalized = substr($normalized, 0, -2);
        }
        if (!in_array($normalized, self::ALLOWED_FUNCTIONS, true)) {
            throw new InvalidArgumentException('SQL function is not in the allowlist: ' . $name);
        }
        return $normalized;
    }

    /**
     * Builds an allowlisted SQL function expression for one dialect, appending
     * any argument values to $params so they stay bound parameters.
     *
     * @param array $args
     * @param array $params
     */
    public static function buildSqlFunctionExpression(string $name, array $args, string $engine, array &$params): string
    {
        $fn = self::validateSqlFunction($name);
        $normalized = self::normalizeEngine($engine);
        switch ($fn) {
            case 'NOW':
                self::assertArgCount($fn, $args, 0, 0);
                if ($normalized === self::ENGINE_SQLITE) {
                    throw new InvalidArgumentException('NOW() is not available in SQLite; use CURRENT_TIMESTAMP.');
                }
                return 'NOW()';
            case 'UUID':
                self::assertArgCount($fn, $args, 0, 0);
                if ($normalized === self::ENGINE_MYSQL) {
                    return 'UUID()';
                }
                if ($normalized === self::ENGINE_POSTGRESQL) {
                    return 'gen_random_uuid()';
                }
                throw new InvalidArgumentException('UUID generation is not available in SQLite.');
            case 'CURRENT_TIMESTAMP':
                self::assertArgCount($fn, $args, 0, 0);
                return $normalized === self::ENGINE_MYSQL ? 'CURRENT_TIMESTAMP()' : 'CURRENT_TIMESTAMP';
            case 'MD5':
                self::assertArgCount($fn, $args, 1, 1);
                if ($normalized === self::ENGINE_SQLITE) {
                    throw new InvalidArgumentException('MD5() is not available in SQLite.');
                }
                $params[] = reset($args);
                return 'MD5(?)';
            case 'SHA1':
                self::assertArgCount($fn, $args, 1, 1);
                if ($normalized !== self::ENGINE_MYSQL) {
                    throw new InvalidArgumentException('SHA1() is only supported for MySQL/MariaDB.');
                }
                $params[] = reset($args);
                return 'SHA1(?)';
            case 'SHA2':
                self::assertArgCount($fn, $args, 1, 2);
                if ($normalized !== self::ENGINE_MYSQL) {
                    throw new InvalidArgumentException('SHA2() is only supported for MySQL/MariaDB.');
                }
                $values = array_values($args);
                $bits = 256;
                if (count($values) === 2) {
                    $bits = self::normalizeSha2Bits($values[1]);
                }
                $params[] = $values[0];
                return 'SHA2(?,' . $bits . ')';
            case 'UNHEX':
                self::assertArgCount($fn, $args, 1, 1);
                if ($normalized !== self::ENGINE_MYSQL) {
                    throw new InvalidArgumentException('UNHEX() is only supported for MySQL/MariaDB.');
                }
                $params[] = reset($args);
                return 'UNHEX(?)';
            default:
                throw new InvalidArgumentException('SQL function is not in the allowlist: ' . $name);
        }
    }

    /**
     * Resolves one row value into a SQL fragment: scalars become bound `?`
     * parameters, `['__blob' => string]` becomes a hex blob literal, and
     * `['__function' => name, 'value' => arg]` / `['__function' => name,
     * 'args' => [...]]` becomes an allowlisted function expression.
     *
     * @param mixed $value
     * @param array $params
     */
    public static function resolveValueExpression($value, string $engine, array &$params): string
    {
        if (is_array($value)) {
            if (array_key_exists('__blob', $value)) {
                return self::blobLiteral((string) $value['__blob'], $engine);
            }
            if (array_key_exists('__function', $value)) {
                $args = [];
                if (isset($value['args']) && is_array($value['args'])) {
                    $args = $value['args'];
                } elseif (array_key_exists('value', $value)) {
                    $args = [$value['value']];
                }
                return self::buildSqlFunctionExpression((string) $value['__function'], $args, $engine, $params);
            }
            throw new InvalidArgumentException('Unsupported array value for a column; use a scalar, __blob, or __function marker.');
        }
        $params[] = $value;
        return '?';
    }

    public static function blobLiteral(string $bytes, string $engine): string
    {
        $normalized = self::normalizeEngine($engine);
        $hex = bin2hex($bytes);
        if ($normalized === self::ENGINE_POSTGRESQL) {
            return "'\\x" . $hex . "'::bytea";
        }
        return "X'" . $hex . "'";
    }

    /**
     * Pure literal quoting for display/fallback paths (real CRUD binds params).
     *
     * @param mixed $value
     */
    public static function quoteValue($value, string $engine): string
    {
        $normalized = self::normalizeEngine($engine);
        if ($value === null) {
            return 'NULL';
        }
        if (is_bool($value)) {
            if ($normalized === self::ENGINE_POSTGRESQL) {
                return $value ? 'TRUE' : 'FALSE';
            }
            return $value ? '1' : '0';
        }
        if (is_int($value)) {
            return (string) $value;
        }
        if (is_float($value)) {
            if (!is_finite($value)) {
                throw new InvalidArgumentException('Non-finite floats cannot be quoted as SQL literals.');
            }
            $encoded = json_encode($value);
            if ($encoded === false) {
                throw new InvalidArgumentException('Unable to quote float value.');
            }
            return (string) $encoded;
        }
        if (is_array($value)) {
            if (array_key_exists('__blob', $value)) {
                return self::blobLiteral((string) $value['__blob'], $engine);
            }
            if (array_key_exists('__function', $value)) {
                $args = [];
                if (isset($value['args']) && is_array($value['args'])) {
                    $args = $value['args'];
                } elseif (array_key_exists('value', $value)) {
                    $args = [$value['value']];
                }
                $tempParams = [];
                $expression = self::buildSqlFunctionExpression((string) $value['__function'], $args, $engine, $tempParams);
                foreach ($tempParams as $param) {
                    $pos = strpos($expression, '?');
                    if ($pos === false) {
                        break;
                    }
                    $expression = substr($expression, 0, $pos) . self::quoteValue($param, $engine) . substr($expression, $pos + 1);
                }
                return $expression;
            }
            throw new InvalidArgumentException('Unsupported array value for SQL literal quoting.');
        }
        if (is_string($value)) {
            if ($normalized === self::ENGINE_MYSQL) {
                return "'" . str_replace(['\\', "'"], ['\\\\', "''"], $value) . "'";
            }
            return "'" . str_replace("'", "''", $value) . "'";
        }
        throw new InvalidArgumentException('Unsupported value type for SQL literal quoting.');
    }

    /**
     * @param array $filters list of ['column' => string, 'operator' => string, 'value' => mixed]
     * @param array $params
     */
    public static function buildWhereClause(string $engine, array $filters, array &$params): string
    {
        $parts = [];
        foreach ($filters as $filter) {
            if (!is_array($filter) || !isset($filter['column']) || !isset($filter['operator'])) {
                throw new InvalidArgumentException('Each filter requires a column and an operator.');
            }
            $column = self::quoteIdentifier((string) $filter['column'], $engine);
            $op = self::normalizeOperator((string) $filter['operator'], $engine);
            switch ($op) {
                case 'IS NULL':
                case 'IS NOT NULL':
                    $parts[] = $column . ' ' . $op;
                    break;
                case 'IN':
                case 'NOT IN':
                    $values = $filter['value'] ?? null;
                    if (!is_array($values) || $values === []) {
                        throw new InvalidArgumentException($op . ' filter requires a non-empty array value.');
                    }
                    $exprs = [];
                    foreach ($values as $item) {
                        $exprs[] = self::resolveValueExpression($item, $engine, $params);
                    }
                    $parts[] = $column . ' ' . $op . ' (' . implode(',', $exprs) . ')';
                    break;
                case 'BETWEEN':
                case 'NOT BETWEEN':
                    $values = $filter['value'] ?? null;
                    if (!is_array($values) || count($values) !== 2) {
                        throw new InvalidArgumentException($op . ' filter requires exactly two values.');
                    }
                    $values = array_values($values);
                    $low = self::resolveValueExpression($values[0], $engine, $params);
                    $high = self::resolveValueExpression($values[1], $engine, $params);
                    $parts[] = $column . ' ' . $op . ' ' . $low . ' AND ' . $high;
                    break;
                default:
                    if (!array_key_exists('value', $filter)) {
                        throw new InvalidArgumentException('Filter operator ' . $op . ' requires a value.');
                    }
                    $expr = self::resolveValueExpression($filter['value'], $engine, $params);
                    $parts[] = $column . ' ' . $op . ' ' . $expr;
                    break;
            }
        }
        return $parts === [] ? '' : 'WHERE ' . implode(' AND ', $parts);
    }

    /**
     * @param array $where column => value equality map
     * @param array $params
     */
    public static function buildEqualityWhere(string $engine, array $where, array &$params): string
    {
        $parts = [];
        foreach ($where as $column => $value) {
            if (!is_string($column) || $column === '') {
                throw new InvalidArgumentException('WHERE column names must be non-empty strings.');
            }
            $quoted = self::quoteIdentifier($column, $engine);
            if ($value === null) {
                $parts[] = $quoted . ' IS NULL';
                continue;
            }
            $expr = self::resolveValueExpression($value, $engine, $params);
            $parts[] = $quoted . ' = ' . $expr;
        }
        return $parts === [] ? '' : 'WHERE ' . implode(' AND ', $parts);
    }

    /**
     * @param mixed $orderBy list of ['column' => string, 'direction' => string] or one such entry
     */
    public static function buildOrderBy(string $engine, $orderBy): string
    {
        if ($orderBy === null || $orderBy === [] || $orderBy === '') {
            return '';
        }
        $entries = [];
        if (is_array($orderBy) && isset($orderBy['column'])) {
            $entries = [$orderBy];
        } elseif (is_array($orderBy)) {
            $entries = $orderBy;
        } else {
            throw new InvalidArgumentException('order_by must be a structured array.');
        }
        $parts = [];
        foreach ($entries as $entry) {
            if (!is_array($entry) || !isset($entry['column'])) {
                throw new InvalidArgumentException('Each sort entry requires a column.');
            }
            $direction = self::normalizeDirection(isset($entry['direction']) ? (string) $entry['direction'] : 'ASC');
            $parts[] = self::quoteIdentifier((string) $entry['column'], $engine) . ' ' . $direction;
        }
        return $parts === [] ? '' : 'ORDER BY ' . implode(', ', $parts);
    }

    /**
     * @param array $options columns, filters, order_by, limit, offset
     * @return array{sql: string, count_sql: string, params: array, count_params: array}
     */
    public static function buildSelectSql(string $engine, string $qualifiedTable, array $options): array
    {
        $normalized = self::normalizeEngine($engine);
        $columns = $options['columns'] ?? ['*'];
        if (!is_array($columns) || $columns === []) {
            throw new InvalidArgumentException('Select columns must be a non-empty array.');
        }
        $columnSql = [];
        foreach ($columns as $column) {
            $name = (string) $column;
            $columnSql[] = $name === '*' ? '*' : self::quoteIdentifier($name, $engine);
        }
        $filters = $options['filters'] ?? [];
        if (!is_array($filters)) {
            throw new InvalidArgumentException('Select filters must be an array.');
        }
        $params = [];
        $where = self::buildWhereClause($engine, $filters, $params);
        $orderKey = isset($options['order_by']) ? 'order_by' : (isset($options['orderBy']) ? 'orderBy' : null);
        $order = $orderKey !== null ? self::buildOrderBy($engine, $options[$orderKey]) : '';
        $limitFragment = self::buildLimitFragment($normalized, $options);
        $sql = 'SELECT ' . implode(', ', $columnSql) . ' FROM ' . $qualifiedTable
            . ($where !== '' ? ' ' . $where : '')
            . ($order !== '' ? ' ' . $order : '')
            . $limitFragment;
        $countSql = 'SELECT COUNT(*) AS total_count FROM ' . $qualifiedTable
            . ($where !== '' ? ' ' . $where : '');
        return ['sql' => $sql, 'count_sql' => $countSql, 'params' => $params, 'count_params' => $params];
    }

    /**
     * @param array $data column => value map
     * @return array{sql: string, params: array}
     */
    public static function buildInsertSql(string $engine, string $qualifiedTable, array $data): array
    {
        if ($data === []) {
            throw new InvalidArgumentException('Insert data must not be empty.');
        }
        $params = [];
        $columns = [];
        $exprs = [];
        foreach ($data as $column => $value) {
            if (!is_string($column) || $column === '') {
                throw new InvalidArgumentException('Inserted column names must be non-empty strings.');
            }
            $columns[] = self::quoteIdentifier($column, $engine);
            $exprs[] = self::resolveValueExpression($value, $engine, $params);
        }
        $sql = 'INSERT INTO ' . $qualifiedTable . ' (' . implode(', ', $columns) . ') VALUES (' . implode(', ', $exprs) . ')';
        return ['sql' => $sql, 'params' => $params];
    }

    /**
     * @param array $data column => value map
     * @param array $where column => value equality map (must be non-empty)
     * @return array{sql: string, params: array}
     */
    public static function buildUpdateSql(string $engine, string $qualifiedTable, array $data, array $where): array
    {
        if ($data === []) {
            throw new InvalidArgumentException('Update data must not be empty.');
        }
        if ($where === []) {
            throw new InvalidArgumentException('Refusing UPDATE without a WHERE clause.');
        }
        $params = [];
        $assignments = [];
        foreach ($data as $column => $value) {
            if (!is_string($column) || $column === '') {
                throw new InvalidArgumentException('Updated column names must be non-empty strings.');
            }
            $assignments[] = self::quoteIdentifier($column, $engine) . ' = ' . self::resolveValueExpression($value, $engine, $params);
        }
        $whereSql = self::buildEqualityWhere($engine, $where, $params);
        $sql = 'UPDATE ' . $qualifiedTable . ' SET ' . implode(', ', $assignments) . ' ' . $whereSql;
        return ['sql' => $sql, 'params' => $params];
    }

    /**
     * @param array $where column => value equality map (must be non-empty)
     * @return array{sql: string, params: array}
     */
    public static function buildDeleteSql(string $engine, string $qualifiedTable, array $where): array
    {
        if ($where === []) {
            throw new InvalidArgumentException('Refusing DELETE without a WHERE clause.');
        }
        $params = [];
        $whereSql = self::buildEqualityWhere($engine, $where, $params);
        return ['sql' => 'DELETE FROM ' . $qualifiedTable . ' ' . $whereSql, 'params' => $params];
    }

    /**
     * @param array $options
     */
    private static function buildLimitFragment(string $normalizedEngine, array $options): string
    {
        $hasLimit = isset($options['limit']);
        $hasOffset = isset($options['offset']);
        $limit = 0;
        $offset = 0;
        if ($hasLimit) {
            $limit = self::normalizeLimitValue($options['limit'], 'limit');
            if ($limit > 10000) {
                $limit = 10000;
            }
        }
        if ($hasOffset) {
            $offset = self::normalizeLimitValue($options['offset'], 'offset');
        }
        if (!$hasLimit && !$hasOffset) {
            return '';
        }
        if (!$hasLimit) {
            $limitSql = $normalizedEngine === self::ENGINE_MYSQL ? '18446744073709551615' : '-1';
        } else {
            $limitSql = (string) (int) $limit;
        }
        $sql = 'LIMIT ' . $limitSql;
        if ($hasOffset) {
            $sql .= ' OFFSET ' . (int) $offset;
        }
        return ' ' . $sql;
    }

    /**
     * @param mixed $value
     */
    private static function normalizeLimitValue($value, string $name): int
    {
        if (is_int($value)) {
            $number = $value;
        } elseif (is_string($value) && preg_match('/^\d+$/', trim($value)) === 1) {
            $number = (int) trim($value);
        } else {
            throw new InvalidArgumentException('Select ' . $name . ' must be a non-negative integer.');
        }
        if ($number < 0) {
            throw new InvalidArgumentException('Select ' . $name . ' must not be negative.');
        }
        return $number;
    }

    /**
     * @param mixed $bits
     */
    private static function normalizeSha2Bits($bits): int
    {
        if (is_string($bits) && preg_match('/^\d+$/', trim($bits)) === 1) {
            $bits = (int) trim($bits);
        }
        if (!is_int($bits) || !in_array($bits, self::SHA2_BITS, true)) {
            throw new InvalidArgumentException('SHA2 bit length must be one of 224, 256, 384, 512.');
        }
        return $bits;
    }

    /**
     * @param array $args
     */
    private static function assertArgCount(string $fn, array $args, int $min, int $max): void
    {
        $count = count($args);
        if ($count < $min || $count > $max) {
            throw new InvalidArgumentException(
                'SQL function ' . $fn . ' expects ' . $min . ($min === $max ? '' : '-' . $max) . ' argument(s).'
            );
        }
    }

    public static function normalizeFkAction(string $action): string
    {
        $upper = strtoupper(trim($action));
        switch ($upper) {
            case 'CASCADE':
            case 'SET NULL':
            case 'NO ACTION':
            case 'SET DEFAULT':
            case 'RESTRICT':
                return $upper;
            default:
                return 'RESTRICT';
        }
    }

    /**
     * @param array $columns
     * @param array $options
     */
    public static function buildCreateTableDdl(string $engine, string $table, array $columns, array $options = [], ?string $schema = null): string
    {
        $normalized = self::normalizeEngine($engine);
        if ($columns === []) {
            throw new InvalidArgumentException('At least one column is required.');
        }
        $qualified = $schema !== null && $schema !== '' && $normalized === self::ENGINE_POSTGRESQL
            ? self::quoteQualifiedIdentifier([$schema, $table], $normalized)
            : self::quoteIdentifier($table, $normalized);

        $defs = [];
        $pkCols = [];
        foreach ($columns as $col) {
            if (!is_array($col)) {
                throw new InvalidArgumentException('Invalid column definition.');
            }
            $name = trim((string) ($col['name'] ?? ''));
            self::assertValidIdentifier($name);
            $type = trim((string) ($col['type'] ?? 'TEXT'));
            if ($type === '' || preg_match('/^[A-Za-z0-9_ ()\',\.\-]+$/', $type) !== 1) {
                throw new InvalidArgumentException('Invalid column type for ' . $name);
            }
            $len = trim((string) ($col['length'] ?? ''));
            if ($len !== '' && strpos($type, '(') === false && preg_match('/^[0-9,\s\'"]+$/', $len) === 1) {
                $type .= '(' . $len . ')';
            }

            $colSql = self::quoteIdentifier($name, $normalized) . ' ' . $type;
            if ($normalized === self::ENGINE_MYSQL) {
                if (!empty($col['unsigned'])) {
                    $colSql .= ' UNSIGNED';
                }
                if (!empty($col['zerofill'])) {
                    $colSql .= ' ZEROFILL';
                }
                if (!empty($col['binary'])) {
                    $colSql .= ' BINARY';
                }
                $charset = trim((string) ($col['charset'] ?? ''));
                if ($charset !== '' && preg_match('/^[A-Za-z0-9_]+$/', $charset) === 1) {
                    $colSql .= ' CHARACTER SET ' . $charset;
                }
                $collation = trim((string) ($col['collation'] ?? ''));
                if ($collation !== '' && preg_match('/^[A-Za-z0-9_]+$/', $collation) === 1) {
                    $colSql .= ' COLLATE ' . $collation;
                }
            }

            $isPk = !empty($col['primary_key']) || !empty($col['primary']);
            $isAi = !empty($col['auto_increment']);
            $nullable = array_key_exists('nullable', $col) ? (bool) $col['nullable'] : true;

            if ($normalized === self::ENGINE_SQLITE && $isPk && $isAi && strtoupper($type) === 'INTEGER') {
                $colSql .= ' PRIMARY KEY AUTOINCREMENT';
                $isPk = false; // Handled inline for SQLite rowid alias
            } elseif ($normalized === self::ENGINE_POSTGRESQL && $isAi) {
                if (stripos($type, 'SERIAL') === false && stripos($type, 'IDENTITY') === false) {
                    $colSql .= ' GENERATED ALWAYS AS IDENTITY';
                }
            }

            if (!$nullable && !($normalized === self::ENGINE_SQLITE && $isAi)) {
                $colSql .= ' NOT NULL';
            }

            $genExpr = trim((string) ($col['generated_expr'] ?? ''));
            if ($genExpr !== '') {
                $genMode = strtoupper(trim((string) ($col['generated_mode'] ?? 'VIRTUAL'))) === 'STORED' ? 'STORED' : 'VIRTUAL';
                $colSql .= ' GENERATED ALWAYS AS (' . $genExpr . ') ' . $genMode;
            } elseif (array_key_exists('default', $col) && $col['default'] !== null && $col['default'] !== '') {
                $def = (string) $col['default'];
                $upperDef = strtoupper(trim($def));
                if ($upperDef === 'NULL' || $upperDef === 'CURRENT_TIMESTAMP' || $upperDef === 'CURRENT_TIMESTAMP()' || is_numeric($def)) {
                    $colSql .= ' DEFAULT ' . $def;
                } else {
                    $colSql .= " DEFAULT '" . str_replace("'", "''", $def) . "'";
                }
            }

            if ($normalized === self::ENGINE_MYSQL) {
                if (!empty($col['on_update'])) {
                    $colSql .= ' ON UPDATE CURRENT_TIMESTAMP';
                }
                if ($isAi) {
                    $colSql .= ' AUTO_INCREMENT';
                }
                $comment = trim((string) ($col['comment'] ?? ''));
                if ($comment !== '') {
                    $colSql .= " COMMENT '" . str_replace("'", "''", $comment) . "'";
                }
            }

            $defs[] = $colSql;
            if ($isPk) {
                $pkCols[] = self::quoteIdentifier($name, $normalized);
            }
        }

        if ($pkCols !== []) {
            $defs[] = 'PRIMARY KEY (' . implode(', ', $pkCols) . ')';
        }

        if (!empty($options['foreign_keys']) && is_array($options['foreign_keys'])) {
            foreach ($options['foreign_keys'] as $fk) {
                if (!is_array($fk) || empty($fk['column']) || empty($fk['ref_table']) || empty($fk['ref_column'])) {
                    continue;
                }
                $fkName = trim((string) ($fk['name'] ?? ''));
                $fkPrefix = $fkName !== '' ? 'CONSTRAINT ' . self::quoteIdentifier($fkName, $normalized) . ' ' : '';
                $onDel = self::normalizeFkAction((string) ($fk['on_delete'] ?? 'RESTRICT'));
                $onUpd = self::normalizeFkAction((string) ($fk['on_update'] ?? 'RESTRICT'));
                $defs[] = $fkPrefix
                    . 'FOREIGN KEY (' . self::quoteIdentifier((string) $fk['column'], $normalized) . ') '
                    . 'REFERENCES ' . self::quoteIdentifier((string) $fk['ref_table'], $normalized)
                    . ' (' . self::quoteIdentifier((string) $fk['ref_column'], $normalized) . ') '
                    . 'ON DELETE ' . $onDel . ' ON UPDATE ' . $onUpd;
            }
        }

        $sql = 'CREATE TABLE ' . $qualified . " (\n  " . implode(",\n  ", $defs) . "\n)";
        if ($normalized === self::ENGINE_MYSQL) {
            $eng = trim((string) ($options['engine'] ?? 'InnoDB'));
            if ($eng !== '' && preg_match('/^[A-Za-z0-9_]+$/', $eng) === 1) {
                $sql .= ' ENGINE=' . $eng;
            }
            $coll = trim((string) ($options['collation'] ?? 'utf8mb4_unicode_ci'));
            if ($coll !== '' && preg_match('/^[A-Za-z0-9_]+$/', $coll) === 1) {
                $sql .= ' DEFAULT CHARSET=utf8mb4 COLLATE=' . $coll;
            }
            $tComment = trim((string) ($options['comment'] ?? ''));
            if ($tComment !== '') {
                $sql .= " COMMENT='" . str_replace("'", "''", $tComment) . "'";
            }
        } elseif ($normalized === self::ENGINE_SQLITE && !empty($options['strict'])) {
            $sql .= ' STRICT';
        }
        return $sql;
    }

    private static function assertValidIdentifier(string $ident): void
    {
        if ($ident === '' || strpos($ident, "\0") !== false) {
            throw new InvalidArgumentException('Identifier must be a non-empty string without null bytes.');
        }
    }
}

/**
 * Dialect driver contract shared by MySQL/MariaDB, PostgreSQL, and SQLite.
 * Metadata lists return associative rows; `selectRows` accepts an options
 * array (columns, filters, order_by, limit, offset) and returns
 * `['rows' => [...], 'total' => int]`; `executeRawQuery` returns
 * `['columns' => string[], 'rows' => [...], 'affected' => int]`.
 */
interface DatabaseDriverInterface
{
    public function connect(): void;
    public function close(): void;
    public function getEngine(): string;
    public function getServerVersion(): string;

    /**
     * @return array
     */
    public function getCapabilities(): array;

    public function quoteIdentifier(string $ident): string;

    /**
     * @param mixed $value
     */
    public function quoteValue($value): string;

    /**
     * @return array
     */
    public function listDatabases(): array;

    public function selectDatabase(string $db, ?string $schema = null): void;

    /**
     * @return array string[] schema names (MySQL: database names, SQLite: ['main'])
     */
    public function listSchemas(): array;

    /**
     * @return array
     */
    public function listTables(string $db, ?string $schema = null): array;

    /**
     * @return array
     */
    public function getTableColumns(string $db, string $table, ?string $schema = null): array;

    /**
     * @return array
     */
    public function getTableIndexes(string $db, string $table, ?string $schema = null): array;

    /**
     * @return array
     */
    public function getTableForeignKeys(string $db, string $table, ?string $schema = null): array;

    public function getTableDdl(string $db, string $table, ?string $schema = null): string;

    /**
     * @param array $options columns, filters, order_by, limit, offset
     * @return array{rows: array, total: int}
     */
    public function selectRows(string $db, string $table, array $options = [], ?string $schema = null): array;

    /**
     * @param array $filters
     */
    public function countRows(string $db, string $table, array $filters = [], ?string $schema = null): int;

    /**
     * @param array $data column => value map (values may be __blob/__function markers)
     * @return string last insert id
     */
    public function insertRow(string $db, string $table, array $data, ?string $schema = null): string;

    /**
     * @param array $data column => value map
     * @param array $where column => value equality map (non-empty)
     * @return int affected rows
     */
    public function updateRow(string $db, string $table, array $data, array $where, ?string $schema = null): int;

    /**
     * @param array $where column => value equality map (non-empty)
     * @return int affected rows
     */
    public function deleteRows(string $db, string $table, array $where, ?string $schema = null): int;

    /**
     * @return array{columns: string[], rows: array, affected: int}
     */
    public function executeRawQuery(string $sql): array;

    /**
     * @return array plan rows (associative arrays)
     */
    public function explainQuery(string $sql): array;

    /**
     * @return iterable<int, array>
     */
    public function iterateUnbuffered(string $sql): iterable;

    /**
     * @param array $columns
     * @param array $options
     */
    public function createTable(string $db, string $table, array $columns, array $options = [], ?string $schema = null): string;

    /**
     * @param array $spec
     */
    public function alterTable(string $db, string $table, array $spec, ?string $schema = null): string;

    /**
     * @param array $spec
     */
    public function manageIndex(string $db, string $table, array $spec, ?string $schema = null): string;

    /**
     * @param array $spec
     */
    public function manageForeignKey(string $db, string $table, array $spec, ?string $schema = null): string;

    /**
     * @param array $options
     */
    public function createDatabase(string $name, array $options = []): void;

    public function dropDatabase(string $name): void;

    /**
     * @param array $options
     * @return array
     */
    public function tableOperation(string $db, string $table, string $op, array $options = [], ?string $schema = null): array;
}

/**
 * Shared PDO scaffolding for the PostgreSQL and SQLite drivers: lazy native-
 * prepare connection, typed parameter binding, and CRUD built on SqlDialect.
 */
abstract class PdoDriverBase implements DatabaseDriverInterface
{
    /** @var array */
    protected array $profile;

    protected ?PDO $pdo = null;
    protected string $currentDatabase = '';
    protected string $currentSchema = '';

    /**
     * @param array $profile
     */
    public function __construct(array $profile)
    {
        $this->profile = $profile;
    }

    abstract protected function connectPdo(): PDO;

    abstract protected function fetchServerVersion(PDO $pdo): string;

    abstract protected function qualifiedTable(string $db, string $table, ?string $schema): string;

    abstract protected function explainPrefix(): string;

    /**
     * @return array
     */
    abstract public function listDatabases(): array;

    /**
     * @return array
     */
    abstract public function listSchemas(): array;

    /**
     * @return array
     */
    abstract public function listTables(string $db, ?string $schema = null): array;

    /**
     * @return array
     */
    abstract public function getTableColumns(string $db, string $table, ?string $schema = null): array;

    /**
     * @return array
     */
    abstract public function getTableIndexes(string $db, string $table, ?string $schema = null): array;

    /**
     * @return array
     */
    abstract public function getTableForeignKeys(string $db, string $table, ?string $schema = null): array;

    protected function runPdoStatement(PDO $pdo, string $sql): void
    {
        $stmt = $pdo->prepare($sql);
        $stmt->execute();
    }

    /**
     * @return iterable<int, array>
     */
    public function iterateUnbuffered(string $sql): iterable
    {
        $stmt = $this->prepareRawStatement($sql);
        $stmt->execute();
        while (($row = $stmt->fetch(PDO::FETCH_ASSOC)) !== false) {
            yield $row;
        }
        $stmt->closeCursor();
    }

    abstract public function getTableDdl(string $db, string $table, ?string $schema = null): string;

    public function connect(): void
    {
        if ($this->pdo === null) {
            $this->pdo = $this->connectPdo();
        }
    }

    public function close(): void
    {
        $this->pdo = null;
    }

    public function getServerVersion(): string
    {
        $version = $this->fetchServerVersion($this->pdo());
        if ($version === '') {
            throw new RuntimeException('Unable to determine server version.');
        }
        return $version;
    }

    public function quoteIdentifier(string $ident): string
    {
        return SqlDialect::quoteIdentifier($ident, $this->getEngine());
    }

    /**
     * @param mixed $value
     */
    public function quoteValue($value): string
    {
        return SqlDialect::quoteValue($value, $this->getEngine());
    }

    public function selectRows(string $db, string $table, array $options = [], ?string $schema = null): array
    {
        $qualified = $this->qualifiedTable($db, $table, $schema);
        $built = SqlDialect::buildSelectSql($this->getEngine(), $qualified, $options);
        $rows = $this->runRows($built['sql'], $built['params']);
        $countRows = $this->runRows($built['count_sql'], $built['count_params']);
        $total = 0;
        if ($countRows !== [] && isset($countRows[0]['total_count'])) {
            $total = (int) $countRows[0]['total_count'];
        }
        return ['rows' => $rows, 'total' => $total];
    }

    public function countRows(string $db, string $table, array $filters = [], ?string $schema = null): int
    {
        $qualified = $this->qualifiedTable($db, $table, $schema);
        $params = [];
        $where = SqlDialect::buildWhereClause($this->getEngine(), $filters, $params);
        $rows = $this->runRows('SELECT COUNT(*) AS total_count FROM ' . $qualified . ($where !== '' ? ' ' . $where : ''), $params);
        if ($rows !== [] && isset($rows[0]['total_count'])) {
            return (int) $rows[0]['total_count'];
        }
        return 0;
    }

    public function insertRow(string $db, string $table, array $data, ?string $schema = null): string
    {
        $built = SqlDialect::buildInsertSql($this->getEngine(), $this->qualifiedTable($db, $table, $schema), $data);
        $result = $this->runStatement($built['sql'], $built['params']);
        return (string) $result['insert_id'];
    }

    public function updateRow(string $db, string $table, array $data, array $where, ?string $schema = null): int
    {
        $built = SqlDialect::buildUpdateSql($this->getEngine(), $this->qualifiedTable($db, $table, $schema), $data, $where);
        $result = $this->runStatement($built['sql'], $built['params']);
        return (int) $result['affected'];
    }

    public function deleteRows(string $db, string $table, array $where, ?string $schema = null): int
    {
        $built = SqlDialect::buildDeleteSql($this->getEngine(), $this->qualifiedTable($db, $table, $schema), $where);
        $result = $this->runStatement($built['sql'], $built['params']);
        return (int) $result['affected'];
    }

    public function executeRawQuery(string $sql): array
    {
        $statement = $this->prepareRawStatement($sql);
        try {
            $statement->execute();
        } catch (PDOException $e) {
            $this->onQueryException($e);
            throw $e;
        }
        if ($statement->columnCount() > 0) {
            $columns = [];
            for ($i = 0; $i < $statement->columnCount(); $i++) {
                $meta = $statement->getColumnMeta($i);
                $columns[] = is_array($meta) && isset($meta['name']) ? (string) $meta['name'] : (string) $i;
            }
            $rows = $statement->fetchAll(PDO::FETCH_ASSOC);
            if (!is_array($rows)) {
                $rows = [];
            }
            return ['columns' => $columns, 'rows' => $rows, 'affected' => count($rows)];
        }
        return ['columns' => [], 'rows' => [], 'affected' => $statement->rowCount()];
    }

    public function explainQuery(string $sql): array
    {
        $trimmed = trim($sql);
        if ($trimmed === '') {
            throw new InvalidArgumentException('EXPLAIN requires a non-empty query.');
        }
        $toExplain = stripos($trimmed, 'EXPLAIN') === 0 ? rtrim($trimmed, ';') : $this->explainPrefix() . rtrim($trimmed, ';');
        return $this->runRows($toExplain);
    }

    /** @param mixed $default */
    protected function profileString(array $keys, string $default = ''): string
    {
        foreach ($keys as $key) {
            $value = $this->profile[$key] ?? null;
            if (is_string($value) && $value !== '') {
                return $value;
            }
            if (is_int($value)) {
                return (string) $value;
            }
        }
        return $default;
    }

    /**
     * @param mixed $default
     * @return mixed
     */
    protected function profileValue(array $keys, $default = null)
    {
        foreach ($keys as $key) {
            if (isset($this->profile[$key])) {
                return $this->profile[$key];
            }
        }
        return $default;
    }

    protected function profileBool(array $keys): bool
    {
        $value = $this->profileValue($keys, false);
        if ($value === true || $value === 1) {
            return true;
        }
        if (is_string($value)) {
            $lower = strtolower(trim($value));
            return $lower === '1' || $lower === 'true' || $lower === 'yes' || $lower === 'on';
        }
        return false;
    }

    protected function onQueryException(PDOException $e): void
    {
    }

    /**
     * @param array $params
     * @return array
     */
    protected function runRows(string $sql, array $params = []): array
    {
        try {
            $stmt = $this->pdo()->prepare($sql);
            $this->bindParams($stmt, $params);
            $stmt->execute();
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            return is_array($rows) ? $rows : [];
        } catch (PDOException $e) {
            $this->onQueryException($e);
            throw $e;
        }
    }

    /**
     * @param array $params
     * @return array{affected: int, insert_id: string}
     */
    protected function runStatement(string $sql, array $params = []): array
    {
        try {
            $stmt = $this->pdo()->prepare($sql);
            $this->bindParams($stmt, $params);
            $stmt->execute();
            $insertId = $this->pdo()->lastInsertId();
            return [
                'affected' => $stmt->rowCount(),
                'insert_id' => $insertId === false ? '' : (string) $insertId,
            ];
        } catch (PDOException $e) {
            $this->onQueryException($e);
            throw $e;
        }
    }

    protected function prepareRawStatement(string $sql): PDOStatement
    {
        $trimmed = trim($sql);
        if ($trimmed === '') {
            throw new InvalidArgumentException('Raw query must not be empty.');
        }
        try {
            return $this->pdo()->prepare(rtrim($trimmed, ';'));
        } catch (PDOException $e) {
            $this->onQueryException($e);
            throw $e;
        }
    }

    protected function pdo(): PDO
    {
        if ($this->pdo === null) {
            $this->connect();
        }
        if ($this->pdo === null) {
            throw new RuntimeException('Database connection is unavailable.');
        }
        return $this->pdo;
    }

    /**
     * @param array $params
     */
    protected function bindParams(PDOStatement $stmt, array $params): void
    {
        $position = 1;
        foreach ($params as $value) {
            $stmt->bindValue($position, $value, $this->paramType($value));
            $position++;
        }
    }

    /**
     * @param mixed $value
     */
    protected function paramType($value): int
    {
        if ($value === null) {
            return PDO::PARAM_NULL;
        }
        if (is_bool($value)) {
            return PDO::PARAM_BOOL;
        }
        if (is_int($value)) {
            return PDO::PARAM_INT;
        }
        return PDO::PARAM_STR;
    }
}

/**
 * PostgreSQL driver (`pdo_pgsql`): pg_catalog + information_schema metadata,
 * `pg_class.reltuples` row estimates, and ROLLBACK recovery for aborted
 * transaction states (SQLSTATE 25P02).
 */
final class PostgresDriver extends PdoDriverBase
{
    /**
     * @param array $profile
     */
    public function __construct(array $profile)
    {
        parent::__construct($profile);
        $database = $this->profileString(['database', 'db']);
        if ($database === '') {
            $database = $this->profileString(['username', 'user']);
        }
        $this->currentDatabase = $database;
        $schema = $this->profileString(['schema'], 'public');
        $this->currentSchema = $schema !== '' ? $schema : 'public';
    }

    public function getEngine(): string
    {
        return SqlDialect::ENGINE_POSTGRESQL;
    }

    /**
     * @return array
     */
    public function getCapabilities(): array
    {
        return [
            'engine' => $this->getEngine(),
            'server_version' => $this->getServerVersion(),
            'supports_schemas' => true,
            'supports_views' => true,
            'supports_triggers' => true,
            'supports_routines' => true,
            'default_schema' => $this->currentSchema !== '' ? $this->currentSchema : 'public',
            'sslmode' => $this->sslMode(),
        ];
    }

    public function selectDatabase(string $db, ?string $schema = null): void
    {
        if ($db === '' && ($schema === null || $schema === '')) {
            throw new InvalidArgumentException('Database name must not be empty.');
        }
        $schemaName = $this->effectiveSchema($schema);
        if ($db !== '' && $db !== $this->currentDatabase) {
            $this->close();
            $this->currentDatabase = $db;
            $this->currentSchema = $schemaName;
            $this->connect();
            return;
        }
        $this->currentSchema = $schemaName;
        if ($this->pdo !== null) {
            $this->pdo->query('SET search_path TO ' . SqlDialect::quoteStandardIdentifier($schemaName));
        }
    }

    /**
     * @return array
     */
    public function listDatabases(): array
    {
        try {
            $rows = $this->runRows('SELECT datname AS name FROM pg_database WHERE datistemplate = false ORDER BY datname');
            $databases = [];
            foreach ($rows as $row) {
                $databases[] = ['name' => (string) ($row['name'] ?? '')];
            }
            if ($databases !== []) {
                return $databases;
            }
        } catch (Throwable $e) {
            $databases = [];
        }
        $names = [];
        try {
            $rows = $this->runRows('SELECT current_database() AS name');
            foreach ($rows as $row) {
                $name = (string) ($row['name'] ?? '');
                if ($name !== '') {
                    $names[] = $name;
                }
            }
        } catch (Throwable $e) {
            $names = [];
        }
        if ($this->currentDatabase !== '' && !in_array($this->currentDatabase, $names, true)) {
            $names[] = $this->currentDatabase;
        }
        $fallback = [];
        foreach ($names as $name) {
            $fallback[] = ['name' => $name];
        }
        return $fallback;
    }

    /**
     * @return array
     */
    public function listSchemas(): array
    {
        $rows = $this->runRows(
            "SELECT nspname AS name FROM pg_namespace WHERE nspname NOT LIKE 'pg_%' AND nspname <> 'information_schema' ORDER BY nspname"
        );
        $schemas = [];
        foreach ($rows as $row) {
            $schemas[] = (string) ($row['name'] ?? '');
        }
        return $schemas;
    }

    /**
     * @return array
     */
    public function listTables(string $db, ?string $schema = null): array
    {
        $schemaName = $this->effectiveSchema($schema);
        $rows = $this->runRows(
            'SELECT c.relname AS name, '
            . "CASE c.relkind WHEN 'v' THEN 'VIEW' ELSE 'BASE TABLE' END AS type, "
            . 'COALESCE(c.reltuples, 0) AS rows_estimate, '
            . 'pg_total_relation_size(c.oid) AS total_bytes '
            . 'FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace '
            . "WHERE n.nspname = ? AND c.relkind IN ('r', 'v', 'm', 'p') ORDER BY c.relname",
            [$schemaName]
        );
        $tables = [];
        foreach ($rows as $row) {
            $tables[] = [
                'name' => (string) ($row['name'] ?? ''),
                'type' => (string) ($row['type'] ?? 'BASE TABLE'),
                'rows_estimate' => isset($row['rows_estimate']) ? (string) $row['rows_estimate'] : '0',
                'total_bytes' => isset($row['total_bytes']) ? (string) $row['total_bytes'] : '0',
            ];
        }
        return $tables;
    }

    /**
     * @return array
     */
    public function getTableColumns(string $db, string $table, ?string $schema = null): array
    {
        $schemaName = $this->effectiveSchema($schema);
        $rows = $this->runRows(
            'SELECT column_name AS name, data_type AS type, udt_name AS udt_name, is_nullable AS is_nullable, '
            . 'column_default AS default_value, is_identity AS is_identity, ordinal_position AS position '
            . 'FROM information_schema.columns WHERE table_schema = ? AND table_name = ? ORDER BY ordinal_position',
            [$schemaName, $table]
        );
        $primary = $this->primaryKeyColumns($schemaName, $table);
        $columns = [];
        foreach ($rows as $row) {
            $name = (string) ($row['name'] ?? '');
            $default = $row['default_value'] ?? null;
            $columns[] = [
                'name' => $name,
                'type' => (string) ($row['type'] ?? ''),
                'udt_name' => (string) ($row['udt_name'] ?? ''),
                'nullable' => (string) ($row['is_nullable'] ?? 'YES') === 'YES',
                'default' => $default === null ? null : (string) $default,
                'primary_key' => in_array($name, $primary, true),
                'auto_increment' => (string) ($row['is_identity'] ?? 'NO') === 'YES'
                    || strpos((string) $default, 'nextval(') === 0,
                'position' => isset($row['position']) ? (int) $row['position'] : 0,
            ];
        }
        return $columns;
    }

    /**
     * @return array
     */
    public function getTableIndexes(string $db, string $table, ?string $schema = null): array
    {
        $schemaName = $this->effectiveSchema($schema);
        $indexRows = $this->runRows(
            'SELECT idx.relname AS name, ix.indisunique AS is_unique, pg_get_indexdef(idx.oid) AS definition '
            . 'FROM pg_index ix '
            . 'JOIN pg_class idx ON idx.oid = ix.indexrelid '
            . 'JOIN pg_class tbl ON tbl.oid = ix.indrelid '
            . 'JOIN pg_namespace n ON n.oid = tbl.relnamespace '
            . 'WHERE n.nspname = ? AND tbl.relname = ? ORDER BY idx.relname',
            [$schemaName, $table]
        );
        $columnRows = $this->runRows(
            'SELECT idx.relname AS index_name, att.attname AS column_name '
            . 'FROM pg_index ix '
            . 'JOIN pg_class idx ON idx.oid = ix.indexrelid '
            . 'JOIN pg_class tbl ON tbl.oid = ix.indrelid '
            . 'JOIN pg_namespace n ON n.oid = tbl.relnamespace '
            . 'JOIN LATERAL unnest(ix.indkey) WITH ORDINALITY AS k(attnum, ord) ON true '
            . 'JOIN pg_attribute att ON att.attrelid = tbl.oid AND att.attnum = k.attnum '
            . 'WHERE n.nspname = ? AND tbl.relname = ? ORDER BY idx.relname, k.ord',
            [$schemaName, $table]
        );
        $columnsByIndex = [];
        foreach ($columnRows as $row) {
            $columnsByIndex[(string) ($row['index_name'] ?? '')][] = (string) ($row['column_name'] ?? '');
        }
        $indexes = [];
        foreach ($indexRows as $row) {
            $name = (string) ($row['name'] ?? '');
            $isUnique = $row['is_unique'] ?? false;
            $indexes[] = [
                'name' => $name,
                'unique' => $isUnique === true || $isUnique === 1 || $isUnique === '1' || $isUnique === 't',
                'type' => 'btree',
                'columns' => $columnsByIndex[$name] ?? [],
                'definition' => isset($row['definition']) ? (string) $row['definition'] : '',
            ];
        }
        return $indexes;
    }

    /**
     * @return array
     */
    public function getTableForeignKeys(string $db, string $table, ?string $schema = null): array
    {
        $schemaName = $this->effectiveSchema($schema);
        $rows = $this->runRows(
            'SELECT tc.constraint_name AS name, kcu.column_name AS column_name, '
            . 'ccu.table_name AS referenced_table, ccu.column_name AS referenced_column, '
            . 'rc.update_rule AS on_update, rc.delete_rule AS on_delete '
            . 'FROM information_schema.table_constraints tc '
            . 'JOIN information_schema.key_column_usage kcu ON kcu.constraint_schema = tc.constraint_schema '
            . 'AND kcu.constraint_name = tc.constraint_name AND kcu.table_name = tc.table_name '
            . 'JOIN information_schema.constraint_column_usage ccu ON ccu.constraint_schema = tc.constraint_schema '
            . 'AND ccu.constraint_name = tc.constraint_name '
            . 'JOIN information_schema.referential_constraints rc ON rc.constraint_schema = tc.constraint_schema '
            . 'AND rc.constraint_name = tc.constraint_name '
            . "WHERE tc.table_schema = ? AND tc.table_name = ? AND tc.constraint_type = 'FOREIGN KEY' "
            . 'ORDER BY tc.constraint_name, kcu.ordinal_position',
            [$schemaName, $table]
        );
        return $this->groupForeignKeyRows($rows);
    }

    public function getTableDdl(string $db, string $table, ?string $schema = null): string
    {
        $schemaName = $this->effectiveSchema($schema);
        $qualified = SqlDialect::quoteStandardIdentifier($schemaName)
            . '.' . SqlDialect::quoteStandardIdentifier($table);
        $lines = [];
        foreach ($this->getTableColumns($db, $table, $schema) as $column) {
            $line = SqlDialect::quoteStandardIdentifier($column['name']) . ' ' . $column['type'];
            if (!$column['nullable'] && !$column['primary_key']) {
                $line .= ' NOT NULL';
            }
            if ($column['default'] !== null && $column['default'] !== '') {
                $line .= ' DEFAULT ' . $column['default'];
            }
            $lines[] = $line;
        }
        $primary = $this->primaryKeyColumns($schemaName, $table);
        if ($primary !== []) {
            $quoted = [];
            foreach ($primary as $pkColumn) {
                $quoted[] = SqlDialect::quoteStandardIdentifier($pkColumn);
            }
            $lines[] = 'PRIMARY KEY (' . implode(', ', $quoted) . ')';
        }
        $ddl = 'CREATE TABLE ' . $qualified . ' (' . "\n" . '    ' . implode(",\n    ", $lines) . "\n" . ');';
        foreach ($this->getTableIndexes($db, $table, $schema) as $index) {
            if (($index['definition'] ?? '') !== '') {
                $ddl .= "\n" . $index['definition'] . ';';
            }
        }
        return $ddl;
    }

    protected function connectPdo(): PDO
    {
        if (!extension_loaded('pdo_pgsql')) {
            throw new RuntimeException('pdo_pgsql extension is not loaded.');
        }
        $database = $this->currentDatabase;
        if ($database === '') {
            throw new InvalidArgumentException('PostgreSQL database name is required.');
        }
        $socket = $this->profileString(['socket', 'unix_socket']);
        $host = $socket !== '' ? $socket : $this->profileString(['host'], '127.0.0.1');
        if ($host !== '' && $host[0] === '/') {
            $socket = $host;
            $host = '';
        }
        $port = (int) $this->profileValue(['port'], 5432);
        $parts = [];
        if ($socket !== '') {
            $parts[] = 'host=' . $socket;
        } else {
            $parts[] = 'host=' . $host;
            $parts[] = 'port=' . $port;
        }
        $parts[] = 'dbname=' . $database;
        $parts[] = 'sslmode=' . $this->sslMode();
        $dsn = 'pgsql:' . implode(';', $parts);
        $user = $this->profileString(['username', 'user']);
        $password = $this->profileString(['password'], '');
        $options = [
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_STRINGIFY_FETCHES => false,
        ];
        $pdo = new PDO($dsn, $user !== '' ? $user : null, $password !== '' ? $password : null, $options);
        $schemaName = $this->currentSchema !== '' ? $this->currentSchema : 'public';
        $pdo->query('SET search_path TO ' . SqlDialect::quoteStandardIdentifier($schemaName));
        return $pdo;
    }

    protected function fetchServerVersion(PDO $pdo): string
    {
        $stmt = $pdo->query('SELECT version() AS version');
        if ($stmt === false) {
            return '';
        }
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) && isset($row['version']) ? (string) $row['version'] : '';
    }

    protected function qualifiedTable(string $db, string $table, ?string $schema): string
    {
        $schemaName = $this->effectiveSchema($schema);
        return SqlDialect::quoteStandardIdentifier($schemaName)
            . '.' . SqlDialect::quoteStandardIdentifier($table);
    }

    protected function explainPrefix(): string
    {
        return 'EXPLAIN ';
    }

    protected function onQueryException(PDOException $e): void
    {
        $isAborted = (string) $e->getCode() === '25P02'
            || strpos($e->getMessage(), 'current transaction is aborted') !== false;
        if (!$isAborted || $this->pdo === null) {
            return;
        }
        try {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
        } catch (Throwable $rollbackError) {
            throw new RuntimeException(
                'Failed to roll back aborted PostgreSQL transaction: ' . $rollbackError->getMessage(),
                0,
                $e
            );
        }
    }

    private function sslMode(): string
    {
        $mode = strtolower(trim($this->profileString(['sslmode', 'ssl_mode'])));
        switch ($mode) {
            case 'disable':
            case 'allow':
            case 'prefer':
            case 'require':
            case 'verify-ca':
            case 'verify-full':
                return $mode;
            default:
                return $this->profileBool(['ssl', 'use_ssl']) ? 'require' : 'prefer';
        }
    }

    private function effectiveSchema(?string $schema): string
    {
        if ($schema !== null && $schema !== '') {
            return $schema;
        }
        return $this->currentSchema !== '' ? $this->currentSchema : 'public';
    }

    /**
     * @return string[]
     */
    private function primaryKeyColumns(string $schemaName, string $table): array
    {
        $rows = $this->runRows(
            'SELECT kcu.column_name AS name '
            . 'FROM information_schema.table_constraints tc '
            . 'JOIN information_schema.key_column_usage kcu ON kcu.constraint_schema = tc.constraint_schema '
            . 'AND kcu.constraint_name = tc.constraint_name AND kcu.table_name = tc.table_name '
            . "WHERE tc.table_schema = ? AND tc.table_name = ? AND tc.constraint_type = 'PRIMARY KEY' "
            . 'ORDER BY kcu.ordinal_position',
            [$schemaName, $table]
        );
        $columns = [];
        foreach ($rows as $row) {
            $columns[] = (string) ($row['name'] ?? '');
        }
        return $columns;
    }

    /**
     * @param array $rows flat FK rows with canonical aliases
     * @return array grouped foreign keys
     */
    private function groupForeignKeyRows(array $rows): array
    {
        $grouped = [];
        foreach ($rows as $row) {
            $name = (string) ($row['name'] ?? '');
            if (!isset($grouped[$name])) {
                $grouped[$name] = [
                    'name' => $name,
                    'columns' => [],
                    'referenced_table' => (string) ($row['referenced_table'] ?? ''),
                    'referenced_columns' => [],
                    'on_update' => (string) ($row['on_update'] ?? ''),
                    'on_delete' => (string) ($row['on_delete'] ?? ''),
                ];
            }
            $grouped[$name]['columns'][] = (string) ($row['column_name'] ?? '');
            $grouped[$name]['referenced_columns'][] = (string) ($row['referenced_column'] ?? '');
        }
        return array_values($grouped);
    }

    public function createTable(string $db, string $table, array $columns, array $options = [], ?string $schema = null): string
    {
        $pdo = $this->pdo();
        $schemaName = $schema !== null && $schema !== '' ? $schema : $this->effectiveSchema($schema);
        $sql = SqlDialect::buildCreateTableDdl(SqlDialect::ENGINE_POSTGRESQL, $table, $columns, $options, $schemaName);
        $this->runPdoStatement($pdo, $sql);
        if (!empty($options['indexes']) && is_array($options['indexes'])) {
            foreach ($options['indexes'] as $idx) {
                if (is_array($idx)) {
                    $this->manageIndex($db, $table, array_merge(['action' => 'create'], $idx), $schemaName);
                }
            }
        }
        return $sql;
    }

    public function alterTable(string $db, string $table, array $spec, ?string $schema = null): string
    {
        $pdo = $this->pdo();
        $schemaName = $this->effectiveSchema($schema);
        $qualified = SqlDialect::quoteQualifiedIdentifier([$schemaName, $table], SqlDialect::ENGINE_POSTGRESQL);
        $stmts = [];
        $op = (string) ($spec['op'] ?? '');
        if ($op === 'add_column' && !empty($spec['column']) && is_array($spec['column'])) {
            $col = $spec['column'];
            $colName = SqlDialect::quoteIdentifier((string) ($col['name'] ?? ''), SqlDialect::ENGINE_POSTGRESQL);
            $type = (string) ($col['type'] ?? 'TEXT');
            $nullSql = (isset($col['nullable']) && !$col['nullable']) ? ' NOT NULL' : '';
            $stmts[] = 'ALTER TABLE ' . $qualified . ' ADD COLUMN ' . $colName . ' ' . $type . $nullSql;
        } elseif ($op === 'drop_column' && !empty($spec['column'])) {
            $stmts[] = 'ALTER TABLE ' . $qualified . ' DROP COLUMN ' . SqlDialect::quoteIdentifier((string) $spec['column'], SqlDialect::ENGINE_POSTGRESQL);
        } elseif ($op === 'rename_column' && !empty($spec['from']) && !empty($spec['to'])) {
            $stmts[] = 'ALTER TABLE ' . $qualified . ' RENAME COLUMN '
                . SqlDialect::quoteIdentifier((string) $spec['from'], SqlDialect::ENGINE_POSTGRESQL)
                . ' TO ' . SqlDialect::quoteIdentifier((string) $spec['to'], SqlDialect::ENGINE_POSTGRESQL);
        } elseif ($op === 'modify_column' && !empty($spec['column']) && is_array($spec['column'])) {
            $col = $spec['column'];
            $colName = SqlDialect::quoteIdentifier((string) ($col['name'] ?? ''), SqlDialect::ENGINE_POSTGRESQL);
            if (!empty($col['type'])) {
                $stmts[] = 'ALTER TABLE ' . $qualified . ' ALTER COLUMN ' . $colName . ' TYPE ' . (string) $col['type'];
            }
            if (array_key_exists('nullable', $col)) {
                $stmts[] = 'ALTER TABLE ' . $qualified . ' ALTER COLUMN ' . $colName . ($col['nullable'] ? ' DROP NOT NULL' : ' SET NOT NULL');
            }
        }
        if ($stmts === []) {
            throw new InvalidArgumentException('Unsupported PostgreSQL alter operation.');
        }
        $pdo->beginTransaction();
        try {
            foreach ($stmts as $sql) {
                $this->runPdoStatement($pdo, $sql);
            }
            $pdo->commit();
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        }
        return implode(";\n", $stmts);
    }

    public function manageIndex(string $db, string $table, array $spec, ?string $schema = null): string
    {
        $pdo = $this->pdo();
        $schemaName = $this->effectiveSchema($schema);
        $qualified = SqlDialect::quoteQualifiedIdentifier([$schemaName, $table], SqlDialect::ENGINE_POSTGRESQL);
        $action = strtolower((string) ($spec['action'] ?? 'create'));
        $name = trim((string) ($spec['name'] ?? ''));
        if ($action === 'drop') {
            if ($name === '') {
                throw new InvalidArgumentException('Index name is required to drop.');
            }
            $sql = 'DROP INDEX ' . SqlDialect::quoteQualifiedIdentifier([$schemaName, $name], SqlDialect::ENGINE_POSTGRESQL);
            $this->runPdoStatement($pdo, $sql);
            return $sql;
        }
        $cols = isset($spec['columns']) && is_array($spec['columns']) ? $spec['columns'] : [];
        if ($cols === []) {
            throw new InvalidArgumentException('At least one column is required for index.');
        }
        $type = strtoupper(trim((string) ($spec['type'] ?? 'INDEX')));
        $colParts = [];
        $colNames = [];
        foreach ($cols as $c) {
            $cName = is_array($c) ? (string) ($c['column'] ?? '') : (string) $c;
            $colNames[] = $cName;
            $dir = is_array($c) && strtoupper((string) ($c['direction'] ?? 'ASC')) === 'DESC' ? ' DESC' : '';
            $colParts[] = SqlDialect::quoteIdentifier($cName, SqlDialect::ENGINE_POSTGRESQL) . $dir;
        }
        if ($type === 'PRIMARY') {
            $sql = 'ALTER TABLE ' . $qualified . ' ADD PRIMARY KEY (' . implode(', ', $colParts) . ')';
        } else {
            $idxName = $name !== '' ? $name : 'idx_' . $table . '_' . implode('_', $colNames);
            $uniq = $type === 'UNIQUE' ? 'UNIQUE ' : '';
            $sql = 'CREATE ' . $uniq . 'INDEX ' . SqlDialect::quoteIdentifier($idxName, SqlDialect::ENGINE_POSTGRESQL)
                . ' ON ' . $qualified . ' (' . implode(', ', $colParts) . ')';
        }
        $this->runPdoStatement($pdo, $sql);
        return $sql;
    }

    public function manageForeignKey(string $db, string $table, array $spec, ?string $schema = null): string
    {
        $pdo = $this->pdo();
        $schemaName = $this->effectiveSchema($schema);
        $qualified = SqlDialect::quoteQualifiedIdentifier([$schemaName, $table], SqlDialect::ENGINE_POSTGRESQL);
        $action = strtolower((string) ($spec['action'] ?? 'create'));
        $name = trim((string) ($spec['name'] ?? ''));
        if ($action === 'drop') {
            if ($name === '') {
                throw new InvalidArgumentException('Constraint name is required to drop.');
            }
            $sql = 'ALTER TABLE ' . $qualified . ' DROP CONSTRAINT ' . SqlDialect::quoteIdentifier($name, SqlDialect::ENGINE_POSTGRESQL);
            $this->runPdoStatement($pdo, $sql);
            return $sql;
        }
        $col = (string) ($spec['column'] ?? '');
        $refTable = (string) ($spec['ref_table'] ?? '');
        $refCol = (string) ($spec['ref_column'] ?? '');
        if ($col === '' || $refTable === '' || $refCol === '') {
            throw new InvalidArgumentException('Foreign key requires column, ref_table, and ref_column.');
        }
        $fkName = $name !== '' ? $name : 'fk_' . $table . '_' . $col;
        $onDel = SqlDialect::normalizeFkAction((string) ($spec['on_delete'] ?? 'RESTRICT'));
        $onUpd = SqlDialect::normalizeFkAction((string) ($spec['on_update'] ?? 'RESTRICT'));
        $sql = 'ALTER TABLE ' . $qualified . ' ADD CONSTRAINT ' . SqlDialect::quoteIdentifier($fkName, SqlDialect::ENGINE_POSTGRESQL)
            . ' FOREIGN KEY (' . SqlDialect::quoteIdentifier($col, SqlDialect::ENGINE_POSTGRESQL) . ')'
            . ' REFERENCES ' . SqlDialect::quoteQualifiedIdentifier([$schemaName, $refTable], SqlDialect::ENGINE_POSTGRESQL)
            . ' (' . SqlDialect::quoteIdentifier($refCol, SqlDialect::ENGINE_POSTGRESQL) . ')'
            . ' ON DELETE ' . $onDel . ' ON UPDATE ' . $onUpd;
        $this->runPdoStatement($pdo, $sql);
        return $sql;
    }

    public function createDatabase(string $name, array $options = []): void
    {
        $pdo = $this->pdo();
        $sql = 'CREATE DATABASE ' . SqlDialect::quoteIdentifier($name, SqlDialect::ENGINE_POSTGRESQL);
        if (!empty($options['encoding']) && preg_match('/^[A-Za-z0-9_\-]+$/', (string) $options['encoding']) === 1) {
            $sql .= " ENCODING '" . (string) $options['encoding'] . "'";
        }
        if (!empty($options['template']) && preg_match('/^[A-Za-z0-9_]+$/', (string) $options['template']) === 1) {
            $sql .= ' TEMPLATE ' . SqlDialect::quoteIdentifier((string) $options['template'], SqlDialect::ENGINE_POSTGRESQL);
        }
        $this->runPdoStatement($pdo, $sql);
    }

    public function dropDatabase(string $name): void
    {
        $pdo = $this->pdo();
        $this->runPdoStatement($pdo, 'DROP DATABASE ' . SqlDialect::quoteIdentifier($name, SqlDialect::ENGINE_POSTGRESQL));
    }

    public function tableOperation(string $db, string $table, string $op, array $options = [], ?string $schema = null): array
    {
        $pdo = $this->pdo();
        $schemaName = $this->effectiveSchema($schema);
        $qualified = SqlDialect::quoteQualifiedIdentifier([$schemaName, $table], SqlDialect::ENGINE_POSTGRESQL);
        switch (strtolower($op)) {
            case 'analyze':
                $this->runPdoStatement($pdo, 'ANALYZE ' . $qualified);
                return ['ok' => true, 'message' => 'Analyzed ' . $table];
            case 'vacuum':
                $this->runPdoStatement($pdo, 'VACUUM ' . $qualified);
                return ['ok' => true, 'message' => 'Vacuumed ' . $table];
            case 'truncate':
                $this->runPdoStatement($pdo, 'TRUNCATE TABLE ' . $qualified);
                return ['ok' => true, 'message' => 'Truncated ' . $table];
            case 'drop':
                $this->runPdoStatement($pdo, 'DROP TABLE ' . $qualified);
                return ['ok' => true, 'message' => 'Dropped ' . $table];
            case 'rename':
                $newName = trim((string) ($options['new_name'] ?? ''));
                $this->runPdoStatement($pdo, 'ALTER TABLE ' . $qualified . ' RENAME TO ' . SqlDialect::quoteIdentifier($newName, SqlDialect::ENGINE_POSTGRESQL));
                return ['ok' => true, 'message' => 'Renamed to ' . $newName];
            case 'copy':
                $newName = trim((string) ($options['new_name'] ?? ''));
                $withData = !empty($options['with_data']);
                $target = SqlDialect::quoteQualifiedIdentifier([$schemaName, $newName], SqlDialect::ENGINE_POSTGRESQL);
                $this->runPdoStatement($pdo, 'CREATE TABLE ' . $target . ' AS TABLE ' . $qualified . ($withData ? '' : ' WITH NO DATA'));
                return ['ok' => true, 'message' => 'Copied to ' . $newName];
            default:
                throw new InvalidArgumentException('Unsupported PostgreSQL table operation: ' . $op);
        }
    }
}

/**
 * SQLite driver (`pdo_sqlite`): every file path is resolved through
 * PathGuard, foreign keys are enforced per connection, and metadata comes
 * from `sqlite_master` plus PRAGMA introspection.
 */
final class SqliteDriver extends PdoDriverBase
{
    private string $resolvedPath;
    private string $displayName;
    private PathGuard $guard;

    /**
     * @param array $profile
     */
    public function __construct(array $profile, ?PathGuard $guard = null)
    {
        parent::__construct($profile);
        if ($guard === null) {
            throw new InvalidArgumentException('SQLite connections require a PathGuard.');
        }
        $this->guard = $guard;
        if (getenv('DATADOCK_SQLITE_ENABLED') === '0') {
            throw new RuntimeException('SQLite support is disabled by DATADOCK_SQLITE_ENABLED=0.');
        }
        $candidate = $this->profileString(['database', 'db', 'path', 'file']);
        if ($candidate === '') {
            throw new InvalidArgumentException('SQLite database path is required.');
        }
        if ($candidate === ':memory:') {
            $this->resolvedPath = ':memory:';
            $this->displayName = ':memory:';
        } else {
            $this->resolvedPath = $guard->resolveTarget($candidate);
            $this->displayName = basename($this->resolvedPath);
        }
        $this->currentDatabase = $this->displayName;
        $this->currentSchema = 'main';
    }

    public function getEngine(): string
    {
        return SqlDialect::ENGINE_SQLITE;
    }

    public function getDatabasePath(): string
    {
        return $this->resolvedPath;
    }

    /**
     * Maps a PHP value (or __blob marker) to its SQLite storage class,
     * mirroring `typeof(col)`: null, integer, real, text, blob.
     *
     * @param mixed $value
     */
    public static function storageTypeOf($value): string
    {
        if ($value === null) {
            return 'null';
        }
        if (is_int($value) || is_bool($value)) {
            return 'integer';
        }
        if (is_float($value)) {
            return 'real';
        }
        if (is_array($value) && array_key_exists('__blob', $value)) {
            return 'blob';
        }
        if (is_string($value)) {
            return 'text';
        }
        throw new InvalidArgumentException('Unsupported value for SQLite storage type detection.');
    }

    /**
     * @return array
     */
    public function getCapabilities(): array
    {
        $journalMode = '';
        try {
            $rows = $this->runRows('PRAGMA journal_mode');
            if ($rows !== [] && isset($rows[0]['journal_mode'])) {
                $journalMode = (string) $rows[0]['journal_mode'];
            }
        } catch (Throwable $e) {
            $journalMode = '';
        }
        return [
            'engine' => $this->getEngine(),
            'server_version' => $this->getServerVersion(),
            'supports_schemas' => false,
            'supports_views' => true,
            'supports_triggers' => true,
            'supports_foreign_keys' => true,
            'foreign_keys_enforced' => true,
            'journal_mode' => $journalMode,
            'database_path' => $this->resolvedPath,
        ];
    }

    public function selectDatabase(string $db, ?string $schema = null): void
    {
        $this->assertMainSchema($schema);
        if ($db !== '') {
            $this->currentDatabase = $db;
        }
    }

    /**
     * @return array
     */
    public function listDatabases(): array
    {
        return [['name' => $this->displayName, 'path' => $this->resolvedPath]];
    }

    /**
     * @return array
     */
    public function listSchemas(): array
    {
        return ['main'];
    }

    /**
     * @return array
     */
    public function listTables(string $db, ?string $schema = null): array
    {
        $this->assertMainSchema($schema);
        $rows = $this->runRows(
            "SELECT name, type, sql FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name"
        );
        $tables = [];
        foreach ($rows as $row) {
            $name = (string) ($row['name'] ?? '');
            $countRows = $this->runRows('SELECT COUNT(*) AS total_count FROM ' . $this->quoteIdentifier($name));
            $estimate = '0';
            if ($countRows !== [] && isset($countRows[0]['total_count'])) {
                $estimate = (string) $countRows[0]['total_count'];
            }
            $tables[] = [
                'name' => $name,
                'type' => (string) ($row['type'] ?? '') === 'view' ? 'VIEW' : 'BASE TABLE',
                'rows_estimate' => $estimate,
                'sql' => isset($row['sql']) ? (string) $row['sql'] : '',
            ];
        }
        return $tables;
    }

    /**
     * @return array
     */
    public function getTableColumns(string $db, string $table, ?string $schema = null): array
    {
        $this->assertMainSchema($schema);
        $rows = $this->runRows('PRAGMA table_info(' . $this->quoteIdentifier($table) . ')');
        $pkCount = 0;
        foreach ($rows as $row) {
            if ((int) ($row['pk'] ?? 0) > 0) {
                $pkCount++;
            }
        }
        $columns = [];
        foreach ($rows as $row) {
            $name = (string) ($row['name'] ?? '');
            $type = (string) ($row['type'] ?? '');
            $pk = (int) ($row['pk'] ?? 0);
            $default = $row['dflt_value'] ?? null;
            $columns[] = [
                'name' => $name,
                'type' => $type,
                'nullable' => (int) ($row['notnull'] ?? 0) === 0,
                'default' => $default === null ? null : (string) $default,
                'primary_key' => $pk > 0,
                'auto_increment' => $pk === 1 && $pkCount === 1 && strtoupper(trim($type)) === 'INTEGER',
                'position' => isset($row['cid']) ? (int) $row['cid'] : 0,
            ];
        }
        return $columns;
    }

    /**
     * @return array
     */
    public function getTableIndexes(string $db, string $table, ?string $schema = null): array
    {
        $this->assertMainSchema($schema);
        $indexRows = $this->runRows('PRAGMA index_list(' . $this->quoteIdentifier($table) . ')');
        $indexes = [];
        foreach ($indexRows as $row) {
            $name = (string) ($row['name'] ?? '');
            $columnRows = $this->runRows('PRAGMA index_info(' . $this->quoteIdentifier($name) . ')');
            $columns = [];
            foreach ($columnRows as $columnRow) {
                $columns[] = (string) ($columnRow['name'] ?? '');
            }
            $indexes[] = [
                'name' => $name,
                'unique' => (int) ($row['unique'] ?? 0) === 1,
                'type' => (string) ($row['origin'] ?? ''),
                'columns' => $columns,
            ];
        }
        return $indexes;
    }

    /**
     * @return array
     */
    public function getTableForeignKeys(string $db, string $table, ?string $schema = null): array
    {
        $this->assertMainSchema($schema);
        $rows = $this->runRows('PRAGMA foreign_key_list(' . $this->quoteIdentifier($table) . ')');
        $grouped = [];
        foreach ($rows as $row) {
            $id = (string) ($row['id'] ?? '');
            if (!isset($grouped[$id])) {
                $grouped[$id] = [
                    'name' => '',
                    'columns' => [],
                    'referenced_table' => (string) ($row['table'] ?? ''),
                    'referenced_columns' => [],
                    'on_update' => (string) ($row['on_update'] ?? ''),
                    'on_delete' => (string) ($row['on_delete'] ?? ''),
                ];
            }
            $grouped[$id]['columns'][] = (string) ($row['from'] ?? '');
            $to = $row['to'] ?? null;
            $grouped[$id]['referenced_columns'][] = $to === null ? '' : (string) $to;
        }
        return array_values($grouped);
    }

    public function getTableDdl(string $db, string $table, ?string $schema = null): string
    {
        $this->assertMainSchema($schema);
        $rows = $this->runRows(
            "SELECT sql FROM sqlite_master WHERE type IN ('table', 'view') AND name = ? LIMIT 1",
            [$table]
        );
        if ($rows === [] || !isset($rows[0]['sql'])) {
            throw new InvalidArgumentException('Table not found: ' . $table);
        }
        return (string) $rows[0]['sql'];
    }

    protected function connectPdo(): PDO
    {
        if (!extension_loaded('pdo_sqlite')) {
            throw new RuntimeException('pdo_sqlite extension is not loaded.');
        }
        $options = [
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_STRINGIFY_FETCHES => false,
        ];
        $pdo = new PDO('sqlite:' . $this->resolvedPath, null, null, $options);
        $pdo->setAttribute(PDO::ATTR_TIMEOUT, 5);
        $pdo->query('PRAGMA busy_timeout = 5000');
        $pdo->query('PRAGMA foreign_keys = ON');
        if ($this->resolvedPath !== ':memory:') {
            $pdo->query('PRAGMA journal_mode = WAL');
        }
        return $pdo;
    }

    protected function fetchServerVersion(PDO $pdo): string
    {
        $stmt = $pdo->query('SELECT sqlite_version() AS version');
        if ($stmt === false) {
            return '';
        }
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) && isset($row['version']) ? (string) $row['version'] : '';
    }

    protected function qualifiedTable(string $db, string $table, ?string $schema): string
    {
        $this->assertMainSchema($schema);
        return $this->quoteIdentifier($table);
    }

    protected function explainPrefix(): string
    {
        return 'EXPLAIN QUERY PLAN ';
    }

    private function assertMainSchema(?string $schema): void
    {
        if ($schema !== null && $schema !== '' && $schema !== 'main') {
            throw new InvalidArgumentException('SQLite only supports the main schema.');
        }
    }

    public function createTable(string $db, string $table, array $columns, array $options = [], ?string $schema = null): string
    {
        $this->assertMainSchema($schema);
        $pdo = $this->pdo();
        $sql = SqlDialect::buildCreateTableDdl(SqlDialect::ENGINE_SQLITE, $table, $columns, $options, null);
        $this->runPdoStatement($pdo, $sql);
        if (!empty($options['indexes']) && is_array($options['indexes'])) {
            foreach ($options['indexes'] as $idx) {
                if (is_array($idx)) {
                    $this->manageIndex($db, $table, array_merge(['action' => 'create'], $idx), null);
                }
            }
        }
        return $sql;
    }

    public function alterTable(string $db, string $table, array $spec, ?string $schema = null): string
    {
        $this->assertMainSchema($schema);
        $pdo = $this->pdo();
        $op = (string) ($spec['op'] ?? '');
        $qTable = SqlDialect::quoteIdentifier($table, SqlDialect::ENGINE_SQLITE);

        if ($op === 'add_column' && !empty($spec['column']) && is_array($spec['column']) && empty($spec['force_swap'])) {
            $col = $spec['column'];
            $colName = SqlDialect::quoteIdentifier((string) ($col['name'] ?? ''), SqlDialect::ENGINE_SQLITE);
            $type = (string) ($col['type'] ?? 'TEXT');
            $sql = 'ALTER TABLE ' . $qTable . ' ADD COLUMN ' . $colName . ' ' . $type;
            if (array_key_exists('default', $col) && $col['default'] !== null && $col['default'] !== '') {
                $def = (string) $col['default'];
                $sql .= is_numeric($def) || strtoupper($def) === 'NULL'
                    ? ' DEFAULT ' . $def
                    : " DEFAULT '" . str_replace("'", "''", $def) . "'";
            }
            $this->runPdoStatement($pdo, $sql);
            return $sql;
        }

        if ($op === 'rename_column' && !empty($spec['from']) && !empty($spec['to'])) {
            $sql = 'ALTER TABLE ' . $qTable . ' RENAME COLUMN '
                . SqlDialect::quoteIdentifier((string) $spec['from'], SqlDialect::ENGINE_SQLITE)
                . ' TO ' . SqlDialect::quoteIdentifier((string) $spec['to'], SqlDialect::ENGINE_SQLITE);
            $this->runPdoStatement($pdo, $sql);
            return $sql;
        }

        if ($op === 'rebuild' || $op === 'modify_column' || $op === 'drop_column' || !empty($spec['columns'])) {
            $newColumns = isset($spec['columns']) && is_array($spec['columns']) ? $spec['columns'] : [];
            if ($newColumns === []) {
                throw new InvalidArgumentException('Full column list is required for SQLite table swap.');
            }
            $options = isset($spec['options']) && is_array($spec['options']) ? $spec['options'] : [];
            if (!isset($options['foreign_keys'])) {
                $fks = $this->getTableForeignKeys($db, $table, null);
                $fkList = [];
                foreach ($fks as $fk) {
                    $normalizedFk = $this->normalizeFkSpec($fk);
                    if ($normalizedFk !== null) {
                        $fkList[] = $normalizedFk;
                    }
                }
                $options['foreign_keys'] = $fkList;
            }
            return $this->executeSqliteTwelveStepSwap($pdo, $db, $table, $newColumns, $options, $spec);
        }

        throw new InvalidArgumentException('Unsupported SQLite alter operation.');
    }

    /**
     * Full 12-step SQLite transactional table-swap:
     * 1. Read dependent indexes, triggers, views
     * 2. PRAGMA foreign_keys = OFF
     * 3. BEGIN IMMEDIATE
     * 4. CREATE TABLE __dd_tmp_<table>
     * 5. INSERT INTO __dd_tmp_<table> SELECT ... FROM <table>
     * 6. DROP TABLE <table>
     * 7. ALTER TABLE __dd_tmp_<table> RENAME TO <table>
     * 8. Recreate indexes, triggers, views
     * 9. PRAGMA foreign_key_check
     * 10. COMMIT
     * 11. PRAGMA foreign_keys = ON
     */
    private function executeSqliteTwelveStepSwap(PDO $pdo, string $db, string $table, array $newColumns, array $options, array $spec = []): string
    {
        $existingCols = $this->getTableColumns($db, $table, null);
        $existingColNames = [];
        foreach ($existingCols as $ec) {
            $existingColNames[] = (string) $ec['name'];
        }

        $renameMap = isset($spec['rename_map']) && is_array($spec['rename_map']) ? $spec['rename_map'] : [];
        $selectExprs = [];
        $insertCols = [];
        foreach ($newColumns as $nc) {
            $newName = (string) ($nc['name'] ?? '');
            $oldName = isset($renameMap[$newName]) ? (string) $renameMap[$newName] : $newName;
            if (in_array($oldName, $existingColNames, true)) {
                $insertCols[] = SqlDialect::quoteIdentifier($newName, SqlDialect::ENGINE_SQLITE);
                $selectExprs[] = SqlDialect::quoteIdentifier($oldName, SqlDialect::ENGINE_SQLITE);
            }
        }

        $depStmt = $pdo->prepare(
            "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND ("
            . "(tbl_name = :t AND type IN ('index', 'trigger')) "
            . "OR (type = 'view' AND sql LIKE :vpat)"
            . ")"
        );
        $depStmt->execute([':t' => $table, ':vpat' => '%' . $table . '%']);
        $dependents = $depStmt->fetchAll(PDO::FETCH_ASSOC);

        $tmpTable = '__dd_tmp_' . $table . '_' . substr(bin2hex(random_bytes(3)), 0, 6);
        $createTmpSql = SqlDialect::buildCreateTableDdl(SqlDialect::ENGINE_SQLITE, $tmpTable, $newColumns, $options, null);
        $qTable = SqlDialect::quoteIdentifier($table, SqlDialect::ENGINE_SQLITE);
        $qTmp = SqlDialect::quoteIdentifier($tmpTable, SqlDialect::ENGINE_SQLITE);

        $this->runPdoStatement($pdo, 'PRAGMA foreign_keys = OFF');
        $this->runPdoStatement($pdo, 'BEGIN IMMEDIATE');
        try {
            $this->runPdoStatement($pdo, $createTmpSql);
            if ($insertCols !== []) {
                $this->runPdoStatement(
                    $pdo,
                    'INSERT INTO ' . $qTmp . ' (' . implode(', ', $insertCols) . ') '
                    . 'SELECT ' . implode(', ', $selectExprs) . ' FROM ' . $qTable
                );
            }
            $this->runPdoStatement($pdo, 'DROP TABLE ' . $qTable);
            $this->runPdoStatement($pdo, 'ALTER TABLE ' . $qTmp . ' RENAME TO ' . $qTable);

            foreach ($dependents as $dep) {
                $depType = strtolower((string) ($dep['type'] ?? ''));
                $depName = (string) ($dep['name'] ?? '');
                $depSql = (string) ($dep['sql'] ?? '');
                if ($depSql === '' || strpos($depName, 'sqlite_autoindex_') === 0) {
                    continue;
                }
                if ($depType === 'view') {
                    $this->runPdoStatement($pdo, 'DROP VIEW IF EXISTS ' . SqlDialect::quoteIdentifier($depName, SqlDialect::ENGINE_SQLITE));
                }
                try {
                    $this->runPdoStatement($pdo, $depSql);
                } catch (Throwable $depErr) {
                    // Only rethrow if not a dropped-column index; callers expect explicit failure on broken triggers/views
                    throw $depErr;
                }
            }

            $fkCheck = $pdo->query('PRAGMA foreign_key_check')->fetchAll(PDO::FETCH_ASSOC);
            if ($fkCheck !== []) {
                throw new RuntimeException('Foreign key integrity check failed after SQLite table swap.');
            }
            $this->runPdoStatement($pdo, 'COMMIT');
        } catch (Throwable $e) {
            try {
                $this->runPdoStatement($pdo, 'ROLLBACK');
            } catch (Throwable $ignored) {
            }
            $this->runPdoStatement($pdo, 'PRAGMA foreign_keys = ON');
            throw $e;
        }
        $this->runPdoStatement($pdo, 'PRAGMA foreign_keys = ON');
        return $this->getTableDdl($db, $table, null);
    }

    public function manageIndex(string $db, string $table, array $spec, ?string $schema = null): string
    {
        $this->assertMainSchema($schema);
        $pdo = $this->pdo();
        $action = strtolower((string) ($spec['action'] ?? 'create'));
        $name = trim((string) ($spec['name'] ?? ''));
        if ($action === 'drop') {
            if ($name === '') {
                throw new InvalidArgumentException('Index name is required to drop.');
            }
            $sql = 'DROP INDEX ' . SqlDialect::quoteIdentifier($name, SqlDialect::ENGINE_SQLITE);
            $this->runPdoStatement($pdo, $sql);
            return $sql;
        }
        $cols = isset($spec['columns']) && is_array($spec['columns']) ? $spec['columns'] : [];
        if ($cols === []) {
            throw new InvalidArgumentException('At least one column is required for index.');
        }
        $type = strtoupper(trim((string) ($spec['type'] ?? 'INDEX')));
        $colParts = [];
        $colNames = [];
        foreach ($cols as $c) {
            $cName = is_array($c) ? (string) ($c['column'] ?? '') : (string) $c;
            $dir = is_array($c) && strtoupper((string) ($c['direction'] ?? 'ASC')) === 'DESC' ? ' DESC' : '';
            $colParts[] = SqlDialect::quoteIdentifier($cName, SqlDialect::ENGINE_SQLITE) . $dir;
            $colNames[] = $cName;
        }
        $idxName = $name !== '' ? $name : 'idx_' . $table . '_' . implode('_', $colNames);
        $uniq = $type === 'UNIQUE' ? 'UNIQUE ' : '';
        $sql = 'CREATE ' . $uniq . 'INDEX ' . SqlDialect::quoteIdentifier($idxName, SqlDialect::ENGINE_SQLITE)
            . ' ON ' . SqlDialect::quoteIdentifier($table, SqlDialect::ENGINE_SQLITE)
            . ' (' . implode(', ', $colParts) . ')';
        $this->runPdoStatement($pdo, $sql);
        return $sql;
    }

    public function manageForeignKey(string $db, string $table, array $spec, ?string $schema = null): string
    {
        $this->assertMainSchema($schema);
        $pdo = $this->pdo();
        $action = strtolower((string) ($spec['action'] ?? 'create'));
        $cols = $this->getTableColumns($db, $table, null);
        $fks = $this->getTableForeignKeys($db, $table, null);
        $dropCol = !empty($spec['columns']) && is_array($spec['columns'])
            ? (string) $spec['columns'][0]
            : (string) ($spec['column'] ?? '');
        $fkList = [];
        foreach ($fks as $fk) {
            $normalizedFk = $this->normalizeFkSpec($fk);
            if ($normalizedFk === null) {
                continue;
            }
            if ($action === 'drop' && $normalizedFk['column'] === $dropCol) {
                continue;
            }
            $fkList[] = $normalizedFk;
        }
        if ($action !== 'drop') {
            $addedFk = $this->normalizeFkSpec($spec);
            if ($addedFk === null) {
                throw new InvalidArgumentException('Foreign key column, referenced table, and referenced column are required.');
            }
            $fkList[] = $addedFk;
        }
        return $this->executeSqliteTwelveStepSwap($pdo, $db, $table, $cols, ['foreign_keys' => $fkList]);
    }

    /**
     * @param array $fk
     * @return ?array
     */
    private function normalizeFkSpec(array $fk): ?array
    {
        $fkCol = !empty($fk['columns']) && is_array($fk['columns'])
            ? (string) $fk['columns'][0]
            : (string) ($fk['column'] ?? '');
        $fkRefTable = (string) ($fk['referenced_table'] ?? $fk['ref_table'] ?? '');
        $fkRefCol = !empty($fk['referenced_columns']) && is_array($fk['referenced_columns'])
            ? (string) $fk['referenced_columns'][0]
            : (string) ($fk['ref_column'] ?? '');
        if ($fkCol === '' || $fkRefTable === '' || $fkRefCol === '') {
            return null;
        }
        return [
            'column' => $fkCol,
            'ref_table' => $fkRefTable,
            'ref_column' => $fkRefCol,
            'on_delete' => (string) ($fk['on_delete'] ?? 'RESTRICT'),
            'on_update' => (string) ($fk['on_update'] ?? 'RESTRICT'),
        ];
    }

    public function createDatabase(string $name, array $options = []): void
    {
        $clean = basename($name);
        if (!preg_match('/\.(sqlite|sqlite3|db)$/i', $clean)) {
            $clean .= '.sqlite';
        }
        $target = $this->guard->resolveTarget($this->guard->getRootDir() . DIRECTORY_SEPARATOR . $clean);
        if (file_exists($target)) {
            throw new InvalidArgumentException('SQLite database file already exists.');
        }
        $created = new PDO('sqlite:' . $target);
        $created = null;
    }

    public function dropDatabase(string $name): void
    {
        $target = $this->guard->resolveExisting($this->guard->getRootDir() . DIRECTORY_SEPARATOR . ltrim($name, '/\\'));
        if ($target === $this->resolvedPath) {
            $this->close();
        }
        if (!@unlink($target)) {
            throw new RuntimeException('Unable to delete SQLite database file.');
        }
    }

    public function tableOperation(string $db, string $table, string $op, array $options = [], ?string $schema = null): array
    {
        $this->assertMainSchema($schema);
        $pdo = $this->pdo();
        $qTable = SqlDialect::quoteIdentifier($table, SqlDialect::ENGINE_SQLITE);
        switch (strtolower($op)) {
            case 'analyze':
                $this->runPdoStatement($pdo, 'ANALYZE ' . $qTable);
                return ['ok' => true, 'message' => 'Analyzed ' . $table];
            case 'vacuum':
                $this->runPdoStatement($pdo, 'VACUUM');
                return ['ok' => true, 'message' => 'Vacuumed SQLite database'];
            case 'check':
                $res = $pdo->query('PRAGMA integrity_check')->fetchColumn();
                return ['ok' => true, 'message' => 'Integrity check: ' . (string) $res];
            case 'truncate':
                $this->runPdoStatement($pdo, 'DELETE FROM ' . $qTable);
                return ['ok' => true, 'message' => 'Truncated ' . $table];
            case 'drop':
                $this->runPdoStatement($pdo, 'DROP TABLE ' . $qTable);
                return ['ok' => true, 'message' => 'Dropped ' . $table];
            case 'rename':
                $newName = trim((string) ($options['new_name'] ?? ''));
                $this->runPdoStatement($pdo, 'ALTER TABLE ' . $qTable . ' RENAME TO ' . SqlDialect::quoteIdentifier($newName, SqlDialect::ENGINE_SQLITE));
                return ['ok' => true, 'message' => 'Renamed to ' . $newName];
            case 'copy':
                $newName = trim((string) ($options['new_name'] ?? ''));
                $withData = !empty($options['with_data']);
                $qNew = SqlDialect::quoteIdentifier($newName, SqlDialect::ENGINE_SQLITE);
                $ddl = $this->getTableDdl($db, $table, null);
                $replacedDdl = preg_replace('/^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:"[^"]+"|`[^`]+`|\S+)/i', 'CREATE TABLE ' . $qNew, $ddl, 1);
                if (!is_string($replacedDdl) || $replacedDdl === '') {
                    throw new RuntimeException('Unable to clone table DDL.');
                }
                $this->runPdoStatement($pdo, $replacedDdl);
                if ($withData) {
                    $this->runPdoStatement($pdo, 'INSERT INTO ' . $qNew . ' SELECT * FROM ' . $qTable);
                }
                return ['ok' => true, 'message' => 'Copied to ' . $newName];
            default:
                throw new InvalidArgumentException('Unsupported SQLite table operation: ' . $op);
        }
    }
}

/**
 * MySQL/MariaDB driver: `mysqli` primary, `pdo_mysql` fallback. Enforces
 * utf8mb4 and strict reporting, scopes metadata to information_schema with
 * TABLE_SCHEMA = ?, and degrades SHOW DATABASES gracefully for restricted
 * shared-hosting/Aura Panel accounts.
 */
final class MySqlDriver implements DatabaseDriverInterface
{
    /** @var array */
    private array $profile;

    private ?mysqli $mysqli = null;
    private ?PDO $pdo = null;
    private string $mode = '';
    private string $currentDatabase = '';
    private ?string $serverVersion = null;
    private ?bool $isMariaDb = null;

    /**
     * @param array $profile
     */
    public function __construct(array $profile)
    {
        $this->profile = $profile;
        $this->currentDatabase = $this->profileString(['database', 'db']);
    }

    public function getEngine(): string
    {
        return SqlDialect::ENGINE_MYSQL;
    }

    public function connect(): void
    {
        if ($this->mysqli !== null || $this->pdo !== null) {
            return;
        }
        if (extension_loaded('mysqli')) {
            $this->connectMysqli();
            return;
        }
        if (extension_loaded('pdo_mysql')) {
            $this->connectPdoMysql();
            return;
        }
        throw new RuntimeException('MySQL driver unavailable: neither mysqli nor pdo_mysql is loaded.');
    }

    public function close(): void
    {
        if ($this->mysqli !== null) {
            $this->mysqli->close();
            $this->mysqli = null;
        }
        $this->pdo = null;
        $this->mode = '';
        $this->serverVersion = null;
        $this->isMariaDb = null;
    }

    public function getServerVersion(): string
    {
        if ($this->serverVersion !== null) {
            return $this->serverVersion;
        }
        $rows = $this->runRows('SELECT VERSION() AS version');
        $version = $rows !== [] && isset($rows[0]['version']) ? (string) $rows[0]['version'] : '';
        if ($version === '') {
            throw new RuntimeException('Unable to determine MySQL server version.');
        }
        $this->serverVersion = $version;
        return $version;
    }

    /**
     * @return array
     */
    public function getCapabilities(): array
    {
        $version = $this->getServerVersion();
        return [
            'engine' => $this->getEngine(),
            'server_version' => $version,
            'is_mariadb' => $this->detectMariaDb($version),
            'is_mysql8' => !$this->detectMariaDb($version) && version_compare($version, '8.0.0', '>='),
            'supports_views' => true,
            'supports_triggers' => true,
            'supports_routines' => true,
            'supports_events' => true,
            'supports_schemas' => false,
            'charset' => 'utf8mb4',
            'unbuffered' => true,
        ];
    }

    public function quoteIdentifier(string $ident): string
    {
        return SqlDialect::quoteMysqlIdentifier($ident);
    }

    /**
     * @param mixed $value
     */
    public function quoteValue($value): string
    {
        return SqlDialect::quoteValue($value, $this->getEngine());
    }

    /**
     * @return array
     */
    public function listDatabases(): array
    {
        try {
            $rows = $this->runRows('SHOW DATABASES');
            $databases = [];
            foreach ($rows as $row) {
                $values = array_values($row);
                $name = isset($values[0]) ? (string) $values[0] : '';
                if ($name !== '') {
                    $databases[] = ['name' => $name];
                }
            }
            if ($databases !== []) {
                return $databases;
            }
        } catch (Throwable $e) {
            $databases = [];
        }
        return $this->fallbackDatabases();
    }

    public function selectDatabase(string $db, ?string $schema = null): void
    {
        $effective = $db !== '' ? $db : ($schema ?? '');
        if ($effective === '') {
            throw new InvalidArgumentException('Database name must not be empty.');
        }
        if ($this->mysqli === null && $this->pdo === null) {
            $this->currentDatabase = $effective;
            $this->connect();
            return;
        }
        if ($this->mysqli !== null) {
            $this->mysqli->select_db($effective);
            $this->currentDatabase = $effective;
            return;
        }
        if ($effective !== $this->currentDatabase) {
            $this->close();
            $this->currentDatabase = $effective;
            $this->connect();
        }
    }

    /**
     * @return array
     */
    public function listSchemas(): array
    {
        $schemas = [];
        foreach ($this->listDatabases() as $database) {
            $schemas[] = (string) ($database['name'] ?? '');
        }
        return $schemas;
    }

    /**
     * @return array
     */
    public function listTables(string $db, ?string $schema = null): array
    {
        return $this->listTablesByType($db, $schema, null);
    }

    /**
     * @return array
     */
    public function listViews(string $db, ?string $schema = null): array
    {
        return $this->listTablesByType($db, $schema, 'VIEW');
    }

    /**
     * @return array
     */
    public function listTriggers(string $db, ?string $schema = null): array
    {
        $effective = $this->effectiveDatabase($db, $schema);
        return $this->runRows(
            'SELECT TRIGGER_NAME AS name, EVENT_MANIPULATION AS event, ACTION_TIMING AS timing, '
            . 'EVENT_OBJECT_TABLE AS table_name FROM information_schema.TRIGGERS '
            . 'WHERE TRIGGER_SCHEMA = ? ORDER BY TRIGGER_NAME',
            [$effective]
        );
    }

    /**
     * @return array
     */
    public function listRoutines(string $db, ?string $schema = null): array
    {
        $effective = $this->effectiveDatabase($db, $schema);
        return $this->runRows(
            'SELECT ROUTINE_NAME AS name, ROUTINE_TYPE AS type, DATA_TYPE AS return_type '
            . 'FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = ? ORDER BY ROUTINE_NAME',
            [$effective]
        );
    }

    /**
     * @return array
     */
    public function listEvents(string $db, ?string $schema = null): array
    {
        $effective = $this->effectiveDatabase($db, $schema);
        return $this->runRows(
            'SELECT EVENT_NAME AS name, EVENT_TYPE AS type, STATUS AS status '
            . 'FROM information_schema.EVENTS WHERE EVENT_SCHEMA = ? ORDER BY EVENT_NAME',
            [$effective]
        );
    }

    /**
     * @return array
     */
    public function listEngines(): array
    {
        return $this->runRows(
            'SELECT ENGINE AS name, SUPPORT AS support, COMMENT AS comment, TRANSACTIONS AS transactions '
            . 'FROM information_schema.ENGINES ORDER BY ENGINE'
        );
    }

    /**
     * @return array
     */
    public function listCollations(): array
    {
        return $this->runRows(
            'SELECT COLLATION_NAME AS name, CHARACTER_SET_NAME AS charset, IS_DEFAULT AS is_default '
            . 'FROM information_schema.COLLATIONS ORDER BY CHARACTER_SET_NAME, COLLATION_NAME'
        );
    }

    public static function normalizeColumnDefault(?string $default, bool $isMariaDb): ?string
    {
        if ($default === null) {
            return null;
        }
        if (!$isMariaDb) {
            return $default;
        }
        if (strcasecmp($default, 'NULL') === 0) {
            return null;
        }
        if (strlen($default) >= 2 && $default[0] === "'" && substr($default, -1) === "'") {
            return strtr(substr($default, 1, -1), [
                "''" => "'",
                "\\'" => "'",
                '\\\\' => '\\',
            ]);
        }
        return $default;
    }

    /**
     * @return array
     */
    public function getTableColumns(string $db, string $table, ?string $schema = null): array
    {
        $effective = $this->effectiveDatabase($db, $schema);
        $rows = $this->runRows(
            'SELECT COLUMN_NAME AS name, COLUMN_TYPE AS type, IS_NULLABLE AS is_nullable, '
            . 'COLUMN_DEFAULT AS default_value, EXTRA AS extra, COLUMN_KEY AS column_key, '
            . 'CHARACTER_SET_NAME AS charset, COLLATION_NAME AS collation, COLUMN_COMMENT AS comment, '
            . 'ORDINAL_POSITION AS position '
            . 'FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? '
            . 'ORDER BY ORDINAL_POSITION',
            [$effective, $table]
        );
        $isMariaDb = $this->detectMariaDb($this->getServerVersion());
        $columns = [];
        foreach ($rows as $row) {
            $extra = (string) ($row['extra'] ?? '');
            $default = $row['default_value'] ?? null;
            $columns[] = [
                'name' => (string) ($row['name'] ?? ''),
                'type' => (string) ($row['type'] ?? ''),
                'nullable' => (string) ($row['is_nullable'] ?? 'YES') === 'YES',
                'default' => self::normalizeColumnDefault($default === null ? null : (string) $default, $isMariaDb),
                'primary_key' => (string) ($row['column_key'] ?? '') === 'PRI',
                'auto_increment' => strpos($extra, 'auto_increment') !== false,
                'extra' => $extra,
                'charset' => isset($row['charset']) ? (string) $row['charset'] : null,
                'collation' => isset($row['collation']) ? (string) $row['collation'] : null,
                'comment' => (string) ($row['comment'] ?? ''),
                'position' => isset($row['position']) ? (int) $row['position'] : 0,
            ];
        }
        return $columns;
    }

    /**
     * @return array
     */
    public function getTableIndexes(string $db, string $table, ?string $schema = null): array
    {
        $effective = $this->effectiveDatabase($db, $schema);
        $rows = $this->runRows(
            'SELECT INDEX_NAME AS name, COLUMN_NAME AS column_name, NON_UNIQUE AS non_unique, '
            . 'INDEX_TYPE AS type, SEQ_IN_INDEX AS seq FROM information_schema.STATISTICS '
            . 'WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY INDEX_NAME, SEQ_IN_INDEX',
            [$effective, $table]
        );
        $grouped = [];
        foreach ($rows as $row) {
            $name = (string) ($row['name'] ?? '');
            if (!isset($grouped[$name])) {
                $grouped[$name] = [
                    'name' => $name,
                    'unique' => (int) ($row['non_unique'] ?? 1) === 0,
                    'type' => (string) ($row['type'] ?? ''),
                    'columns' => [],
                ];
            }
            $grouped[$name]['columns'][] = (string) ($row['column_name'] ?? '');
        }
        return array_values($grouped);
    }

    /**
     * @return array
     */
    public function getTableForeignKeys(string $db, string $table, ?string $schema = null): array
    {
        $effective = $this->effectiveDatabase($db, $schema);
        $rows = $this->runRows(
            'SELECT kcu.CONSTRAINT_NAME AS name, kcu.COLUMN_NAME AS column_name, '
            . 'kcu.REFERENCED_TABLE_NAME AS referenced_table, '
            . 'kcu.REFERENCED_COLUMN_NAME AS referenced_column, '
            . 'rc.UPDATE_RULE AS on_update, rc.DELETE_RULE AS on_delete '
            . 'FROM information_schema.KEY_COLUMN_USAGE kcu '
            . 'JOIN information_schema.REFERENTIAL_CONSTRAINTS rc '
            . 'ON rc.CONSTRAINT_SCHEMA = kcu.CONSTRAINT_SCHEMA AND rc.CONSTRAINT_NAME = kcu.CONSTRAINT_NAME '
            . 'WHERE kcu.TABLE_SCHEMA = ? AND kcu.TABLE_NAME = ? AND kcu.REFERENCED_TABLE_NAME IS NOT NULL '
            . 'ORDER BY kcu.CONSTRAINT_NAME, kcu.ORDINAL_POSITION',
            [$effective, $table]
        );
        $grouped = [];
        foreach ($rows as $row) {
            $name = (string) ($row['name'] ?? '');
            if (!isset($grouped[$name])) {
                $grouped[$name] = [
                    'name' => $name,
                    'columns' => [],
                    'referenced_table' => (string) ($row['referenced_table'] ?? ''),
                    'referenced_columns' => [],
                    'on_update' => (string) ($row['on_update'] ?? ''),
                    'on_delete' => (string) ($row['on_delete'] ?? ''),
                ];
            }
            $grouped[$name]['columns'][] = (string) ($row['column_name'] ?? '');
            $grouped[$name]['referenced_columns'][] = (string) ($row['referenced_column'] ?? '');
        }
        return array_values($grouped);
    }

    public function getTableDdl(string $db, string $table, ?string $schema = null): string
    {
        $qualified = $this->qualifiedTable($db, $table, $schema);
        $rows = $this->runRows('SHOW CREATE TABLE ' . $qualified);
        if ($rows === []) {
            throw new InvalidArgumentException('Table not found: ' . $table);
        }
        $values = array_values($rows[0]);
        if (count($values) < 2) {
            throw new RuntimeException('Unexpected SHOW CREATE TABLE result.');
        }
        return (string) $values[1];
    }

    public function selectRows(string $db, string $table, array $options = [], ?string $schema = null): array
    {
        $built = SqlDialect::buildSelectSql(
            $this->getEngine(),
            $this->qualifiedTable($db, $table, $schema),
            $options
        );
        $rows = $this->runRows($built['sql'], $built['params']);
        $countRows = $this->runRows($built['count_sql'], $built['count_params']);
        $total = 0;
        if ($countRows !== [] && isset($countRows[0]['total_count'])) {
            $total = (int) $countRows[0]['total_count'];
        }
        return ['rows' => $rows, 'total' => $total];
    }

    public function countRows(string $db, string $table, array $filters = [], ?string $schema = null): int
    {
        $qualified = $this->qualifiedTable($db, $table, $schema);
        $params = [];
        $where = SqlDialect::buildWhereClause($this->getEngine(), $filters, $params);
        $rows = $this->runRows('SELECT COUNT(*) AS total_count FROM ' . $qualified . ($where !== '' ? ' ' . $where : ''), $params);
        if ($rows !== [] && isset($rows[0]['total_count'])) {
            return (int) $rows[0]['total_count'];
        }
        return 0;
    }

    public function insertRow(string $db, string $table, array $data, ?string $schema = null): string
    {
        $built = SqlDialect::buildInsertSql(
            $this->getEngine(),
            $this->qualifiedTable($db, $table, $schema),
            $data
        );
        $result = $this->runWrite($built['sql'], $built['params']);
        return (string) $result['insert_id'];
    }

    public function updateRow(string $db, string $table, array $data, array $where, ?string $schema = null): int
    {
        $built = SqlDialect::buildUpdateSql(
            $this->getEngine(),
            $this->qualifiedTable($db, $table, $schema),
            $data,
            $where
        );
        $result = $this->runWrite($built['sql'], $built['params']);
        return (int) $result['affected'];
    }

    public function deleteRows(string $db, string $table, array $where, ?string $schema = null): int
    {
        $built = SqlDialect::buildDeleteSql(
            $this->getEngine(),
            $this->qualifiedTable($db, $table, $schema),
            $where
        );
        $result = $this->runWrite($built['sql'], $built['params']);
        return (int) $result['affected'];
    }

    public function executeRawQuery(string $sql): array
    {
        $trimmed = trim($sql);
        if ($trimmed === '') {
            throw new InvalidArgumentException('Raw query must not be empty.');
        }
        $statementSql = rtrim($trimmed, ';');
        $this->connect();
        if ($this->mysqli !== null) {
            $result = $this->mysqli->query($statementSql);
            if ($result === true) {
                $affected = (int) $this->mysqli->affected_rows;
                $this->drainMysqliResults();
                return ['columns' => [], 'rows' => [], 'affected' => $affected];
            }
            if ($result === false) {
                throw new RuntimeException('Raw MySQL query failed.');
            }
            $columns = [];
            foreach ($result->fetch_fields() as $field) {
                $columns[] = (string) $field->name;
            }
            $rows = [];
            while (($row = $result->fetch_assoc()) !== null) {
                $rows[] = $this->normalizeRow($row);
            }
            $result->free();
            $this->drainMysqliResults();
            return ['columns' => $columns, 'rows' => $rows, 'affected' => count($rows)];
        }
        if ($this->pdo !== null) {
            $stmt = $this->pdo->prepare($statementSql);
            $stmt->execute();
            if ($stmt->columnCount() > 0) {
                $columns = [];
                for ($i = 0; $i < $stmt->columnCount(); $i++) {
                    $meta = $stmt->getColumnMeta($i);
                    $columns[] = is_array($meta) && isset($meta['name']) ? (string) $meta['name'] : (string) $i;
                }
                $fetched = $stmt->fetchAll(PDO::FETCH_ASSOC);
                $rows = is_array($fetched) ? $this->normalizeRows($fetched) : [];
                return ['columns' => $columns, 'rows' => $rows, 'affected' => count($rows)];
            }
            return ['columns' => [], 'rows' => [], 'affected' => $stmt->rowCount()];
        }
        throw new RuntimeException('MySQL connection is unavailable.');
    }

    private function drainMysqliResults(): void
    {
        if ($this->mysqli === null) {
            return;
        }
        while ($this->mysqli->more_results() && $this->mysqli->next_result()) {
            $extra = $this->mysqli->store_result();
            if ($extra instanceof mysqli_result) {
                $extra->free();
            }
        }
    }

    public function explainQuery(string $sql): array
    {
        $trimmed = trim($sql);
        if ($trimmed === '') {
            throw new InvalidArgumentException('EXPLAIN requires a non-empty query.');
        }
        $toExplain = stripos($trimmed, 'EXPLAIN') === 0 ? rtrim($trimmed, ';') : 'EXPLAIN ' . rtrim($trimmed, ';');
        return $this->runRows($toExplain);
    }

    /**
     * Streaming hook for unbuffered exports: yields rows from an unbuffered
     * cursor (`mysqli` MYSQLI_USE_RESULT / `pdo_mysql` unbuffered). No other
     * query may run on this connection while iteration is in progress.
     *
     * @return iterable
     */
    public function iterateUnbuffered(string $sql): iterable
    {
        $trimmed = trim($sql);
        if ($trimmed === '') {
            throw new InvalidArgumentException('Unbuffered query must not be empty.');
        }
        $this->connect();
        if ($this->mysqli !== null) {
            $result = $this->mysqli->query(rtrim($trimmed, ';'), MYSQLI_USE_RESULT);
            if ($result === false) {
                throw new RuntimeException('Unbuffered MySQL query failed.');
            }
            try {
                while (($row = $result->fetch_assoc()) !== null) {
                    yield $this->normalizeRow($row);
                }
            } finally {
                $result->free();
            }
            return;
        }
        if ($this->pdo !== null) {
            if (!defined('PDO::MYSQL_ATTR_USE_BUFFERED_QUERY')) {
                throw new RuntimeException('PDO unbuffered queries are unavailable on this runtime.');
            }
            $this->pdo->setAttribute(PDO::MYSQL_ATTR_USE_BUFFERED_QUERY, false);
            try {
                $stmt = $this->pdo->prepare(rtrim($trimmed, ';'));
                $stmt->execute();
                while (($row = $stmt->fetch(PDO::FETCH_ASSOC)) !== false) {
                    yield $this->normalizeRow(is_array($row) ? $row : []);
                }
            } finally {
                $this->pdo->setAttribute(PDO::MYSQL_ATTR_USE_BUFFERED_QUERY, true);
            }
            return;
        }
        throw new RuntimeException('MySQL connection is unavailable.');
    }

    protected function profileString(array $keys, string $default = ''): string
    {
        foreach ($keys as $key) {
            $value = $this->profile[$key] ?? null;
            if (is_string($value) && $value !== '') {
                return $value;
            }
            if (is_int($value)) {
                return (string) $value;
            }
        }
        return $default;
    }

    /**
     * @param mixed $default
     * @return mixed
     */
    protected function profileValue(array $keys, $default = null)
    {
        foreach ($keys as $key) {
            if (isset($this->profile[$key])) {
                return $this->profile[$key];
            }
        }
        return $default;
    }

    protected function profileBool(array $keys): bool
    {
        $value = $this->profileValue($keys, false);
        if ($value === true || $value === 1) {
            return true;
        }
        if (is_string($value)) {
            $lower = strtolower(trim($value));
            return $lower === '1' || $lower === 'true' || $lower === 'yes' || $lower === 'on';
        }
        return false;
    }

    private function connectMysqli(): void
    {
        mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
        $host = $this->profileString(['host'], '127.0.0.1');
        $port = (int) $this->profileValue(['port'], 3306);
        $socket = $this->profileString(['socket', 'unix_socket']);
        $user = $this->profileString(['username', 'user']);
        $password = $this->profileString(['password'], '');
        $database = $this->currentDatabase;
        $mysqli = new mysqli();
        $flags = 0;
        $sslCa = $this->profileString(['ssl_ca', 'sslCa']);
        if ($this->profileBool(['ssl', 'use_ssl']) || $sslCa !== '') {
            $mysqli->ssl_set(null, null, $sslCa !== '' ? $sslCa : null, null, null);
            $flags = defined('MYSQLI_CLIENT_SSL') ? MYSQLI_CLIENT_SSL : 0;
        }
        $mysqli->real_connect(
            $host,
            $user,
            $password,
            $database !== '' ? $database : null,
            $port,
            $socket !== '' ? $socket : null,
            $flags
        );
        $mysqli->set_charset('utf8mb4');
        $this->mysqli = $mysqli;
        $this->mode = 'mysqli';
    }

    private function connectPdoMysql(): void
    {
        $socket = $this->profileString(['socket', 'unix_socket']);
        $database = $this->currentDatabase;
        $dsn = 'mysql:';
        if ($socket !== '') {
            $dsn .= 'unix_socket=' . $socket;
        } else {
            $host = $this->profileString(['host'], '127.0.0.1');
            $port = (int) $this->profileValue(['port'], 3306);
            $dsn .= 'host=' . $host . ';port=' . $port;
        }
        if ($database !== '') {
            $dsn .= ';dbname=' . $database;
        }
        $dsn .= ';charset=utf8mb4';
        $options = [
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_STRINGIFY_FETCHES => false,
        ];
        $sslCa = $this->profileString(['ssl_ca', 'sslCa']);
        if ($sslCa !== '' && defined('PDO::MYSQL_ATTR_SSL_CA')) {
            $options[PDO::MYSQL_ATTR_SSL_CA] = $sslCa;
        }
        $user = $this->profileString(['username', 'user']);
        $password = $this->profileString(['password'], '');
        $this->pdo = new PDO($dsn, $user !== '' ? $user : null, $password !== '' ? $password : null, $options);
        $this->mode = 'pdo';
    }

    /**
     * @param array $params
     * @return array
     */
    private function runRows(string $sql, array $params = []): array
    {
        $this->connect();
        if ($this->mysqli !== null) {
            $stmt = $this->mysqli->prepare($sql);
            try {
                $this->bindMysqliParams($stmt, $params);
                $stmt->execute();
                $result = $stmt->get_result();
                if ($result === false) {
                    throw new RuntimeException('MySQL query returned no result set.');
                }
                $rows = [];
                while (($row = $result->fetch_assoc()) !== null) {
                    $rows[] = $this->normalizeRow($row);
                }
                $result->free();
                return $rows;
            } finally {
                $stmt->close();
            }
        }
        if ($this->pdo !== null) {
            $stmt = $this->pdo->prepare($sql);
            $this->bindPdoParams($stmt, $params);
            $stmt->execute();
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            return is_array($rows) ? $this->normalizeRows($rows) : [];
        }
        throw new RuntimeException('MySQL connection is unavailable.');
    }

    /**
     * @param array $params
     * @return array{affected: int, insert_id: string}
     */
    private function runWrite(string $sql, array $params = []): array
    {
        $this->connect();
        if ($this->mysqli !== null) {
            $stmt = $this->mysqli->prepare($sql);
            try {
                $this->bindMysqliParams($stmt, $params);
                $stmt->execute();
                return [
                    'affected' => (int) $stmt->affected_rows,
                    'insert_id' => (string) $this->mysqli->insert_id,
                ];
            } finally {
                $stmt->close();
            }
        }
        if ($this->pdo !== null) {
            $stmt = $this->pdo->prepare($sql);
            $this->bindPdoParams($stmt, $params);
            $stmt->execute();
            $insertId = $this->pdo->lastInsertId();
            return [
                'affected' => $stmt->rowCount(),
                'insert_id' => $insertId === false ? '' : (string) $insertId,
            ];
        }
        throw new RuntimeException('MySQL connection is unavailable.');
    }

    /**
     * Binds arbitrary parameter counts to mysqli_stmt using a reference array
     * and PHP 7.4+ argument unpacking (zero dynamic dispatch helpers).
     *
     * @param array $params
     */
    private function bindMysqliParams(mysqli_stmt $stmt, array $params): void
    {
        $types = '';
        $values = [];
        foreach ($params as $param) {
            if ($param === null) {
                $types .= 's';
                $values[] = null;
            } elseif (is_bool($param)) {
                $types .= 'i';
                $values[] = $param ? 1 : 0;
            } elseif (is_int($param)) {
                $types .= 'i';
                $values[] = $param;
            } elseif (is_float($param)) {
                $types .= 'd';
                $values[] = $param;
            } else {
                $types .= 's';
                $values[] = (string) $param;
            }
        }
        $count = count($values);
        if ($count === 0) {
            return;
        }
        $refs = [];
        foreach ($values as $idx => $unused) {
            $refs[$idx] = &$values[$idx];
        }
        $stmt->bind_param($types, ...$refs);
    }

    /**
     * @param array $params
     */
    private function bindPdoParams(PDOStatement $stmt, array $params): void
    {
        $position = 1;
        foreach ($params as $value) {
            if ($value === null) {
                $type = PDO::PARAM_NULL;
            } elseif (is_bool($value)) {
                $type = PDO::PARAM_BOOL;
            } elseif (is_int($value)) {
                $type = PDO::PARAM_INT;
            } else {
                $type = PDO::PARAM_STR;
            }
            $stmt->bindValue($position, $value, $type);
            $position++;
        }
    }

    /**
     * @return array
     */
    private function fallbackDatabases(): array
    {
        $names = [];
        try {
            $rows = $this->runRows('SELECT DATABASE() AS name');
            foreach ($rows as $row) {
                $name = isset($row['name']) ? (string) $row['name'] : '';
                if ($name !== '') {
                    $names[] = $name;
                }
            }
        } catch (Throwable $e) {
            $names = [];
        }
        $loginDb = $this->currentDatabase !== '' ? $this->currentDatabase : $this->profileString(['database', 'db']);
        if ($loginDb !== '' && !in_array($loginDb, $names, true)) {
            $names[] = $loginDb;
        }
        $databases = [];
        foreach ($names as $name) {
            $databases[] = ['name' => $name];
        }
        return $databases;
    }

    private function detectMariaDb(string $version): bool
    {
        if ($this->isMariaDb !== null) {
            return $this->isMariaDb;
        }
        if (stripos($version, 'MariaDB') !== false) {
            $this->isMariaDb = true;
            return true;
        }
        try {
            $rows = $this->runRows("SELECT @@version_comment AS comment");
            $comment = $rows !== [] && isset($rows[0]['comment']) ? (string) $rows[0]['comment'] : '';
            $this->isMariaDb = stripos($comment, 'MariaDB') !== false;
        } catch (Throwable $e) {
            $this->isMariaDb = false;
        }
        return $this->isMariaDb;
    }

    /**
     * @return array
     */
    private function listTablesByType(string $db, ?string $schema, ?string $type): array
    {
        $effective = $this->effectiveDatabase($db, $schema);
        $sql = 'SELECT TABLE_NAME AS name, TABLE_TYPE AS type, ENGINE AS engine, '
            . 'TABLE_ROWS AS rows_estimate, DATA_LENGTH AS data_bytes, INDEX_LENGTH AS index_bytes, '
            . 'COALESCE(DATA_FREE, 0) AS data_free, AUTO_INCREMENT AS auto_increment, '
            . 'TABLE_COLLATION AS collation, TABLE_COMMENT AS comment '
            . 'FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?';
        $params = [$effective];
        if ($type !== null && $type !== '') {
            $sql .= ' AND TABLE_TYPE = ?';
            $params[] = $type;
        }
        $sql .= ' ORDER BY TABLE_NAME';
        $rows = $this->runRows($sql, $params);
        $tables = [];
        foreach ($rows as $row) {
            $tables[] = [
                'name' => (string) ($row['name'] ?? ''),
                'type' => (string) ($row['type'] ?? ''),
                'engine' => isset($row['engine']) ? (string) $row['engine'] : null,
                'rows_estimate' => isset($row['rows_estimate']) ? (string) $row['rows_estimate'] : '0',
                'data_bytes' => isset($row['data_bytes']) ? (string) $row['data_bytes'] : '0',
                'index_bytes' => isset($row['index_bytes']) ? (string) $row['index_bytes'] : '0',
                'data_free' => isset($row['data_free']) ? (string) $row['data_free'] : '0',
                'auto_increment' => isset($row['auto_increment']) ? (string) $row['auto_increment'] : null,
                'collation' => isset($row['collation']) ? (string) $row['collation'] : null,
                'comment' => isset($row['comment']) ? (string) $row['comment'] : '',
            ];
        }
        return $tables;
    }

    private function effectiveDatabase(string $db, ?string $schema): string
    {
        $effective = $schema !== null && $schema !== '' ? $schema : $db;
        if ($effective === '') {
            $effective = $this->currentDatabase;
        }
        if ($effective === '') {
            throw new InvalidArgumentException('Database name must not be empty.');
        }
        return $effective;
    }

    private function qualifiedTable(string $db, string $table, ?string $schema): string
    {
        $effective = $schema !== null && $schema !== '' ? $schema : $db;
        if ($effective === '') {
            $effective = $this->currentDatabase;
        }
        if ($effective !== '') {
            return $this->quoteIdentifier($effective) . '.' . $this->quoteIdentifier($table);
        }
        return $this->quoteIdentifier($table);
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private function normalizeFetchedValue($value)
    {
        if (is_int($value) && ($value > 9007199254740991 || $value < -9007199254740991)) {
            return (string) $value;
        }
        return $value;
    }

    /**
     * @param array $row
     * @return array
     */
    private function normalizeRow(array $row): array
    {
        $normalized = [];
        foreach ($row as $key => $value) {
            $normalized[$key] = $this->normalizeFetchedValue($value);
        }
        return $normalized;
    }

    /**
     * @param array $rows
     * @return array
     */
    private function normalizeRows(array $rows): array
    {
        $normalized = [];
        foreach ($rows as $row) {
            $normalized[] = is_array($row) ? $this->normalizeRow($row) : $row;
        }
        return $normalized;
    }

    public function createTable(string $db, string $table, array $columns, array $options = [], ?string $schema = null): string
    {
        $this->selectDatabase($db);
        $sql = SqlDialect::buildCreateTableDdl(SqlDialect::ENGINE_MYSQL, $table, $columns, $options, null);
        $this->executeRawQuery($sql);
        if (!empty($options['indexes']) && is_array($options['indexes'])) {
            foreach ($options['indexes'] as $idx) {
                if (is_array($idx)) {
                    $this->manageIndex($db, $table, array_merge(['action' => 'create'], $idx), null);
                }
            }
        }
        return $sql;
    }

    /**
     * @param array $col
     */
    public static function buildMysqlColumnDefinition(array $col): string
    {
        $colName = SqlDialect::quoteIdentifier((string) ($col['name'] ?? ''), SqlDialect::ENGINE_MYSQL);
        $type = trim((string) ($col['type'] ?? 'VARCHAR(255)'));
        if ($type === '' || preg_match('/^[A-Za-z0-9_ ()\',\.\-]+$/', $type) !== 1) {
            throw new InvalidArgumentException('Invalid column type.');
        }
        $len = trim((string) ($col['length'] ?? ''));
        if ($len !== '' && strpos($type, '(') === false && preg_match('/^[0-9,\s\'"]+$/', $len) === 1) {
            $type = (string) preg_replace('/^([A-Za-z0-9_]+)/', '$1(' . $len . ')', $type, 1);
        }

        $sql = $colName . ' ' . $type;
        if (!empty($col['unsigned'])) {
            $sql .= ' UNSIGNED';
        }
        if (!empty($col['zerofill'])) {
            $sql .= ' ZEROFILL';
        }
        if (!empty($col['binary'])) {
            $sql .= ' BINARY';
        }
        $charset = trim((string) ($col['charset'] ?? ''));
        if ($charset !== '' && preg_match('/^[A-Za-z0-9_]+$/', $charset) === 1) {
            $sql .= ' CHARACTER SET ' . $charset;
        }
        $collation = trim((string) ($col['collation'] ?? ''));
        if ($collation !== '' && preg_match('/^[A-Za-z0-9_]+$/', $collation) === 1) {
            $sql .= ' COLLATE ' . $collation;
        }

        $nullable = array_key_exists('nullable', $col) ? (bool) $col['nullable'] : true;
        $sql .= $nullable ? ' NULL' : ' NOT NULL';

        if (array_key_exists('default', $col) && $col['default'] !== null) {
            $def = (string) $col['default'];
            if ($def !== '') {
                $upperDef = strtoupper(trim($def));
                if ($upperDef === 'NULL' || $upperDef === 'CURRENT_TIMESTAMP' || $upperDef === 'CURRENT_TIMESTAMP()' || is_numeric($def)) {
                    $sql .= ' DEFAULT ' . trim($def);
                } elseif ($def === "''") {
                    $sql .= " DEFAULT ''";
                } else {
                    $sql .= " DEFAULT '" . str_replace(['\\', "'"], ['\\\\', "''"], $def) . "'";
                }
            } elseif (!empty($col['default_empty_string'])) {
                $sql .= " DEFAULT ''";
            }
        }

        if (!empty($col['on_update'])) {
            $onUpd = is_string($col['on_update']) ? trim($col['on_update']) : '';
            $sql .= ($onUpd !== '' && stripos($onUpd, 'CURRENT_TIMESTAMP') !== false)
                ? ' ON UPDATE ' . $onUpd
                : ' ON UPDATE CURRENT_TIMESTAMP';
        }
        if (!empty($col['auto_increment'])) {
            $sql .= ' AUTO_INCREMENT';
        }
        $comment = isset($col['comment']) ? trim((string) $col['comment']) : '';
        if ($comment !== '') {
            $sql .= " COMMENT '" . str_replace(['\\', "'"], ['\\\\', "''"], $comment) . "'";
        }
        return $sql;
    }

    /**
     * @param array $spec
     */
    public static function buildAlterTableSql(string $table, array $spec): string
    {
        $qTable = SqlDialect::quoteIdentifier($table, SqlDialect::ENGINE_MYSQL);
        $op = (string) ($spec['op'] ?? '');
        $sql = '';
        if (($op === 'add_column' || $op === 'modify_column') && !empty($spec['column']) && is_array($spec['column'])) {
            $col = $spec['column'];
            $def = self::buildMysqlColumnDefinition($col);
            $verb = $op === 'add_column' ? ' ADD COLUMN ' : ' MODIFY COLUMN ';
            $sql = 'ALTER TABLE ' . $qTable . $verb . $def;
            $after = (string) ($col['after'] ?? $spec['after'] ?? '');
            $first = !empty($col['first']) || !empty($spec['first']);
            if ($after !== '') {
                $sql .= ' AFTER ' . SqlDialect::quoteIdentifier($after, SqlDialect::ENGINE_MYSQL);
            } elseif ($first) {
                $sql .= ' FIRST';
            }
        } elseif ($op === 'drop_column' && !empty($spec['column'])) {
            $sql = 'ALTER TABLE ' . $qTable . ' DROP COLUMN ' . SqlDialect::quoteIdentifier((string) $spec['column'], SqlDialect::ENGINE_MYSQL);
        } elseif ($op === 'rename_column') {
            $from = (string) ($spec['from'] ?? $spec['name'] ?? '');
            $to = (string) ($spec['to'] ?? $spec['new_name'] ?? '');
            if ($from !== '' && $to !== '') {
                $sql = 'ALTER TABLE ' . $qTable . ' RENAME COLUMN '
                    . SqlDialect::quoteIdentifier($from, SqlDialect::ENGINE_MYSQL)
                    . ' TO ' . SqlDialect::quoteIdentifier($to, SqlDialect::ENGINE_MYSQL);
            }
        }
        if ($sql === '') {
            throw new InvalidArgumentException('Unsupported MySQL alter operation.');
        }
        return $sql;
    }

    public function alterTable(string $db, string $table, array $spec, ?string $schema = null): string
    {
        $this->selectDatabase($db);
        $sql = self::buildAlterTableSql($table, $spec);
        $this->executeRawQuery($sql);
        return $sql;
    }

    public function manageIndex(string $db, string $table, array $spec, ?string $schema = null): string
    {
        $this->selectDatabase($db);
        $qTable = SqlDialect::quoteIdentifier($table, SqlDialect::ENGINE_MYSQL);
        $action = strtolower((string) ($spec['action'] ?? 'create'));
        $name = trim((string) ($spec['name'] ?? ''));
        if ($action === 'drop') {
            $sql = strtoupper($name) === 'PRIMARY'
                ? 'ALTER TABLE ' . $qTable . ' DROP PRIMARY KEY'
                : 'ALTER TABLE ' . $qTable . ' DROP INDEX ' . SqlDialect::quoteIdentifier($name, SqlDialect::ENGINE_MYSQL);
            $this->executeRawQuery($sql);
            return $sql;
        }
        $cols = isset($spec['columns']) && is_array($spec['columns']) ? $spec['columns'] : [];
        if ($cols === []) {
            throw new InvalidArgumentException('At least one column is required for index.');
        }
        $type = strtoupper(trim((string) ($spec['type'] ?? 'INDEX')));
        $colParts = [];
        foreach ($cols as $c) {
            $cName = is_array($c) ? (string) ($c['column'] ?? '') : (string) $c;
            $part = SqlDialect::quoteIdentifier($cName, SqlDialect::ENGINE_MYSQL);
            if (is_array($c) && !empty($c['length']) && (int) $c['length'] > 0) {
                $part .= '(' . (int) $c['length'] . ')';
            }
            if (is_array($c) && strtoupper((string) ($c['direction'] ?? 'ASC')) === 'DESC') {
                $part .= ' DESC';
            }
            $colParts[] = $part;
        }
        $kindSql = in_array($type, ['PRIMARY', 'UNIQUE', 'FULLTEXT', 'SPATIAL'], true)
            ? ($type === 'PRIMARY' ? 'PRIMARY KEY' : $type . ' INDEX')
            : 'INDEX';
        $nameSql = $type === 'PRIMARY' ? '' : (' ' . SqlDialect::quoteIdentifier($name !== '' ? $name : 'idx_' . $table, SqlDialect::ENGINE_MYSQL));
        $sql = 'ALTER TABLE ' . $qTable . ' ADD ' . $kindSql . $nameSql . ' (' . implode(', ', $colParts) . ')';
        $this->executeRawQuery($sql);
        return $sql;
    }

    public function manageForeignKey(string $db, string $table, array $spec, ?string $schema = null): string
    {
        $this->selectDatabase($db);
        $qTable = SqlDialect::quoteIdentifier($table, SqlDialect::ENGINE_MYSQL);
        $action = strtolower((string) ($spec['action'] ?? 'create'));
        $name = trim((string) ($spec['name'] ?? ''));
        if ($action === 'drop') {
            if ($name === '') {
                throw new InvalidArgumentException('Foreign key name is required to drop.');
            }
            $sql = 'ALTER TABLE ' . $qTable . ' DROP FOREIGN KEY ' . SqlDialect::quoteIdentifier($name, SqlDialect::ENGINE_MYSQL);
            $this->executeRawQuery($sql);
            return $sql;
        }
        $col = (string) ($spec['column'] ?? '');
        $refTable = (string) ($spec['ref_table'] ?? '');
        $refCol = (string) ($spec['ref_column'] ?? '');
        $fkName = $name !== '' ? $name : 'fk_' . $table . '_' . $col;
        $onDel = SqlDialect::normalizeFkAction((string) ($spec['on_delete'] ?? 'RESTRICT'));
        $onUpd = SqlDialect::normalizeFkAction((string) ($spec['on_update'] ?? 'RESTRICT'));
        $sql = 'ALTER TABLE ' . $qTable . ' ADD CONSTRAINT ' . SqlDialect::quoteIdentifier($fkName, SqlDialect::ENGINE_MYSQL)
            . ' FOREIGN KEY (' . SqlDialect::quoteIdentifier($col, SqlDialect::ENGINE_MYSQL) . ')'
            . ' REFERENCES ' . SqlDialect::quoteIdentifier($refTable, SqlDialect::ENGINE_MYSQL)
            . ' (' . SqlDialect::quoteIdentifier($refCol, SqlDialect::ENGINE_MYSQL) . ')'
            . ' ON DELETE ' . $onDel . ' ON UPDATE ' . $onUpd;
        $this->executeRawQuery($sql);
        return $sql;
    }

    public function createDatabase(string $name, array $options = []): void
    {
        $sql = 'CREATE DATABASE ' . SqlDialect::quoteIdentifier($name, SqlDialect::ENGINE_MYSQL);
        if (!empty($options['charset']) && preg_match('/^[A-Za-z0-9_]+$/', (string) $options['charset']) === 1) {
            $sql .= ' CHARACTER SET ' . (string) $options['charset'];
        }
        if (!empty($options['collation']) && preg_match('/^[A-Za-z0-9_]+$/', (string) $options['collation']) === 1) {
            $sql .= ' COLLATE ' . (string) $options['collation'];
        }
        $this->executeRawQuery($sql);
    }

    public function dropDatabase(string $name): void
    {
        $this->executeRawQuery('DROP DATABASE ' . SqlDialect::quoteIdentifier($name, SqlDialect::ENGINE_MYSQL));
    }

    public static function buildChangeCollationSql(string $table, string $collation): string
    {
        $coll = trim($collation);
        if (preg_match('/^[A-Za-z0-9_]+$/', $coll) !== 1) {
            throw new InvalidArgumentException('Invalid collation.');
        }
        $qTable = SqlDialect::quoteIdentifier($table, SqlDialect::ENGINE_MYSQL);
        $parts = explode('_', $coll, 2);
        $charset = ($parts[0] !== '' && preg_match('/^[A-Za-z0-9]+$/', $parts[0]) === 1)
            ? $parts[0]
            : 'utf8mb4';
        return 'ALTER TABLE ' . $qTable . ' CONVERT TO CHARACTER SET ' . $charset . ' COLLATE ' . $coll;
    }

    public function tableOperation(string $db, string $table, string $op, array $options = [], ?string $schema = null): array
    {
        $this->selectDatabase($db);
        $qTable = SqlDialect::quoteIdentifier($table, SqlDialect::ENGINE_MYSQL);
        switch (strtolower($op)) {
            case 'analyze':
                return ['ok' => true, 'rows' => $this->executeRawQuery('ANALYZE TABLE ' . $qTable)['rows']];
            case 'optimize':
                return ['ok' => true, 'rows' => $this->executeRawQuery('OPTIMIZE TABLE ' . $qTable)['rows']];
            case 'check':
                return ['ok' => true, 'rows' => $this->executeRawQuery('CHECK TABLE ' . $qTable)['rows']];
            case 'repair':
                return ['ok' => true, 'rows' => $this->executeRawQuery('REPAIR TABLE ' . $qTable)['rows']];
            case 'truncate':
                $this->executeRawQuery('TRUNCATE TABLE ' . $qTable);
                return ['ok' => true, 'message' => 'Truncated ' . $table];
            case 'drop':
                $this->executeRawQuery('DROP TABLE ' . $qTable);
                return ['ok' => true, 'message' => 'Dropped ' . $table];
            case 'rename':
                $newName = trim((string) ($options['new_name'] ?? ''));
                $this->executeRawQuery('RENAME TABLE ' . $qTable . ' TO ' . SqlDialect::quoteIdentifier($newName, SqlDialect::ENGINE_MYSQL));
                return ['ok' => true, 'message' => 'Renamed to ' . $newName];
            case 'copy':
                $newName = trim((string) ($options['new_name'] ?? ''));
                $qNew = SqlDialect::quoteIdentifier($newName, SqlDialect::ENGINE_MYSQL);
                $this->executeRawQuery('CREATE TABLE ' . $qNew . ' LIKE ' . $qTable);
                if (!empty($options['with_data'])) {
                    $this->executeRawQuery('INSERT INTO ' . $qNew . ' SELECT * FROM ' . $qTable);
                }
                return ['ok' => true, 'message' => 'Copied to ' . $newName];
            case 'change_engine':
                $eng = trim((string) ($options['engine'] ?? 'InnoDB'));
                if (preg_match('/^[A-Za-z0-9_]+$/', $eng) !== 1) {
                    throw new InvalidArgumentException('Invalid storage engine.');
                }
                $this->executeRawQuery('ALTER TABLE ' . $qTable . ' ENGINE=' . $eng);
                return ['ok' => true, 'message' => 'Engine changed to ' . $eng];
            case 'change_collation':
                $coll = trim((string) ($options['collation'] ?? 'utf8mb4_unicode_ci'));
                $this->executeRawQuery(self::buildChangeCollationSql($table, $coll));
                return ['ok' => true, 'message' => 'Collation changed to ' . $coll];
            case 'set_auto_increment':
                $val = max(1, (int) ($options['value'] ?? 1));
                $this->executeRawQuery('ALTER TABLE ' . $qTable . ' AUTO_INCREMENT=' . $val);
                return ['ok' => true, 'message' => 'AUTO_INCREMENT set to ' . $val];
            default:
                throw new InvalidArgumentException('Unsupported MySQL table operation: ' . $op);
        }
    }
}

/**
 * Explicit engine dispatch for driver creation (no dynamic class names).
 */
final class DriverFactory
{
    /**
     * @param array $profile engine-specific connection profile
     */
    public static function connect(array $profile, ?PathGuard $sqliteGuard = null): DatabaseDriverInterface
    {
        $engine = SqlDialect::normalizeEngine(isset($profile['engine']) ? (string) $profile['engine'] : '');
        switch ($engine) {
            case SqlDialect::ENGINE_MYSQL:
                $driver = new MySqlDriver($profile);
                break;
            case SqlDialect::ENGINE_POSTGRESQL:
                $driver = new PostgresDriver($profile);
                break;
            case SqlDialect::ENGINE_SQLITE:
                if ($sqliteGuard === null) {
                    throw new InvalidArgumentException('SQLite connections require a PathGuard.');
                }
                $driver = new SqliteDriver($profile, $sqliteGuard);
                break;
            default:
                throw new InvalidArgumentException('Unsupported database engine.');
        }
        $driver->connect();
        return $driver;
    }
}

/**
 * HTTP request router and security header enforcement.
 */
/**
 * Stateful, resumable SQL lexer supporting MySQL, PostgreSQL, and SQLite.
 * Streams from file handles in bounded byte chunks without loading entire
 * dumps into memory, preserving DELIMITER directives, $tag$ dollar-quoting,
 * conditional MySQL comments, and escaped quotes.
 */
final class SqlLexer
{
    private const STATE_NORMAL = 0;
    private const STATE_SINGLE_QUOTE = 1;
    private const STATE_DOUBLE_QUOTE = 2;
    private const STATE_BACKTICK = 3;
    private const STATE_LINE_COMMENT = 4;
    private const STATE_BLOCK_COMMENT = 5;
    private const STATE_DOLLAR_QUOTE = 6;

    private bool $backslashEscapes;

    public function __construct(bool $backslashEscapes = true)
    {
        $this->backslashEscapes = $backslashEscapes;
    }

    /**
     * @return string[]
     */
    public function lexString(string $sql, string $delimiter = ';'): array
    {
        $stream = fopen('php://temp', 'r+b');
        if ($stream === false) {
            throw new RuntimeException('Unable to open temporary stream for SQL lexing.');
        }
        fwrite($stream, $sql);
        rewind($stream);
        $res = $this->lexFileChunk($stream, 0, 0, 65536, $delimiter);
        fclose($stream);
        return $res['statements'];
    }

    /**
     * @param resource $handle
     * @return array{statements: string[], statement_offsets: array, nextOffset: int, eof: bool, delimiter: string}
     */
    public function lexFileChunk($handle, int $offset, int $maxStatements = 100, int $bufferSize = 65536, string $delimiter = ';'): array
    {
        if ($bufferSize < 16) {
            $bufferSize = 16;
        }
        fseek($handle, $offset, SEEK_SET);

        $state = self::STATE_NORMAL;
        $dollarTag = '';
        $isConditionalComment = false;
        $statements = [];
        $statementOffsets = [];
        $current = '';
        $lastSafeOffset = $offset;
        $buf = '';
        $bufStart = $offset;
        $pos = 0;
        $streamEof = false;

        $this->fillChunkBuffer($handle, $buf, $bufStart, $pos, $bufferSize, $streamEof);

        while ($pos < strlen($buf) || !$streamEof) {
            if (strlen($buf) - $pos < 32 && !$streamEof) {
                $this->fillChunkBuffer($handle, $buf, $bufStart, $pos, $bufferSize, $streamEof);
            }
            $len = strlen($buf);
            if ($pos >= $len) {
                break;
            }

            $ch = $buf[$pos];
            $next = ($pos + 1 < $len) ? $buf[$pos + 1] : '';

            if ($state === self::STATE_NORMAL) {
                // Handle DELIMITER directive at start of statement
                if (trim($current) === '' && ($ch === 'D' || $ch === 'd')) {
                    if (strlen($buf) - $pos < 128 && !$streamEof) {
                        $this->fillChunkBuffer($handle, $buf, $bufStart, $pos, $bufferSize, $streamEof);
                        $len = strlen($buf);
                    }
                    $slice = substr($buf, $pos, 256);
                    if (preg_match('/^DELIMITER[ \t]+(\S+)[ \t]*(?:\r?\n|$)/i', $slice, $dm) === 1) {
                        $delimiter = $dm[1];
                        $pos += strlen($dm[0]);
                        $lastSafeOffset = $bufStart + $pos;
                        $current = '';
                        continue;
                    }
                }

                // Check active delimiter match
                $delimLen = strlen($delimiter);
                if ($delimLen > 0) {
                    if (strlen($buf) - $pos < $delimLen && !$streamEof) {
                        $this->fillChunkBuffer($handle, $buf, $bufStart, $pos, $bufferSize, $streamEof);
                        $len = strlen($buf);
                    }
                    if ($pos + $delimLen <= $len && substr($buf, $pos, $delimLen) === $delimiter) {
                        $trimmed = trim($current);
                        if ($trimmed !== '') {
                            $statements[] = $trimmed;
                            $statementOffsets[] = [
                                'end_offset' => $bufStart + $pos + $delimLen,
                                'delimiter' => $delimiter,
                            ];
                        }
                        $current = '';
                        $pos += $delimLen;
                        $lastSafeOffset = $bufStart + $pos;
                        if ($maxStatements > 0 && count($statements) >= $maxStatements) {
                            return [
                                'statements' => $statements,
                                'statement_offsets' => $statementOffsets,
                                'nextOffset' => $lastSafeOffset,
                                'eof' => false,
                                'delimiter' => $delimiter,
                            ];
                        }
                        continue;
                    }
                }

                if ($ch === "'") {
                    $state = self::STATE_SINGLE_QUOTE;
                    $current .= $ch;
                    $pos++;
                    continue;
                }
                if ($ch === '"') {
                    $state = self::STATE_DOUBLE_QUOTE;
                    $current .= $ch;
                    $pos++;
                    continue;
                }
                if ($ch === '`') {
                    $state = self::STATE_BACKTICK;
                    $current .= $ch;
                    $pos++;
                    continue;
                }
                if ($ch === '-' && $next === '-') {
                    $after = ($pos + 2 < $len) ? $buf[$pos + 2] : '';
                    if ($after === ' ' || $after === "\t" || $after === "\r" || $after === "\n" || $after === '') {
                        $state = self::STATE_LINE_COMMENT;
                        $pos += 2;
                        continue;
                    }
                }
                if ($ch === '#') {
                    $state = self::STATE_LINE_COMMENT;
                    $pos++;
                    continue;
                }
                if ($ch === '/' && $next === '*') {
                    $after = ($pos + 2 < $len) ? $buf[$pos + 2] : '';
                    $isConditionalComment = ($after === '!');
                    $state = self::STATE_BLOCK_COMMENT;
                    if ($isConditionalComment) {
                        $current .= '/*';
                    }
                    $pos += 2;
                    continue;
                }
                if ($ch === '$') {
                    if (strlen($buf) - $pos < 64 && !$streamEof) {
                        $this->fillChunkBuffer($handle, $buf, $bufStart, $pos, $bufferSize, $streamEof);
                        $len = strlen($buf);
                    }
                    $slice = substr($buf, $pos, 64);
                    if (preg_match('/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/', $slice, $tm) === 1) {
                        $dollarTag = $tm[0];
                        $state = self::STATE_DOLLAR_QUOTE;
                        $current .= $dollarTag;
                        $pos += strlen($dollarTag);
                        continue;
                    }
                }

                $current .= $ch;
                $pos++;
                continue;
            }

            if ($state === self::STATE_SINGLE_QUOTE) {
                $current .= $ch;
                if ($this->backslashEscapes && $ch === '\\' && $next !== '') {
                    $current .= $next;
                    $pos += 2;
                    continue;
                }
                if ($ch === "'") {
                    if ($next === "'") {
                        $current .= "'";
                        $pos += 2;
                        continue;
                    }
                    $state = self::STATE_NORMAL;
                }
                $pos++;
                continue;
            }

            if ($state === self::STATE_DOUBLE_QUOTE) {
                $current .= $ch;
                if ($this->backslashEscapes && $ch === '\\' && $next !== '') {
                    $current .= $next;
                    $pos += 2;
                    continue;
                }
                if ($ch === '"') {
                    if ($next === '"') {
                        $current .= '"';
                        $pos += 2;
                        continue;
                    }
                    $state = self::STATE_NORMAL;
                }
                $pos++;
                continue;
            }

            if ($state === self::STATE_BACKTICK) {
                $current .= $ch;
                if ($ch === '`') {
                    if ($next === '`') {
                        $current .= '`';
                        $pos += 2;
                        continue;
                    }
                    $state = self::STATE_NORMAL;
                }
                $pos++;
                continue;
            }

            if ($state === self::STATE_LINE_COMMENT) {
                if ($ch === "\n") {
                    $state = self::STATE_NORMAL;
                    if (trim($current) !== '') {
                        $current .= "\n";
                    } else {
                        $lastSafeOffset = $bufStart + $pos + 1;
                    }
                }
                $pos++;
                continue;
            }

            if ($state === self::STATE_BLOCK_COMMENT) {
                if ($ch === '*' && $next === '/') {
                    if ($isConditionalComment) {
                        $current .= '*/';
                    } elseif (trim($current) === '') {
                        $lastSafeOffset = $bufStart + $pos + 2;
                    }
                    $isConditionalComment = false;
                    $state = self::STATE_NORMAL;
                    $pos += 2;
                    continue;
                }
                if ($isConditionalComment) {
                    $current .= $ch;
                }
                $pos++;
                continue;
            }

            if ($state === self::STATE_DOLLAR_QUOTE) {
                $tagLen = strlen($dollarTag);
                if (strlen($buf) - $pos < $tagLen && !$streamEof) {
                    $this->fillChunkBuffer($handle, $buf, $bufStart, $pos, $bufferSize, $streamEof);
                    $len = strlen($buf);
                }
                if ($pos + $tagLen <= $len && substr($buf, $pos, $tagLen) === $dollarTag) {
                    $current .= $dollarTag;
                    $pos += $tagLen;
                    $state = self::STATE_NORMAL;
                    $dollarTag = '';
                    continue;
                }
                $current .= $ch;
                $pos++;
            }
        }

        $trimmed = trim($current);
        if ($trimmed !== '') {
            $statements[] = $trimmed;
            $statementOffsets[] = [
                'end_offset' => $bufStart + $pos,
                'delimiter' => $delimiter,
            ];
        }
        return [
            'statements' => $statements,
            'statement_offsets' => $statementOffsets,
            'nextOffset' => $bufStart + $pos,
            'eof' => true,
            'delimiter' => $delimiter,
        ];
    }

    /**
     * @param resource $handle
     */
    private function fillChunkBuffer($handle, string &$buf, int &$bufStart, int &$pos, int $bufferSize, bool &$streamEof): void
    {
        if ($streamEof) {
            return;
        }
        $remaining = substr($buf, $pos);
        $bufStart += $pos;
        $pos = 0;
        $chunk = fread($handle, $bufferSize);
        if ($chunk === false || $chunk === '') {
            $streamEof = true;
            $buf = $remaining;
        } else {
            $buf = $remaining . $chunk;
        }
    }
}

/**
 * Resumable chunked SQL / .sql.gz / .sql.zip import service for low-limit
 * shared hosting. Uses fopen/gzopen/ZipArchive (never gzinflate/base64_decode).
 */
final class ChunkedImportService
{
    private ConfigResolver $config;

    public function __construct(ConfigResolver $config)
    {
        $this->config = $config;
    }

    public function initJob(string $filename): array
    {
        $this->cleanupStaleJobs();
        $jobId = bin2hex(random_bytes(12));
        $dir = $this->jobDir($jobId);
        if (!@mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new RuntimeException('Unable to create import job directory.');
        }
        $limits = $this->config->getRuntimeLimits();
        $postMax = (int) ($limits['post_max_size'] ?? 2097152);
        $uploadMax = (int) ($limits['upload_max_filesize'] ?? 2097152);
        $chunkSize = 1048576;
        if ($postMax > 0) {
            $chunkSize = min($chunkSize, (int) floor($postMax * 0.5));
        }
        if ($uploadMax > 0) {
            $chunkSize = min($chunkSize, (int) floor($uploadMax * 0.75));
        }
        $chunkSize = max(65536, $chunkSize);

        $meta = [
            'job_id' => $jobId,
            'filename' => basename($filename),
            'offset' => 0,
            'delimiter' => ';',
            'prepared' => false,
            'total_bytes' => 0,
            'statements_ok' => 0,
            'statements_failed' => 0,
            'errors' => [],
            'created_at' => time(),
        ];
        $this->saveMeta($jobId, $meta);
        return ['job_id' => $jobId, 'chunk_size' => $chunkSize];
    }

    public function appendChunk(string $jobId, string $bytes): int
    {
        $dir = $this->assertJobDir($jobId);
        $rawPath = $dir . DIRECTORY_SEPARATOR . 'upload.bin';
        $fp = fopen($rawPath, 'ab');
        if ($fp === false) {
            throw new RuntimeException('Unable to open chunk target.');
        }
        fwrite($fp, $bytes);
        fclose($fp);
        clearstatcache(true, $rawPath);
        return (int) filesize($rawPath);
    }

    public function initLocalFileJob(string $relativePath): array
    {
        if (!$this->config->isLocalImportEnabled()) {
            throw new RuntimeException('Local server-side import is disabled.');
        }
        $guard = new PathGuard($this->config->getImportRootDir());
        $sourcePath = $guard->resolveExisting($this->config->getImportRootDir() . DIRECTORY_SEPARATOR . ltrim($relativePath, '/\\'));
        $init = $this->initJob(basename($sourcePath));
        $jobId = $init['job_id'];
        $dir = $this->jobDir($jobId);
        $dest = $dir . DIRECTORY_SEPARATOR . 'upload.bin';
        if (!@copy($sourcePath, $dest)) {
            throw new RuntimeException('Unable to stage local SQL file.');
        }
        return $init;
    }

    /**
     * @return array{bytes_read: int, total_bytes: int, percent: float, statements_ok: int, statements_failed: int, errors: array, done: bool}
     */
    public function executeStep(DatabaseDriverInterface $driver, string $jobId, array $options = []): array
    {
        $dir = $this->assertJobDir($jobId);
        $meta = $this->loadMeta($jobId);
        $sqlPath = $dir . DIRECTORY_SEPARATOR . 'source.sql';

        if (empty($meta['prepared'])) {
            $this->unpackUpload($dir, (string) ($meta['filename'] ?? 'import.sql'), $sqlPath);
            clearstatcache(true, $sqlPath);
            $meta['total_bytes'] = is_file($sqlPath) ? (int) filesize($sqlPath) : 0;
            $meta['prepared'] = true;
            $this->saveMeta($jobId, $meta);
        }

        $totalBytes = (int) ($meta['total_bytes'] ?? 0);
        if ($totalBytes === 0) {
            $this->cleanupJob($jobId);
            return [
                'bytes_read' => 0,
                'total_bytes' => 0,
                'percent' => 100.0,
                'statements_ok' => (int) $meta['statements_ok'],
                'statements_failed' => (int) $meta['statements_failed'],
                'errors' => $meta['errors'],
                'done' => true,
            ];
        }

        $fp = fopen($sqlPath, 'rb');
        if ($fp === false) {
            throw new RuntimeException('Unable to open prepared SQL file.');
        }

        $engine = $driver->getEngine();
        $backslashEscapes = ($engine === SqlDialect::ENGINE_MYSQL);
        $lexer = new SqlLexer($backslashEscapes);
        $offset = (int) ($meta['offset'] ?? 0);
        $delimiter = (string) ($meta['delimiter'] ?? ';');
        $continueOnError = !empty($options['continue_on_error']);
        $disableFk = !empty($options['disable_fk_checks']);
        $wrapTx = !empty($options['wrap_transaction']);

        $startMs = microtime(true);
        $timeBudgetMs = isset($options['time_budget_ms']) ? (float) $options['time_budget_ms'] : 4000.0;
        $maxStatements = isset($options['max_statements']) ? max(1, (int) $options['max_statements']) : 100;
        $eof = false;

        try {
            if ($disableFk) {
                if ($engine === SqlDialect::ENGINE_MYSQL) {
                    $driver->executeRawQuery('SET FOREIGN_KEY_CHECKS=0');
                } elseif ($engine === SqlDialect::ENGINE_SQLITE) {
                    $driver->executeRawQuery('PRAGMA foreign_keys = OFF');
                }
            }
            if ($wrapTx) {
                $driver->executeRawQuery('BEGIN');
            }

            $batch = $lexer->lexFileChunk($fp, $offset, $maxStatements, 65536, $delimiter);
            $delimiter = $batch['delimiter'];
            $nextOffset = $batch['nextOffset'];
            $eof = $batch['eof'];
            $statementOffsets = isset($batch['statement_offsets']) && is_array($batch['statement_offsets'])
                ? $batch['statement_offsets']
                : [];
            $lastExecutedIdx = -1;
            $stoppedEarly = false;

            foreach ($batch['statements'] as $idx => $stmtSql) {
                if ($idx > 0 && (microtime(true) - $startMs) * 1000.0 > $timeBudgetMs) {
                    $stoppedEarly = true;
                    break;
                }
                if (!empty($options['locked_db'])) {
                    SsoManager::assertSqlAllowedWhenLocked($stmtSql, (string) $options['locked_db']);
                }
                try {
                    $driver->executeRawQuery($stmtSql);
                    $meta['statements_ok']++;
                } catch (Throwable $e) {
                    $meta['statements_failed']++;
                    if (count($meta['errors']) < 25) {
                        $meta['errors'][] = $e->getMessage();
                    }
                    if (!$continueOnError) {
                        if ($wrapTx) {
                            try {
                                $driver->executeRawQuery('ROLLBACK');
                            } catch (Throwable $ignored) {
                            }
                        }
                        fclose($fp);
                        $this->cleanupJob($jobId);
                        throw $e;
                    }
                }
                $lastExecutedIdx = (int) $idx;
            }

            if ($stoppedEarly && $lastExecutedIdx >= 0 && isset($statementOffsets[$lastExecutedIdx])) {
                $nextOffset = (int) $statementOffsets[$lastExecutedIdx]['end_offset'];
                $delimiter = (string) $statementOffsets[$lastExecutedIdx]['delimiter'];
                $eof = false;
            }

            if ($wrapTx) {
                $driver->executeRawQuery('COMMIT');
            }
            if ($disableFk) {
                if ($engine === SqlDialect::ENGINE_MYSQL) {
                    $driver->executeRawQuery('SET FOREIGN_KEY_CHECKS=1');
                } elseif ($engine === SqlDialect::ENGINE_SQLITE) {
                    $driver->executeRawQuery('PRAGMA foreign_keys = ON');
                }
            }
        } finally {
            if (is_resource($fp)) {
                fclose($fp);
            }
        }

        $meta['offset'] = $nextOffset;
        $meta['delimiter'] = $delimiter;
        $this->saveMeta($jobId, $meta);

        $percent = $totalBytes > 0 ? min(100.0, round(($nextOffset / $totalBytes) * 100.0, 1)) : 100.0;
        if ($eof) {
            $this->cleanupJob($jobId);
        }

        return [
            'bytes_read' => $nextOffset,
            'total_bytes' => $totalBytes,
            'percent' => $eof ? 100.0 : $percent,
            'statements_ok' => (int) $meta['statements_ok'],
            'statements_failed' => (int) $meta['statements_failed'],
            'errors' => $meta['errors'],
            'done' => $eof,
        ];
    }

    public function abortJob(string $jobId): void
    {
        $this->cleanupJob($jobId);
    }

    private function unpackUpload(string $dir, string $filename, string $sqlPath): void
    {
        $rawPath = $dir . DIRECTORY_SEPARATOR . 'upload.bin';
        if (!is_file($rawPath)) {
            throw new RuntimeException('No uploaded data found for import job.');
        }
        $lower = strtolower($filename);
        if (substr($lower, -3) === '.gz') {
            $gz = @gzopen($rawPath, 'rb');
            if ($gz === false) {
                throw new RuntimeException('Unable to open gzip import archive.');
            }
            $out = fopen($sqlPath, 'wb');
            if ($out === false) {
                gzclose($gz);
                throw new RuntimeException('Unable to write unpacked SQL file.');
            }
            while (!gzeof($gz)) {
                $buf = gzread($gz, 65536);
                if ($buf === false) {
                    break;
                }
                fwrite($out, $buf);
            }
            gzclose($gz);
            fclose($out);
            @unlink($rawPath);
            return;
        }

        if (substr($lower, -4) === '.zip') {
            if (!class_exists('ZipArchive')) {
                throw new RuntimeException('ZipArchive extension is not available.');
            }
            $zip = new ZipArchive();
            if ($zip->open($rawPath) !== true) {
                throw new RuntimeException('Unable to open ZIP import archive.');
            }
            $targetEntry = null;
            for ($i = 0; $i < $zip->numFiles; $i++) {
                $entryName = (string) $zip->getNameIndex($i);
                if (!PathGuard::isSafeZipEntry($entryName)) {
                    $zip->close();
                    throw new RuntimeException('Unsafe ZIP entry path rejected: ' . $entryName);
                }
                if (substr(strtolower($entryName), -4) === '.sql' && $targetEntry === null) {
                    $targetEntry = $entryName;
                }
            }
            if ($targetEntry === null) {
                $zip->close();
                throw new RuntimeException('No .sql file found inside ZIP archive.');
            }
            $stream = $zip->getStream($targetEntry);
            if ($stream === false) {
                $zip->close();
                throw new RuntimeException('Unable to read .sql entry from ZIP archive.');
            }
            $out = fopen($sqlPath, 'wb');
            if ($out === false) {
                fclose($stream);
                $zip->close();
                throw new RuntimeException('Unable to write unpacked SQL file.');
            }
            while (!feof($stream)) {
                $buf = fread($stream, 65536);
                if ($buf === false || $buf === '') {
                    break;
                }
                fwrite($out, $buf);
            }
            fclose($stream);
            fclose($out);
            $zip->close();
            @unlink($rawPath);
            return;
        }

        if (!@rename($rawPath, $sqlPath)) {
            throw new RuntimeException('Unable to stage SQL file.');
        }
    }

    private function jobDir(string $jobId): string
    {
        if (preg_match('/^[a-f0-9]{24}$/', $jobId) !== 1) {
            throw new InvalidArgumentException('Invalid import job_id.');
        }
        $tmp = $this->config->resolveTempDir();
        if ($tmp === '') {
            throw new RuntimeException('No writable temporary directory available.');
        }
        return $tmp . DIRECTORY_SEPARATOR . 'dd_imp_' . $jobId;
    }

    private function assertJobDir(string $jobId): string
    {
        $dir = $this->jobDir($jobId);
        if (!is_dir($dir)) {
            throw new InvalidArgumentException('Import job not found or expired.');
        }
        return $dir;
    }

    private function loadMeta(string $jobId): array
    {
        $path = $this->assertJobDir($jobId) . DIRECTORY_SEPARATOR . 'meta.json';
        $raw = @file_get_contents($path);
        $decoded = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($decoded)) {
            throw new RuntimeException('Corrupt import job metadata.');
        }
        return $decoded;
    }

    private function saveMeta(string $jobId, array $meta): void
    {
        $path = $this->jobDir($jobId) . DIRECTORY_SEPARATOR . 'meta.json';
        file_put_contents($path, json_encode($meta, JSON_INVALID_UTF8_SUBSTITUTE));
    }

    private function cleanupJob(string $jobId): void
    {
        try {
            $dir = $this->jobDir($jobId);
        } catch (Throwable $e) {
            return;
        }
        if (!is_dir($dir)) {
            return;
        }
        foreach (['upload.bin', 'source.sql', 'meta.json'] as $f) {
            $p = $dir . DIRECTORY_SEPARATOR . $f;
            if (is_file($p)) {
                @unlink($p);
            }
        }
        @rmdir($dir);
    }

    private function cleanupStaleJobs(): void
    {
        $tmp = $this->config->resolveTempDir();
        if ($tmp === '') {
            return;
        }
        $entries = @scandir($tmp);
        if (!is_array($entries)) {
            return;
        }
        $cutoff = time() - 3600;
        foreach ($entries as $entry) {
            if (strpos($entry, 'dd_imp_') !== 0) {
                continue;
            }
            $full = $tmp . DIRECTORY_SEPARATOR . $entry;
            if (is_dir($full) && (int) @filemtime($full) < $cutoff) {
                $id = substr($entry, 8);
                $this->cleanupJob($id);
            }
        }
    }
}

/**
 * Unbuffered multi-format streaming exporter (SQL, CSV, TSV, JSON, XML,
 * YAML, Markdown, PHP Array) with optional .gz / .zip compression.
 */
final class StreamingExportService
{
    private ConfigResolver $config;

    public function __construct(ConfigResolver $config)
    {
        $this->config = $config;
    }

    /**
     * @param string[] $tables
     * @param array $options format, compression, structure, data, drop_if_exists, bom, formula_guard
     */
    public function streamExport(DatabaseDriverInterface $driver, string $db, array $tables, array $options = [], ?string $schema = null): void
    {
        $format = strtolower((string) ($options['format'] ?? 'sql'));
        $compression = strtolower((string) ($options['compression'] ?? 'none'));
        $ext = $format === 'markdown' ? 'md' : $format;
        $baseName = ($db !== '' ? preg_replace('/[^A-Za-z0-9_.-]/', '_', $db) : 'export') . '.' . $ext;

        while (ob_get_level() > 0) {
            ob_end_clean();
        }

        if ($compression === 'zip') {
            if (!class_exists('ZipArchive')) {
                throw new RuntimeException('ZipArchive extension is not available.');
            }
            $tmp = $this->config->resolveTempDir();
            if ($tmp === '') {
                throw new RuntimeException('No writable temporary directory available.');
            }
            $tmpFile = $tmp . DIRECTORY_SEPARATOR . 'dd_exp_' . bin2hex(random_bytes(8)) . '.sql.tmp';
            $tmpZip = $tmpFile . '.zip';
            $fp = fopen($tmpFile, 'wb');
            if ($fp === false) {
                throw new RuntimeException('Unable to open temp export stream.');
            }
            $this->writeFormatted($driver, $db, $tables, $format, $options, $schema, 'file', $fp);
            fclose($fp);

            $zip = new ZipArchive();
            if ($zip->open($tmpZip, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
                @unlink($tmpFile);
                throw new RuntimeException('Unable to create export ZIP archive.');
            }
            $zip->addFile($tmpFile, $baseName);
            $zip->close();
            @unlink($tmpFile);

            header('Content-Type: application/zip');
            header('Content-Disposition: attachment; filename="' . $baseName . '.zip"');
            header('X-Content-Type-Options: nosniff');
            header('Content-Length: ' . (string) filesize($tmpZip));
            $zfp = fopen($tmpZip, 'rb');
            if ($zfp !== false) {
                while (!feof($zfp)) {
                    echo fread($zfp, 65536);
                }
                fclose($zfp);
            }
            @unlink($tmpZip);
            return;
        }

        if ($compression === 'gz') {
            header('Content-Type: application/gzip');
            header('Content-Disposition: attachment; filename="' . $baseName . '.gz"');
            header('X-Content-Type-Options: nosniff');
            $gz = gzopen('php://output', 'wb9');
            if ($gz === false) {
                throw new RuntimeException('Unable to open gzip output stream.');
            }
            $this->writeFormatted($driver, $db, $tables, $format, $options, $schema, 'gz', $gz);
            gzclose($gz);
            return;
        }

        $mime = 'text/plain; charset=UTF-8';
        if ($format === 'csv') {
            $mime = 'text/csv; charset=UTF-8';
        } elseif ($format === 'json') {
            $mime = 'application/json; charset=UTF-8';
        } elseif ($format === 'xml') {
            $mime = 'application/xml; charset=UTF-8';
        }
        header('Content-Type: ' . $mime);
        header('Content-Disposition: attachment; filename="' . $baseName . '"');
        header('X-Content-Type-Options: nosniff');

        $this->writeFormatted($driver, $db, $tables, $format, $options, $schema, 'echo', null);
    }

    /**
     * @param resource|null $sinkHandle
     */
    private function emitExportChunk(string $sinkType, $sinkHandle, string $chunk): void
    {
        if ($sinkType === 'file' && is_resource($sinkHandle)) {
            fwrite($sinkHandle, $chunk);
        } elseif ($sinkType === 'gz' && is_resource($sinkHandle)) {
            gzwrite($sinkHandle, $chunk);
        } else {
            echo $chunk;
        }
    }

    /**
     * @param resource|null $sinkHandle
     */
    private function writeFormatted(DatabaseDriverInterface $driver, string $db, array $tables, string $format, array $options, ?string $schema, string $sinkType, $sinkHandle): void
    {
        $engine = $driver->getEngine();
        $includeStruct = array_key_exists('structure', $options) ? (bool) $options['structure'] : true;
        $includeData = array_key_exists('data', $options) ? (bool) $options['data'] : true;
        $dropIfExists = !empty($options['drop_if_exists']);
        $bom = !empty($options['bom']);
        $formulaGuard = !empty($options['formula_guard']);

        if ($format === 'csv' && $bom) {
            $this->emitExportChunk($sinkType, $sinkHandle, "\xEF\xBB\xBF");
        } elseif ($format === 'json') {
            $this->emitExportChunk($sinkType, $sinkHandle, "{\n");
        } elseif ($format === 'xml') {
            $this->emitExportChunk($sinkType, $sinkHandle, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<database name=\"" . htmlspecialchars($db, ENT_XML1, 'UTF-8') . "\">\n");
        } elseif ($format === 'php') {
            $this->emitExportChunk($sinkType, $sinkHandle, "<?php\nreturn [\n");
        } elseif ($format === 'sql') {
            $this->emitExportChunk($sinkType, $sinkHandle, "-- DataDock Streaming SQL Export (" . $engine . ")\n");
            if ($engine === SqlDialect::ENGINE_MYSQL) {
                $this->emitExportChunk($sinkType, $sinkHandle, "SET NAMES utf8mb4;\nSET FOREIGN_KEY_CHECKS=0;\n\n");
            }
        }

        $tIdx = 0;
        $tCount = count($tables);
        foreach ($tables as $table) {
            $tName = (string) $table;
            if ($schema !== null && $schema !== '' && $engine === SqlDialect::ENGINE_POSTGRESQL) {
                $qTable = SqlDialect::quoteQualifiedIdentifier([$schema, $tName], $engine);
            } elseif ($db !== '' && $engine === SqlDialect::ENGINE_MYSQL) {
                $qTable = SqlDialect::quoteQualifiedIdentifier([$db, $tName], $engine);
            } else {
                $qTable = SqlDialect::quoteIdentifier($tName, $engine);
            }

            if ($format === 'sql') {
                if ($includeStruct) {
                    if ($dropIfExists) {
                        $this->emitExportChunk($sinkType, $sinkHandle, 'DROP TABLE IF EXISTS ' . $qTable . ";\n");
                    }
                    $ddl = $driver->getTableDdl($db, $tName, $schema);
                    if ($ddl !== '') {
                        $this->emitExportChunk($sinkType, $sinkHandle, rtrim($ddl, "; \r\n") . ";\n\n");
                    }
                }
                if ($includeData) {
                    $batch = [];
                    $colNames = null;
                    foreach ($driver->iterateUnbuffered('SELECT * FROM ' . $qTable) as $row) {
                        if ($colNames === null) {
                            $colNames = array_keys($row);
                        }
                        $vals = [];
                        foreach ($colNames as $cn) {
                            $vals[] = $driver->quoteValue($row[$cn] ?? null);
                        }
                        $batch[] = '(' . implode(', ', $vals) . ')';
                        if (count($batch) >= 250) {
                            $qCols = array_map(function ($c) use ($engine) {
                                return SqlDialect::quoteIdentifier((string) $c, $engine);
                            }, $colNames);
                            $this->emitExportChunk($sinkType, $sinkHandle, 'INSERT INTO ' . $qTable . ' (' . implode(', ', $qCols) . ") VALUES\n  " . implode(",\n  ", $batch) . ";\n");
                            $batch = [];
                        }
                    }
                    if ($batch !== [] && $colNames !== null) {
                        $qCols = array_map(function ($c) use ($engine) {
                            return SqlDialect::quoteIdentifier((string) $c, $engine);
                        }, $colNames);
                        $this->emitExportChunk($sinkType, $sinkHandle, 'INSERT INTO ' . $qTable . ' (' . implode(', ', $qCols) . ") VALUES\n  " . implode(",\n  ", $batch) . ";\n\n");
                    }
                }
            } elseif ($format === 'csv' || $format === 'tsv') {
                $sep = $format === 'tsv' ? "\t" : ',';
                $headerDone = false;
                foreach ($driver->iterateUnbuffered('SELECT * FROM ' . $qTable) as $row) {
                    if (!$headerDone) {
                        $this->emitExportChunk($sinkType, $sinkHandle, $this->formatCsvLine(array_keys($row), $sep, false));
                        $headerDone = true;
                    }
                    $this->emitExportChunk($sinkType, $sinkHandle, $this->formatCsvLine(array_values($row), $sep, $formulaGuard));
                }
            } elseif ($format === 'json') {
                $this->emitExportChunk($sinkType, $sinkHandle, '  ' . json_encode($tName) . ": [\n");
                $firstRow = true;
                foreach ($driver->iterateUnbuffered('SELECT * FROM ' . $qTable) as $row) {
                    $this->emitExportChunk($sinkType, $sinkHandle, ($firstRow ? '    ' : ",\n    ") . json_encode($row, JSON_INVALID_UTF8_SUBSTITUTE));
                    $firstRow = false;
                }
                $this->emitExportChunk($sinkType, $sinkHandle, "\n  ]" . ($tIdx + 1 < $tCount ? ",\n" : "\n"));
            } elseif ($format === 'xml') {
                $this->emitExportChunk($sinkType, $sinkHandle, '  <table name="' . htmlspecialchars($tName, ENT_XML1, 'UTF-8') . "\">\n");
                foreach ($driver->iterateUnbuffered('SELECT * FROM ' . $qTable) as $row) {
                    $this->emitExportChunk($sinkType, $sinkHandle, "    <row>\n");
                    foreach ($row as $k => $v) {
                        $valStr = $v === null ? '' : htmlspecialchars((string) $v, ENT_XML1, 'UTF-8');
                        $nullAttr = $v === null ? ' nil="true"' : '';
                        $this->emitExportChunk($sinkType, $sinkHandle, '      <col name="' . htmlspecialchars((string) $k, ENT_XML1, 'UTF-8') . '"' . $nullAttr . '>' . $valStr . "</col>\n");
                    }
                    $this->emitExportChunk($sinkType, $sinkHandle, "    </row>\n");
                }
                $this->emitExportChunk($sinkType, $sinkHandle, "  </table>\n");
            } elseif ($format === 'yaml') {
                $this->emitExportChunk($sinkType, $sinkHandle, $tName . ":\n");
                foreach ($driver->iterateUnbuffered('SELECT * FROM ' . $qTable) as $row) {
                    $first = true;
                    foreach ($row as $k => $v) {
                        $prefix = $first ? '  - ' : '    ';
                        $valYaml = $v === null ? 'null' : json_encode((string) $v, JSON_INVALID_UTF8_SUBSTITUTE);
                        $this->emitExportChunk($sinkType, $sinkHandle, $prefix . $k . ': ' . $valYaml . "\n");
                        $first = false;
                    }
                }
            } elseif ($format === 'markdown') {
                $this->emitExportChunk($sinkType, $sinkHandle, '## ' . $tName . "\n\n");
                $headerDone = false;
                foreach ($driver->iterateUnbuffered('SELECT * FROM ' . $qTable) as $row) {
                    if (!$headerDone) {
                        $cols = array_keys($row);
                        $this->emitExportChunk($sinkType, $sinkHandle, '| ' . implode(' | ', $cols) . " |\n");
                        $this->emitExportChunk($sinkType, $sinkHandle, '| ' . implode(' | ', array_fill(0, count($cols), '---')) . " |\n");
                        $headerDone = true;
                    }
                    $cells = array_map(function ($v) {
                        return $v === null ? '*NULL*' : str_replace(['|', "\n"], ['\|', ' '], (string) $v);
                    }, array_values($row));
                    $this->emitExportChunk($sinkType, $sinkHandle, '| ' . implode(' | ', $cells) . " |\n");
                }
                $this->emitExportChunk($sinkType, $sinkHandle, "\n");
            } elseif ($format === 'php') {
                $this->emitExportChunk($sinkType, $sinkHandle, '  ' . var_export($tName, true) . " => [\n");
                foreach ($driver->iterateUnbuffered('SELECT * FROM ' . $qTable) as $row) {
                    $this->emitExportChunk($sinkType, $sinkHandle, '    ' . var_export($row, true) . ",\n");
                }
                $this->emitExportChunk($sinkType, $sinkHandle, "  ],\n");
            }
            $tIdx++;
        }

        if ($format === 'json') {
            $this->emitExportChunk($sinkType, $sinkHandle, "}\n");
        } elseif ($format === 'xml') {
            $this->emitExportChunk($sinkType, $sinkHandle, "</database>\n");
        } elseif ($format === 'php') {
            $this->emitExportChunk($sinkType, $sinkHandle, "];\n");
        } elseif ($format === 'sql' && $engine === SqlDialect::ENGINE_MYSQL) {
            $this->emitExportChunk($sinkType, $sinkHandle, "SET FOREIGN_KEY_CHECKS=1;\n");
        }
    }

    private function formatCsvLine(array $fields, string $sep, bool $formulaGuard): string
    {
        $escaped = [];
        foreach ($fields as $f) {
            if ($f === null) {
                $escaped[] = '';
                continue;
            }
            $s = (string) $f;
            if ($formulaGuard && $s !== '' && in_array($s[0], ['=', '+', '-', '@', "\t", "\r"], true)) {
                $s = "'" . $s;
            }
            if (strpos($s, $sep) !== false || strpos($s, '"') !== false || strpos($s, "\n") !== false || strpos($s, "\r") !== false) {
                $s = '"' . str_replace('"', '""', $s) . '"';
            }
            $escaped[] = $s;
        }
        return implode($sep, $escaped) . "\r\n";
    }
}

/**
 * Server health, processlist, variables, storage engines, collations, and
 * replication diagnostics with graceful shared-hosting permission degradation.
 */
final class ServerMonitorService
{
    /**
     * @return array
     */
    public function getSnapshot(DatabaseDriverInterface $driver, string $db, ?string $schema = null): array
    {
        $engine = $driver->getEngine();
        $restricted = [];
        $kpis = [];
        $processlist = [];
        $variables = [];
        $engines = [];
        $collations = [];
        $replication = [];

        if ($engine === SqlDialect::ENGINE_SQLITE) {
            $pragmas = ['page_count', 'page_size', 'freelist_count', 'journal_mode', 'foreign_keys', 'cache_size', 'synchronous', 'wal_autocheckpoint'];
            $vals = [];
            foreach ($pragmas as $p) {
                try {
                    $res = $driver->executeRawQuery('PRAGMA ' . $p);
                    $val = $res['rows'][0][$p] ?? (isset($res['rows'][0]) ? reset($res['rows'][0]) : '');
                    $vals[$p] = (string) $val;
                    $variables[] = ['name' => $p, 'value' => (string) $val];
                } catch (Throwable $e) {
                    $restricted[] = 'PRAGMA ' . $p . ': ' . $e->getMessage();
                }
            }
            $pageCount = (int) ($vals['page_count'] ?? 0);
            $pageSize = (int) ($vals['page_size'] ?? 0);
            $freelist = (int) ($vals['freelist_count'] ?? 0);
            $kpis = [
                'database_size_bytes' => $pageCount * $pageSize,
                'page_size' => $pageSize,
                'freelist_pages' => $freelist,
                'journal_mode' => (string) ($vals['journal_mode'] ?? ''),
                'foreign_keys' => (string) ($vals['foreign_keys'] ?? ''),
            ];
            return [
                'engine' => $engine,
                'kpis' => $kpis,
                'processlist' => [],
                'variables' => $variables,
                'engines' => [['engine' => 'SQLite 3', 'support' => 'DEFAULT']],
                'collations' => [['collation' => 'BINARY'], ['collation' => 'NOCASE'], ['collation' => 'RTRIM']],
                'replication' => [],
                'restricted' => $restricted,
            ];
        }

        if ($engine === SqlDialect::ENGINE_POSTGRESQL) {
            try {
                $processlist = $driver->executeRawQuery('SELECT pid, usename AS user, datname AS db, state, query, backend_start FROM pg_stat_activity ORDER BY pid')['rows'];
            } catch (Throwable $e) {
                $restricted[] = 'pg_stat_activity: ' . $e->getMessage();
            }
            try {
                $variables = $driver->executeRawQuery('SELECT name, setting AS value, context FROM pg_settings ORDER BY name LIMIT 300')['rows'];
            } catch (Throwable $e) {
                $restricted[] = 'pg_settings: ' . $e->getMessage();
            }
            try {
                $stat = $driver->executeRawQuery('SELECT numbackends, xact_commit, xact_rollback, blks_read, blks_hit FROM pg_stat_database WHERE datname = current_database()')['rows'];
                if (isset($stat[0])) {
                    $kpis = $stat[0];
                }
            } catch (Throwable $e) {
                $restricted[] = 'pg_stat_database: ' . $e->getMessage();
            }
            return [
                'engine' => $engine,
                'kpis' => $kpis,
                'processlist' => $processlist,
                'variables' => $variables,
                'engines' => [['engine' => 'PostgreSQL Heap/MVCC', 'support' => 'DEFAULT']],
                'collations' => [],
                'replication' => [],
                'restricted' => $restricted,
            ];
        }

        // MySQL / MariaDB
        try {
            $processlist = $driver->executeRawQuery('SHOW FULL PROCESSLIST')['rows'];
        } catch (Throwable $e) {
            $restricted[] = 'SHOW FULL PROCESSLIST: ' . $e->getMessage();
        }
        try {
            $statusRows = $driver->executeRawQuery('SHOW GLOBAL STATUS')['rows'];
            $statusMap = [];
            foreach ($statusRows as $sr) {
                $k = (string) ($sr['Variable_name'] ?? '');
                if ($k !== '') {
                    $statusMap[$k] = (string) ($sr['Value'] ?? '');
                }
            }
            $kpis = [
                'uptime_sec' => (int) ($statusMap['Uptime'] ?? 0),
                'threads_connected' => (int) ($statusMap['Threads_connected'] ?? 0),
                'questions' => (int) ($statusMap['Questions'] ?? 0),
                'slow_queries' => (int) ($statusMap['Slow_queries'] ?? 0),
                'innodb_buffer_pool_reads' => (int) ($statusMap['Innodb_buffer_pool_reads'] ?? 0),
                'innodb_buffer_pool_read_requests' => (int) ($statusMap['Innodb_buffer_pool_read_requests'] ?? 0),
            ];
        } catch (Throwable $e) {
            $restricted[] = 'SHOW GLOBAL STATUS: ' . $e->getMessage();
        }
        try {
            $varRows = $driver->executeRawQuery('SHOW GLOBAL VARIABLES')['rows'];
            foreach ($varRows as $vr) {
                $variables[] = [
                    'name' => (string) ($vr['Variable_name'] ?? ''),
                    'value' => (string) ($vr['Value'] ?? ''),
                ];
            }
        } catch (Throwable $e) {
            $restricted[] = 'SHOW GLOBAL VARIABLES: ' . $e->getMessage();
        }
        try {
            $engines = $driver->executeRawQuery('SHOW ENGINES')['rows'];
        } catch (Throwable $e) {
            $restricted[] = 'SHOW ENGINES: ' . $e->getMessage();
        }
        try {
            $collations = $driver->executeRawQuery('SHOW COLLATION')['rows'];
        } catch (Throwable $e) {
            $restricted[] = 'SHOW COLLATION: ' . $e->getMessage();
        }
        try {
            $replication = $driver->executeRawQuery('SHOW REPLICA STATUS')['rows'];
        } catch (Throwable $e) {
            try {
                $replication = $driver->executeRawQuery('SHOW SLAVE STATUS')['rows'];
            } catch (Throwable $e2) {
                $restricted[] = 'Replication status: ' . $e2->getMessage();
            }
        }

        return [
            'engine' => $engine,
            'kpis' => $kpis,
            'processlist' => $processlist,
            'variables' => $variables,
            'engines' => $engines,
            'collations' => $collations,
            'replication' => $replication,
            'restricted' => $restricted,
        ];
    }

    public function killProcess(DatabaseDriverInterface $driver, int $pid, string $kind = 'query'): array
    {
        $engine = $driver->getEngine();
        if ($pid <= 0) {
            throw new InvalidArgumentException('Valid process ID is required.');
        }
        if ($engine === SqlDialect::ENGINE_MYSQL) {
            $cmd = strtolower($kind) === 'connection' ? 'KILL ' . $pid : 'KILL QUERY ' . $pid;
            $driver->executeRawQuery($cmd);
            return ['ok' => true, 'message' => $cmd . ' executed.'];
        }
        if ($engine === SqlDialect::ENGINE_POSTGRESQL) {
            $fn = strtolower($kind) === 'connection' ? 'pg_terminate_backend' : 'pg_cancel_backend';
            $driver->executeRawQuery('SELECT ' . $fn . '(' . $pid . ')');
            return ['ok' => true, 'message' => $fn . '(' . $pid . ') executed.'];
        }
        throw new InvalidArgumentException('Process termination is not applicable for SQLite.');
    }

    public function setVariable(DatabaseDriverInterface $driver, string $name, string $value, string $scope = 'SESSION'): void
    {
        if (preg_match('/^[A-Za-z0-9_]+$/', $name) !== 1) {
            throw new InvalidArgumentException('Invalid variable name.');
        }
        $engine = $driver->getEngine();
        $quotedVal = $driver->quoteValue($value);
        if ($engine === SqlDialect::ENGINE_MYSQL) {
            $sc = strtoupper($scope) === 'GLOBAL' ? 'GLOBAL' : 'SESSION';
            $driver->executeRawQuery('SET ' . $sc . ' ' . $name . ' = ' . $quotedVal);
            return;
        }
        if ($engine === SqlDialect::ENGINE_POSTGRESQL) {
            $driver->executeRawQuery('SET ' . $name . ' = ' . $quotedVal);
            return;
        }
        throw new InvalidArgumentException('Setting variables is not supported via SET in SQLite.');
    }
}

final class DataDockController
{
    private ConfigResolver $config;
    private AuthManager $auth;
    private CredentialVault $vault;

    public function __construct(ConfigResolver $config, AuthManager $auth, CredentialVault $vault)
    {
        $this->config = $config;
        $this->auth = $auth;
        $this->vault = $vault;
    }

    public function handle(): void
    {
        date_default_timezone_set($this->config->getTimezone());
        $this->sendSecurityHeaders();

        $isHttps = $this->isHttps();
        $this->auth->startSession($isHttps);
        if ($this->auth->isAuthenticated()) {
            $remember = ($_SESSION['dd_remember'] ?? false) === true;
            $this->vault->ensureKeyCookie($isHttps, $remember);
        }

        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        if ($method === 'GET' && isset($_GET['sso']) && trim((string) $_GET['sso']) !== '') {
            $this->handleSsoRedeem((string) $_GET['sso'], $isHttps, false);
            return;
        }
        if ($method === 'POST' && isset($_POST['sso_token']) && trim((string) $_POST['sso_token']) !== '') {
            $this->handleSsoRedeem((string) $_POST['sso_token'], $isHttps, true);
            return;
        }
        if ($method === 'POST') {
            $this->handlePost($isHttps);
            return;
        }

        $this->handleGet();
    }

    private function getLockedDb(): string
    {
        return trim((string) ($_SESSION['dd_locked_db'] ?? ''));
    }

    /**
     * @param array $profile
     */
    private function resolveTargetDatabase(array $profile): string
    {
        $database = $this->postString('database', $this->postString('db', (string) ($profile['database'] ?? '')));
        $lockedDb = $this->getLockedDb();
        if ($lockedDb !== '') {
            if ($database !== '' && $database !== $lockedDb) {
                throw new LockedDatabaseException('Access denied outside locked database.');
            }
            return $lockedDb;
        }
        return $database;
    }

    private function jsonErrorResponse(Throwable $e): void
    {
        $status = ($e instanceof LockedDatabaseException) ? 403 : 400;
        $this->jsonResponse($status, ['ok' => false, 'error' => $e->getMessage()]);
    }

    private function handleSsoRedeem(string $token, bool $isHttps, bool $asJson): void
    {
        if ($this->config->isAppAuthEnabled()) {
            $this->ssoReject($asJson, 'SSO login requires DATADOCK_APP_AUTH=0.');
            return;
        }
        $secret = $this->config->getSsoSecret();
        if ($secret === '') {
            $this->ssoReject($asJson, 'SSO secret is not configured.');
            return;
        }

        try {
            $sso = new SsoManager();
            $payload = $sso->redeemToken($token, $secret, $this->config->resolveTempDir());
            $engine = SqlDialect::normalizeEngine((string) ($payload['engine'] ?? 'mysql'));
            $database = trim((string) ($payload['database'] ?? ''));
            $username = trim((string) ($payload['username'] ?? ''));
            $password = (string) ($payload['password'] ?? '');
            if ($database === '' || $username === '') {
                throw new InvalidArgumentException('SSO payload requires username and database.');
            }

            $lockedRaw = $payload['locked_db'] ?? false;
            $lockedDb = '';
            if (is_string($lockedRaw) && trim($lockedRaw) !== '') {
                $lockedDb = trim($lockedRaw);
            } elseif ($lockedRaw === true) {
                $lockedDb = $database;
            }

            $profile = [
                'engine' => $engine,
                'label' => $database,
                'host' => trim((string) ($payload['host'] ?? '')),
                'port' => (int) ($payload['port'] ?? 0),
                'socket' => trim((string) ($payload['socket'] ?? '')),
                'database' => $database,
                'schema' => trim((string) ($payload['schema'] ?? '')),
                'username' => $username,
                'ssl' => !empty($payload['ssl']),
                'sslmode' => trim((string) ($payload['sslmode'] ?? '')),
                'ssl_ca' => trim((string) ($payload['ssl_ca'] ?? '')),
            ];

            if (session_status() === PHP_SESSION_ACTIVE) {
                session_regenerate_id(true);
            }
            $this->vault->ensureKeyCookie($isHttps);
            $connId = 'sso-' . substr(bin2hex(random_bytes(4)), 0, 8);
            $this->vault->storeConnection($connId, $profile, $password, $isHttps);
            $_SESSION['dd_active_connection'] = $connId;
            $_SESSION['dd_locked_db'] = $lockedDb;

            if ($asJson) {
                $this->jsonResponse(200, [
                    'ok' => true,
                    'state' => 'workspace',
                    'connection_id' => $connId,
                    'locked_db' => $lockedDb,
                    'csrf_token' => $this->auth->getCsrfToken(),
                ]);
                return;
            }
            http_response_code(303);
            header('Location: ' . $this->selfUrl());
        } catch (Throwable $e) {
            $this->ssoReject($asJson, $e->getMessage());
        }
    }

    private function ssoReject(bool $asJson, string $message): void
    {
        if ($asJson) {
            $this->jsonResponse(403, ['ok' => false, 'error' => $message]);
            return;
        }
        http_response_code(403);
        header('Content-Type: text/html; charset=UTF-8');
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>403 Forbidden</title></head>'
            . '<body><h1>403 Forbidden</h1><p>' . $this->esc($message) . '</p></body></html>';
    }

    private function handlePost(bool $isHttps): void
    {
        $action = (string) ($_POST['action'] ?? '');
        $csrf = (string) ($_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
        if (!$this->auth->validateCsrf($csrf)) {
            $this->jsonResponse(403, ['ok' => false, 'error' => 'Invalid CSRF token.']);
            return;
        }

        switch ($action) {
            case 'setup':
                $this->postSetup($isHttps);
                return;
            case 'login':
                $this->postLogin($isHttps);
                return;
            case 'logout':
                $this->auth->logout();
                $this->jsonResponse(200, ['ok' => true, 'state' => $this->resolveViewState()]);
                return;
            case 'change_password':
                $this->postChangePassword();
                return;
            case 'health':
                $this->postHealth();
                return;
            case 'connect':
                $this->postConnect($isHttps);
                return;
            case 'switch_connection':
                $this->postSwitchConnection($isHttps);
                return;
            case 'disconnect_connection':
                $this->postDisconnectConnection();
                return;
            case 'list_databases':
                $this->postListDatabases();
                return;
            case 'list_objects':
                $this->postListObjects();
                return;
            case 'runtime_info':
                $this->postRuntimeInfo();
                return;
            case 'sqlite_browse':
                $this->postSqliteBrowse();
                return;
            case 'browse_rows':
                $this->postBrowseRows();
                return;
            case 'inline_update':
                $this->postInlineUpdate();
                return;
            case 'insert_row':
                $this->postInsertRow();
                return;
            case 'update_row':
                $this->postUpdateRow();
                return;
            case 'delete_rows':
                $this->postDeleteRows();
                return;
            case 'bulk_update_rows':
                $this->postBulkUpdateRows();
                return;
            case 'fk_lookup':
                $this->postFkLookup();
                return;
            case 'blob_download':
                $this->postBlobDownload();
                return;
            case 'blob_hex':
                $this->postBlobHex();
                return;
            case 'create_database':
                $this->postCreateDatabase();
                return;
            case 'drop_database':
                $this->postDropDatabase();
                return;
            case 'db_search':
                $this->postDbSearch();
                return;
            case 'table_overview':
                $this->postTableOverview();
                return;
            case 'table_op':
                $this->postTableOp();
                return;
            case 'get_ddl':
                $this->postGetDdl();
                return;
            case 'create_table':
                $this->postCreateTable();
                return;
            case 'alter_table':
                $this->postAlterTable();
                return;
            case 'manage_index':
                $this->postManageIndex();
                return;
            case 'manage_fk':
                $this->postManageFk();
                return;
            case 'run_sql':
                $this->postRunSql();
                return;
            case 'explain_sql':
                $this->postExplainSql();
                return;
            case 'import_init':
                $this->postImportInit();
                return;
            case 'import_upload_chunk':
                $this->postImportUploadChunk();
                return;
            case 'import_execute_step':
                $this->postImportExecuteStep();
                return;
            case 'import_abort':
                $this->postImportAbort();
                return;
            case 'export_stream':
                $this->postExportStream();
                return;
            case 'manage_object':
                $this->postManageObject();
                return;
            case 'manage_privileges':
                $this->postManagePrivileges();
                return;
            case 'monitor_snapshot':
                $this->postMonitorSnapshot();
                return;
            case 'monitor_kill':
                $this->postMonitorKill();
                return;
            case 'monitor_set_var':
                $this->postMonitorSetVar();
                return;
            case 'schema_graph':
                $this->postSchemaGraph();
                return;
            default:
                $this->jsonResponse(400, ['ok' => false, 'error' => 'Unknown action.']);
                return;
        }
    }

    private function postSetup(bool $isHttps): void
    {
        $password = (string) ($_POST['password'] ?? '');
        $confirm = (string) ($_POST['confirm'] ?? '');
        $remember = $this->postString('remember_me', '0') === '1';
        try {
            $this->auth->setup($password, $confirm);
            $this->auth->markAuthenticated($remember, $isHttps);
            $this->vault->ensureKeyCookie($isHttps, $remember);
            $this->jsonResponse(200, [
                'ok' => true,
                'state' => 'workspace',
                'csrf_token' => $this->auth->getCsrfToken(),
            ]);
        } catch (Throwable $e) {
            $this->jsonResponse(400, ['ok' => false, 'error' => $e->getMessage()]);
        }
    }

    private function postLogin(bool $isHttps): void
    {
        if ($this->auth->needsSetup()) {
            $this->jsonResponse(400, ['ok' => false, 'error' => 'Initial setup required.']);
            return;
        }
        $password = (string) ($_POST['password'] ?? '');
        $result = $this->auth->verifyLogin($password);
        if (!$result['ok']) {
            $status = $result['retry_after'] > 0 ? 429 : 401;
            $this->jsonResponse($status, $result);
            return;
        }

        $remember = $this->postString('remember_me', '0') === '1';
        $this->auth->markAuthenticated($remember, $isHttps);
        $this->vault->ensureKeyCookie($isHttps, $remember);
        $this->jsonResponse(200, [
            'ok' => true,
            'state' => 'workspace',
            'csrf_token' => $this->auth->getCsrfToken(),
        ]);
    }

    private function postChangePassword(): void
    {
        if (!$this->auth->isAuthenticated()) {
            $this->jsonResponse(401, ['ok' => false, 'error' => 'Authentication required.']);
            return;
        }
        $current = (string) ($_POST['current_password'] ?? '');
        $new = (string) ($_POST['new_password'] ?? '');
        $confirm = (string) ($_POST['confirm'] ?? '');
        try {
            $this->auth->changePassword($current, $new, $confirm);
            $this->jsonResponse(200, ['ok' => true]);
        } catch (Throwable $e) {
            $this->jsonResponse(400, ['ok' => false, 'error' => $e->getMessage()]);
        }
    }

    private function postConnect(bool $isHttps): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        if ($this->getLockedDb() !== '') {
            $this->jsonResponse(403, ['ok' => false, 'error' => 'Session is locked to a single database.']);
            return;
        }
        try {
            [$connectionId, $profile, $password] = $this->buildConnectionFromPost();
            $driverProfile = $profile;
            $driverProfile['password'] = $password;
            $driver = $this->connectDriver($driverProfile);
            try {
                $version = $this->safeServerVersion($driver);
                $databases = $this->safeListDatabases($driver);
            } finally {
                $driver->close();
            }
            $this->vault->storeConnection($connectionId, $profile, $password, $isHttps);
            $_SESSION['dd_active_connection'] = $connectionId;
            $this->jsonResponse(200, [
                'ok' => true,
                'connection_id' => $connectionId,
                'active_connection' => $connectionId,
                'profile' => $profile,
                'engine' => $profile['engine'],
                'server_version' => $version,
                'databases' => $databases,
                'connections' => $this->connectionListPayload(),
                'csrf_token' => $this->auth->getCsrfToken(),
            ]);
        } catch (Throwable $e) {
            $status = $e instanceof InvalidArgumentException ? 400 : 400;
            $this->jsonResponse($status, ['ok' => false, 'error' => $e->getMessage()]);
        }
    }

    private function postSwitchConnection(bool $isHttps): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $connectionId = $this->sanitizeConnectionId($this->postString('connection_id', $this->postString('id', '')));
        $connections = $this->vault->listConnections();
        if ($connectionId === '' || !isset($connections[$connectionId])) {
            $this->jsonResponse(404, ['ok' => false, 'error' => 'Connection profile not found.']);
            return;
        }
        try {
            $profile = $connections[$connectionId];
            $databaseChange = $this->postString('database', $this->postString('db', ''));
            $lockedDb = $this->getLockedDb();
            if ($lockedDb !== '' && $databaseChange !== '' && $databaseChange !== $lockedDb) {
                $this->jsonResponse(403, ['ok' => false, 'error' => 'Access denied outside locked database.']);
                return;
            }
            if ($databaseChange !== '') {
                $profile['database'] = $databaseChange;
            }
            $schemaChange = $this->postString('schema', '');
            if ($schemaChange !== '') {
                $profile['schema'] = $schemaChange;
            }
            $engine = SqlDialect::normalizeEngine((string) ($profile['engine'] ?? ''));
            if ($engine === SqlDialect::ENGINE_SQLITE && !$this->config->isSqliteEnabled()) {
                throw new RuntimeException('SQLite support is disabled.');
            }
            $password = $this->vault->getConnectionPassword($connectionId);
            $driverProfile = $profile;
            $driverProfile['password'] = $password;
            $driver = $this->connectDriver($driverProfile);
            try {
                $version = $this->safeServerVersion($driver);
            } finally {
                $driver->close();
            }
            if ($databaseChange !== '' || $schemaChange !== '') {
                $this->vault->storeConnection($connectionId, $profile, $password, $isHttps);
            }
            $_SESSION['dd_active_connection'] = $connectionId;
            $this->jsonResponse(200, [
                'ok' => true,
                'connection_id' => $connectionId,
                'active_connection' => $connectionId,
                'profile' => $profile,
                'engine' => $engine,
                'server_version' => $version,
                'connections' => $this->connectionListPayload(),
                'csrf_token' => $this->auth->getCsrfToken(),
            ]);
        } catch (Throwable $e) {
            $this->jsonResponse(400, ['ok' => false, 'error' => $e->getMessage()]);
        }
    }

    private function postDisconnectConnection(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        if ($this->getLockedDb() !== '') {
            $this->jsonResponse(403, ['ok' => false, 'error' => 'Session is locked to a single database.']);
            return;
        }
        $connectionId = $this->sanitizeConnectionId($this->postString('connection_id', $this->postString('id', '')));
        if ($connectionId === '') {
            $connectionId = (string) ($_SESSION['dd_active_connection'] ?? '');
        }
        if ($connectionId !== '') {
            $this->vault->removeConnection($connectionId);
        }
        $active = (string) ($_SESSION['dd_active_connection'] ?? '');
        if ($active === $connectionId || $connectionId === '') {
            unset($_SESSION['dd_active_connection']);
            $remaining = $this->vault->listConnections();
            foreach ($remaining as $remainingId => $remainingProfile) {
                $_SESSION['dd_active_connection'] = (string) $remainingId;
                $active = (string) $remainingId;
                break;
            }
            if ($remaining === []) {
                $active = '';
            }
        }
        $this->jsonResponse(200, [
            'ok' => true,
            'disconnected' => $connectionId,
            'active_connection' => $active !== '' ? $active : null,
            'connections' => $this->connectionListPayload(),
            'csrf_token' => $this->auth->getCsrfToken(),
        ]);
    }

    private function postListDatabases(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $lockedDb = $this->getLockedDb();
            $databases = $lockedDb !== '' ? [['name' => $lockedDb]] : $this->safeListDatabases($driver);
            $schemas = [];
            try {
                $schemas = $driver->listSchemas();
            } catch (Throwable $e) {
                $schemas = [];
            }
            $this->jsonResponse(200, [
                'ok' => true,
                'engine' => (string) ($profile['engine'] ?? ''),
                'database' => (string) ($profile['database'] ?? ''),
                'databases' => $databases,
                'schemas' => $schemas,
                'csrf_token' => $this->auth->getCsrfToken(),
            ]);
        } catch (Throwable $e) {
            $status = $e instanceof RuntimeException && $e->getMessage() === 'No active connection selected.' ? 400 : 400;
            $this->jsonResponse($status, ['ok' => false, 'error' => $e->getMessage()]);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postListObjects(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $engine = SqlDialect::normalizeEngine((string) ($profile['engine'] ?? ''));
            $database = $this->resolveTargetDatabase($profile);
            $schema = $this->postString('schema', (string) ($profile['schema'] ?? ''));
            $schemaArg = $schema !== '' ? $schema : null;
            if ($engine === SqlDialect::ENGINE_SQLITE) {
                $schemaArg = $schema !== '' ? $schema : null;
            }
            $allTables = $driver->listTables($database, $schemaArg);
            $tables = [];
            $views = [];
            foreach ($allTables as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $normalized = $this->normalizeObjectRow($row);
                $rowType = strtoupper((string) ($row['type'] ?? ''));
                if ($rowType === 'VIEW') {
                    $views[] = $normalized;
                } else {
                    $tables[] = $normalized;
                }
            }
            $routines = [];
            $triggers = [];
            $events = [];
            if ($driver instanceof MySqlDriver) {
                try {
                    $views = $this->normalizeObjectRows($driver->listViews($database, $schemaArg));
                } catch (Throwable $e) {
                    // Preserve any views already collected from listTables()
                }
                $routines = [];
                try {
                    $routines = $this->normalizeObjectRows($driver->listRoutines($database, $schemaArg));
                } catch (Throwable $e) {
                    $routines = [];
                }
                $triggers = [];
                try {
                    $triggers = $this->normalizeObjectRows($driver->listTriggers($database, $schemaArg));
                } catch (Throwable $e) {
                    $triggers = [];
                }
                $events = [];
                try {
                    $events = $this->normalizeObjectRows($driver->listEvents($database, $schemaArg));
                } catch (Throwable $e) {
                    $events = [];
                }
            } elseif ($engine === SqlDialect::ENGINE_SQLITE) {
                $triggers = $this->safeRawRows($driver, "SELECT name AS name, tbl_name AS table_name FROM sqlite_master WHERE type = 'trigger' ORDER BY name");
            } elseif ($engine === SqlDialect::ENGINE_POSTGRESQL) {
                $effectiveSchema = $schema !== '' ? $schema : 'public';
                $quotedSchema = $driver->quoteValue($effectiveSchema);
                $triggers = $this->safeRawRows(
                    $driver,
                    'SELECT trigger_name AS name, event_manipulation AS event, action_timing AS timing, '
                    . 'event_object_table AS table_name FROM information_schema.triggers '
                    . 'WHERE trigger_schema = ' . $quotedSchema . ' ORDER BY trigger_name'
                );
                $routines = $this->safeRawRows(
                    $driver,
                    'SELECT routine_name AS name, routine_type AS type, data_type AS return_type '
                    . 'FROM information_schema.routines WHERE routine_schema = ' . $quotedSchema . ' ORDER BY routine_name'
                );
            }
            $this->jsonResponse(200, [
                'ok' => true,
                'engine' => $engine,
                'database' => $database,
                'schema' => $schema !== '' ? $schema : null,
                'tables' => $tables,
                'views' => $views,
                'routines' => $routines,
                'triggers' => $triggers,
                'events' => $events,
                'counts' => [
                    'tables' => count($tables),
                    'views' => count($views),
                    'routines' => count($routines),
                    'triggers' => count($triggers),
                    'events' => count($events),
                ],
                'csrf_token' => $this->auth->getCsrfToken(),
            ]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postRuntimeInfo(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $limits = $this->config->getRuntimeLimits();
        $dbServer = null;
        $activeId = (string) ($_SESSION['dd_active_connection'] ?? '');
        if ($activeId !== '') {
            $driver = null;
            try {
                [$driver, $profile] = $this->driverForRequest();
                $engine = (string) ($profile['engine'] ?? '');
                $version = '';
                $user = (string) ($profile['username'] ?? '');
                $charset = '';
                $collation = '';
                $dbName = (string) ($profile['database'] ?? '');
                $locked = $this->getLockedDb();
                if ($locked !== '') {
                    $dbName = $locked;
                }
                if ($engine === SqlDialect::ENGINE_SQLITE) {
                    $res = $driver->executeRawQuery('SELECT sqlite_version() AS v');
                    $rows = $res['rows'] ?? [];
                    $version = (string) ($rows[0]['v'] ?? '');
                } elseif ($engine === SqlDialect::ENGINE_POSTGRESQL) {
                    $res = $driver->executeRawQuery('SELECT version() AS v, current_database() AS d, current_user AS u');
                    $rows = $res['rows'] ?? [];
                    $version = (string) ($rows[0]['v'] ?? '');
                    if ($dbName === '') {
                        $dbName = (string) ($rows[0]['d'] ?? '');
                    }
                    $user = (string) ($rows[0]['u'] ?? $user);
                } else {
                    $res = $driver->executeRawQuery('SELECT VERSION() AS v, DATABASE() AS d, CURRENT_USER() AS u, @@character_set_server AS cs, @@collation_server AS col');
                    $rows = $res['rows'] ?? [];
                    $version = (string) ($rows[0]['v'] ?? '');
                    if ($dbName === '') {
                        $dbName = (string) ($rows[0]['d'] ?? '');
                    }
                    $user = (string) ($rows[0]['u'] ?? $user);
                    $charset = (string) ($rows[0]['cs'] ?? '');
                    $collation = (string) ($rows[0]['col'] ?? '');
                }
                $dbServer = [
                    'engine' => $engine,
                    'version' => $version,
                    'database' => $dbName,
                    'user' => $user,
                    'charset' => $charset,
                    'collation' => $collation,
                ];
            } catch (Throwable $e) {
                $dbServer = null;
            } finally {
                if ($driver !== null) {
                    $driver->close();
                }
            }
        }
        $this->jsonResponse(200, [
            'ok' => true,
            'php_version' => PHP_VERSION,
            'sapi' => PHP_SAPI,
            'os' => self::resolveRuntimeOs(),
            'server_software' => (string) ($_SERVER['SERVER_SOFTWARE'] ?? ''),
            'app_auth_enabled' => $this->config->isAppAuthEnabled(),
            'sqlite_enabled' => $this->config->isSqliteEnabled(),
            'open_basedir_allowed' => $this->config->isAllowedByOpenBasedir(__DIR__),
            'db_server' => $dbServer,
            'limits' => $limits,
            'csrf_token' => $this->auth->getCsrfToken(),
        ]);
    }

    public static function formatOsName(string $sys, string $rel): string
    {
        $s = trim($sys);
        $r = trim($rel);
        if ($s === '') {
            return PHP_OS;
        }
        if ($r !== '' && strcasecmp($r, $s) !== 0) {
            return $s . ' ' . $r;
        }
        return $s;
    }

    private static function resolveRuntimeOs(): string
    {
        $disabled = array_map('trim', explode(',', strtolower((string) ini_get('disable_functions'))));
        if (!function_exists('php_uname') || in_array('php_uname', $disabled, true)) {
            return PHP_OS;
        }
        return self::formatOsName((string) php_uname('s'), (string) php_uname('r'));
    }

    private function postSqliteBrowse(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        if (!$this->config->isSqliteEnabled()) {
            $this->jsonResponse(400, ['ok' => false, 'error' => 'SQLite support is disabled.']);
            return;
        }
        try {
            $guard = new PathGuard($this->config->getSqliteRootDir());
            $root = $guard->getRootDir();
            $relative = $this->postString('path', $this->postString('dir', ''));
            $relative = trim(str_replace('\\', '/', $relative), '/');
            if ($relative === '.') {
                $relative = '';
            }
            $target = $relative === '' ? $root : $guard->resolveExisting($root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relative));
            if (!is_dir($target)) {
                throw new InvalidArgumentException('SQLite browse target is not a directory.');
            }
            $entries = [];
            $names = scandir($target);
            if ($names === false) {
                throw new RuntimeException('Unable to list SQLite directory.');
            }
            sort($names, SORT_STRING);
            foreach ($names as $name) {
                if ($name === '.' || $name === '..') {
                    continue;
                }
                if ($name === '.datadock-auth.php' || $name === basename(__FILE__)) {
                    continue;
                }
                $fullPath = $target . DIRECTORY_SEPARATOR . $name;
                $entryRelative = $relative === '' ? $name : $relative . '/' . $name;
                if (is_link($fullPath)) {
                    continue;
                }
                if (is_dir($fullPath)) {
                    $entries[] = [
                        'name' => $name,
                        'path' => $entryRelative,
                        'type' => 'dir',
                        'sqlite_candidate' => false,
                    ];
                } elseif (is_file($fullPath)) {
                    $lowerName = strtolower($name);
                    $isCandidate = substr($lowerName, -7) === '.sqlite'
                        || substr($lowerName, -3) === '.db'
                        || substr($lowerName, -8) === '.sqlite3';
                    if (!$isCandidate) {
                        continue;
                    }
                    $size = filesize($fullPath);
                    $entries[] = [
                        'name' => $name,
                        'path' => $entryRelative,
                        'type' => 'file',
                        'size' => $size === false ? 0 : (int) $size,
                        'sqlite_candidate' => true,
                    ];
                }
            }
            $parent = '';
            if ($relative !== '' && strpos($relative, '/') !== false) {
                $parent = substr($relative, 0, strrpos($relative, '/'));
            }
            $this->jsonResponse(200, [
                'ok' => true,
                'current' => $relative,
                'parent' => $parent,
                'has_parent' => $relative !== '',
                'entries' => $entries,
                'csrf_token' => $this->auth->getCsrfToken(),
            ]);
        } catch (Throwable $e) {
            $this->jsonResponse(400, ['ok' => false, 'error' => $e->getMessage()]);
        }
    }

    private function postBrowseRows(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            $ctx = $this->resolveTableContext();
            $driver = $ctx['driver'];
            $database = $ctx['database'];
            $schemaArg = $ctx['schema'];
            $table = $ctx['table'];
            $engine = $ctx['engine'];
            $columns = $ctx['columns'];
            $colMap = $ctx['col_map'];

            $page = max(1, (int) $this->postString('page', '1'));
            $limitRaw = (int) $this->postString('limit', '50');
            $allowedLimits = [25, 50, 100, 250, 500];
            $limit = in_array($limitRaw, $allowedLimits, true) ? $limitRaw : 50;
            $offset = ($page - 1) * $limit;

            $filtersJson = $this->postString('filters', '[]');
            $rawFilters = json_decode($filtersJson, true);
            if (!is_array($rawFilters)) {
                throw new InvalidArgumentException('Invalid filters payload.');
            }
            $filters = $this->validateAndBuildFilters($rawFilters, $colMap);

            $orderJson = $this->postString('order_by', '[]');
            $rawOrder = json_decode($orderJson, true);
            if (!is_array($rawOrder)) {
                throw new InvalidArgumentException('Invalid order_by payload.');
            }
            $orderBy = $this->validateOrderBy($rawOrder, $colMap);

            $start = microtime(true);
            $result = $driver->selectRows($database, $table, [
                'filters' => $filters,
                'order_by' => $orderBy,
                'limit' => $limit,
                'offset' => $offset,
            ], $schemaArg);
            $durationMs = (int) round((microtime(true) - $start) * 1000);

            $indexes = $driver->getTableIndexes($database, $table, $schemaArg);
            $foreignKeys = $driver->getTableForeignKeys($database, $table, $schemaArg);
            $keyColumns = $this->extractKeyColumns($columns, $indexes);

            $rows = [];
            foreach ($result['rows'] as $row) {
                if (is_array($row)) {
                    $rows[] = $this->encodeRowForJson($row, $colMap);
                }
            }

            $sqlPreview = $this->buildSqlPreview($engine, $table, $filters, $orderBy, $limit, $offset);

            $this->jsonResponse(200, [
                'ok' => true,
                'database' => $database,
                'schema' => $schemaArg ?? '',
                'table' => $table,
                'engine' => $engine,
                'columns' => $columns,
                'indexes' => $indexes,
                'foreign_keys' => $foreignKeys,
                'key_columns' => $keyColumns,
                'rows' => $rows,
                'total' => (int) ($result['total'] ?? count($rows)),
                'page' => $page,
                'limit' => $limit,
                'sql_preview' => $sqlPreview,
                'duration_ms' => $durationMs,
            ]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postInlineUpdate(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            $ctx = $this->resolveTableContext();
            $driver = $ctx['driver'];
            $database = $ctx['database'];
            $schemaArg = $ctx['schema'];
            $table = $ctx['table'];
            $colMap = $ctx['col_map'];

            $column = $this->postString('column', '');
            if ($column === '' || !isset($colMap[$column])) {
                throw new InvalidArgumentException('Invalid target column.');
            }

            $keyJson = $this->postString('key', '{}');
            $key = json_decode($keyJson, true);
            if (!is_array($key) || $key === []) {
                throw new InvalidArgumentException('Primary or unique key is required for inline update.');
            }
            $where = $this->validateKeyMap($key, $colMap);

            $isNullRaw = $this->postString('is_null', '0');
            $isNull = $isNullRaw === '1' || $isNullRaw === 'true';
            $value = $isNull ? null : (isset($_POST['value']) ? (string) $_POST['value'] : '');

            $affected = $driver->updateRow($database, $table, [$column => $value], $where, $schemaArg);

            $this->jsonResponse(200, [
                'ok' => true,
                'affected' => $affected,
                'column' => $column,
                'value' => $value,
                'is_null' => $isNull,
            ]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postInsertRow(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            $ctx = $this->resolveTableContext();
            $driver = $ctx['driver'];
            $database = $ctx['database'];
            $schemaArg = $ctx['schema'];
            $table = $ctx['table'];
            $colMap = $ctx['col_map'];

            $rowData = $this->buildRowPayloadFromRequest($colMap);
            $insertId = $driver->insertRow($database, $table, $rowData, $schemaArg);

            $this->jsonResponse(200, [
                'ok' => true,
                'insert_id' => $insertId,
            ]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postUpdateRow(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            $ctx = $this->resolveTableContext();
            $driver = $ctx['driver'];
            $database = $ctx['database'];
            $schemaArg = $ctx['schema'];
            $table = $ctx['table'];
            $colMap = $ctx['col_map'];

            $keyJson = $this->postString('key', '{}');
            $key = json_decode($keyJson, true);
            if (!is_array($key) || $key === []) {
                throw new InvalidArgumentException('Primary or unique key is required to update a row.');
            }
            $where = $this->validateKeyMap($key, $colMap);
            $rowData = $this->buildRowPayloadFromRequest($colMap);
            if ($rowData === []) {
                throw new InvalidArgumentException('No columns provided to update.');
            }

            $affected = $driver->updateRow($database, $table, $rowData, $where, $schemaArg);
            $this->jsonResponse(200, [
                'ok' => true,
                'affected' => $affected,
            ]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postDeleteRows(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            $ctx = $this->resolveTableContext();
            $driver = $ctx['driver'];
            $database = $ctx['database'];
            $schemaArg = $ctx['schema'];
            $table = $ctx['table'];
            $colMap = $ctx['col_map'];

            $keysJson = $this->postString('keys', '[]');
            $keys = json_decode($keysJson, true);
            if (!is_array($keys) || $keys === []) {
                throw new InvalidArgumentException('At least one row key is required to delete.');
            }

            $totalAffected = 0;
            foreach ($keys as $key) {
                if (!is_array($key) || $key === []) {
                    throw new InvalidArgumentException('Each row key must be non-empty.');
                }
                $where = $this->validateKeyMap($key, $colMap);
                $totalAffected += $driver->deleteRows($database, $table, $where, $schemaArg);
            }

            $this->jsonResponse(200, [
                'ok' => true,
                'affected' => $totalAffected,
            ]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postBulkUpdateRows(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            $ctx = $this->resolveTableContext();
            $driver = $ctx['driver'];
            $database = $ctx['database'];
            $schemaArg = $ctx['schema'];
            $table = $ctx['table'];
            $colMap = $ctx['col_map'];

            $column = $this->postString('column', '');
            if ($column === '' || !isset($colMap[$column])) {
                throw new InvalidArgumentException('Invalid target column.');
            }

            $keysJson = $this->postString('keys', '[]');
            $keys = json_decode($keysJson, true);
            if (!is_array($keys) || $keys === []) {
                throw new InvalidArgumentException('At least one row key is required.');
            }

            $isNullRaw = $this->postString('is_null', '0');
            $isNull = $isNullRaw === '1' || $isNullRaw === 'true';
            $value = $isNull ? null : (isset($_POST['value']) ? (string) $_POST['value'] : '');

            $totalAffected = 0;
            foreach ($keys as $key) {
                if (!is_array($key) || $key === []) {
                    throw new InvalidArgumentException('Each row key must be non-empty.');
                }
                $where = $this->validateKeyMap($key, $colMap);
                $totalAffected += $driver->updateRow($database, $table, [$column => $value], $where, $schemaArg);
            }

            $this->jsonResponse(200, [
                'ok' => true,
                'affected' => $totalAffected,
            ]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postFkLookup(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            $ctx = $this->resolveTableContext();
            $driver = $ctx['driver'];
            $database = $ctx['database'];
            $schemaArg = $ctx['schema'];
            $table = $ctx['table'];
            $colMap = $ctx['col_map'];

            $column = $this->postString('column', '');
            if ($column === '' || !isset($colMap[$column])) {
                throw new InvalidArgumentException('Invalid referenced column.');
            }

            $q = $this->postString('q', '');
            $filters = [];
            if ($q !== '') {
                $filters[] = ['column' => $column, 'operator' => 'LIKE', 'value' => '%' . $q . '%'];
            }

            $result = $driver->selectRows($database, $table, [
                'columns' => [$column],
                'filters' => $filters,
                'limit' => 50,
                'offset' => 0,
            ], $schemaArg);

            $options = [];
            $seen = [];
            foreach ($result['rows'] as $row) {
                if (!is_array($row) || !array_key_exists($column, $row)) {
                    continue;
                }
                $val = $row[$column];
                if ($val === null) {
                    continue;
                }
                $strVal = (string) $val;
                if (!isset($seen[$strVal])) {
                    $seen[$strVal] = true;
                    $options[] = $strVal;
                }
            }

            $this->jsonResponse(200, ['ok' => true, 'options' => $options]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postBlobDownload(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            $raw = $this->fetchSingleCellBytes($driver);
            $table = preg_replace('/[^A-Za-z0-9_.-]/', '_', $this->postString('table', 'blob'));
            $column = preg_replace('/[^A-Za-z0-9_.-]/', '_', $this->postString('column', 'data'));
            $filename = $table . '_' . $column . '.bin';

            http_response_code(200);
            header('Content-Type: application/octet-stream');
            header('Content-Disposition: attachment; filename="' . $filename . '"');
            header('X-Content-Type-Options: nosniff');
            header('Content-Length: ' . (string) strlen($raw));
            echo $raw;
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postBlobHex(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            $raw = $this->fetchSingleCellBytes($driver);
            $len = strlen($raw);
            $slice = substr($raw, 0, 512);
            $this->jsonResponse(200, [
                'ok' => true,
                'size' => $len,
                'hex' => strtoupper(bin2hex($slice)),
                'truncated' => $len > 512,
            ]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    /**
     * @param ?DatabaseDriverInterface $driver
     */
    private function fetchSingleCellBytes(?DatabaseDriverInterface &$driver): string
    {
        $ctx = $this->resolveTableContext();
        $driver = $ctx['driver'];
        $database = $ctx['database'];
        $schemaArg = $ctx['schema'];
        $table = $ctx['table'];
        $colMap = $ctx['col_map'];

        $column = $this->postString('column', '');
        if ($column === '' || !isset($colMap[$column])) {
            throw new InvalidArgumentException('Invalid BLOB column.');
        }

        $keyJson = $this->postString('key', '{}');
        $key = json_decode($keyJson, true);
        if (!is_array($key) || $key === []) {
            throw new InvalidArgumentException('Primary or unique key is required.');
        }
        $where = $this->validateKeyMap($key, $colMap);
        $filters = [];
        foreach ($where as $kCol => $kVal) {
            if ($kVal === null) {
                $filters[] = ['column' => $kCol, 'operator' => 'IS NULL', 'value' => null];
            } else {
                $filters[] = ['column' => $kCol, 'operator' => '=', 'value' => $kVal];
            }
        }

        $result = $driver->selectRows($database, $table, [
            'columns' => [$column],
            'filters' => $filters,
            'limit' => 1,
            'offset' => 0,
        ], $schemaArg);

        if (empty($result['rows']) || !is_array($result['rows'][0]) || !array_key_exists($column, $result['rows'][0])) {
            throw new InvalidArgumentException('Row not found.');
        }
        $val = $result['rows'][0][$column];
        return $val === null ? '' : (string) $val;
    }

    /**
     * @return array{driver: DatabaseDriverInterface, profile: array, engine: string, database: string, schema: ?string, table: string, columns: array, col_map: array}
     */
    private function resolveTableContext(): array
    {
        [$driver, $profile] = $this->driverForRequest();
        $engine = SqlDialect::normalizeEngine((string) ($profile['engine'] ?? ''));
        $database = $this->resolveTargetDatabase($profile);
        $schema = $this->postString('schema', (string) ($profile['schema'] ?? ''));
        $schemaArg = $schema !== '' ? $schema : null;
        $table = $this->postString('table', '');
        if ($table === '') {
            throw new InvalidArgumentException('Table name is required.');
        }
        $columns = $driver->getTableColumns($database, $table, $schemaArg);
        if ($columns === []) {
            throw new InvalidArgumentException('Table not found or has no columns.');
        }
        $colMap = [];
        foreach ($columns as $col) {
            if (is_array($col) && isset($col['name'])) {
                $colMap[(string) $col['name']] = $col;
            }
        }
        return [
            'driver' => $driver,
            'profile' => $profile,
            'engine' => $engine,
            'database' => $database,
            'schema' => $schemaArg,
            'table' => $table,
            'columns' => $columns,
            'col_map' => $colMap,
        ];
    }

    /**
     * @param array $rawFilters
     * @param array $colMap
     * @return array
     */
    private function validateAndBuildFilters(array $rawFilters, array $colMap): array
    {
        $filters = [];
        foreach ($rawFilters as $item) {
            if (!is_array($item)) {
                throw new InvalidArgumentException('Invalid filter item.');
            }
            $col = (string) ($item['column'] ?? '');
            if ($col === '' || !isset($colMap[$col])) {
                throw new InvalidArgumentException('Invalid filter column: ' . $col);
            }
            $op = strtoupper(trim((string) ($item['operator'] ?? '=')));
            $val = $item['value'] ?? '';
            $val2 = $item['value2'] ?? '';

            switch ($op) {
                case '=':
                case '!=':
                case '<':
                case '<=':
                case '>':
                case '>=':
                case 'LIKE':
                case 'NOT LIKE':
                case 'REGEXP':
                    $filters[] = ['column' => $col, 'operator' => $op, 'value' => (string) $val];
                    break;
                case 'LIKE %...%':
                    $filters[] = ['column' => $col, 'operator' => 'LIKE', 'value' => '%' . (string) $val . '%'];
                    break;
                case 'IN':
                case 'NOT IN':
                    $list = is_array($val) ? $val : array_map('trim', explode(',', (string) $val));
                    $filters[] = ['column' => $col, 'operator' => $op, 'value' => $list];
                    break;
                case 'IS NULL':
                case 'IS NOT NULL':
                    $filters[] = ['column' => $col, 'operator' => $op, 'value' => null];
                    break;
                case 'BETWEEN':
                    $filters[] = ['column' => $col, 'operator' => '>=', 'value' => (string) $val];
                    $filters[] = ['column' => $col, 'operator' => '<=', 'value' => (string) $val2];
                    break;
                default:
                    throw new InvalidArgumentException('Unsupported filter operator: ' . $op);
            }
        }
        return $filters;
    }

    /**
     * @param array $rawOrder
     * @param array $colMap
     * @return array
     */
    private function validateOrderBy(array $rawOrder, array $colMap): array
    {
        $orderBy = [];
        foreach ($rawOrder as $item) {
            if (!is_array($item)) {
                continue;
            }
            $col = (string) ($item['column'] ?? '');
            if ($col === '' || !isset($colMap[$col])) {
                throw new InvalidArgumentException('Invalid sort column: ' . $col);
            }
            $dir = strtoupper(trim((string) ($item['direction'] ?? $item['dir'] ?? 'ASC'))) === 'DESC' ? 'DESC' : 'ASC';
            $orderBy[] = ['column' => $col, 'direction' => $dir];
        }
        return $orderBy;
    }

    /**
     * @param array $key
     * @param array $colMap
     * @return array
     */
    private function validateKeyMap(array $key, array $colMap): array
    {
        $where = [];
        foreach ($key as $col => $val) {
            $colName = (string) $col;
            if (!isset($colMap[$colName])) {
                throw new InvalidArgumentException('Invalid key column: ' . $colName);
            }
            $where[$colName] = $val;
        }
        if ($where === []) {
            throw new InvalidArgumentException('Key map cannot be empty.');
        }
        return $where;
    }

    /**
     * @param array $columns
     * @param array $indexes
     * @return string[]
     */
    private function extractKeyColumns(array $columns, array $indexes): array
    {
        $pkCols = [];
        foreach ($columns as $col) {
            if (is_array($col) && (!empty($col['primary_key']) || !empty($col['primary']))) {
                $pkCols[] = (string) $col['name'];
            }
        }
        if ($pkCols !== []) {
            return $pkCols;
        }
        foreach ($indexes as $idx) {
            if (is_array($idx) && !empty($idx['unique']) && !empty($idx['columns']) && is_array($idx['columns'])) {
                return array_map('strval', $idx['columns']);
            }
        }
        return [];
    }

    /**
     * @param array $colMap
     * @return array
     */
    private function buildRowPayloadFromRequest(array $colMap): array
    {
        $dataJson = $this->postString('data', '{}');
        $data = json_decode($dataJson, true);
        if (!is_array($data)) {
            throw new InvalidArgumentException('Invalid row data payload.');
        }

        $nullsJson = $this->postString('nulls', '[]');
        $nullsRaw = json_decode($nullsJson, true);
        $nullSet = [];
        if (is_array($nullsRaw)) {
            foreach ($nullsRaw as $k => $v) {
                if (is_int($k)) {
                    $nullSet[(string) $v] = true;
                } elseif ($v) {
                    $nullSet[(string) $k] = true;
                }
            }
        }

        $funcsJson = $this->postString('functions', '{}');
        $funcs = json_decode($funcsJson, true);
        if (!is_array($funcs)) {
            $funcs = [];
        }
        $allowedFuncs = ['NOW', 'UUID', 'MD5', 'SHA1', 'SHA2', 'UNHEX', 'CURRENT_TIMESTAMP'];

        $rowData = [];
        foreach ($colMap as $colName => $colMeta) {
            $fileKey = 'blob_' . $colName;
            if (isset($_FILES[$fileKey]) && is_array($_FILES[$fileKey]) && (int) ($_FILES[$fileKey]['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK) {
                $tmpPath = (string) ($_FILES[$fileKey]['tmp_name'] ?? '');
                if ($tmpPath !== '' && is_uploaded_file($tmpPath)) {
                    $bytes = file_get_contents($tmpPath);
                    if ($bytes !== false) {
                        $rowData[$colName] = ['__blob' => $bytes];
                        continue;
                    }
                }
            }

            if (isset($nullSet[$colName])) {
                $rowData[$colName] = null;
                continue;
            }

            if (isset($funcs[$colName]) && is_array($funcs[$colName])) {
                $fnName = strtoupper(trim((string) ($funcs[$colName]['name'] ?? '')));
                if ($fnName !== '') {
                    if (!in_array($fnName, $allowedFuncs, true)) {
                        throw new InvalidArgumentException('Disallowed SQL function: ' . $fnName);
                    }
                    $rowData[$colName] = [
                        '__function' => $fnName,
                        'value' => isset($funcs[$colName]['value']) ? (string) $funcs[$colName]['value'] : '',
                    ];
                    continue;
                }
            }

            if (array_key_exists($colName, $data)) {
                $rowData[$colName] = $data[$colName];
            }
        }
        return $rowData;
    }

    /**
     * @param array $row
     * @param array $colMap
     * @return array
     */
    private function encodeRowForJson(array $row, array $colMap): array
    {
        $out = [];
        foreach ($row as $col => $val) {
            $colName = (string) $col;
            if ($val === null) {
                $out[$colName] = null;
                continue;
            }
            $str = (string) $val;
            $type = strtoupper((string) ($colMap[$colName]['type'] ?? ''));
            $isBlobType = strpos($type, 'BLOB') !== false
                || strpos($type, 'BYTEA') !== false
                || strpos($type, 'BINARY') !== false;
            $hasNullByte = strpos($str, "\0") !== false;
            if ($isBlobType || $hasNullByte) {
                $out[$colName] = [
                    '__blob' => true,
                    'size' => strlen($str),
                ];
                continue;
            }
            $out[$colName] = $str;
        }
        return $out;
    }

    /**
     * @param string $engine
     * @param string $table
     * @param array $filters
     * @param array $orderBy
     * @param int $limit
     * @param int $offset
     * @return string
     */
    private function buildSqlPreview(string $engine, string $table, array $filters, array $orderBy, int $limit, int $offset): string
    {
        $sql = 'SELECT * FROM ' . SqlDialect::quoteIdentifier($table, $engine);
        if ($filters !== []) {
            $parts = [];
            foreach ($filters as $f) {
                $col = SqlDialect::quoteIdentifier((string) $f['column'], $engine);
                $op = (string) $f['operator'];
                if ($op === 'IS NULL' || $op === 'IS NOT NULL') {
                    $parts[] = $col . ' ' . $op;
                } elseif ($op === 'IN' || $op === 'NOT IN') {
                    $count = is_array($f['value']) ? count($f['value']) : 1;
                    $placeholders = implode(', ', array_fill(0, max(1, $count), '?'));
                    $parts[] = $col . ' ' . $op . ' (' . $placeholders . ')';
                } else {
                    $parts[] = $col . ' ' . $op . ' ?';
                }
            }
            $sql .= ' WHERE ' . implode(' AND ', $parts);
        }
        if ($orderBy !== []) {
            $orders = [];
            foreach ($orderBy as $o) {
                $orders[] = SqlDialect::quoteIdentifier((string) $o['column'], $engine) . ' ' . ($o['direction'] ?? $o['dir'] ?? 'ASC');
            }
            $sql .= ' ORDER BY ' . implode(', ', $orders);
        }
        $sql .= ' LIMIT ' . $limit . ' OFFSET ' . $offset;
        return $sql;
    }

    private function postCreateDatabase(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        if ($this->getLockedDb() !== '') {
            $this->jsonResponse(403, ['ok' => false, 'error' => 'Cannot create databases in single-database locked mode.']);
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $name = $this->postString('name', '');
            if ($name === '') {
                throw new InvalidArgumentException('Database name is required.');
            }
            $options = [
                'charset' => $this->postString('charset', ''),
                'collation' => $this->postString('collation', ''),
                'encoding' => $this->postString('encoding', ''),
                'template' => $this->postString('template', ''),
            ];
            $driver->createDatabase($name, $options);
            $this->jsonResponse(200, ['ok' => true, 'database' => $name]);
        } catch (Throwable $e) {
            $this->jsonResponse(400, ['ok' => false, 'error' => $e->getMessage()]);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postDropDatabase(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        if ($this->getLockedDb() !== '') {
            $this->jsonResponse(403, ['ok' => false, 'error' => 'Cannot drop databases in single-database locked mode.']);
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $name = $this->postString('name', '');
            $confirm = $this->postString('confirm_name', '');
            if ($name === '' || $confirm !== $name) {
                throw new InvalidArgumentException('Confirmation must match exact database name.');
            }
            $driver->dropDatabase($name);
            $this->jsonResponse(200, ['ok' => true, 'dropped' => $name]);
        } catch (Throwable $e) {
            $this->jsonResponse(400, ['ok' => false, 'error' => $e->getMessage()]);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postDbSearch(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $database = $this->resolveTargetDatabase($profile);
            if ($database !== '' && $driver->getEngine() !== SqlDialect::ENGINE_SQLITE) {
                $driver->selectDatabase($database);
            }
            $schema = $this->postString('schema', (string) ($profile['schema'] ?? ''));
            $schemaArg = $schema !== '' ? $schema : null;
            $pattern = $this->postString('pattern', '');
            $mode = strtolower($this->postString('mode', 'text'));
            if ($pattern === '') {
                throw new InvalidArgumentException('Search pattern is required.');
            }
            $tablesJson = $this->postString('tables', '[]');
            $selectedTables = json_decode($tablesJson, true);
            if (!is_array($selectedTables)) {
                $selectedTables = [];
            }

            $allObjects = $driver->listTables($database, $schemaArg);
            $results = [];
            foreach ($allObjects as $obj) {
                if (!is_array($obj) || strtoupper((string) ($obj['type'] ?? '')) === 'VIEW') {
                    continue;
                }
                $tName = (string) ($obj['name'] ?? '');
                if ($tName === '' || ($selectedTables !== [] && !in_array($tName, $selectedTables, true))) {
                    continue;
                }
                $cols = $driver->getTableColumns($database, $tName, $schemaArg);
                $tableMatches = 0;
                $matchedCols = [];
                foreach ($cols as $col) {
                    $cName = (string) ($col['name'] ?? '');
                    if ($cName === '') {
                        continue;
                    }
                    $colType = strtoupper((string) ($col['type'] ?? ''));
                    if (
                        strpos($colType, 'BLOB') !== false
                        || strpos($colType, 'BINARY') !== false
                        || strpos($colType, 'BYTEA') !== false
                    ) {
                        continue;
                    }
                    $op = 'LIKE';
                    $val = '%' . $pattern . '%';
                    if ($mode === 'exact' || $mode === 'numeric') {
                        $op = '=';
                        $val = $pattern;
                    } elseif ($mode === 'regex') {
                        $op = 'REGEXP';
                        $val = $pattern;
                    }
                    try {
                        $cnt = $driver->countRows($database, $tName, [['column' => $cName, 'operator' => $op, 'value' => $val]], $schemaArg);
                        if ($cnt > 0) {
                            $tableMatches += $cnt;
                            $matchedCols[] = ['column' => $cName, 'count' => $cnt, 'operator' => $op, 'value' => $val];
                        }
                    } catch (Throwable $ignored) {
                    }
                }
                if ($tableMatches > 0) {
                    $results[] = ['table' => $tName, 'matches' => $tableMatches, 'columns' => $matchedCols];
                }
            }
            $this->jsonResponse(200, ['ok' => true, 'results' => $results]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postTableOverview(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $database = $this->resolveTargetDatabase($profile);
            if ($database !== '' && $driver->getEngine() !== SqlDialect::ENGINE_SQLITE) {
                $driver->selectDatabase($database);
            }
            $schema = $this->postString('schema', (string) ($profile['schema'] ?? ''));
            $schemaArg = $schema !== '' ? $schema : null;
            $rows = $driver->listTables($database, $schemaArg);
            $this->jsonResponse(200, ['ok' => true, 'tables' => $rows, 'engine' => (string) ($profile['engine'] ?? '')]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postTableOp(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $database = $this->resolveTargetDatabase($profile);
            if ($database !== '' && $driver->getEngine() !== SqlDialect::ENGINE_SQLITE) {
                $driver->selectDatabase($database);
            }
            $schema = $this->postString('schema', (string) ($profile['schema'] ?? ''));
            $schemaArg = $schema !== '' ? $schema : null;
            $op = $this->postString('op', '');
            $tablesJson = $this->postString('tables', '[]');
            $tables = json_decode($tablesJson, true);
            if (!is_array($tables) || $tables === []) {
                $single = $this->postString('table', '');
                if ($single !== '') {
                    $tables = [$single];
                }
            }
            if ($tables === []) {
                throw new InvalidArgumentException('At least one table is required.');
            }
            $options = [
                'new_name' => $this->postString('new_name', ''),
                'with_data' => $this->postString('with_data', '1') === '1',
                'engine' => $this->postString('engine', ''),
                'collation' => $this->postString('collation', ''),
                'value' => $this->postString('value', ''),
            ];
            $results = [];
            foreach ($tables as $t) {
                $results[(string) $t] = $driver->tableOperation($database, (string) $t, $op, $options, $schemaArg);
            }
            $this->jsonResponse(200, ['ok' => true, 'results' => $results]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postGetDdl(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            $ctx = $this->resolveTableContext();
            $driver = $ctx['driver'];
            $database = $ctx['database'];
            $schemaArg = $ctx['schema'];
            $table = $ctx['table'];
            $ddl = $driver->getTableDdl($database, $table, $schemaArg);
            $indexes = $driver->getTableIndexes($database, $table, $schemaArg);
            $fks = $driver->getTableForeignKeys($database, $table, $schemaArg);
            $this->jsonResponse(200, [
                'ok' => true,
                'table' => $table,
                'engine' => $ctx['engine'],
                'ddl' => $ddl,
                'columns' => $ctx['columns'],
                'indexes' => $indexes,
                'foreign_keys' => $fks,
            ]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postCreateTable(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $database = $this->resolveTargetDatabase($profile);
            if ($database !== '' && $driver->getEngine() !== SqlDialect::ENGINE_SQLITE) {
                $driver->selectDatabase($database);
            }
            $schema = $this->postString('schema', (string) ($profile['schema'] ?? ''));
            $schemaArg = $schema !== '' ? $schema : null;
            $table = $this->postString('table', '');
            if ($table === '') {
                throw new InvalidArgumentException('Table name is required.');
            }
            $columns = json_decode($this->postString('columns', '[]'), true);
            $options = json_decode($this->postString('options', '{}'), true);
            if (!is_array($columns) || $columns === []) {
                throw new InvalidArgumentException('At least one column is required.');
            }
            if (!is_array($options)) {
                $options = [];
            }
            if ($this->postString('preview_only', '0') === '1') {
                $engine = SqlDialect::normalizeEngine((string) ($profile['engine'] ?? ''));
                $ddl = SqlDialect::buildCreateTableDdl($engine, $table, $columns, $options, $schemaArg);
                $this->jsonResponse(200, ['ok' => true, 'ddl' => $ddl]);
                return;
            }
            $ddl = $driver->createTable($database, $table, $columns, $options, $schemaArg);
            $this->jsonResponse(200, ['ok' => true, 'table' => $table, 'ddl' => $ddl]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postAlterTable(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            $ctx = $this->resolveTableContext();
            $driver = $ctx['driver'];
            $spec = json_decode($this->postString('spec', '{}'), true);
            if (!is_array($spec)) {
                throw new InvalidArgumentException('Invalid alter spec.');
            }
            $ddl = $driver->alterTable($ctx['database'], $ctx['table'], $spec, $ctx['schema']);
            $this->jsonResponse(200, ['ok' => true, 'ddl' => $ddl]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postManageIndex(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            $ctx = $this->resolveTableContext();
            $driver = $ctx['driver'];
            $spec = json_decode($this->postString('spec', '{}'), true);
            if (!is_array($spec)) {
                throw new InvalidArgumentException('Invalid index spec.');
            }
            $sql = $driver->manageIndex($ctx['database'], $ctx['table'], $spec, $ctx['schema']);
            $this->jsonResponse(200, ['ok' => true, 'sql' => $sql]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postManageFk(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            $ctx = $this->resolveTableContext();
            $driver = $ctx['driver'];
            $spec = json_decode($this->postString('spec', '{}'), true);
            if (!is_array($spec)) {
                throw new InvalidArgumentException('Invalid foreign key spec.');
            }
            $sql = $driver->manageForeignKey($ctx['database'], $ctx['table'], $spec, $ctx['schema']);
            $this->jsonResponse(200, ['ok' => true, 'sql' => $sql]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function decodeSqlPayload(): string
    {
        $hex = $this->postString('sql_hex', '');
        if ($hex !== '') {
            if (strlen($hex) % 2 !== 0 || preg_match('/^[0-9a-fA-F]+$/', $hex) !== 1) {
                throw new InvalidArgumentException('Invalid hex-encoded SQL payload.');
            }
            $decoded = @hex2bin($hex);
            if (!is_string($decoded)) {
                throw new InvalidArgumentException('Unable to decode hex SQL payload.');
            }
            return $decoded;
        }
        return $this->postString('sql', '');
    }

    private function postRunSql(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $targetDb = $this->resolveTargetDatabase($profile);
            if ($targetDb !== '' && $targetDb !== (string) ($profile['database'] ?? '')) {
                $driver->selectDatabase($targetDb);
            }
            $sql = $this->decodeSqlPayload();
            if (trim($sql) === '') {
                throw new InvalidArgumentException('SQL query is required.');
            }
            $engine = $driver->getEngine();
            $lexer = new SqlLexer($engine === SqlDialect::ENGINE_MYSQL);
            $stmts = $lexer->lexString($sql);
            if ($stmts === []) {
                throw new InvalidArgumentException('No executable SQL statements found.');
            }
            $lockedDb = $this->getLockedDb();
            $results = [];
            foreach ($stmts as $stmtSql) {
                if ($lockedDb !== '') {
                    SsoManager::assertSqlAllowedWhenLocked($stmtSql, $lockedDb);
                }
                $t0 = microtime(true);
                $res = $driver->executeRawQuery($stmtSql);
                $ms = (int) round((microtime(true) - $t0) * 1000);
                $results[] = [
                    'sql' => $stmtSql,
                    'columns' => $res['columns'] ?? [],
                    'rows' => $res['rows'] ?? [],
                    'affected' => (int) ($res['affected'] ?? 0),
                    'duration_ms' => $ms,
                ];
            }
            $this->jsonResponse(200, ['ok' => true, 'results' => $results]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postExplainSql(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $targetDb = $this->resolveTargetDatabase($profile);
            if ($targetDb !== '' && $targetDb !== (string) ($profile['database'] ?? '')) {
                $driver->selectDatabase($targetDb);
            }
            $sql = $this->decodeSqlPayload();
            if (trim($sql) === '') {
                throw new InvalidArgumentException('SQL query is required for EXPLAIN.');
            }
            $lockedDb = $this->getLockedDb();
            if ($lockedDb !== '') {
                SsoManager::assertSqlAllowedWhenLocked($sql, $lockedDb);
            }
            $plan = $driver->explainQuery($sql);
            $this->jsonResponse(200, ['ok' => true, 'plan' => $plan, 'engine' => $driver->getEngine()]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postImportInit(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        try {
            $svc = new ChunkedImportService($this->config);
            $localPath = $this->postString('local_path', '');
            if ($localPath !== '') {
                $info = $svc->initLocalFileJob($localPath);
            } else {
                $filename = $this->postString('filename', 'import.sql');
                $info = $svc->initJob($filename);
            }
            $this->jsonResponse(200, array_merge(['ok' => true], $info));
        } catch (Throwable $e) {
            $this->jsonResponse(400, ['ok' => false, 'error' => $e->getMessage()]);
        }
    }

    private function postImportUploadChunk(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        try {
            $jobId = $this->postString('job_id', '');
            $bytes = '';
            if (isset($_FILES['chunk']) && is_array($_FILES['chunk']) && (int) ($_FILES['chunk']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK) {
                $tmp = (string) ($_FILES['chunk']['tmp_name'] ?? '');
                if ($tmp !== '' && is_uploaded_file($tmp)) {
                    $read = file_get_contents($tmp);
                    if (is_string($read)) {
                        $bytes = $read;
                    }
                }
            } elseif (isset($_POST['chunk_hex'])) {
                $hex = (string) $_POST['chunk_hex'];
                if ($hex !== '' && strlen($hex) % 2 === 0 && preg_match('/^[0-9a-fA-F]+$/', $hex) === 1) {
                    $dec = @hex2bin($hex);
                    if (is_string($dec)) {
                        $bytes = $dec;
                    }
                }
            } elseif (isset($_POST['chunk'])) {
                $bytes = (string) $_POST['chunk'];
            }
            $svc = new ChunkedImportService($this->config);
            $size = $svc->appendChunk($jobId, $bytes);
            $this->jsonResponse(200, ['ok' => true, 'bytes_received' => $size]);
        } catch (Throwable $e) {
            $this->jsonResponse(400, ['ok' => false, 'error' => $e->getMessage()]);
        }
    }

    private function postImportExecuteStep(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $targetDb = $this->resolveTargetDatabase($profile);
            if ($targetDb !== '') {
                $driver->selectDatabase($targetDb);
            }
            $jobId = $this->postString('job_id', '');
            $options = [
                'continue_on_error' => $this->postString('continue_on_error', '0') === '1',
                'disable_fk_checks' => $this->postString('disable_fk_checks', '0') === '1',
                'wrap_transaction' => $this->postString('wrap_transaction', '0') === '1',
                'locked_db' => $this->getLockedDb(),
            ];
            $svc = new ChunkedImportService($this->config);
            $res = $svc->executeStep($driver, $jobId, $options);
            $this->jsonResponse(200, array_merge(['ok' => true], $res));
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postImportAbort(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        try {
            $svc = new ChunkedImportService($this->config);
            $svc->abortJob($this->postString('job_id', ''));
            $this->jsonResponse(200, ['ok' => true]);
        } catch (Throwable $e) {
            $this->jsonResponse(400, ['ok' => false, 'error' => $e->getMessage()]);
        }
    }

    private function postExportStream(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $database = $this->resolveTargetDatabase($profile);
            if ($database !== '' && $driver->getEngine() !== SqlDialect::ENGINE_SQLITE) {
                $driver->selectDatabase($database);
            }
            $schema = $this->postString('schema', (string) ($profile['schema'] ?? ''));
            $schemaArg = $schema !== '' ? $schema : null;
            $tablesJson = $this->postString('tables', '[]');
            $tables = json_decode($tablesJson, true);
            if (!is_array($tables) || $tables === []) {
                $all = $driver->listTables($database, $schemaArg);
                $tables = [];
                foreach ($all as $obj) {
                    if (is_array($obj) && strtoupper((string) ($obj['type'] ?? '')) !== 'VIEW' && !empty($obj['name'])) {
                        $tables[] = (string) $obj['name'];
                    }
                }
            }
            $options = [
                'format' => $this->postString('format', 'sql'),
                'compression' => $this->postString('compression', 'none'),
                'structure' => $this->postString('structure', '1') === '1',
                'data' => $this->postString('data', '1') === '1',
                'drop_if_exists' => $this->postString('drop_if_exists', '0') === '1',
                'bom' => $this->postString('bom', '0') === '1',
                'formula_guard' => $this->postString('formula_guard', '1') === '1',
            ];
            $svc = new StreamingExportService($this->config);
            $svc->streamExport($driver, $database, $tables, $options, $schemaArg);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postManageObject(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $engine = $driver->getEngine();
            $database = $this->resolveTargetDatabase($profile);
            if ($database !== '' && $engine !== SqlDialect::ENGINE_SQLITE) {
                $driver->selectDatabase($database);
            }
            $schema = $this->postString('schema', (string) ($profile['schema'] ?? ''));
            $schemaArg = $schema !== '' ? $schema : null;
            $objType = strtolower($this->postString('object_type', 'view'));
            $action = strtolower($this->postString('op', 'list'));
            $name = $this->postString('name', '');

            if ($action === 'list') {
                $items = [];
                if ($objType === 'view') {
                    foreach ($driver->listTables($database, $schemaArg) as $t) {
                        if (is_array($t) && strtoupper((string) ($t['type'] ?? '')) === 'VIEW') {
                            $items[] = $t;
                        }
                    }
                } elseif ($objType === 'trigger') {
                    if ($engine === SqlDialect::ENGINE_SQLITE) {
                        $items = $driver->executeRawQuery("SELECT name, tbl_name AS table_name, sql FROM sqlite_master WHERE type='trigger' ORDER BY name")['rows'];
                    } elseif ($engine === SqlDialect::ENGINE_MYSQL) {
                        $items = $driver->executeRawQuery('SELECT TRIGGER_NAME AS name, EVENT_OBJECT_TABLE AS table_name, ACTION_TIMING AS timing, EVENT_MANIPULATION AS event, ACTION_STATEMENT AS sql FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = ' . $driver->quoteValue($database))['rows'];
                    } else {
                        $items = $driver->executeRawQuery('SELECT trigger_name AS name, event_object_table AS table_name, action_timing AS timing, event_manipulation AS event, action_statement AS sql FROM information_schema.triggers WHERE trigger_schema = ' . $driver->quoteValue($schemaArg ?? 'public'))['rows'];
                    }
                } elseif ($objType === 'routine') {
                    if ($engine === SqlDialect::ENGINE_MYSQL) {
                        $items = $driver->executeRawQuery('SELECT ROUTINE_NAME AS name, ROUTINE_TYPE AS type, DATA_TYPE AS return_type FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = ' . $driver->quoteValue($database))['rows'];
                    } elseif ($engine === SqlDialect::ENGINE_POSTGRESQL) {
                        $items = $driver->executeRawQuery('SELECT routine_name AS name, routine_type AS type, data_type AS return_type FROM information_schema.routines WHERE routine_schema = ' . $driver->quoteValue($schemaArg ?? 'public'))['rows'];
                    }
                } elseif ($objType === 'event' && $engine === SqlDialect::ENGINE_MYSQL) {
                    $items = $driver->executeRawQuery('SELECT EVENT_NAME AS name, STATUS AS status, EVENT_TYPE AS type, INTERVAL_VALUE AS interval_val, INTERVAL_FIELD AS interval_field FROM information_schema.EVENTS WHERE EVENT_SCHEMA = ' . $driver->quoteValue($database))['rows'];
                }
                $this->jsonResponse(200, ['ok' => true, 'object_type' => $objType, 'items' => $items]);
                return;
            }

            if ($name === '') {
                throw new InvalidArgumentException('Object name is required.');
            }
            $qName = SqlDialect::quoteIdentifier($name, $engine);

            if ($action === 'drop') {
                switch ($objType) {
                    case 'view':
                        $driver->executeRawQuery('DROP VIEW ' . $qName);
                        break;
                    case 'trigger':
                        $driver->executeRawQuery('DROP TRIGGER ' . $qName);
                        break;
                    case 'routine':
                        $rType = strtoupper($this->postString('routine_type', 'PROCEDURE')) === 'FUNCTION' ? 'FUNCTION' : 'PROCEDURE';
                        $driver->executeRawQuery('DROP ' . $rType . ' ' . $qName);
                        break;
                    case 'event':
                        $driver->executeRawQuery('DROP EVENT ' . $qName);
                        break;
                    default:
                        throw new InvalidArgumentException('Unsupported object type.');
                }
                $this->jsonResponse(200, ['ok' => true, 'dropped' => $name]);
                return;
            }

            if ($action === 'create') {
                $definition = $this->postString('definition', '');
                if ($definition === '') {
                    throw new InvalidArgumentException('Definition SQL is required.');
                }
                if ($objType === 'view') {
                    $driver->executeRawQuery('CREATE VIEW ' . $qName . ' AS ' . $definition);
                } elseif ($objType === 'trigger') {
                    $timing = strtoupper($this->postString('timing', 'AFTER')) === 'BEFORE' ? 'BEFORE' : 'AFTER';
                    $evRaw = strtoupper($this->postString('event', 'INSERT'));
                    $ev = in_array($evRaw, ['INSERT', 'UPDATE', 'DELETE'], true) ? $evRaw : 'INSERT';
                    $table = $this->postString('table', '');
                    if ($table === '') {
                        throw new InvalidArgumentException('Target table is required for trigger.');
                    }
                    $qTable = SqlDialect::quoteIdentifier($table, $engine);
                    $driver->executeRawQuery('CREATE TRIGGER ' . $qName . ' ' . $timing . ' ' . $ev . ' ON ' . $qTable . ' FOR EACH ROW ' . $definition);
                } else {
                    $driver->executeRawQuery($definition);
                }
                $this->jsonResponse(200, ['ok' => true, 'created' => $name]);
                return;
            }

            if ($action === 'execute_routine') {
                $params = json_decode($this->postString('params', '[]'), true);
                if (!is_array($params)) {
                    $params = [];
                }
                $quotedParams = array_map(function ($p) use ($driver) {
                    return $driver->quoteValue($p);
                }, $params);
                $rType = strtoupper($this->postString('routine_type', 'PROCEDURE'));
                $sql = $rType === 'FUNCTION'
                    ? 'SELECT ' . $qName . '(' . implode(', ', $quotedParams) . ') AS result'
                    : 'CALL ' . $qName . '(' . implode(', ', $quotedParams) . ')';
                $res = $driver->executeRawQuery($sql);
                $this->jsonResponse(200, ['ok' => true, 'result' => $res]);
                return;
            }

            if ($action === 'toggle_event' && $objType === 'event') {
                $enable = $this->postString('enable', '1') === '1' ? 'ENABLE' : 'DISABLE';
                $driver->executeRawQuery('ALTER EVENT ' . $qName . ' ' . $enable);
                $this->jsonResponse(200, ['ok' => true, 'status' => $enable]);
                return;
            }

            throw new InvalidArgumentException('Unsupported object action: ' . $action);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postManagePrivileges(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        if ($this->getLockedDb() !== '') {
            $this->jsonResponse(403, ['ok' => false, 'error' => 'Privilege management is disabled in single-database locked mode.']);
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $engine = $driver->getEngine();
            $op = strtolower($this->postString('op', 'list'));

            if ($engine === SqlDialect::ENGINE_SQLITE) {
                $this->jsonResponse(200, [
                    'ok' => true,
                    'engine' => $engine,
                    'users' => [],
                    'restricted' => true,
                    'notice' => 'SQLite uses filesystem permissions rather than database user accounts.',
                ]);
                return;
            }

            if ($op === 'list') {
                try {
                    if ($engine === SqlDialect::ENGINE_POSTGRESQL) {
                        $rows = $driver->executeRawQuery('SELECT rolname AS user, rolsuper, rolcreatedb, rolcreaterole, rolcanlogin FROM pg_roles ORDER BY rolname')['rows'];
                        $users = [];
                        foreach ($rows as $r) {
                            $risks = [];
                            if (!empty($r['rolsuper'])) {
                                $risks[] = 'SUPERUSER';
                            }
                            $users[] = [
                                'user' => (string) ($r['user'] ?? ''),
                                'host' => 'role',
                                'can_login' => !empty($r['rolcanlogin']),
                                'risks' => $risks,
                            ];
                        }
                        $this->jsonResponse(200, ['ok' => true, 'engine' => $engine, 'users' => $users, 'restricted' => false]);
                        return;
                    }

                    // MySQL/MariaDB: never select password or authentication_string hashes!
                    $rows = $driver->executeRawQuery('SELECT user, host, Super_priv, Grant_priv, Create_user_priv FROM mysql.user ORDER BY user, host')['rows'];
                    $users = [];
                    foreach ($rows as $r) {
                        $u = (string) ($r['user'] ?? '');
                        $h = (string) ($r['host'] ?? '');
                        $risks = [];
                        if ($u === '') {
                            $risks[] = 'ANONYMOUS';
                        }
                        if ($h === '%' && strtoupper((string) ($r['Super_priv'] ?? '')) === 'Y') {
                            $risks[] = 'WILDCARD_SUPER';
                        }
                        $users[] = ['user' => $u, 'host' => $h, 'risks' => $risks];
                    }
                    $this->jsonResponse(200, ['ok' => true, 'engine' => $engine, 'users' => $users, 'restricted' => false]);
                } catch (Throwable $e) {
                    $this->jsonResponse(200, [
                        'ok' => true,
                        'engine' => $engine,
                        'users' => [],
                        'restricted' => true,
                        'notice' => 'Privilege listing restricted by server permissions: ' . $e->getMessage(),
                    ]);
                }
                return;
            }

            $user = $this->postString('user', '');
            $host = $this->postString('host', 'localhost');
            $password = $this->postString('password', '');
            $priv = strtoupper(trim($this->postString('privilege', 'SELECT')));
            $targetDb = $this->postString('target_db', '*');
            $previewOnly = $this->postString('preview_only', '0') === '1';

            if ($user === '') {
                throw new InvalidArgumentException('Username is required.');
            }

            $ddl = '';
            if ($engine === SqlDialect::ENGINE_POSTGRESQL) {
                $qUser = SqlDialect::quoteIdentifier($user, $engine);
                if ($op === 'create_user') {
                    $ddl = 'CREATE ROLE ' . $qUser . ' WITH LOGIN PASSWORD ' . $driver->quoteValue($password);
                } elseif ($op === 'drop_user') {
                    $ddl = 'DROP ROLE ' . $qUser;
                } elseif ($op === 'grant') {
                    $qDb = $targetDb === '*' ? 'ALL TABLES IN SCHEMA public' : SqlDialect::quoteIdentifier($targetDb, $engine);
                    $ddl = 'GRANT ' . preg_replace('/[^A-Z_, ]/', '', $priv) . ' ON ' . $qDb . ' TO ' . $qUser;
                }
            } else {
                $account = $driver->quoteValue($user) . '@' . $driver->quoteValue($host);
                if ($op === 'create_user') {
                    $ddl = 'CREATE USER ' . $account . ' IDENTIFIED BY ' . $driver->quoteValue($password);
                } elseif ($op === 'drop_user') {
                    $ddl = 'DROP USER ' . $account;
                } elseif ($op === 'grant' || $op === 'revoke') {
                    $cleanPriv = preg_replace('/[^A-Z_, ]/', '', $priv);
                    $dbScope = $targetDb === '*' ? '*.*' : SqlDialect::quoteIdentifier($targetDb, $engine) . '.*';
                    $ddl = ($op === 'revoke' ? 'REVOKE ' : 'GRANT ') . $cleanPriv . ' ON ' . $dbScope . ($op === 'revoke' ? ' FROM ' : ' TO ') . $account;
                }
            }

            if ($ddl === '') {
                throw new InvalidArgumentException('Unsupported privilege operation.');
            }
            if (!$previewOnly) {
                $driver->executeRawQuery($ddl);
            }
            // Never echo raw password in DDL preview response
            $safePreview = $password !== '' ? str_replace($driver->quoteValue($password), "'***'", $ddl) : $ddl;
            $this->jsonResponse(200, ['ok' => true, 'ddl_preview' => $safePreview, 'executed' => !$previewOnly]);
        } catch (Throwable $e) {
            $this->jsonResponse(400, ['ok' => false, 'error' => $e->getMessage()]);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postMonitorSnapshot(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        if ($this->getLockedDb() !== '') {
            $this->jsonResponse(403, ['ok' => false, 'error' => 'Server monitor is disabled in single-database locked mode.']);
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $database = $this->postString('database', (string) ($profile['database'] ?? ''));
            $schema = $this->postString('schema', (string) ($profile['schema'] ?? ''));
            $svc = new ServerMonitorService();
            $snap = $svc->getSnapshot($driver, $database, $schema !== '' ? $schema : null);
            $this->jsonResponse(200, array_merge(['ok' => true], $snap));
        } catch (Throwable $e) {
            $this->jsonResponse(400, ['ok' => false, 'error' => $e->getMessage()]);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postMonitorKill(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        if ($this->getLockedDb() !== '') {
            $this->jsonResponse(403, ['ok' => false, 'error' => 'Server monitor is disabled in single-database locked mode.']);
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $pid = (int) $this->postString('pid', '0');
            $kind = $this->postString('kind', 'query');
            $svc = new ServerMonitorService();
            $res = $svc->killProcess($driver, $pid, $kind);
            $this->jsonResponse(200, $res);
        } catch (Throwable $e) {
            $this->jsonResponse(400, ['ok' => false, 'error' => $e->getMessage()]);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postMonitorSetVar(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        if ($this->getLockedDb() !== '') {
            $this->jsonResponse(403, ['ok' => false, 'error' => 'Server monitor is disabled in single-database locked mode.']);
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $name = $this->postString('name', '');
            $value = $this->postString('value', '');
            $scope = $this->postString('scope', 'SESSION');
            $svc = new ServerMonitorService();
            $svc->setVariable($driver, $name, $value, $scope);
            $this->jsonResponse(200, ['ok' => true]);
        } catch (Throwable $e) {
            $this->jsonResponse(400, ['ok' => false, 'error' => $e->getMessage()]);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function postSchemaGraph(): void
    {
        if (!$this->requireAuthenticated()) {
            return;
        }
        $driver = null;
        try {
            [$driver, $profile] = $this->driverForRequest();
            $database = $this->resolveTargetDatabase($profile);
            if ($database !== '' && $driver->getEngine() !== SqlDialect::ENGINE_SQLITE) {
                $driver->selectDatabase($database);
            }
            $schema = $this->postString('schema', (string) ($profile['schema'] ?? ''));
            $schemaArg = $schema !== '' ? $schema : null;

            $objects = $driver->listTables($database, $schemaArg);
            $tables = [];
            $edges = [];
            if ($driver instanceof MySqlDriver && $database !== '') {
                $dbLit = $driver->quoteValue($database);
                $colRes = $driver->executeRawQuery(
                    'SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_KEY, COLUMN_DEFAULT, EXTRA '
                    . 'FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ' . $dbLit . ' '
                    . 'ORDER BY TABLE_NAME ASC, ORDINAL_POSITION ASC'
                );
                $colsByTable = [];
                foreach ($colRes['rows'] ?? [] as $r) {
                    $tn = (string) ($r['TABLE_NAME'] ?? '');
                    if ($tn === '') {
                        continue;
                    }
                    $key = (string) ($r['COLUMN_KEY'] ?? '');
                    $colsByTable[$tn][] = [
                        'name' => (string) ($r['COLUMN_NAME'] ?? ''),
                        'type' => (string) ($r['COLUMN_TYPE'] ?? ''),
                        'nullable' => strtoupper((string) ($r['IS_NULLABLE'] ?? '')) === 'YES',
                        'primary' => strtoupper($key) === 'PRI',
                        'key' => $key,
                        'default' => $r['COLUMN_DEFAULT'] ?? null,
                        'extra' => (string) ($r['EXTRA'] ?? ''),
                    ];
                }
                foreach ($objects as $obj) {
                    if (!is_array($obj) || strtoupper((string) ($obj['type'] ?? '')) === 'VIEW') {
                        continue;
                    }
                    $tName = (string) ($obj['name'] ?? '');
                    if ($tName === '') {
                        continue;
                    }
                    $tables[] = ['name' => $tName, 'columns' => $colsByTable[$tName] ?? []];
                }
                $fkRes = $driver->executeRawQuery(
                    'SELECT k.TABLE_NAME, k.COLUMN_NAME, k.REFERENCED_TABLE_NAME, k.REFERENCED_COLUMN_NAME, '
                    . 'COALESCE(r.DELETE_RULE, \'RESTRICT\') AS DELETE_RULE, '
                    . 'COALESCE(r.UPDATE_RULE, \'RESTRICT\') AS UPDATE_RULE '
                    . 'FROM information_schema.KEY_COLUMN_USAGE k '
                    . 'LEFT JOIN information_schema.REFERENTIAL_CONSTRAINTS r '
                    . 'ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME '
                    . 'AND r.TABLE_NAME = k.TABLE_NAME '
                    . 'WHERE k.TABLE_SCHEMA = ' . $dbLit . ' AND k.REFERENCED_TABLE_NAME IS NOT NULL '
                    . 'ORDER BY k.TABLE_NAME ASC, k.ORDINAL_POSITION ASC'
                );
                foreach ($fkRes['rows'] ?? [] as $fk) {
                    $ft = (string) ($fk['TABLE_NAME'] ?? '');
                    $fc = (string) ($fk['COLUMN_NAME'] ?? '');
                    $tt = (string) ($fk['REFERENCED_TABLE_NAME'] ?? '');
                    $tc = (string) ($fk['REFERENCED_COLUMN_NAME'] ?? '');
                    if ($ft !== '' && $fc !== '' && $tt !== '' && $tc !== '') {
                        $edges[] = [
                            'from_table' => $ft,
                            'from_column' => $fc,
                            'to_table' => $tt,
                            'to_column' => $tc,
                            'on_delete' => (string) ($fk['DELETE_RULE'] ?? 'RESTRICT'),
                            'on_update' => (string) ($fk['UPDATE_RULE'] ?? 'RESTRICT'),
                        ];
                    }
                }
            } else {
                foreach ($objects as $obj) {
                    if (!is_array($obj) || strtoupper((string) ($obj['type'] ?? '')) === 'VIEW') {
                        continue;
                    }
                    $tName = (string) ($obj['name'] ?? '');
                    if ($tName === '') {
                        continue;
                    }
                    $cols = $driver->getTableColumns($database, $tName, $schemaArg);
                    $fks = $driver->getTableForeignKeys($database, $tName, $schemaArg);
                    $tables[] = ['name' => $tName, 'columns' => $cols];
                    foreach ($fks as $fk) {
                        $fromCol = !empty($fk['columns']) && is_array($fk['columns']) ? (string) $fk['columns'][0] : (string) ($fk['column'] ?? '');
                        $toTable = (string) ($fk['referenced_table'] ?? $fk['ref_table'] ?? '');
                        $toCol = !empty($fk['referenced_columns']) && is_array($fk['referenced_columns']) ? (string) $fk['referenced_columns'][0] : (string) ($fk['ref_column'] ?? '');
                        if ($fromCol !== '' && $toTable !== '' && $toCol !== '') {
                            $edges[] = [
                                'from_table' => $tName,
                                'from_column' => $fromCol,
                                'to_table' => $toTable,
                                'to_column' => $toCol,
                                'on_delete' => (string) ($fk['on_delete'] ?? 'RESTRICT'),
                                'on_update' => (string) ($fk['on_update'] ?? 'RESTRICT'),
                            ];
                        }
                    }
                }
            }
            $this->jsonResponse(200, ['ok' => true, 'tables' => $tables, 'edges' => $edges]);
        } catch (Throwable $e) {
            $this->jsonErrorResponse($e);
        } finally {
            if ($driver !== null) {
                $driver->close();
            }
        }
    }

    private function requireAuthenticated(): bool
    {
        if (!$this->auth->isAuthenticated()) {
            $this->jsonResponse(401, ['ok' => false, 'error' => 'Authentication required.']);
            return false;
        }
        return true;
    }

    private function postString(string $key, string $default = ''): string
    {
        $value = $_POST[$key] ?? null;
        if (!is_string($value)) {
            return $default;
        }
        return trim($value);
    }

    private function sanitizeConnectionId(string $raw): string
    {
        $clean = preg_replace('/[^A-Za-z0-9_-]/', '_', trim($raw));
        if (!is_string($clean)) {
            return '';
        }
        return substr($clean, 0, 64);
    }

    /**
     * @return array{0: string, 1: array, 2: string}
     */
    private function buildConnectionFromPost(): array
    {
        $engineRaw = $this->postString('engine', 'mysql');
        if ($engineRaw === '') {
            $engineRaw = 'mysql';
        }
        $engine = SqlDialect::normalizeEngine($engineRaw);
        if ($engine === SqlDialect::ENGINE_SQLITE && !$this->config->isSqliteEnabled()) {
            throw new RuntimeException('SQLite support is disabled.');
        }
        $database = '';
        if ($engine === SqlDialect::ENGINE_SQLITE) {
            $candidates = ['sqlite_path', 'path', 'file', 'database', 'db'];
            foreach ($candidates as $candidate) {
                $candidateValue = $this->postString($candidate, '');
                if ($candidateValue !== '') {
                    $database = $candidateValue;
                    break;
                }
            }
            if ($database === '') {
                throw new InvalidArgumentException('SQLite database path is required.');
            }
        } else {
            $database = $this->postString('database', $this->postString('db', ''));
        }
        $defaultPort = 3306;
        if ($engine === SqlDialect::ENGINE_POSTGRESQL) {
            $defaultPort = 5432;
        } elseif ($engine === SqlDialect::ENGINE_SQLITE) {
            $defaultPort = 0;
        }
        $portRaw = $this->postString('port', '');
        $port = $portRaw === '' ? $defaultPort : (int) $portRaw;
        if ($port < 0 || $port > 65535) {
            throw new InvalidArgumentException('Port must be between 0 and 65535.');
        }
        $sslRaw = $_POST['ssl'] ?? '';
        $ssl = $sslRaw === '1' || $sslRaw === 'true' || $sslRaw === 'on' || $sslRaw === true || $sslRaw === 1;
        $label = $this->postString('label', $this->postString('profile_label', $this->postString('name', '')));
        if ($label === '') {
            if ($engine === SqlDialect::ENGINE_SQLITE) {
                $label = basename($database);
            } elseif ($database !== '') {
                $label = $database;
            } else {
                $label = $engine;
            }
        }
        $schema = $this->postString('schema', '');
        if ($engine === SqlDialect::ENGINE_POSTGRESQL && $schema === '') {
            $schema = 'public';
        }
        $profile = [
            'engine' => $engine,
            'label' => $label,
            'host' => $this->postString('host', ''),
            'port' => $port,
            'socket' => $this->postString('socket', $this->postString('unix_socket', '')),
            'database' => $database,
            'schema' => $schema,
            'username' => $this->postString('username', $this->postString('user', '')),
            'ssl' => $ssl,
            'sslmode' => $this->postString('sslmode', $this->postString('ssl_mode', '')),
            'ssl_ca' => $this->postString('ssl_ca', ''),
        ];
        if ($engine === SqlDialect::ENGINE_POSTGRESQL && $database === '' && $profile['username'] !== '') {
            $profile['database'] = $profile['username'];
        }
        $password = (string) ($_POST['password'] ?? '');
        $requestedId = $this->sanitizeConnectionId($this->postString('connection_id', $this->postString('id', '')));
        $connectionId = $requestedId !== '' ? $requestedId : 'conn-' . bin2hex(random_bytes(8));
        return [$connectionId, $profile, $password];
    }

    /**
     * @param array $profile
     */
    private function connectDriver(array $profile): DatabaseDriverInterface
    {
        $engine = SqlDialect::normalizeEngine((string) ($profile['engine'] ?? ''));
        $guard = null;
        if ($engine === SqlDialect::ENGINE_SQLITE) {
            $guard = new PathGuard($this->config->getSqliteRootDir());
        }
        return DriverFactory::connect($profile, $guard);
    }

    /**
     * @return array{0: DatabaseDriverInterface, 1: array}
     */
    private function driverForRequest(): array
    {
        $requestedId = $this->sanitizeConnectionId($this->postString('connection_id', $this->postString('id', '')));
        $connectionId = $requestedId !== '' ? $requestedId : (string) ($_SESSION['dd_active_connection'] ?? '');
        if ($connectionId === '') {
            throw new RuntimeException('No active connection selected.');
        }
        $connections = $this->vault->listConnections();
        if (!isset($connections[$connectionId])) {
            throw new RuntimeException('Connection profile not found.');
        }
        $profile = $connections[$connectionId];
        $profile['password'] = $this->vault->getConnectionPassword($connectionId);
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
        $driver = $this->connectDriver($profile);
        unset($profile['password']);
        return [$driver, $profile];
    }

    private function safeServerVersion(DatabaseDriverInterface $driver): string
    {
        try {
            return $driver->getServerVersion();
        } catch (Throwable $e) {
            return '';
        }
    }

    /**
     * @return array
     */
    private function safeListDatabases(DatabaseDriverInterface $driver): array
    {
        try {
            $rows = $driver->listDatabases();
        } catch (Throwable $e) {
            return [];
        }
        $databases = [];
        foreach ($rows as $row) {
            if (is_array($row) && isset($row['name'])) {
                $databases[] = ['name' => (string) $row['name']];
            } elseif (is_string($row)) {
                $databases[] = ['name' => $row];
            }
        }
        return $databases;
    }

    /**
     * @param array $rows
     * @return array
     */
    private function normalizeObjectRows(array $rows): array
    {
        $normalized = [];
        foreach ($rows as $row) {
            if (is_array($row)) {
                $normalized[] = $this->normalizeObjectRow($row);
            }
        }
        return $normalized;
    }

    /**
     * @param array $row
     * @return array
     */
    private function normalizeObjectRow(array $row): array
    {
        $normalized = [];
        foreach ($row as $key => $value) {
            if (is_string($value) || is_int($value) || is_bool($value) || $value === null) {
                $normalized[(string) $key] = $value;
            } elseif (is_float($value)) {
                $normalized[(string) $key] = (string) $value;
            } else {
                $normalized[(string) $key] = (string) $value;
            }
        }
        if (!isset($normalized['name'])) {
            $normalized['name'] = '';
        }
        return $normalized;
    }

    /**
     * @return array
     */
    private function safeRawRows(DatabaseDriverInterface $driver, string $sql): array
    {
        try {
            $result = $driver->executeRawQuery($sql);
        } catch (Throwable $e) {
            return [];
        }
        if (!isset($result['rows']) || !is_array($result['rows'])) {
            return [];
        }
        return $this->normalizeObjectRows($result['rows']);
    }

    /**
     * @return array
     */
    private function connectionListPayload(): array
    {
        $list = [];
        foreach ($this->vault->listConnections() as $id => $profile) {
            $entry = $profile;
            $entry['id'] = (string) $id;
            $entry['connection_id'] = (string) $id;
            $list[] = $entry;
        }
        return $list;
    }

    private function postHealth(): void
    {
        if (!$this->auth->isAuthenticated()) {
            $this->jsonResponse(401, ['ok' => false, 'error' => 'Authentication required.']);
            return;
        }
        $this->jsonResponse(200, [
            'ok' => true,
            'app_auth_enabled' => $this->config->isAppAuthEnabled(),
            'sqlite_enabled' => $this->config->isSqliteEnabled(),
            'limits' => $this->config->getRuntimeLimits(),
            'csrf_token' => $this->auth->getCsrfToken(),
        ]);
    }

    private function handleGet(): void
    {
        $state = $this->resolveViewState();
        $accept = (string) ($_SERVER['HTTP_ACCEPT'] ?? '');
        $format = (string) ($_GET['format'] ?? '');
        $action = (string) ($_GET['action'] ?? '');

        if ($format === 'json' || $action === 'health' || strpos($accept, 'application/json') !== false) {
            $activeConnection = (string) ($_SESSION['dd_active_connection'] ?? '');
            $this->jsonResponse(200, [
                'ok' => true,
                'state' => $state,
                'app_auth_enabled' => $this->config->isAppAuthEnabled(),
                'sqlite_enabled' => $this->config->isSqliteEnabled(),
                'self_url' => $this->selfUrl(),
                'active_connection' => $activeConnection !== '' ? $activeConnection : null,
                'connections' => $this->connectionListPayload(),
                'csrf_token' => $this->auth->getCsrfToken(),
            ]);
            return;
        }

        $this->renderHtmlShell($state);
    }

    private function resolveViewState(): string
    {
        if ($this->auth->needsSetup()) {
            return 'setup';
        }
        if (!$this->auth->isAuthenticated()) {
            return 'login';
        }
        return 'workspace';
    }

    private function selfUrl(): string
    {
        $scriptName = (string) ($_SERVER['SCRIPT_NAME'] ?? '');
        if ($scriptName === '') {
            $scriptName = (string) ($_SERVER['PHP_SELF'] ?? '');
        }
        if ($scriptName === '' || $scriptName === '/') {
            return 'datadock.php';
        }
        return $scriptName;
    }

    private function esc(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
    }

    private function icon(string $name, string $class = ''): string
    {
        $classes = trim('icon ' . $class);
        return '<svg class="' . $this->esc($classes) . '" aria-hidden="true" focusable="false">'
            . '<use href="#' . $this->esc($name) . '"></use></svg>';
    }

    private function getBrandBadgeHtml(): string
    {
        return '<div class="brand-badge" aria-hidden="true">'
            . '<svg width="20" height="20" viewBox="0 0 24 24" fill="none">'
            . '<ellipse cx="12" cy="5.8" rx="8.2" ry="2.7" fill="#ffffff"/>'
            . '<path d="M3.8 7.3A8.2 2.7 0 0 0 20.2 7.3V11.5A8.2 2.7 0 0 1 3.8 11.5Z" fill="#ffffff"/>'
            . '<path d="M3.8 13A8.2 2.7 0 0 0 20.2 13V18.1A8.2 2.7 0 0 1 3.8 18.1Z" fill="#ffffff"/>'
            . '<rect x="12.8" y="13.2" width="8.4" height="7.6" rx="2.2" fill="#181c22"/>'
            . '<rect x="14.4" y="14.8" width="5.2" height="4.4" rx="1.2" fill="#ffffff"/>'
            . '</svg>'
            . '</div>';
    }

    private function renderHtmlShell(string $state): void
    {
        header('Content-Type: text/html; charset=UTF-8');
        $title = 'DataDock';
        if ($state === 'setup') {
            $title = 'DataDock — Initial Setup';
        } elseif ($state === 'login') {
            $title = 'DataDock — Sign In';
        }

        $selfUrl = $this->selfUrl();
        $csrfToken = $this->auth->getCsrfToken();
        $themeJs = <<<'JS'
(function () {
  try {
    var stored = localStorage.getItem('dd_theme');
    var theme = stored === 'light' || stored === 'dark' ? stored : 'auto';
    document.documentElement.dataset.theme = theme;
  } catch (error) {
    document.documentElement.dataset.theme = 'auto';
  }
})();
JS;

        $faviconSvg = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Crect width='24' height='24' rx='5' fill='%23181c22'/%3E%3Cellipse cx='12' cy='5.8' rx='8.2' ry='2.7' fill='%23ffffff'/%3E%3Cpath d='M3.8 7.3A8.2 2.7 0 0 0 20.2 7.3V11.5A8.2 2.7 0 0 1 3.8 11.5Z' fill='%23ffffff'/%3E%3Cpath d='M3.8 13A8.2 2.7 0 0 0 20.2 13V18.1A8.2 2.7 0 0 1 3.8 18.1Z' fill='%23ffffff'/%3E%3Crect x='12.8' y='13.2' width='8.4' height='7.6' rx='2.2' fill='%23181c22'/%3E%3Crect x='14.4' y='14.8' width='5.2' height='4.4' rx='1.2' fill='%23ffffff'/%3E%3C/svg%3E";
        $head = '<!DOCTYPE html>' . "\n"
            . '<html lang="en" data-theme="auto"><head>'
            . '<meta charset="UTF-8">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover, interactive-widget=resizes-content">'
            . '<meta name="robots" content="noindex, nofollow, noarchive">'
            . '<meta name="referrer" content="no-referrer">'
            . '<meta name="theme-color" content="#f6f7f9" media="(prefers-color-scheme: light)" data-theme-meta="light">'
            . '<meta name="theme-color" content="#0c0e11" media="(prefers-color-scheme: dark)" data-theme-meta="dark">'
            . '<link rel="icon" type="image/svg+xml" href="' . $faviconSvg . '">'
            . '<title>' . $this->esc($title) . '</title>'
            . '<meta name="csrf-token" content="' . $this->esc($csrfToken) . '">'
            . '<meta name="datadock-self-url" content="' . $this->esc($selfUrl) . '">'
            . '<script>' . $themeJs . '</script>'
            . '<style>' . $this->renderCss() . '</style>'
            . '</head>';

        $noscript = '<noscript><div class="noscript-banner" role="alert">JavaScript is required to use DataDock. Please enable JavaScript in your browser.</div></noscript>';

        if ($state === 'setup' || $state === 'login') {
            $body = $this->renderAuthBody($state, $selfUrl, $csrfToken);
            echo $head . '<body class="auth-body">' . $noscript . $this->renderIconSprite() . $body
                . $this->renderToastTemplate()
                . '<script>' . $this->renderJs() . '</script>'
                . '</body></html>';
            return;
        }

        echo $head . '<body class="app-body">' . $noscript . $this->renderIconSprite() . $this->renderWorkspaceBody($selfUrl, $csrfToken)
            . $this->renderToastTemplate()
            . '<script>' . $this->renderJs() . '</script>'
            . '</body></html>';
    }

    private function renderToastTemplate(): string
    {
        $toast = <<<'HTML'
<div id="toasts" class="toasts" popover="manual" aria-live="polite"></div>
HTML;
        return $toast;
    }

    private function renderIconSprite(): string
    {
        $sprite = <<<'SVG'
<svg class="svg-sprite" aria-hidden="true" focusable="false" width="0" height="0"><defs>
<symbol id="i-database" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5.5" rx="7.5" ry="2.8"/><path d="M4.5 5.5v13c0 1.6 3.4 2.8 7.5 2.8s7.5-1.2 7.5-2.8v-13"/><path d="M4.5 12c0 1.6 3.4 2.8 7.5 2.8s7.5-1.2 7.5-2.8"/></g></symbol>
<symbol id="i-table" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="4.5" width="17" height="15" rx="2"/><path d="M3.5 9.5h17M9.5 9.5v10M15.5 9.5v10"/></g></symbol>
<symbol id="i-eye" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3"/></g></symbol>
<symbol id="i-eye-off" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4l16 16"/><path d="M10.6 6.2A9.8 9.8 0 0 1 12 6c6 0 9.5 6 9.5 6a17.4 17.4 0 0 1-2.7 3.2M6.3 8.1A16.6 16.6 0 0 0 2.5 12S6 18 12 18c1.2 0 2.3-.3 3.3-.7"/></g></symbol>
<symbol id="i-menu" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h16"/></g></symbol>
<symbol id="i-x" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></g></symbol>
<symbol id="i-search" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="11" cy="11" r="6.5"/><path d="M20 20l-3.8-3.8"/></g></symbol>
<symbol id="i-plus" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></g></symbol>
<symbol id="i-chevron-down" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M6 9.5l6 6 6-6"/></g></symbol>
<symbol id="i-sun" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="3.6"/><path d="M12 3v2.2M12 18.8V21M3 12h2.2M18.8 12H21M5.6 5.6l1.6 1.6M16.8 16.8l1.6 1.6M18.4 5.6l-1.6 1.6M7.2 16.8l-1.6 1.6"/></g></symbol>
<symbol id="i-moon" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20.2 14.5A8.2 8.2 0 0 1 9.5 3.8a8.5 8.5 0 1 0 10.7 10.7z"/></g></symbol>
<symbol id="i-user" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="3.8"/><path d="M5 20c1.2-3.4 3.8-5 7-5s5.8 1.6 7 5"/></g></symbol>
<symbol id="i-logout" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3"/><path d="M10 16l-4-4 4-4M6 12h10"/></g></symbol>
<symbol id="i-monitor" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l2.2-5 3.3 9L14.7 12H21"/></g></symbol>
<symbol id="i-schema" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="6" r="2.6"/><circle cx="18" cy="6" r="2.6"/><circle cx="12" cy="18" r="2.6"/><path d="M8.3 6.8l2.2 8.4M15.7 6.8l-2.2 8.4M8.6 6h6.8"/></g></symbol>
<symbol id="i-info" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="8.8"/><path d="M12 11v5M12 8h.01"/></g></symbol>
<symbol id="i-lock" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="10.5" width="14" height="9.5" rx="2"/><path d="M8 10.5V7.8a4 4 0 0 1 8 0v2.7M12 14.5v2"/></g></symbol>
<symbol id="i-download" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v11M7.5 11.5L12 16l4.5-4.5M4.5 19.5h15"/></g></symbol>
<symbol id="i-upload" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 15V4M7.5 8.5L12 4l4.5 4.5M4.5 19.5h15"/></g></symbol>
<symbol id="i-terminal" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="4.5" width="17" height="15" rx="2"/><path d="M7 9.5l3.2 2.5L7 14.5M12.5 15h4"/></g></symbol>
<symbol id="i-refresh" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 12a8 8 0 1 1-2.3-5.6M20 3.5V8h-4.5"/></g></symbol>
<symbol id="i-key" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15.5" r="4.2"/><path d="M11 12.5L19.5 4M16.5 6.5l3 3M13.5 9.5l2.4 2.4"/></g></symbol>
<symbol id="i-folder" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3.5 6.5A1.5 1.5 0 0 1 5 5h4l2 2.5h8A1.5 1.5 0 0 1 20.5 9v8.5A1.5 1.5 0 0 1 19 19H5a1.5 1.5 0 0 1-1.5-1.5Z"/></g></symbol>
<symbol id="i-file" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3h8l4 4v13a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Z"/><path d="M14 3v5h5"/></g></symbol>
<symbol id="i-check" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5l4.5 4.5L19 7.5"/></g></symbol>
<symbol id="i-alert" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4L2.8 20h18.4Z"/><path d="M12 10v4.2M12 17.2h.01"/></g></symbol>
<symbol id="i-panel" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="4.5" width="17" height="15" rx="2"/><path d="M9.5 4.5v15"/></g></symbol>
<symbol id="i-server" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="4" width="17" height="6.5" rx="1.5"/><rect x="3.5" y="13.5" width="17" height="6.5" rx="1.5"/><path d="M7 7.25h.01M7 16.75h.01M10.5 7.25h6M10.5 16.75h6"/></g></symbol>
<symbol id="i-shield" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3.5l7 3v5.5c0 4.6-3 8.2-7 9.5-4-1.3-7-4.9-7-9.5V6.5l7-3z"/></g></symbol>
<symbol id="i-more" viewBox="0 0 24 24"><g fill="currentColor"><circle cx="12" cy="5.5" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="12" cy="18.5" r="1.5"/></g></symbol>
<symbol id="i-trash" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 7h15M9.5 4h5M7 7l1 13h8l1-13"/></g></symbol>
<symbol id="i-code" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M8.5 8L4 12l4.5 4M15.5 8L20 12l-4.5 4M13.5 5.5l-3 13"/></g></symbol>
<symbol id="i-edit" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></g></symbol>
<symbol id="i-copy" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></g></symbol>
<symbol id="i-sliders" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/></g></symbol>
<symbol id="i-expand" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/></g></symbol>
<symbol id="i-chevron-left" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M15 18l-6-6 6-6"/></g></symbol>
<symbol id="i-chevron-right" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18l6-6-6-6"/></g></symbol>
</defs></svg>
SVG;
        return $sprite;
    }

    private function renderCss(): string
    {
        $css = <<<'CSS'
:root {
  color-scheme: light dark;
  --bg: light-dark(#f6f7f9, #0c0e11);
  --surface: light-dark(#ffffff, #14171c);
  --surface-2: light-dark(#eef0f3, #1c2028);
  --surface-hover: light-dark(#f3f5f8, #1a1e25);
  --border: light-dark(#dfe3e8, #272c36);
  --border-strong: light-dark(#c4cbd5, #3a4150);
  --text: light-dark(#111317, #f0f2f5);
  --text-2: light-dark(#3b4252, #c5ccd6);
  --muted: light-dark(#646b78, #8a93a2);
  --accent: light-dark(#181c22, #f0f2f5);
  --accent-soft: color-mix(in srgb, var(--accent) 12%, transparent);
  --accent-border: light-dark(#c4cbd5, #3a4150);
  --primary-bg: light-dark(#181c22, #f0f2f5);
  --primary-hover: light-dark(#262b34, #dbe0e6);
  --primary-fg: light-dark(#ffffff, #111317);
  --danger: light-dark(#be123c, #fb7185);
  --danger-btn: #be123c;
  --danger-soft: light-dark(rgba(190, 18, 60, 0.08), rgba(251, 113, 133, 0.12));
  --danger-bg: light-dark(#fff1f2, rgba(136, 19, 55, 0.28));
  --danger-border: light-dark(#fecdd3, rgba(251, 113, 133, 0.32));
  --ok: light-dark(#0f766e, #2dd4bf);
  --ok-bg: light-dark(#f0fdfa, rgba(15, 118, 110, 0.22));
  --ok-border: light-dark(#99f6e4, rgba(45, 212, 191, 0.35));
  --warning: light-dark(#b45309, #fbbf24);
  --warning-bg: light-dark(#fffbeb, rgba(180, 83, 9, 0.22));
  --warning-border: light-dark(#fde68a, rgba(251, 191, 36, 0.35));
  --shadow-sm: light-dark(0 1px 2px rgba(17, 19, 23, 0.05), 0 1px 2px rgba(0, 0, 0, 0.35));
  --shadow-md: light-dark(0 8px 24px -6px rgba(17, 19, 23, 0.12), 0 10px 28px -6px rgba(0, 0, 0, 0.55));
  --shadow-lg: light-dark(0 20px 48px -12px rgba(17, 19, 23, 0.2), 0 24px 56px -12px rgba(0, 0, 0, 0.72));
  --radius: 10px;
  --radius-sm: 8px;
  --sidebar-w: 18.5rem;
  --topbar-h: 3.5rem;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
}
:root[data-theme="light"] { color-scheme: light; }
:root[data-theme="dark"] { color-scheme: dark; }
:root[data-theme="auto"] { color-scheme: light dark; }
*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }
html { overflow-x: clip; scrollbar-gutter: stable; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  font-size: 14px;
  line-height: 1.45;
  overflow-x: clip;
  -webkit-font-smoothing: antialiased;
}
h1, h2, h3 { line-height: 1.25; }
a { color: var(--accent); }
button, input, select, textarea { font: inherit; color: inherit; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
@media (forced-colors: active) {
  :focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
}
.sr-only {
  position: absolute !important;
  width: 1px; height: 1px;
  padding: 0; margin: -1px;
  overflow: hidden;
  clip: rect(0 0 0 0);
  white-space: nowrap;
  border: 0;
}
.skip-link {
  position: fixed;
  inset-block-start: 0.5rem;
  inset-inline-start: 0.5rem;
  z-index: 400;
  padding: 0.6rem 0.9rem;
  border-radius: var(--radius-sm);
  background: var(--primary-bg);
  color: var(--primary-fg);
  font-weight: 600;
  text-decoration: none;
  transform: translateY(-260%);
}
.skip-link:focus-visible { transform: none; }
.svg-sprite { position: absolute; width: 0; height: 0; overflow: hidden; }
.icon { width: 1.125rem; height: 1.125rem; flex: none; vertical-align: -0.22em; }
.tabular, .num { font-variant-numeric: tabular-nums; }
.muted { color: var(--muted); }
.hint { color: var(--muted); font-size: 0.8125rem; margin: 0.3rem 0 0; }
.btn, .btn-primary, .btn-danger, .btn-ghost {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-height: 36px;
  padding: 7px 12px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface);
  color: var(--text);
  font-weight: 500;
  font-size: 13px;
  line-height: 1.2;
  cursor: pointer;
  text-decoration: none;
  white-space: nowrap;
  transition: background 0.15s ease, border-color 0.15s ease, opacity 0.15s ease;
}
.btn.btn-primary, .btn-primary { background: var(--primary-bg); border-color: var(--primary-bg); color: var(--primary-fg); font-weight: 600; }
.btn.btn-danger, .btn-danger { background: var(--danger-btn); border-color: var(--danger-btn); color: #ffffff; font-weight: 600; }
.btn.btn-ghost, .btn-ghost { background: transparent; border-color: transparent; color: var(--text-2); }
.btn[disabled], .btn-primary[disabled], .btn-danger[disabled] { opacity: 0.65; cursor: progress; }
.icon-btn, .btn-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 36px;
  height: 36px;
  min-width: 36px;
  min-height: 36px;
  padding: 0;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface);
  color: var(--text-2);
  cursor: pointer;
  font-size: 16px;
  line-height: 1;
  flex-shrink: 0;
  transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease;
}
input[type="checkbox"] {
  accent-color: var(--accent);
  width: 16px;
  height: 16px;
  margin: 0;
  cursor: pointer;
  flex-shrink: 0;
}
.field { display: grid; gap: 0.35rem; }
.field label, .field legend { font-size: 12px; font-weight: 500; color: var(--muted); }
input[type="text"], input[type="password"], input[type="number"],
input[type="search"], input[type="url"], input[type="email"], select, textarea:not(.editor-textarea) {
  min-height: 36px;
  padding: 6px 10px;
  font-size: 13px;
  font-family: inherit;
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm);
  background: var(--surface);
  color: var(--text);
  transition: border-color 0.15s ease, box-shadow 0.15s ease;
}
input[type="text"]:focus, input[type="password"]:focus, input[type="number"]:focus,
input[type="search"]:focus, input[type="url"]:focus, input[type="email"]:focus, select:focus, textarea:not(.editor-textarea):focus {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px var(--accent-soft);
  outline: none;
}
.panel input[type="file"], .dialog-body input[type="file"] {
  font-size: 13px;
  color: var(--text-2);
  padding: 5px 8px;
  border: 1px dashed var(--border-strong);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  cursor: pointer;
}
.check-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-height: 36px;
  padding: 6px 10px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface);
  font-size: 13px;
  color: var(--text-2);
  cursor: pointer;
  user-select: none;
}
.field input[type="text"], .field input[type="password"], .field input[type="number"],
.field input[type="search"], .field input[type="url"], .field select, .field textarea {
  width: 100%;
}
.field textarea { min-height: 6rem; resize: vertical; font-family: var(--mono); }
.field input[aria-invalid="true"], .field select[aria-invalid="true"] { border-color: var(--danger); }
.password-row { position: relative; display: flex; align-items: center; }
.password-row input { flex: 1 1 auto; min-width: 0; padding-inline-end: 38px; }
.password-row .icon-btn { position: absolute; inset-inline-end: 6px; width: 28px; height: 28px; min-width: 28px; min-height: 28px; padding: 0; border: 0; background: transparent; color: var(--muted); }
.check-row { display: flex; align-items: center; gap: 0.55rem; min-height: 2.5rem; font-size: 0.875rem; color: var(--text-2); }
.check-row input[type="checkbox"] { width: 1.15rem; height: 1.15rem; accent-color: var(--primary-bg); flex: none; }
.check-row label { cursor: pointer; }
.form-error {
  margin: 0;
  padding: 0.65rem 0.8rem;
  border: 1px solid var(--danger-border);
  border-radius: var(--radius-sm);
  background: var(--danger-bg);
  color: var(--danger);
  font-size: 0.875rem;
  font-weight: 600;
}
.form-error[hidden] { display: none; }
.form-grid { display: grid; gap: 0.9rem; }
.two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 0.75rem; }
fieldset.field { border: 0; padding: 0; margin: 0; }
.auth-body {
  min-height: 100vh;
  min-height: var(--vvh, 100dvh);
  display: grid;
  place-items: center;
  padding: 1rem;
}
.auth-wrap { width: min(380px, 100%); }
.login-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  box-shadow: var(--shadow-md);
  padding: clamp(18px, 5vw, 28px);
}
.brand-mark {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  font-size: 18px;
  font-weight: 650;
  letter-spacing: -0.015em;
  margin: 0 0 6px;
}
.brand-badge {
  width: 34px;
  height: 34px;
  border-radius: var(--radius-sm);
  background: #181c22;
  color: #ffffff;
  border: 1px solid light-dark(transparent, var(--border));
  display: grid;
  place-items: center;
  flex-shrink: 0;
  box-shadow: var(--shadow-sm);
}
.login-card h1 { font-size: 16px; font-weight: 600; margin: 10px 0 4px; }
.login-card .lede { margin: 0 0 18px; color: var(--muted); font-size: 13px; }
.login-card form { display: grid; gap: 14px; }
.btn-auth { width: 100%; min-height: 42px; font-size: 14px; font-weight: 600; }
.auth-foot { margin: 1rem 0 0; font-size: 0.8125rem; text-align: center; }
.auth-tools { display: flex; justify-content: flex-end; margin-bottom: 0.6rem; }
.app-body { min-height: 100vh; min-height: var(--vvh, 100dvh); }
body:has(dialog[open]) { overflow: hidden; }
.topbar {
  position: sticky;
  inset-block-start: 0;
  z-index: 70;
  display: flex;
  align-items: center;
  flex-wrap: nowrap;
  gap: 10px;
  min-height: var(--topbar-h);
  padding: 6px 14px;
  background: var(--surface);
  border-block-end: 1px solid var(--border);
}
.brand {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  color: var(--text);
  text-decoration: none;
  font-weight: 650;
  font-size: 15px;
  letter-spacing: -0.015em;
  line-height: 1.15;
  min-height: 36px;
  flex-shrink: 0;
}
.brand-text { display: grid; gap: 1px; }
.brand-sub { font-size: 11px; font-weight: 400; color: var(--muted); letter-spacing: 0; }
.crumb-wrap { position: relative; min-width: 0; flex: 0 1 auto; }
.crumb-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  max-width: 100%;
  min-height: 34px;
  padding: 4px 10px 4px 12px;
  border: 1px solid var(--border);
  border-radius: 999px;
  background: var(--surface-2);
  color: var(--text);
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease;
}
.crumb-pill.needs-db-highlight { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
.crumb-pill-text {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.crumb-sep { color: var(--muted); font-weight: 400; }
.crumb-db { font-weight: 600; color: var(--text); }
.crumb-popover {
  position: absolute;
  inset-block-start: calc(100% + 6px);
  inset-inline-start: 0;
  z-index: 120;
  width: min(320px, calc(100vw - 24px));
  padding: 8px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface);
  box-shadow: var(--shadow-lg);
  display: grid;
  gap: 8px;
}
.crumb-popover[hidden] { display: none; }
.crumb-section { display: grid; gap: 4px; }
.crumb-section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding-inline: 4px;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
}
.crumb-list { display: grid; gap: 2px; max-height: 180px; overflow-y: auto; scrollbar-width: thin; }
.crumb-row { display: flex; align-items: center; gap: 4px; }
.crumb-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
  min-height: 32px;
  padding: 4px 8px;
  border: 0;
  border-radius: var(--radius-sm);
  background: transparent;
  color: var(--text);
  font-size: 13px;
  text-align: start;
  cursor: pointer;
}
.crumb-item[aria-current="true"] { background: var(--accent-soft); font-weight: 600; }
.crumb-item-sub { font-size: 11px; color: var(--muted); flex-shrink: 0; }
.crumb-footer { padding-top: 6px; border-top: 1px solid var(--border); display: flex; gap: 6px; }
.mode-badge {
  display: inline-flex;
  align-items: center;
  min-height: 24px;
  padding: 2px 8px;
  border: 1px solid var(--warning-border);
  border-radius: 999px;
  background: var(--warning-bg);
  color: var(--warning);
  font-size: 11px;
  font-weight: 600;
  white-space: nowrap;
}
.topbar-actions { display: flex; align-items: center; gap: 6px; flex-wrap: nowrap; margin-inline-start: auto; position: relative; }
.topbar-actions .btn, .topbar-actions .btn-primary { min-height: 36px; }
.topbar-actions .btn-icon.btn-active {
  background: var(--accent-soft);
  border-color: var(--accent);
  color: var(--text);
}
.secondary-tools { display: flex; align-items: center; gap: 6px; flex-wrap: nowrap; }
.tool-label { display: none; }
.account-wrap { position: relative; }
.menu {
  position: absolute;
  inset-block-start: calc(100% + 0.4rem);
  inset-inline-end: 0;
  z-index: 120;
  min-width: 13rem;
  padding: 0.35rem;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface);
  box-shadow: var(--shadow-lg);
}
.menu[hidden] { display: none; }
.menu [role="menuitem"] {
  display: flex;
  align-items: center;
  gap: 0.55rem;
  width: 100%;
  min-height: 2.75rem;
  padding: 0.55rem 0.65rem;
  border: 0;
  border-radius: var(--radius-sm);
  background: transparent;
  color: var(--text);
  font-size: 0.9rem;
  text-align: start;
  cursor: pointer;
}
.shell {
  display: grid;
  grid-template-columns: var(--sidebar-w) minmax(0, 1fr);
  align-items: start;
  min-height: calc(100vh - var(--topbar-h));
  min-height: calc(var(--vvh, 100dvh) - var(--topbar-h));
}
.shell.sidebar-collapsed { grid-template-columns: 48px minmax(0, 1fr); }
.shell.sidebar-collapsed .sidebar { padding: 0.75rem 6px; overflow: hidden; }
.shell.sidebar-collapsed .sidebar-head { justify-content: center; }
.shell.sidebar-collapsed .sidebar-head h2,
.shell.sidebar-collapsed #reload-objects-btn,
.shell.sidebar-collapsed .sidebar-search,
.shell.sidebar-collapsed .sidebar-status,
.shell.sidebar-collapsed .object-tree { display: none; }
.sidebar-search { position: relative; margin: 0.55rem 0 0.65rem; }
.sidebar-search .icon { position: absolute; inset-inline-start: 10px; inset-block-start: 50%; transform: translateY(-50%); color: var(--muted); pointer-events: none; }
.sidebar-search input[type="search"] { width: 100%; padding-inline: 32px 34px; min-height: 34px; font-size: 13px; -webkit-appearance: none; appearance: none; }
.sidebar-search input[type="search"]::-webkit-search-cancel-button { -webkit-appearance: none; appearance: none; }
.tree-add-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  padding: 0;
  border: 1px solid transparent;
  border-radius: 5px;
  background: transparent;
  color: var(--muted);
  cursor: pointer;
}
.tree-add-btn:hover { background: var(--surface-2); color: var(--text); border-color: var(--border); }
.sidebar {
  position: sticky;
  inset-block-start: var(--topbar-h);
  height: calc(100vh - var(--topbar-h));
  height: calc(var(--vvh, 100dvh) - var(--topbar-h));
  overflow-y: auto;
  overflow-x: hidden;
  scrollbar-gutter: stable;
  scrollbar-width: thin;
  scrollbar-color: var(--border-strong) transparent;
  overscroll-behavior: contain;
  padding: 0.9rem 0.75rem 1.2rem;
  background: var(--surface);
  border-inline-end: 1px solid var(--border);
  min-width: 0;
}
.sidebar-head { display: flex; align-items: center; justify-content: space-between; gap: 0.4rem; }
.sidebar-head h2 { font-size: 0.95rem; margin: 0; margin-inline-end: auto; }
.sidebar-status {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 0.45rem 0 0.75rem;
  padding-block-end: 0.65rem;
  border-block-end: 1px solid var(--border);
  font-size: 12px;
  color: var(--muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.sidebar-status::before {
  content: "";
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--ok);
  flex: none;
}
.object-tree { display: grid; grid-template-columns: minmax(0, 1fr); gap: 6px; min-width: 0; padding-inline-end: 2px; }
.tree-section { border-radius: var(--radius-sm); min-width: 0; }
.tree-summary {
  display: flex;
  align-items: center;
  justify-content: flex-start;
  gap: 6px;
  padding: 6px 8px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--muted);
  cursor: pointer;
  list-style: none;
  border-radius: var(--radius-sm);
  user-select: none;
}
.tree-summary::before {
  content: "▸";
  font-size: 11px;
  line-height: 1;
  color: var(--muted);
  display: inline-block;
  width: 12px;
  text-align: center;
  transition: transform 0.14s ease;
}
.tree-section[open] > .tree-summary::before { transform: rotate(90deg); }
.tree-summary .badge { margin-inline-start: auto; }
.tree-summary::-webkit-details-marker { display: none; }
.tree-summary:hover { background: var(--surface-hover); color: var(--text-2); }
.tree-section ul { list-style: none; margin: 2px 0 6px; padding: 0; display: grid; grid-template-columns: minmax(0, 1fr); gap: 2px; min-width: 0; }
.tree-section li { min-width: 0; }
.tree-item .badge { flex: none; margin-inline-start: auto; max-width: 5.5rem; overflow: hidden; text-overflow: ellipsis; }
.tree-item {
  display: flex;
  align-items: center;
  justify-content: flex-start;
  gap: 8px;
  width: 100%;
  min-width: 0;
  max-width: 100%;
  min-height: 34px;
  padding: 4px 8px;
  border: 0;
  border-radius: var(--radius-sm);
  background: transparent;
  color: var(--text-2);
  font-size: 13px;
  text-align: start;
  cursor: pointer;
  overflow: hidden;
  transition: background 0.12s ease, color 0.12s ease;
}
.tree-item > span:first-child {
  flex: 0 0 auto;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 16px;
  height: 16px;
  color: var(--muted);
  opacity: 0.72;
}
.tree-item[aria-current="true"] > span:first-child,
.tree-item:hover > span:first-child { opacity: 1; color: var(--text); }
.tree-item .tree-name { flex: 1 1 0%; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: var(--sans); font-size: 13px; font-weight: 500; text-align: start; }
.tree-item[aria-current="true"] { background: var(--accent-soft); color: var(--text); font-weight: 600; }
.badge {
  display: inline-flex;
  align-items: center;
  min-height: 1.45rem;
  padding: 0.08rem 0.45rem;
  border-radius: 999px;
  background: var(--surface-2);
  color: var(--muted);
  font-size: 0.75rem;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.tree-empty { margin: 0; padding: 4px 8px 6px 26px; color: var(--muted); font-size: 12px; }
.scrim {
  position: fixed;
  inset: 0;
  z-index: 80;
  border: 0;
  background: rgb(8 12 16 / 0.48);
  cursor: pointer;
}
.scrim[hidden] { display: none; }
.main { min-width: 0; width: 100%; padding: 1rem 1.25rem 2rem; }
.conn-banner {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.7rem;
  padding: 0.85rem 1rem;
  margin-block-end: 0.9rem;
  border: 1px dashed var(--border-strong);
  border-radius: var(--radius);
  background: var(--surface);
}
.conn-banner[hidden] { display: none; }
.conn-banner p { margin: 0; flex: 1 1 16rem; }
.workspace-nav {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-block-end: 12px;
}
.tabs {
  display: flex;
  align-items: center;
  gap: 4px;
  width: fit-content;
  max-width: 100%;
  overflow-x: auto;
  overflow-y: hidden;
  padding: 4px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface-2);
  scrollbar-width: none;
  -webkit-overflow-scrolling: touch;
}
.tabs::-webkit-scrollbar { display: none; }
#view-tabs { display: flex; align-items: center; gap: 4px; flex: 1 1 auto; }
.tabs [role="tab"] {
  flex: 0 0 auto;
  min-height: 32px;
  padding: 0 12px;
  border: 1px solid transparent;
  border-radius: var(--radius-sm);
  background: transparent;
  color: var(--text-2);
  font-size: 0.875rem;
  font-weight: 600;
  white-space: nowrap;
  cursor: pointer;
  transition: background 0.12s ease, color 0.12s ease, border-color 0.12s ease;
}
.tabs [role="tab"][aria-selected="true"] {
  background: var(--surface);
  border-color: var(--border);
  color: var(--text);
  box-shadow: var(--shadow-sm);
}
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow-sm);
  padding: 1.15rem;
  min-width: 0;
}
.panel[hidden] { display: none; }
.panel h2 { margin: 0 0 0.5rem; font-size: 1.15rem; overflow-wrap: anywhere; }
.panel h3 { margin: 1.2rem 0 0.5rem; font-size: 0.95rem; }
.empty-state {
  border: 1px dashed var(--border-strong);
  border-radius: var(--radius);
  padding: 2rem 1.25rem;
  text-align: center;
  color: var(--muted);
  display: grid;
  justify-items: center;
  gap: 0.5rem;
}
.empty-state h3 { margin: 0; color: var(--text); font-size: 1rem; }
.empty-state p { margin: 0; max-width: 32rem; font-size: 0.875rem; }
.empty-state-ico {
  width: 44px; height: 44px; border-radius: 999px;
  display: grid; place-items: center;
  background: var(--surface-2); border: 1px solid var(--border);
  color: var(--text-2); margin-bottom: 0.25rem;
}
dialog {
  border: 1px solid var(--border);
  border-radius: 14px;
  background: var(--surface);
  color: var(--text);
  box-shadow: var(--shadow-lg);
  padding: 0;
  overflow: hidden;
  width: min(36rem, calc(100vw - 24px));
  max-height: calc(100vh - 24px);
  max-height: calc(var(--vvh, 100dvh) - 24px);
}
dialog[open] { display: flex; flex-direction: column; }
dialog::backdrop { background: rgba(9, 11, 15, 0.62); }
dialog.dialog-drawer {
  margin: 0 0 0 auto;
  width: min(380px, 100vw);
  height: 100vh;
  height: var(--vvh, 100dvh);
  max-height: 100vh;
  max-height: var(--vvh, 100dvh);
  border-radius: 0;
  border-block: 0;
  border-inline-end: 0;
  border-inline-start: 1px solid var(--border);
}
.dialog-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 14px 18px;
  border-block-end: 1px solid var(--border);
  flex-shrink: 0;
}
.dialog-head h2, .dialog-head h3 { margin: 0; font-size: 16px; font-weight: 600; }
.dialog-body { padding: 16px 18px; overflow-y: auto; overscroll-behavior: contain; flex: 1 1 auto; min-height: 0; margin: 0; }
.dialog-actions, .dialog-foot, .modal-footer {
  display: flex;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: 8px;
  padding: 12px 18px;
  background: var(--surface-2);
  border-block-start: 1px solid var(--border);
  flex-shrink: 0;
}
.segmented {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 3px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
}
.segmented button {
  min-height: 30px;
  padding: 4px 10px;
  border: 1px solid transparent;
  border-radius: 6px;
  background: transparent;
  color: var(--text-2);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
}
.segmented button[aria-pressed="true"] {
  background: var(--surface);
  border-color: var(--border);
  color: var(--text);
  box-shadow: var(--shadow-sm);
}
.segmented-full { display: grid; grid-template-columns: repeat(auto-fit, minmax(0, 1fr)); width: 100%; }
.table-crumb-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  margin-block-end: 10px;
  font-size: 13px;
}
.table-crumb-link {
  background: none;
  border: 0;
  padding: 2px 6px;
  border-radius: 6px;
  color: var(--muted);
  font-weight: 500;
  cursor: pointer;
}
.table-crumb-link:hover { background: var(--surface-2); color: var(--text); }
.table-crumb-current { font-weight: 650; color: var(--text); }
.table-nav-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-block-end: 12px;
}
.table-quick-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.drawer-section { margin-block-end: 18px; }
.drawer-section:last-child { margin-block-end: 0; }
.drawer-section h3 {
  margin: 0 0 8px;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
}
.kv-list { border: 1px solid var(--border); border-radius: var(--radius-sm); overflow: hidden; }
.kv-row {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  padding: 8px 12px;
  font-size: 13px;
  border-block-end: 1px solid var(--border);
}
.kv-row:last-child { border-block-end: 0; }
.kv-key { color: var(--muted); flex-shrink: 0; }
.kv-val { font-family: var(--mono); font-size: 12px; text-align: end; word-break: break-word; }
.ext-grid { display: flex; flex-wrap: wrap; gap: 6px; }
.ext-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  font-size: 12px;
  font-weight: 500;
}
.dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
.dot-ok { background: var(--ok); }
.dot-err { background: var(--danger); }
.disclosure {
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface);
  margin-block: 10px;
}
.disclosure > summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 14px;
  font-size: 13px;
  font-weight: 600;
  color: var(--text-2);
  cursor: pointer;
  list-style: none;
  user-select: none;
}
.disclosure > summary::-webkit-details-marker { display: none; }
.disclosure > summary::after { content: "+"; font-family: var(--mono); color: var(--muted); font-size: 14px; }
.disclosure[open] > summary::after { content: "−"; }
.disclosure[open] > summary { border-block-end: 1px solid var(--border); }
.disclosure-body { padding: 12px 14px; }
.browse-list { display: grid; gap: 0.3rem; margin-block-start: 0.4rem; }
.browse-item {
  display: flex;
  align-items: center;
  gap: 0.55rem;
  width: 100%;
  min-height: 2.75rem;
  padding: 0.5rem 0.65rem;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  color: var(--text);
  font-size: 0.875rem;
  text-align: start;
  cursor: pointer;
}
.browse-item .browse-path { flex: 1 1 auto; min-width: 0; overflow-wrap: anywhere; font-family: var(--mono); font-size: 0.82rem; }
.kv-table { width: 100%; border-collapse: collapse; font-size: 0.875rem; }
.kv-table th, .kv-table td { padding: 0.5rem 0.6rem; border-block-end: 1px solid var(--border); text-align: start; vertical-align: top; overflow-wrap: anywhere; }
.kv-table th { color: var(--muted); font-weight: 600; width: 38%; }
.kv-table td { font-variant-numeric: tabular-nums; }
.table-wrap { width: 100%; overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--surface); }
.sql-summary-bar {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.5rem 0.75rem;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface);
  font-size: 0.8125rem;
  font-weight: 500;
  color: var(--text);
}
.sql-log-table { width: 100%; border-collapse: collapse; font-size: 0.8125rem; }
.sql-log-table th, .sql-log-table td {
  padding: 0.45rem 0.65rem;
  border-block-end: 1px solid var(--border);
  text-align: start;
  vertical-align: middle;
}
.sql-log-table tr:last-child td { border-block-end: 0; }
.sql-log-table th {
  font-size: 0.72rem;
  font-weight: 600;
  color: var(--muted);
  background: var(--surface-2);
  white-space: nowrap;
}
.sql-log-num { width: 2.25rem; color: var(--muted); font-variant-numeric: tabular-nums; white-space: nowrap; }
.sql-log-stmt { max-width: 0; width: 100%; }
.sql-log-code {
  display: block;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--mono);
  font-size: 0.78rem;
  color: var(--text);
}
.sql-log-res { white-space: nowrap; }
.sql-log-time { white-space: nowrap; text-align: end; color: var(--muted); font-variant-numeric: tabular-nums; }
.sql-saved-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  gap: 0.75rem;
}
.sql-saved-grid > section { min-width: 0; }
.sql-saved-grid h3 {
  margin: 0 0 0.4rem;
  font-size: 0.75rem;
  font-weight: 600;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
@media (max-width: 47.99rem) {
  .sql-saved-grid { grid-template-columns: minmax(0, 1fr); }
}
.sql-saved-list { display: grid; gap: 0.25rem; max-height: 180px; overflow-y: auto; }
.sql-saved-row {
  display: flex;
  align-items: center;
  gap: 0.4rem;
  width: 100%;
  min-width: 0;
  padding: 0.35rem 0.5rem;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface);
  transition: background 0.12s ease, border-color 0.12s ease;
}
.sql-saved-load {
  flex: 1 1 auto;
  min-width: 0;
  border: 0;
  background: transparent;
  padding: 0;
  margin: 0;
  text-align: start;
  font-family: var(--mono);
  font-size: 0.75rem;
  color: var(--text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  cursor: pointer;
}
.sql-saved-ms {
  flex: none;
  font-size: 0.7rem;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.sql-saved-act {
  flex: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  padding: 0;
  border: 0;
  border-radius: var(--radius-sm);
  background: transparent;
  color: var(--muted);
  cursor: pointer;
  opacity: 0.5;
  transition: opacity 0.12s ease, background 0.12s ease, color 0.12s ease;
}
.sql-saved-empty {
  margin: 0;
  padding: 0.65rem 0.5rem;
  font-size: 0.78rem;
  color: var(--muted);
  border: 1px dashed var(--border);
  border-radius: var(--radius-sm);
  text-align: center;
}
.table-wrap-flush {
  margin-inline: -1.15rem;
  width: calc(100% + 2.3rem);
  border: 0;
  border-radius: 0;
  border-block-start: 1px solid var(--border);
}
.noscript-banner {
  background: var(--danger-soft);
  color: var(--danger);
  border-bottom: 1px solid var(--border);
  padding: 0.65rem 1rem;
  font-size: 0.875rem;
  font-weight: 500;
  text-align: center;
}
.toasts, .toast-stack {
  position: fixed;
  inset-block-start: auto !important;
  inset-block-end: calc(14px + env(safe-area-inset-bottom, 0px)) !important;
  inset-inline-start: auto !important;
  inset-inline-end: 18px !important;
  z-index: 300;
  display: none;
  flex-direction: column;
  align-items: flex-end;
  gap: 8px;
  margin: 0 !important;
  padding: 0;
  border: 0;
  background: transparent;
  overflow: visible;
  max-width: min(360px, calc(100vw - 20px));
  pointer-events: none;
}
.toasts.open, .toasts:popover-open, .toast-stack:popover-open { display: flex; }
.toast {
  display: flex;
  align-items: center;
  gap: 10px;
  width: max-content;
  max-width: min(360px, calc(100vw - 20px));
  margin: 0;
  padding: 10px 12px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface);
  color: var(--text);
  box-shadow: var(--shadow-md);
  font-size: 13px;
  pointer-events: auto;
}
.toast[data-kind="error"] { border-color: var(--danger-border); background: var(--danger-bg); }
.toast[data-kind="error"] .toast-msg { color: var(--danger); font-weight: 600; }
.dd-spinner {
  width: 16px;
  height: 16px;
  border: 2px solid var(--border-strong);
  border-top-color: var(--accent);
  border-radius: 50%;
  display: inline-block;
  flex-shrink: 0;
  animation: ddSpin 0.65s linear infinite;
}
@keyframes ddSpin { to { transform: rotate(360deg); } }
.loading-banner {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  color: var(--muted);
  margin-bottom: 0.65rem;
}
.mobile-only { display: none; }
.desktop-only { display: inline-flex; }
@media (hover: hover) {
  .btn:hover:not(.btn-primary):not(.btn-danger):not(:disabled), .btn-ghost:hover, .icon-btn:hover { background: var(--surface-hover); }
  .btn.btn-primary:hover, .btn-primary:hover { background: var(--primary-hover); border-color: var(--primary-hover); color: var(--primary-fg); }
  .btn.btn-danger:hover, .btn-danger:hover { background: var(--danger-btn); border-color: var(--danger-btn); color: #ffffff; filter: brightness(1.08); }
  .tree-item:hover { background: var(--surface-hover); }
  .browse-item:hover { background: var(--surface-hover); }
  .menu [role="menuitem"]:hover { background: var(--surface-hover); }
  .sql-saved-row:hover { background: var(--surface-hover); border-color: var(--border-strong); }
  .sql-saved-row .sql-saved-act { opacity: 0; }
  .sql-saved-row:hover .sql-saved-act,
  .sql-saved-row:focus-within .sql-saved-act { opacity: 1; }
  .sql-saved-act:hover { background: var(--surface-2); color: var(--text); }
}
@media (prefers-reduced-motion: no-preference) {
  .sidebar { transition: transform 0.22s ease; }
  dialog {
    opacity: 0;
    transform: translateY(8px) scale(0.985);
    transition:
      opacity 0.16s ease,
      transform 0.18s cubic-bezier(0.16, 1, 0.3, 1),
      overlay 0.18s allow-discrete,
      display 0.18s allow-discrete;
  }
  dialog[open] {
    opacity: 1;
    transform: translateY(0) scale(1);
  }
  @starting-style {
    dialog[open] {
      opacity: 0;
      transform: translateY(8px) scale(0.985);
    }
  }
  dialog::backdrop {
    background: rgba(9, 11, 15, 0);
    transition:
      background-color 0.18s ease,
      overlay 0.18s allow-discrete,
      display 0.18s allow-discrete;
  }
  dialog[open]::backdrop {
    background: rgba(9, 11, 15, 0.62);
  }
  @starting-style {
    dialog[open]::backdrop {
      background: rgba(9, 11, 15, 0);
    }
  }
  dialog.dialog-drawer { transform: translateX(24px); }
  dialog.dialog-drawer[open] { transform: translateX(0); }
  @starting-style {
    dialog.dialog-drawer[open] {
      opacity: 0;
      transform: translateX(24px);
    }
  }
  .toast { animation: toast-in 0.18s ease; }
  @keyframes toast-in { from { opacity: 0; transform: translateY(0.35rem); } to { opacity: 1; transform: none; } }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
    scroll-behavior: auto !important;
  }
}
@media (max-width: 85rem) {
  .opt-label { display: none; }
}
@media (max-width: 64rem) {
  .crumb-pill { max-width: 15rem; }
}
@media (max-width: 47.99rem) {
  .shell { grid-template-columns: minmax(0, 1fr); }
  .sidebar {
    position: fixed;
    inset-block-start: 0;
    inset-inline-start: 0;
    z-index: 90;
    width: min(20rem, 88vw);
    height: 100vh;
    height: var(--vvh, 100dvh);
    border-inline-end: 1px solid var(--border-strong);
    box-shadow: var(--shadow-lg);
    transform: translateX(-105%);
  }
  [dir="rtl"] .sidebar { transform: translateX(105%); }
  .sidebar.open { transform: none; }
  .mobile-only { display: inline-flex; }
  .desktop-only { display: none; }
  .main { padding: 0.75rem 0.7rem calc(1.4rem + env(safe-area-inset-bottom, 0px)); }
  .table-wrap-flush { margin-inline: -1.15rem; width: calc(100% + 2.3rem); }
  .two-col { grid-template-columns: 1fr; }
  .brand-sub { display: none; }
  .crumb-wrap { flex: 1 1 auto; min-width: 0; }
  .crumb-pill { max-width: 100%; }
  .mode-badge { display: none; }
  .topbar { gap: 8px; padding: 6px 10px; }
  .secondary-tools {
    display: none;
    position: absolute;
    inset-block-start: calc(100% + 6px);
    inset-inline-end: 0;
    z-index: 130;
    min-width: 220px;
    padding: 6px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface);
    box-shadow: var(--shadow-lg);
    flex-direction: column;
    align-items: stretch;
    gap: 2px;
  }
  .secondary-tools.open { display: flex; }
  .secondary-tools .btn-icon {
    width: 100%;
    height: auto;
    min-height: 40px;
    padding: 8px 10px;
    justify-content: flex-start;
    gap: 10px;
    border: 0;
    background: transparent;
    font-size: 13px;
    font-weight: 500;
    color: var(--text);
  }
  .secondary-tools .btn-icon:hover { background: var(--surface-hover); }
  .secondary-tools .tool-label { display: inline; }
  .secondary-tools .account-wrap { display: none; }
  .tabs { padding: 3px; gap: 2px; }
  .tabs [role="tab"] { padding: 0 10px; font-size: 0.8125rem; }
  dialog.sheet-mobile {
    position: fixed;
    inset-block-start: auto;
    inset-block-end: 0;
    inset-inline-start: 0;
    inset-inline-end: 0;
    width: 100%;
    max-width: none;
    margin: 0;
    border-radius: 1rem 1rem 0 0;
    border-block-end: 0;
    max-height: 92vh;
    max-height: calc(var(--vvh, 100dvh) * 0.92);
    padding-bottom: 0;
  }
  dialog.sheet-mobile .modal-footer { padding-bottom: calc(12px + env(safe-area-inset-bottom, 0px)); }
  .toasts, .toast-stack { inset-inline-end: 0.6rem !important; inset-block-end: calc(0.6rem + env(safe-area-inset-bottom, 0px)) !important; }
  .toast { max-width: calc(100vw - 1.2rem); }
}
@media (max-width: 47.99rem), (pointer: coarse) {
  input[type="text"], input[type="password"], input[type="number"],
  input[type="search"], input[type="url"], input[type="email"], select, textarea { font-size: 16px; }
}
@media (max-width: 24rem) {
  .topbar-actions .btn .btn-label, .topbar-actions .btn-primary .btn-label { display: none; }
  .topbar-actions .btn, .topbar-actions .btn-primary { padding-inline: 0.55rem; }
}
.grid-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; margin-bottom: 0.75rem; }
.grid-toolbar-group { display: flex; align-items: center; gap: 0.375rem; flex-wrap: wrap; }
.grid-meta { font-size: 0.8125rem; color: var(--muted); font-variant-numeric: tabular-nums; display: flex; flex-wrap: wrap; gap: 0.75rem; align-items: center; margin-bottom: 0.5rem; }
.sql-preview { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.75rem; background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius); padding: 0.35rem 0.6rem; overflow-x: auto; white-space: nowrap; max-width: 100%; }
.filter-builder { background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius); padding: 0.75rem; margin-bottom: 0.75rem; display: grid; gap: 0.5rem; }
.filter-builder[hidden] { display: none; }
.filter-row { display: grid; grid-template-columns: minmax(120px, 1fr) minmax(110px, 0.8fr) minmax(140px, 1.2fr) auto; gap: 0.5rem; align-items: center; }
@media (max-width: 640px) { .filter-row { grid-template-columns: 1fr; } }
.data-grid { width: 100%; border-collapse: collapse; font-size: 0.8125rem; }
.data-grid thead th { position: sticky; top: 0; z-index: 2; background: var(--surface-2); border-bottom: 1px solid var(--border); padding: 0.45rem 0.6rem; text-align: start; font-weight: 600; white-space: nowrap; user-select: none; }
.data-grid th.num-col, .data-grid td.num-col { text-align: end; font-variant-numeric: tabular-nums; }
.data-grid tbody td { border-bottom: 1px solid var(--border); padding: 0.4rem 0.6rem; vertical-align: middle; max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.data-grid tbody tr:hover { background: var(--surface-2); }
.data-grid tbody tr.is-selected { background: color-mix(in srgb, var(--accent) 10%, transparent); }
.sort-btn { background: none; border: 0; color: inherit; font: inherit; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; gap: 0.25rem; padding: 0; }
.null-pill { display: inline-block; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.72rem; padding: 0.08rem 0.35rem; border-radius: 4px; background: var(--surface-2); border: 1px solid var(--border); color: var(--muted); }
.blob-badge { display: inline-flex; align-items: center; gap: 0.3rem; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.75rem; padding: 0.1rem 0.4rem; border-radius: 4px; background: var(--surface-2); border: 1px solid var(--border); cursor: pointer; }
.fk-link { color: var(--accent); text-decoration: underline; cursor: pointer; background: none; border: 0; font: inherit; padding: 0; }
.cell-editable { cursor: pointer; }
.inline-editor { display: flex; align-items: center; gap: 0.35rem; min-width: 160px; }
.inline-editor input[type="text"], .inline-editor select { width: 100%; min-width: 110px; padding: 0.2rem 0.4rem; font-size: 0.8125rem; }
.bulk-bar {
  position: sticky;
  bottom: calc(0.75rem + env(safe-area-inset-bottom, 0px));
  z-index: 5;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.65rem;
  width: fit-content;
  max-width: 100%;
  margin-inline: auto;
  padding: 0.55rem 0.85rem;
  margin-top: 0.75rem;
  background: var(--surface);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius);
  box-shadow: var(--shadow-md);
}
.bulk-bar[hidden] { display: none; }
.row-menu { position: fixed; z-index: 50; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 0.35rem; min-width: 170px; box-shadow: var(--shadow-lg); display: grid; gap: 0.2rem; }
.row-menu[hidden] { display: none; }
.row-menu button { display: flex; align-items: center; gap: 0.5rem; text-align: start; background: none; border: 0; padding: 0.45rem 0.65rem; border-radius: 4px; cursor: pointer; font-size: 0.8125rem; color: var(--text); width: 100%; }
.row-menu button:hover { background: var(--surface-2); }
.row-menu button .icon { width: 15px; height: 15px; flex-shrink: 0; opacity: 0.85; }
.row-menu button.danger { color: var(--danger); }
.row-menu button.danger:hover { background: var(--danger-soft); }
.menu-sep { border: 0; border-top: 1px solid var(--border); margin: 0.2rem 0; }
.row-menu-btn { border-color: transparent; background: transparent; color: var(--muted); width: 28px; height: 28px; min-width: 28px; min-height: 28px; padding: 0; }
.row-menu-btn:hover { background: var(--surface-2); color: var(--text); border-color: transparent; }
.danger-hover:hover { color: var(--danger); border-color: var(--danger-border, var(--border)); background: var(--danger-soft); }
select {
  appearance: none;
  -webkit-appearance: none;
  background-color: var(--surface);
  color: var(--text);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm);
  padding: 0.35rem 2rem 0.35rem 0.6rem;
  background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 24 24' fill='none' stroke='%238b949e' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M6 9l6 6 6-6'/%3E%3C/svg%3E");
  background-repeat: no-repeat;
  background-position: right 0.6rem center;
  background-size: 12px 12px;
  cursor: pointer;
}
select:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
.skeleton-row { height: 2rem; border-radius: 4px; background: var(--surface-2); margin-bottom: 0.4rem; opacity: 0.65; }
.col-vis-menu { position: relative; display: inline-block; }
.col-vis-pop { position: absolute; top: 100%; inset-inline-start: 0; inset-inline-end: auto; max-width: calc(100vw - 2rem); z-index: 20; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 0.5rem; min-width: 180px; max-height: 260px; overflow-y: auto; box-shadow: var(--shadow-md); display: grid; gap: 0.3rem; }
.col-vis-pop[hidden] { display: none; }
.row-form-grid { display: grid; gap: 0.75rem; max-height: 62vh; overflow-y: auto; padding-inline-end: 0.25rem; }
.row-field { display: grid; gap: 0.25rem; padding-bottom: 0.5rem; border-bottom: 1px solid var(--border); }
.row-field-head { display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; font-size: 0.8125rem; }
.row-field-controls { display: flex; flex-wrap: wrap; gap: 0.4rem; align-items: center; }
.editor-container { position: relative; display: grid; grid-template-columns: 3.2rem 1fr; border: 1px solid var(--border); border-radius: var(--radius); background: var(--surface); overflow: hidden; }
.editor-gutter { background: var(--surface-2); color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8125rem; line-height: 1.5; padding: 0.6rem 0.5rem; text-align: end; user-select: none; overflow: hidden; white-space: pre; font-variant-numeric: tabular-nums; }
.editor-textarea { border: 0; outline: none; resize: vertical; min-height: 180px; width: 100%; padding: 0.6rem 0.75rem; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8125rem; line-height: 1.5; background: transparent; color: var(--text); tab-size: 4; }
.autocomplete-pop { position: absolute; z-index: 30; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--shadow-md); max-height: 180px; overflow-y: auto; min-width: 180px; display: grid; }
.autocomplete-pop[hidden] { display: none; }
.autocomplete-pop button { text-align: start; background: none; border: 0; padding: 0.35rem 0.6rem; cursor: pointer; font-family: ui-monospace, monospace; font-size: 0.8125rem; color: var(--text); }
.autocomplete-pop button:hover, .autocomplete-pop button:focus-visible { background: var(--surface-2); }
.progress-track { width: 100%; height: 10px; border-radius: 999px; background: var(--surface-2); overflow: hidden; border: 1px solid var(--border); }
.progress-fill { height: 100%; background: var(--accent); width: 0%; transition: width 0.2s ease; }
.plan-warn { background: var(--warning-bg); font-weight: 600; }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 0.65rem; margin-bottom: 0.85rem; }
.kpi-card { background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius); padding: 0.65rem 0.8rem; }
.kpi-label { font-size: 0.75rem; color: var(--muted); }
.kpi-value { font-size: 1.125rem; font-weight: 700; font-variant-numeric: tabular-nums; margin-top: 0.2rem; }
.risk-badge { display: inline-block; font-size: 0.7rem; font-weight: 600; padding: 0.1rem 0.4rem; border-radius: 4px; background: var(--danger-soft); color: var(--danger); }
.er-viewport { position: relative; width: 100%; height: 62vh; height: calc(var(--vvh, 100dvh) * 0.62); border: 1px solid var(--border); border-radius: var(--radius); background: var(--surface-2); overflow: auto; }
.er-svg { display: block; cursor: grab; min-width: 100%; min-height: 100%; }
.er-svg:active { cursor: grabbing; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--shadow-sm); padding: 14px 16px; }
.btn-sm { min-height: 30px; padding: 4px 10px; font-size: 12px; }
.btn.btn-soft-danger, .btn-soft-danger { background: var(--danger-soft); border-color: var(--danger-border); color: var(--danger); }
.btn.btn-active, .btn-active { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); }
.toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.toolbar-sep { width: 1px; height: 20px; background: var(--border); margin-inline: 2px; flex-shrink: 0; }
.search-wrap { position: relative; display: flex; align-items: center; }
.kbd-hint { position: absolute; inset-inline-end: 8px; font-family: var(--mono); font-size: 11px; color: var(--muted); padding: 1px 5px; border: 1px solid var(--border); border-radius: 4px; background: var(--surface-2); pointer-events: none; }
.toast[data-kind="error"] .toast-ico { color: var(--danger); }
.toast-msg { flex: 1; min-width: 0; word-break: break-word; }
.toast-x { flex-shrink: 0; width: 26px; height: 26px; border: 0; border-radius: 6px; background: transparent; color: var(--muted); display: grid; place-items: center; cursor: pointer; }
.ml-auto { margin-inline-start: auto; }
.upload-zone {
  display: grid;
  justify-items: center;
  text-align: center;
  gap: 8px;
  padding: 24px 18px;
  border: 1.5px dashed var(--border-strong);
  border-radius: var(--radius);
  background: var(--surface-2);
  cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease;
}
.upload-zone:hover, .upload-zone.is-dragover { border-color: var(--accent); background: var(--surface-hover); }
.upload-zone-ico {
  width: 44px; height: 44px; border-radius: 999px;
  display: grid; place-items: center;
  background: var(--surface); border: 1px solid var(--border); color: var(--text);
}
.upload-zone-title { font-weight: 600; font-size: 14px; color: var(--text); }
.upload-zone-sub { font-size: 12px; color: var(--muted); }
.import-options { display: flex; flex-wrap: wrap; gap: 14px; margin-block: 14px; }
.export-options { display: flex; flex-wrap: wrap; gap: 12px 18px; }
.export-tables-list { display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap: 6px 12px; max-height: 180px; overflow-y: auto; margin-top: 8px; padding: 4px 2px; }
.ops-form-grid { display: grid; gap: 12px; }
.ops-form-row { display: grid; grid-template-columns: 140px minmax(0, 1fr) auto; align-items: center; gap: 10px; }
.ops-form-row label { font-size: 13px; font-weight: 500; color: var(--text-2); }
@media (max-width: 47.99rem) { .ops-form-row { grid-template-columns: 1fr; gap: 6px; } }
#db-search-pattern { flex: 1 1 280px; max-width: 440px; }
.inline-w-sm { width: 70px; }
.inline-w-md { width: 110px; }
[data-view-tab]:disabled, [data-open-view]:disabled, .topbar-actions button:disabled {
  opacity: 0.35;
  cursor: not-allowed;
  pointer-events: none;
}
.needs-db-highlight {
  border-color: var(--accent) !important;
  box-shadow: 0 0 0 3px var(--accent-soft);
}
.overview-wrap { margin-block-start: 1rem; }
.overview-name { display: inline-flex; align-items: center; gap: 8px; font-weight: 500; }
.overview-ico {
  display: inline-flex; align-items: center; justify-content: center;
  width: 24px; height: 24px; border-radius: 6px;
  color: light-dark(#4f46e5, #818cf8);
  background: light-dark(rgba(79, 70, 229, 0.09), rgba(129, 140, 248, 0.14));
  flex: none;
}
.overview-actions { display: inline-flex; align-items: center; gap: 6px; }
.cell-inspect-wrap { display: inline-flex; align-items: center; gap: 4px; max-width: 100%; }
.cell-inspect-text { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.cell-inspect-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  padding: 0;
  border: 1px solid var(--border);
  border-radius: 5px;
  background: var(--surface-2);
  color: var(--muted);
  cursor: pointer;
  flex-shrink: 0;
}
.cell-inspect-btn:hover { color: var(--text); border-color: var(--border-strong); }
.cell-meta-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 8px 10px;
  margin-block-end: 10px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  font-size: 12px;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}
.cell-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-block-end: 0; }
#cell-inspector-dialog .dialog-body { display: flex; flex-direction: column; gap: 10px; }
.cell-editor-area {
  flex: 1 1 auto;
  width: 100%;
  min-height: 280px;
  padding: 10px 12px;
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm);
  background: var(--surface);
  color: var(--text);
  font-family: var(--mono);
  font-size: 13px;
  line-height: 1.55;
  resize: none;
}
.cell-editor-area.no-wrap { white-space: pre; overflow-x: auto; }
CSS;
        return $css;
    }

    private function renderAuthBody(string $state, string $selfUrl, string $csrfToken): string
    {
        $isSetup = $state === 'setup';
        $heading = $isSetup ? 'Create Administrator Password' : 'Sign In to DataDock';
        $lede = $isSetup
            ? 'Choose an administrator password to protect this DataDock installation. You will use it on every visit.'
            : 'Enter your administrator password to unlock DataDock. Database credentials are asked for separately after sign-in.';
        $buttonLabel = $isSetup ? 'Initialize DataDock' : 'Unlock DataDock';
        $actionName = $isSetup ? 'setup' : 'login';
        $autocomplete = $isSetup ? 'new-password' : 'current-password';

        $html = <<<'HTML'
<a class="skip-link" href="#main">Skip to content</a>
<main id="main" class="auth-wrap" tabindex="-1"><section class="login-card" aria-labelledby="auth-title">
<div class="auth-tools"><button type="button" class="icon-btn" data-theme-toggle aria-label="Theme: Auto. Activate to change theme."><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-sun"></use></svg></button></div>
HTML;
        $html .= '<div class="brand-mark">' . $this->getBrandBadgeHtml() . '<span>DataDock</span></div>'
            . '<h1 id="auth-title">' . $this->esc($heading) . '</h1>'
            . '<p class="lede">' . $this->esc($lede) . '</p>'
            . '<p class="form-error" id="auth-error" role="alert" hidden></p>'
            . '<form id="auth-form" method="post" action="' . $this->esc($selfUrl) . '">'
            . '<input type="hidden" name="action" value="' . $this->esc($actionName) . '">'
            . '<input type="hidden" name="csrf_token" value="' . $this->esc($csrfToken) . '">'
            . '<input type="text" name="username" autocomplete="username" value="datadock-admin" class="sr-only" tabindex="-1" aria-hidden="true">'
            . '<div class="field"><label for="dd-pw">'
            . ($isSetup ? 'Administrator password' : 'Password') . '</label>'
            . '<div class="password-row"><input id="dd-pw" type="password" name="password" minlength="8" required autocomplete="'
            . $this->esc($autocomplete) . '" aria-describedby="auth-error">'
            . '<button type="button" class="icon-btn" data-password-toggle data-target="dd-pw" aria-label="Show password" aria-pressed="false">'
            . '<span data-pw-state="hidden">' . $this->icon('i-eye') . '</span>'
            . '<span data-pw-state="shown" hidden>' . $this->icon('i-eye-off') . '</span>'
            . '</button></div>'
            . ($isSetup ? '<p class="hint">At least 8 characters.</p>' : '')
            . '</div>';
        if ($isSetup) {
            $html .= '<div class="field"><label for="dd-pw2">Confirm password</label>'
                . '<div class="password-row"><input id="dd-pw2" type="password" name="confirm" minlength="8" required autocomplete="new-password">'
                . '<button type="button" class="icon-btn" data-password-toggle data-target="dd-pw2" aria-label="Show password" aria-pressed="false">'
                . '<span data-pw-state="hidden">' . $this->icon('i-eye') . '</span>'
                . '<span data-pw-state="shown" hidden>' . $this->icon('i-eye-off') . '</span>'
                . '</button></div></div>';
        } else {
            $html .= '<div class="check-row"><input id="dd-remember" type="checkbox" name="remember_me" value="1">'
                . '<label for="dd-remember">Remember me on this device</label></div>';
        }
        $html .= '<button type="submit" class="btn btn-primary btn-auth" id="auth-submit">' . $this->esc($buttonLabel) . '</button>'
            . '</form>'
            . '<p class="auth-foot muted">Database passwords are never stored in your browser.</p>'
            . '</section></main>';
        return $html;
    }

    private function renderWorkspaceBody(string $selfUrl, string $csrfToken): string
    {
        $appAuthEnabled = $this->config->isAppAuthEnabled();
        $sqliteEnabled = $this->config->isSqliteEnabled();
        $connections = $this->vault->listConnections();
        $activeId = (string) ($_SESSION['dd_active_connection'] ?? '');
        if ($activeId === '' || !isset($connections[$activeId])) {
            $activeId = '';
            foreach ($connections as $candidateId => $candidateProfile) {
                $activeId = (string) $candidateId;
                break;
            }
            if ($activeId !== '') {
                $_SESSION['dd_active_connection'] = $activeId;
            }
        }
        $activeProfile = $activeId !== '' && isset($connections[$activeId]) && is_array($connections[$activeId])
            ? $connections[$activeId]
            : [];
        $activeLabel = $this->profileDisplayLabel($activeProfile, $activeId);
        $selfEsc = $this->esc($selfUrl);
        $csrfEsc = $this->esc($csrfToken);

        $lockedDb = $this->getLockedDb();
        $lockAttr = $lockedDb !== '' ? ' hidden' : '';
        $activeDbName = $lockedDb !== '' ? $lockedDb : (string) ($activeProfile['database'] ?? '');
        $crumbText = $activeId === ''
            ? 'Not connected'
            : ($activeLabel . ($activeDbName !== '' ? ' / ' . $activeDbName : ' / Select database'));

        $connectionsHtml = '';
        if ($connections === []) {
            $connectionsHtml = '<p class="muted" style="margin:4px;font-size:12px;">No active connections.</p>';
        } else {
            foreach ($connections as $connectionId => $profile) {
                $profileArray = is_array($profile) ? $profile : [];
                $cidStr = (string) $connectionId;
                $cLabel = $this->profileDisplayLabel($profileArray, $cidStr);
                $cEngine = (string) ($profileArray['engine'] ?? '');
                $isCurrent = $cidStr === $activeId ? 'true' : 'false';
                $connectionsHtml .= '<div class="crumb-row">'
                    . '<button type="button" class="crumb-item" data-crumb-conn="' . $this->esc($cidStr) . '" aria-current="' . $isCurrent . '">'
                    . '<span style="display:inline-flex;align-items:center;gap:6px;">' . $this->icon('i-database') . '<span>' . $this->esc($cLabel) . '</span></span>'
                    . '<span class="crumb-item-sub">' . $this->esc($cEngine) . '</span>'
                    . '</button>';
                if ($lockedDb === '') {
                    $connectionsHtml .= '<button type="button" class="btn btn-icon danger-hover" data-crumb-disconnect="' . $this->esc($cidStr) . '" title="Disconnect ' . $this->esc($cLabel) . '" aria-label="Disconnect ' . $this->esc($cLabel) . '">'
                        . $this->icon('i-logout') . '</button>';
                }
                $connectionsHtml .= '</div>';
            }
        }

        $html = '<a class="skip-link" href="#main">Skip to content</a>';
        $html .= <<<'HTML'
<header class="topbar">
<button type="button" class="btn btn-icon mobile-only" id="sidebar-toggle" aria-label="Open navigation" aria-expanded="false" aria-controls="sidebar"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-menu"></use></svg></button>
HTML;
        $html .= '<a class="brand" href="' . $selfEsc . '" aria-label="DataDock home">' . $this->getBrandBadgeHtml()
            . '<span class="brand-text"><span>DataDock</span><span class="brand-sub">Database workspace</span></span></a>'
            . '<div class="crumb-wrap" id="crumb-wrap">'
            . '<button type="button" class="crumb-pill" id="crumb-switcher-btn" aria-haspopup="true" aria-expanded="false" aria-controls="crumb-popover">'
            . '<span class="crumb-pill-text" id="crumb-pill-text">' . $this->esc($crumbText) . '</span>'
            . $this->icon('i-chevron-down')
            . '</button>'
            . '<div class="crumb-popover" id="crumb-popover" data-active-conn="' . $this->esc($activeId) . '" data-current-database="' . $this->esc($activeDbName) . '" data-locked-db="' . $this->esc($lockedDb) . '" hidden>'
            . '<div class="crumb-section"' . $lockAttr . '>'
            . '<div class="crumb-section-head"><span>Connections</span></div>'
            . '<div class="crumb-list" id="crumb-conn-list">' . $connectionsHtml . '</div>'
            . '</div>'
            . '<div class="crumb-section" id="crumb-db-section"' . ($activeId === '' ? ' hidden' : '') . '>'
            . '<div class="crumb-section-head"><span>Database</span>'
            . '<div class="crumb-section-actions" style="display:flex;gap:4px;"' . $lockAttr . '>'
            . '<button type="button" class="btn btn-icon btn-sm" id="crumb-new-db-btn" title="New Database" aria-label="New Database">' . $this->icon('i-plus') . '</button>'
            . '<button type="button" class="btn btn-icon btn-sm danger-hover" id="crumb-drop-db-btn" title="Drop Active Database" aria-label="Drop Active Database">' . $this->icon('i-trash') . '</button>'
            . '</div></div>'
            . '<input type="search" id="crumb-db-filter" placeholder="Filter databases…" aria-label="Filter databases" hidden>'
            . '<div class="crumb-list" id="crumb-db-list"></div>'
            . '</div>'
            . '<div class="crumb-footer"' . $lockAttr . '>'
            . '<button type="button" class="btn btn-primary btn-sm" id="new-connection-btn" style="width:100%;">' . $this->icon('i-plus') . '<span>New Connection</span></button>'
            . '</div>'
            . '</div>'
            . '</div>';

        if (!$appAuthEnabled) {
            $html .= '<span class="mode-badge">Trusted Proxy Mode (DATADOCK_APP_AUTH=0)</span>';
        }
        if ($lockedDb !== '') {
            $html .= '<span class="badge" id="locked-db-badge">Scoped to ' . $this->esc($lockedDb) . '</span>';
        }

        $html .= '<nav class="topbar-actions" aria-label="Primary">'
            . '<div class="secondary-tools" id="secondary-tools">'
            . '<button type="button" class="btn btn-icon" id="topbar-sql-btn" title="SQL Console (Ctrl+` / Alt+Q)" aria-label="SQL Console">' . $this->icon('i-terminal') . '<span class="tool-label">SQL Console</span></button>'
            . '<button type="button" class="btn btn-icon" id="topbar-monitor-btn" title="Server Monitor" aria-label="Server Monitor"' . $lockAttr . '>' . $this->icon('i-monitor') . '<span class="tool-label">Server Monitor</span></button>'
            . '<button type="button" class="btn btn-icon" id="topbar-privileges-btn" title="Users &amp; Privileges" aria-label="Users &amp; Privileges"' . $lockAttr . '>' . $this->icon('i-key') . '<span class="tool-label">Privileges</span></button>'
            . '<button type="button" class="btn btn-icon" id="runtime-btn" title="Server &amp; PHP Environment" aria-label="Server &amp; PHP Environment">' . $this->icon('i-server') . '<span class="tool-label">Environment</span></button>'
            . '<button type="button" class="btn btn-icon" data-theme-toggle title="Toggle theme" aria-label="Switch to dark theme">' . $this->icon('i-moon') . '<span class="tool-label">Toggle Theme</span></button>';

        if ($appAuthEnabled) {
            $html .= '<div class="account-wrap">'
                . '<button type="button" class="btn btn-icon" id="account-btn" aria-label="Account menu" aria-haspopup="menu" aria-expanded="false" aria-controls="account-menu">'
                . $this->icon('i-shield') . '</button>'
                . '<div class="menu" id="account-menu" role="menu" aria-label="Account" hidden>'
                . '<button type="button" role="menuitem" id="account-change-password">' . $this->icon('i-key') . '<span>Change Password</span></button>'
                . '<button type="button" role="menuitem" id="account-sign-out">' . $this->icon('i-logout') . '<span>Sign Out</span></button>'
                . '</div></div>'
                . '<button type="button" class="btn btn-icon mobile-only" id="mobile-change-password" aria-label="Change Password">' . $this->icon('i-key') . '<span class="tool-label">Change Password</span></button>'
                . '<button type="button" class="btn btn-icon mobile-only" id="mobile-sign-out" aria-label="Sign Out">' . $this->icon('i-logout') . '<span class="tool-label">Sign Out</span></button>';
        }
        $html .= '</div>'
            . '<button type="button" class="btn btn-icon mobile-only" id="btn-more" aria-label="More tools" aria-haspopup="true" aria-expanded="false" aria-controls="secondary-tools">' . $this->icon('i-more') . '</button>'
            . '</nav></header>';

        $html .= '<div class="shell" id="shell">'
            . '<aside class="sidebar" id="sidebar" aria-label="Database objects">'
            . '<div class="sidebar-head"><h2>Objects</h2>'
            . '<button type="button" class="btn btn-icon" id="reload-objects-btn" title="Refresh objects" aria-label="Refresh objects">' . $this->icon('i-refresh') . '</button>'
            . '<button type="button" class="btn btn-icon desktop-only" id="sidebar-collapse" aria-label="Collapse sidebar" aria-expanded="true" aria-controls="sidebar">'
            . $this->icon('i-panel') . '</button>'
            . '<button type="button" class="btn btn-icon mobile-only" id="sidebar-close" aria-label="Close navigation" aria-expanded="true" aria-controls="sidebar">'
            . $this->icon('i-x') . '</button>'
            . '</div>'
            . '<div class="sidebar-search search-wrap">' . $this->icon('i-search')
            . '<label class="sr-only" for="quick-filter">Filter objects</label>'
            . '<input id="quick-filter" type="search" placeholder="Filter objects…" autocomplete="off" aria-controls="object-tree">'
            . '<kbd class="kbd-hint" aria-hidden="true">/</kbd>'
            . '</div>'
            . '<p class="sidebar-status" id="conn-summary" role="status">'
            . $this->esc($activeId !== '' ? $activeLabel : 'No active connection.')
            . '</p>'
            . '<div id="sidebar-loading" class="loading-banner" hidden><span class="dd-spinner" aria-hidden="true"></span><span>Loading objects…</span></div>'
            . '<div class="object-tree" id="object-tree">';
        foreach (['tables' => 'Tables', 'views' => 'Views', 'routines' => 'Routines', 'triggers' => 'Triggers', 'events' => 'Events'] as $kind => $kindLabel) {
            $openAttr = $kind === 'tables' ? ' open' : '';
            $addBtn = $kind === 'tables'
                ? '<button type="button" class="tree-add-btn" id="sidebar-new-table-btn" title="Create Table" aria-label="Create Table">' . $this->icon('i-plus') . '</button>'
                : '';
            $html .= '<details class="tree-section" data-tree-kind="' . $this->esc($kind) . '"' . $openAttr . '>'
                . '<summary class="tree-summary" id="tree-title-' . $this->esc($kind) . '">' . $this->esc($kindLabel) . ' ' . $addBtn . '<span class="badge tabular" data-tree-count="0">0</span></summary>'
                . '<ul data-tree-list="' . $this->esc($kind) . '"></ul>'
                . '<p class="tree-empty" data-tree-empty>None</p>'
                . '</details>';
        }
        $html .= '</div>'
            . '</aside>'
            . '<button type="button" class="scrim" id="sidebar-scrim" aria-label="Close navigation" hidden></button>'
            . '<main class="main" id="main" tabindex="-1">'
            . '<h1 class="sr-only">DataDock Ready</h1>';

        $dbContextTabs = [
            ['browse', 'Tables'],
            ['sql', 'SQL'],
            ['search', 'Search'],
            ['import', 'Import'],
            ['export', 'Export'],
            ['schema', 'Schema'],
        ];
        $tableContextTabs = [
            ['browse', 'Data'],
            ['structure', 'Structure'],
            ['operations', 'Operations'],
        ];
        $allPanelIds = [
            ['browse', 'Tables'],
            ['structure', 'Structure'],
            ['sql', 'SQL'],
            ['search', 'Search'],
            ['insert', 'Insert'],
            ['import', 'Import'],
            ['export', 'Export'],
            ['operations', 'Operations'],
            ['schema', 'Schema'],
            ['monitor', 'Monitor'],
            ['privileges', 'Privileges'],
        ];

        $html .= '<div class="workspace-nav" id="view-tabs">'
            . '<div class="tabs" role="tablist" aria-label="Database views" id="db-nav-bar">';
        $firstTab = true;
        foreach ($dbContextTabs as $tab) {
            $tabId = $tab[0];
            $tabLabel = $tab[1];
            $selected = $firstTab ? 'true' : 'false';
            $tabIndex = $firstTab ? '0' : '-1';
            $html .= '<button type="button" role="tab" id="tab-' . $this->esc($tabId) . '" aria-controls="panel-' . $this->esc($tabId)
                . '" aria-selected="' . $selected . '" tabindex="' . $tabIndex . '" data-view-tab="' . $this->esc($tabId) . '">' . $this->esc($tabLabel) . '</button>';
            $firstTab = false;
        }
        $html .= '</div><button type="button" class="btn btn-sm" id="db-nav-back-chip" hidden></button></div>';

        $html .= '<div class="table-nav-row" id="table-nav-bar" hidden>'
            . '<div class="table-crumb-bar">'
            . '<button type="button" class="table-crumb-link" id="table-crumb-db" title="Back to Tables overview"></button>'
            . '<span class="crumb-sep" aria-hidden="true">/</span>'
            . '<span class="table-crumb-current" id="table-crumb-name"></span>'
            . '</div>'
            . '<div class="tabs" role="tablist" aria-label="Table views">';
        foreach ($tableContextTabs as $idx => $tab) {
            $tabId = $tab[0];
            $tabLabel = $tab[1];
            $selected = $idx === 0 ? 'true' : 'false';
            $tabIndex = $idx === 0 ? '0' : '-1';
            $html .= '<button type="button" role="tab" id="ttab-' . $this->esc($tabId) . '" aria-controls="panel-' . $this->esc($tabId)
                . '" aria-selected="' . $selected . '" tabindex="' . $tabIndex . '" data-table-tab="' . $this->esc($tabId) . '">' . $this->esc($tabLabel) . '</button>';
        }
        $html .= '</div>'
            . '<div class="table-quick-actions">'
            . '<button type="button" class="btn btn-sm" id="table-quick-sql">Query Table</button>'
            . '<button type="button" class="btn btn-sm" id="table-quick-export">' . $this->icon('i-download') . '<span>Export Table</span></button>'
            . '</div>'
            . '</div>'
            . '<div class="table-nav-row" id="server-nav-bar" hidden>'
            . '<button type="button" class="btn btn-sm" id="server-back-btn">&larr; Back</button>'
            . '</div>';

        $firstPanel = true;
        foreach ($allPanelIds as $tab) {
            $tabId = $tab[0];
            $tabLabel = $tab[1];
            $hiddenAttr = $firstPanel ? '' : ' hidden';
            $html .= '<section class="panel" role="tabpanel" id="panel-' . $this->esc($tabId) . '" aria-labelledby="tab-' . $this->esc($tabId)
                . '" tabindex="0" data-view-panel="' . $this->esc($tabId) . '"' . $hiddenAttr . '>';
            if ($tabId === 'browse') {
                $html .= '<div id="browse-overview-wrap"' . ($activeId === '' ? ' hidden' : '') . '>'
                    . '<div class="grid-toolbar" id="browse-overview-toolbar">'
                    . '<h2 id="browse-title" style="margin:0;">Tables</h2>'
                    . '<div class="grid-toolbar-group ml-auto">'
                    . '<button type="button" class="btn btn-primary btn-sm" id="overview-new-table-btn">' . $this->icon('i-plus') . '<span>New Table</span></button>'
                    . '</div></div>'
                    . '<p class="muted" id="browse-detail" style="margin:0 0 0.75rem;">'
                    . $this->esc($activeId !== '' ? 'Connected as ' . $activeLabel . '. Select a table to browse rows.' : 'No active connection. Use “Connect to a database” to load objects.')
                    . '</p>'
                    . '<div class="table-wrap table-wrap-flush overview-wrap" id="browse-overview" hidden>'
                    . '<table class="data-grid"><thead><tr>'
                    . '<th><input type="checkbox" id="overview-select-all" aria-label="Select all tables"></th>'
                    . '<th>Table</th><th class="num-col">Rows</th><th class="num-col">Size</th><th>Engine</th><th>Collation</th><th>Actions</th>'
                    . '</tr></thead>'
                    . '<tbody id="browse-overview-body"></tbody></table>'
                    . '</div>'
                    . '<div class="bulk-bar" id="overview-bulk-bar" hidden>'
                    . '<span id="overview-bulk-count" style="font-weight:600;font-variant-numeric:tabular-nums;">0 selected</span>'
                    . '<button type="button" class="btn btn-sm btn-ghost" id="overview-bulk-clear" aria-label="Clear table selection">&times;</button>'
                    . '<div class="grid-toolbar-group">'
                    . '<button type="button" class="btn btn-sm" data-overview-bulk="analyze">Analyze</button>'
                    . '<button type="button" class="btn btn-sm" data-overview-bulk="optimize">Optimize</button>'
                    . '<button type="button" class="btn btn-sm" data-overview-bulk="export">Export</button>'
                    . '<button type="button" class="btn btn-sm btn-soft-danger" data-overview-bulk="truncate">Truncate</button>'
                    . '<button type="button" class="btn btn-sm btn-danger" data-overview-bulk="drop">Drop</button>'
                    . '</div></div>'
                    . '</div>'
                    . '<div id="browse-workspace" hidden>'
                    . '<div class="grid-toolbar">'
                    . '<div class="grid-toolbar-group">'
                    . '<button type="button" class="btn btn-primary" id="grid-insert-btn">+ Insert Row</button>'
                    . '<button type="button" class="btn" id="grid-filter-toggle" aria-expanded="false" aria-controls="grid-filter-builder">Filters</button>'
                    . '<div class="col-vis-menu"><button type="button" class="btn" id="grid-colvis-btn" aria-expanded="false">Columns</button><div class="col-vis-pop" id="grid-colvis-pop" hidden></div></div>'
                    . '<button type="button" class="btn" id="grid-refresh-btn">Refresh</button>'
                    . '</div>'
                    . '<div class="grid-toolbar-group" style="margin-inline-start:auto;">'
                    . '<div class="segmented" id="grid-top-pagination" role="group" aria-label="Page navigation">'
                    . '<button type="button" id="grid-top-prev-btn" aria-label="Previous page">' . $this->icon('i-chevron-left') . '</button>'
                    . '<span id="grid-top-page-label" style="display:inline-flex;align-items:center;padding:0 0.5rem;font-size:0.8125rem;font-variant-numeric:tabular-nums;">1 / 1</span>'
                    . '<button type="button" id="grid-top-next-btn" aria-label="Next page">' . $this->icon('i-chevron-right') . '</button>'
                    . '</div>'
                    . '<label for="grid-limit-select" class="sr-only">Rows per page</label>'
                    . '<select id="grid-limit-select" aria-label="Rows per page">'
                    . '<option value="25">25 rows</option><option value="50" selected>50 rows</option><option value="100">100 rows</option><option value="250">250 rows</option><option value="500">500 rows</option>'
                    . '</select>'
                    . '</div>'
                    . '</div>'
                    . '<div class="filter-builder" id="grid-filter-builder" hidden>'
                    . '<div id="grid-filter-rows"></div>'
                    . '<div class="grid-toolbar-group">'
                    . '<button type="button" class="btn" id="grid-add-filter-btn">+ Add condition</button>'
                    . '<button type="button" class="btn btn-primary" id="grid-apply-filter-btn">Apply</button>'
                    . '<button type="button" class="btn" id="grid-clear-filter-btn">Clear</button>'
                    . '</div>'
                    . '</div>'
                    . '<div class="grid-meta" id="grid-meta" hidden>'
                    . '<span id="grid-count-label"></span>'
                    . '<span id="grid-timing-label"></span>'
                    . '<code class="sql-preview" id="grid-sql-preview"></code>'
                    . '</div>'
                    . '<div id="browse-loading" hidden>'
                    . '<div class="loading-banner"><span class="dd-spinner" aria-hidden="true"></span><span>Loading table rows…</span></div>'
                    . '<div class="skeleton-row"></div><div class="skeleton-row"></div><div class="skeleton-row"></div>'
                    . '</div>'
                    . '<div class="empty-state" id="browse-error" hidden><h3>Failed to load rows</h3><p id="browse-error-msg"></p><button type="button" class="btn btn-primary" id="browse-retry-btn">Retry</button></div>'
                    . '<div class="empty-state" id="browse-filtered-empty" hidden><h3>No matching rows</h3><p>No rows match the active filters.</p><button type="button" class="btn" id="browse-clear-filters-btn">Clear filters</button></div>'
                    . '<div class="table-wrap table-wrap-flush" id="browse-table-wrap" hidden>'
                    . '<table class="data-grid" id="browse-grid"><thead><tr id="browse-grid-head"></tr></thead><tbody id="browse-grid-body"></tbody></table>'
                    . '</div>'
                    . '<div class="bulk-bar" id="grid-bulk-bar" hidden>'
                    . '<span id="grid-bulk-count" style="font-weight:600;font-variant-numeric:tabular-nums;">0 selected</span>'
                    . '<button type="button" class="btn btn-sm btn-ghost" id="grid-bulk-clear" aria-label="Clear row selection">&times;</button>'
                    . '<div class="grid-toolbar-group">'
                    . '<button type="button" class="btn" id="bulk-edit-btn">Edit</button>'
                    . '<button type="button" class="btn" id="bulk-clone-btn">Clone</button>'
                    . '<button type="button" class="btn" id="bulk-export-btn">Export Selected</button>'
                    . '<button type="button" class="btn btn-danger" id="bulk-delete-btn">Delete</button>'
                    . '</div>'
                    . '</div>'
                    . '</div>'
                    . '<div class="empty-state" id="browse-empty"' . ($activeId !== '' ? ' hidden' : '') . '>'
                    . '<div class="empty-state-ico">' . $this->icon('i-database') . '</div>'
                    . '<h3>No database connected</h3>'
                    . '<p>Connect with MySQL / MariaDB, PostgreSQL, or SQLite to browse tables, run SQL, and inspect schemas. Saved presets never include passwords.</p>'
                    . '<button type="button" class="btn btn-primary" id="banner-connect-btn">' . $this->icon('i-plus') . '<span>Connect to a database</span></button>'
                    . '</div>';
            } elseif ($tabId === 'structure') {
                $html .= '<div class="grid-toolbar"><h2 id="struct-title">Structure Designer</h2>'
                    . '<div class="grid-toolbar-group" style="margin-inline-start:auto;">'
                    . '<button type="button" class="btn btn-primary" id="struct-new-table-btn">+ Create Table</button>'
                    . '<button type="button" class="btn btn-primary" id="struct-existing-add-col-btn" hidden>+ Add Column</button>'
                    . '<button type="button" class="btn" id="struct-existing-save-btn" hidden>Save Changes</button>'
                    . '<button type="button" class="btn" id="struct-refresh-btn">Reload</button>'
                    . '</div></div>'
                    . '<div id="struct-loading" class="loading-banner" hidden><span class="dd-spinner" aria-hidden="true"></span><span>Loading table structure…</span></div>'
                    . '<div id="struct-warning" class="alert" hidden style="margin-bottom:0.75rem;padding:0.6rem 0.85rem;border:1px solid var(--accent);border-radius:var(--radius);background:var(--surface-2);font-size:0.8125rem;"></div>'
                    . '<div id="struct-create-bar" class="grid-toolbar" hidden>'
                    . '<input type="text" id="struct-table-name" placeholder="New table name" aria-label="New table name">'
                    . '<label id="struct-strict-wrap" class="check-pill" hidden><input type="checkbox" id="struct-strict-cb"> SQLite STRICT</label>'
                    . '<button type="button" class="btn" id="struct-add-col-btn">+ Column</button>'
                    . '<button type="button" class="btn" id="struct-preview-ddl-btn">Preview DDL</button>'
                    . '<button type="button" class="btn btn-primary" id="struct-save-table-btn">Create Table</button>'
                    . '</div>'
                    . '<div class="table-wrap" id="struct-cols-wrap" hidden>'
                    . '<table class="data-grid" id="struct-cols-table"><thead><tr>'
                    . '<th>Name</th><th>Type</th><th>Length</th><th>Nullable</th><th>PK</th><th>AI</th><th>Default</th><th>Options</th><th>Actions</th>'
                    . '</tr></thead><tbody id="struct-cols-body"></tbody></table></div>'
                    . '<div id="struct-subpanels" hidden style="display:grid;gap:0.5rem;margin-top:1rem;">'
                    . '<details class="disclosure" open><summary>Indexes</summary><div class="disclosure-body"><div class="grid-toolbar">'
                    . '<input type="text" id="idx-name" placeholder="Index name (optional)" aria-label="Index name">'
                    . '<select id="idx-type" aria-label="Index type"><option value="INDEX">INDEX</option><option value="UNIQUE">UNIQUE</option><option value="PRIMARY">PRIMARY</option><option value="FULLTEXT">FULLTEXT</option><option value="SPATIAL">SPATIAL</option></select>'
                    . '<input type="text" id="idx-cols" placeholder="col1, col2" aria-label="Index columns">'
                    . '<button type="button" class="btn btn-primary" id="idx-create-btn">+ Add Index</button></div>'
                    . '<div class="table-wrap"><table class="data-grid"><thead><tr><th>Name</th><th>Type</th><th>Columns</th><th>Action</th></tr></thead><tbody id="struct-idx-body"></tbody></table></div></div></details>'
                    . '<details class="disclosure"><summary>Foreign Keys</summary><div class="disclosure-body"><div class="grid-toolbar">'
                    . '<input type="text" id="fk-col" placeholder="Column" aria-label="FK column">'
                    . '<input type="text" id="fk-ref-table" placeholder="Ref table" aria-label="Referenced table">'
                    . '<input type="text" id="fk-ref-col" placeholder="Ref column" aria-label="Referenced column">'
                    . '<select id="fk-on-del" aria-label="ON DELETE"><option value="RESTRICT">ON DELETE RESTRICT</option><option value="CASCADE">CASCADE</option><option value="SET NULL">SET NULL</option><option value="NO ACTION">NO ACTION</option></select>'
                    . '<select id="fk-on-upd" aria-label="ON UPDATE"><option value="RESTRICT">ON UPDATE RESTRICT</option><option value="CASCADE">CASCADE</option><option value="SET NULL">SET NULL</option><option value="NO ACTION">NO ACTION</option></select>'
                    . '<button type="button" class="btn btn-primary" id="fk-create-btn">+ Add FK</button></div>'
                    . '<div class="table-wrap"><table class="data-grid"><thead><tr><th>Name</th><th>Column</th><th>References</th><th>Rules</th><th>Action</th></tr></thead><tbody id="struct-fk-body"></tbody></table></div></div></details>'
                    . '<details class="disclosure"><summary>DDL Preview</summary><div class="disclosure-body"><pre id="struct-ddl-pre" class="sql-preview" style="white-space:pre-wrap;padding:0.75rem;"></pre></div></details>'
                    . '</div>';
            } elseif ($tabId === 'search') {
                $html .= '<h2>Database-Wide Search</h2>'
                    . '<form id="db-search-form" class="grid-toolbar">'
                    . '<input type="text" id="db-search-pattern" placeholder="Search pattern across tables..." aria-label="Search pattern" required>'
                    . '<select id="db-search-mode" aria-label="Search mode"><option value="text">Text (LIKE %...%)</option><option value="numeric">Exact / Numeric (=)</option><option value="regex">Regex (REGEXP)</option></select>'
                    . '<button type="submit" class="btn btn-primary">Search</button>'
                    . '</form>'
                    . '<div id="db-search-results" class="table-wrap" hidden>'
                    . '<table class="data-grid"><thead><tr><th>Table</th><th class="num-col">Matches</th><th>Columns</th><th>Action</th></tr></thead><tbody id="db-search-tbody"></tbody></table>'
                    . '</div>'
                    . '<div id="db-search-empty" class="empty-state"><h3>Search across schema</h3><p>Enter a pattern to scan all tables and jump directly into matching rows.</p></div>';
            } elseif ($tabId === 'operations') {
                $html .= '<div id="ops-table-scope" hidden>'
                    . '<div class="grid-toolbar"><h2 id="ops-table-title">Table Operations</h2></div>'
                    . '<div style="display:grid;gap:0.85rem;">'
                    . '<div class="card"><h3>Maintenance</h3><div class="grid-toolbar" style="margin-bottom:0;" id="ops-single-maint">'
                    . '<button type="button" class="btn btn-sm" data-table-op-single="analyze">Analyze</button>'
                    . '<button type="button" class="btn btn-sm" data-table-op-single="check">Check</button>'
                    . '<button type="button" class="btn btn-sm" data-table-op-single="optimize" data-ops-mysql>Optimize</button>'
                    . '<button type="button" class="btn btn-sm" data-table-op-single="repair" data-ops-mysql>Repair</button>'
                    . '<button type="button" class="btn btn-sm" data-table-op-single="vacuum" data-ops-vac hidden>Vacuum</button>'
                    . '</div></div>'
                    . '<div class="card"><h3>Rename &amp; Copy Table</h3>'
                    . '<div style="display:grid;gap:0.65rem;">'
                    . '<div class="grid-toolbar" style="margin-bottom:0;">'
                    . '<input type="text" id="ops-single-rename-input" placeholder="New table name" aria-label="Rename table">'
                    . '<button type="button" class="btn btn-sm" id="ops-single-rename-btn">Rename</button>'
                    . '</div>'
                    . '<div class="grid-toolbar" style="margin-bottom:0;">'
                    . '<input type="text" id="ops-single-copy-input" placeholder="Copy target table name" aria-label="Copy table name">'
                    . '<label class="check-pill"><input type="checkbox" id="ops-single-copy-data" checked> Structure &amp; Data</label>'
                    . '<button type="button" class="btn btn-sm" id="ops-single-copy-btn">Copy Table</button>'
                    . '</div></div></div>'
                    . '<div class="card" id="ops-table-options-card" data-ops-mysql><h3>Table Options</h3>'
                    . '<div class="ops-form-grid">'
                    . '<div class="ops-form-row"><label for="ops-single-engine">Storage Engine</label>'
                    . '<input type="text" id="ops-single-engine" placeholder="e.g. InnoDB">'
                    . '<button type="button" class="btn btn-sm" id="ops-single-engine-btn">Change Engine</button></div>'
                    . '<div class="ops-form-row"><label for="ops-single-collation">Collation</label>'
                    . '<input type="text" id="ops-single-collation" placeholder="e.g. utf8mb4_unicode_ci">'
                    . '<button type="button" class="btn btn-sm" id="ops-single-collation-btn">Change Collation</button></div>'
                    . '<div class="ops-form-row"><label for="ops-single-ai">AUTO_INCREMENT</label>'
                    . '<input type="number" id="ops-single-ai" min="1" placeholder="e.g. 1">'
                    . '<button type="button" class="btn btn-sm" id="ops-single-ai-btn">Set AUTO_INCREMENT</button></div>'
                    . '</div></div>'
                    . '<div class="card" style="border-color:var(--danger-border, var(--border));"><h3 style="color:var(--danger);">Danger Zone</h3>'
                    . '<div class="grid-toolbar" style="margin-bottom:0;">'
                    . '<button type="button" class="btn btn-sm btn-soft-danger" id="ops-single-truncate-btn">Truncate Table</button>'
                    . '<button type="button" class="btn btn-sm btn-danger" id="ops-single-drop-btn">Drop Table</button>'
                    . '</div></div>'
                    . '</div></div>'
                    . '<div id="ops-db-scope">'
                    . '<div class="grid-toolbar"><h2>Operations &amp; Overview</h2>'
                    . '<div class="grid-toolbar-group" style="margin-inline-start:auto;">'
                    . '<button type="button" class="btn" id="ops-refresh-btn">Refresh</button>'
                    . '</div></div>'
                    . '<div id="ops-loading" class="loading-banner" hidden><span class="dd-spinner" aria-hidden="true"></span><span>Loading database overview…</span></div>'
                    . '<div class="grid-toolbar" id="ops-table-actions">'
                    . '<button type="button" class="btn btn-sm" data-table-op="analyze">Analyze</button>'
                    . '<button type="button" class="btn btn-sm" data-table-op="optimize" data-ops-mysql>Optimize</button>'
                    . '<button type="button" class="btn btn-sm" data-table-op="repair" data-ops-mysql>Repair</button>'
                    . '<button type="button" class="btn btn-sm" data-table-op="check">Check</button>'
                    . '<button type="button" class="btn btn-sm" data-table-op="vacuum" data-ops-vac hidden>Vacuum</button>'
                    . '<span class="toolbar-sep" aria-hidden="true"></span>'
                    . '<button type="button" class="btn btn-sm" data-table-op="rename">Rename</button>'
                    . '<button type="button" class="btn btn-sm" data-table-op="copy">Copy</button>'
                    . '<span class="toolbar-sep" aria-hidden="true"></span>'
                    . '<button type="button" class="btn btn-sm btn-soft-danger" data-table-op="truncate">Truncate</button>'
                    . '<button type="button" class="btn btn-sm btn-danger" data-table-op="drop">Drop</button>'
                    . '</div>'
                    . '<div class="table-wrap"><table class="data-grid"><thead><tr>'
                    . '<th><input type="checkbox" id="ops-select-all" aria-label="Select all tables"></th>'
                    . '<th>Table</th><th>Engine</th><th class="num-col">Rows</th><th class="num-col">Data</th><th class="num-col">Index</th><th class="num-col">Overhead</th><th>Collation</th><th>Comment</th>'
                    . '</tr></thead><tbody id="ops-overview-body"></tbody></table></div></div>';
            } elseif ($tabId === 'sql') {
                $html .= '<div class="grid-toolbar"><h2>SQL Console</h2>'
                    . '<div class="grid-toolbar-group" style="margin-inline-start:auto;">'
                    . '<button type="button" class="btn" id="sql-clear-btn">Clear</button>'
                    . '<button type="button" class="btn" id="sql-bookmark-btn">Bookmark</button>'
                    . '<button type="button" class="btn" id="sql-explain-btn">EXPLAIN</button>'
                    . '<button type="button" class="btn btn-primary" id="sql-run-btn">Run (Ctrl+Enter)</button>'
                    . '</div></div>'
                    . '<div class="editor-container">'
                    . '<div class="editor-gutter" id="sql-gutter" aria-hidden="true">1</div>'
                    . '<textarea id="sql-textarea" class="editor-textarea" spellcheck="false" aria-label="SQL Query Editor" placeholder="SELECT * FROM ... (Ctrl+Space for autocomplete, Ctrl+Enter to run)"></textarea>'
                    . '<div class="autocomplete-pop" id="sql-autocomplete" hidden></div>'
                    . '</div>'
                    . '<div id="sql-results-area" style="margin-top:0.85rem;display:grid;gap:0.75rem;"></div>'
                    . '<details class="disclosure"><summary>Query History &amp; Bookmarks</summary><div class="disclosure-body">'
                    . '<div class="sql-saved-grid">'
                    . '<section><h3>Query History</h3><div id="sql-history-list" class="sql-saved-list"></div></section>'
                    . '<section><h3>Bookmarks</h3><div id="sql-bookmarks-list" class="sql-saved-list"></div></section>'
                    . '</div></div></details>';
            } elseif ($tabId === 'import') {
                $limits = $this->config->getRuntimeLimits();
                $maxHint = 'Accepted: .sql, .sql.gz, .sql.zip · Chunked upload (server limit: ' . $this->esc((string) ($limits['upload_max_filesize_raw'] ?: 'auto')) . ')';
                $html .= '<h2>Chunked SQL Import</h2>'
                    . '<input type="file" id="import-file-input" class="sr-only" accept=".sql,.gz,.zip,.sql.gz,.sql.zip">'
                    . '<label for="import-file-input" class="upload-zone" id="import-dropzone">'
                    . '<span class="upload-zone-ico">' . $this->icon('i-upload') . '</span>'
                    . '<span class="upload-zone-title">Click to choose SQL file or drag &amp; drop</span>'
                    . '<span class="upload-zone-sub" id="import-file-meta">' . $maxHint . '</span>'
                    . '</label>'
                    . '<div class="import-options">'
                    . '<label class="check-pill"><input type="checkbox" id="import-continue-cb"> Continue on error</label>'
                    . '<label class="check-pill"><input type="checkbox" id="import-fk-cb"> Disable FK checks</label>'
                    . '<label class="check-pill"><input type="checkbox" id="import-tx-cb"> Wrap in transaction</label>'
                    . '</div>'
                    . '<div class="grid-toolbar">'
                    . '<button type="button" class="btn btn-primary" id="import-start-btn">Start Import</button>'
                    . '<button type="button" class="btn" id="import-pause-btn" hidden>Pause</button>'
                    . '<button type="button" class="btn btn-danger" id="import-abort-btn" hidden>Abort</button>'
                    . '</div>'
                    . '<div id="import-progress-box" hidden style="display:grid;gap:0.5rem;">'
                    . '<div class="grid-meta"><span id="import-phase-label">Uploading...</span><span id="import-stats-label"></span></div>'
                    . '<div class="progress-track"><div class="progress-fill" id="import-progress-fill"></div></div>'
                    . '<pre id="import-errors-pre" class="sql-preview" hidden style="white-space:pre-wrap;"></pre>'
                    . '</div>';
            } elseif ($tabId === 'export') {
                $html .= '<h2>Streaming Multi-Format Export</h2>'
                    . '<form id="export-form" method="POST" action="' . $this->esc($selfUrl) . '" style="display:grid;gap:0.85rem;max-width:680px;">'
                    . '<input type="hidden" name="action" value="export_stream">'
                    . '<input type="hidden" name="csrf_token" value="' . $this->esc($csrfToken) . '">'
                    . '<input type="hidden" name="database" id="export-db-input" value="">'
                    . '<input type="hidden" name="schema" id="export-schema-input" value="">'
                    . '<input type="hidden" name="tables" id="export-tables-input" value="[]">'
                    . '<div class="two-col">'
                    . '<div class="field"><label for="export-format">Format</label>'
                    . '<select id="export-format" name="format">'
                    . '<option value="sql">SQL</option><option value="csv">CSV</option><option value="tsv">TSV</option>'
                    . '<option value="json">JSON</option><option value="xml">XML</option><option value="yaml">YAML</option>'
                    . '<option value="markdown">Markdown</option><option value="php">PHP Array</option>'
                    . '</select></div>'
                    . '<div class="field"><label for="export-compression">Compression</label>'
                    . '<select id="export-compression" name="compression"><option value="none">None (Plain)</option><option value="gz">Gzip (.gz)</option><option value="zip">ZIP (.zip)</option></select></div>'
                    . '</div>'
                    . '<div class="export-options">'
                    . '<label class="check-pill" data-export-opt="sql"><input type="checkbox" name="structure" value="1" checked> Structure</label>'
                    . '<label class="check-pill"><input type="checkbox" name="data" value="1" checked> Data</label>'
                    . '<label class="check-pill" data-export-opt="sql"><input type="checkbox" name="drop_if_exists" value="1"> DROP IF EXISTS</label>'
                    . '<label class="check-pill" data-export-opt="csv" hidden><input type="checkbox" name="bom" value="1"> UTF-8 BOM</label>'
                    . '<label class="check-pill" data-export-opt="csv" hidden><input type="checkbox" name="formula_guard" value="1" checked> CSV Formula Guard</label>'
                    . '</div>'
                    . '<details class="disclosure" id="export-tables-disclosure"><summary>Tables (<span id="export-tables-summary">All tables</span>)</summary>'
                    . '<div class="disclosure-body">'
                    . '<div class="grid-toolbar">'
                    . '<label class="check-pill"><input type="checkbox" id="export-tables-all" checked> All tables</label>'
                    . '<input type="search" id="export-tables-filter" placeholder="Filter tables..." aria-label="Filter export tables" style="flex:1 1 160px;">'
                    . '<button type="button" class="btn btn-sm" id="export-tables-select-all">Select all</button>'
                    . '<button type="button" class="btn btn-sm" id="export-tables-select-none">None</button>'
                    . '</div>'
                    . '<div class="export-tables-list" id="export-tables-list"></div>'
                    . '</div></details>'
                    . '<div><button type="submit" class="btn btn-primary">' . $this->icon('i-download') . '<span>Download Streaming Export</span></button></div>'
                    . '</form>';
            } elseif ($tabId === 'privileges') {
                $html .= '<div class="grid-toolbar"><h2>Users &amp; Privileges</h2>'
                    . '<button type="button" class="btn" id="priv-refresh-btn" style="margin-inline-start:auto;">Refresh</button></div>'
                    . '<div id="priv-loading" class="loading-banner" hidden><span class="dd-spinner" aria-hidden="true"></span><span>Loading privileges…</span></div>'
                    . '<div id="priv-notice" class="sql-preview" hidden style="margin-bottom:0.75rem;white-space:pre-wrap;"></div>'
                    . '<form id="priv-ddl-form" class="grid-toolbar">'
                    . '<select id="priv-op" aria-label="Privilege operation"><option value="create_user">Create User</option><option value="drop_user">Drop User</option><option value="grant">Grant</option><option value="revoke">Revoke</option></select>'
                    . '<input type="text" id="priv-user" placeholder="Username" aria-label="Username" autocomplete="off" data-lpignore="true" readonly onfocus="this.removeAttribute(\'readonly\')" required>'
                    . '<input type="text" id="priv-host" value="localhost" placeholder="Host (%)" aria-label="Host" autocomplete="off">'
                    . '<input type="password" id="priv-pass" placeholder="Password (create)" aria-label="Password" autocomplete="new-password" data-lpignore="true" readonly onfocus="this.removeAttribute(\'readonly\')">'
                    . '<input type="text" id="priv-grant" value="SELECT, INSERT, UPDATE" placeholder="Privileges" aria-label="Privileges">'
                    . '<input type="text" id="priv-db" value="*" placeholder="Database (*)" aria-label="Target database">'
                    . '<button type="button" class="btn" id="priv-preview-btn">Preview DDL</button>'
                    . '<button type="submit" class="btn btn-primary">Apply</button>'
                    . '</form>'
                    . '<pre id="priv-ddl-pre" class="sql-preview" hidden style="margin-bottom:0.75rem;white-space:pre-wrap;"></pre>'
                    . '<div class="table-wrap"><table class="data-grid"><thead><tr><th>User</th><th>Host</th><th>Risk Flags</th></tr></thead><tbody id="priv-users-body"></tbody></table></div>';
            } elseif ($tabId === 'monitor') {
                $html .= '<div class="grid-toolbar"><h2>Server Monitor</h2>'
                    . '<div class="grid-toolbar-group" style="margin-inline-start:auto;">'
                    . '<button type="button" class="btn" id="mon-autorefresh-btn">Auto-refresh: Off</button>'
                    . '<button type="button" class="btn btn-primary" id="mon-refresh-btn">Refresh</button>'
                    . '</div></div>'
                    . '<div id="mon-loading" class="loading-banner" hidden><span class="dd-spinner" aria-hidden="true"></span><span>Loading server metrics…</span></div>'
                    . '<details class="disclosure" id="mon-restricted-wrap" hidden style="margin-bottom:0.75rem;"><summary class="muted" style="font-size:0.8125rem;"><span>Restricted host notices (<span id="mon-restricted-count">0</span>)</span></summary><div id="mon-restricted" class="disclosure-body muted" style="font-size:0.8125rem;white-space:pre-wrap;"></div></details>'
                    . '<div class="kpi-grid" id="mon-kpis"></div>'
                    . '<h3>Processlist</h3>'
                    . '<div class="table-wrap" style="margin-bottom:1rem;"><table class="data-grid"><thead id="mon-proc-head"></thead><tbody id="mon-proc-body"></tbody></table></div>'
                    . '<div class="grid-toolbar"><h3>Server Variables</h3>'
                    . '<input type="search" id="mon-var-filter" placeholder="Filter variables..." aria-label="Filter variables" style="margin-inline-start:auto;"></div>'
                    . '<div class="table-wrap"><table class="data-grid"><thead><tr><th>Variable</th><th>Value</th></tr></thead><tbody id="mon-vars-body"></tbody></table></div>';
            } elseif ($tabId === 'schema') {
                $html .= '<div class="grid-toolbar"><h2>Interactive Schema / ER Diagram</h2>'
                    . '<div class="grid-toolbar-group" style="margin-inline-start:auto;">'
                    . '<label class="check-pill"><input type="checkbox" id="er-show-inferred" checked> Show inferred relations</label>'
                    . '<input type="search" id="er-filter" placeholder="Filter tables..." aria-label="Filter ER tables">'
                    . '<div class="segmented" role="group" aria-label="Zoom controls">'
                    . '<button type="button" id="er-zoom-out" aria-label="Zoom out">-</button>'
                    . '<button type="button" id="er-zoom-reset" aria-label="Reset zoom">100%</button>'
                    . '<button type="button" id="er-zoom-in" aria-label="Zoom in">+</button>'
                    . '</div>'
                    . '<button type="button" class="btn btn-primary btn-sm" id="er-download-svg">Download .svg</button>'
                    . '</div></div>'
                    . '<div id="er-loading" class="loading-banner" hidden><span class="dd-spinner" aria-hidden="true"></span><span>Loading schema diagram…</span></div>'
                    . '<div class="er-viewport" id="er-viewport">'
                    . '<svg class="er-svg" id="er-svg" xmlns="http://www.w3.org/2000/svg" tabindex="0" aria-label="Entity Relationship Diagram"></svg>'
                    . '</div>';
            } elseif ($tabId === 'insert') {
                $html .= '<div class="card">'
                    . '<div class="toolbar"><h2>Insert Row</h2>'
                    . '<button type="button" class="btn btn-sm ml-auto" id="insert-tab-reload">Reload Columns</button></div>'
                    . '<div id="insert-tab-empty" class="empty-state"><h3>No table selected</h3>'
                    . '<p>Select a table from the sidebar to insert a new row.</p></div>'
                    . '<form id="insert-tab-form" class="dialog-body" enctype="multipart/form-data" hidden>'
                    . '<div id="insert-tab-fields" class="row-form-grid"></div>'
                    . '<div class="dialog-foot">'
                    . '<button type="submit" class="btn btn-primary">Insert Row</button>'
                    . '</div></form></div>';
            } else {
                $note = 'This view is not available yet.';
                $html .= '<h2>' . $this->esc($tabLabel) . '</h2>'
                    . '<div class="empty-state"><h3>' . $this->esc($tabLabel) . '</h3><p>' . $this->esc($note) . '</p></div>';
            }
            $html .= '</section>';
            $firstPanel = false;
        }
        $html .= '</main></div>';

        $html .= $this->renderConnectDialog($selfUrl, $csrfToken, $sqliteEnabled);
        $html .= $this->renderRuntimeDialog();
        if ($appAuthEnabled) {
            $html .= $this->renderChangePasswordDialog($selfUrl, $csrfToken);
        }
        $html .= $this->renderConfirmDialog();
        $html .= '<div class="row-menu" id="row-context-menu" role="menu" hidden>'
            . '<button type="button" role="menuitem" data-row-action="inspect">' . $this->icon('i-expand') . '<span>Inspect / Edit Cell</span></button>'
            . '<button type="button" role="menuitem" data-row-action="edit">' . $this->icon('i-edit') . '<span>Edit row</span></button>'
            . '<button type="button" role="menuitem" data-row-action="clone">' . $this->icon('i-copy') . '<span>Clone as new</span></button>'
            . '<button type="button" role="menuitem" data-row-action="copy">' . $this->icon('i-code') . '<span>Copy row JSON</span></button>'
            . '<hr class="menu-sep">'
            . '<button type="button" role="menuitem" class="danger" data-row-action="delete">' . $this->icon('i-trash') . '<span>Delete row</span></button>'
            . '</div>'
            . '<div class="row-menu" id="overview-context-menu" role="menu" hidden>'
            . '<button type="button" role="menuitem" data-overview-action="browse">' . $this->icon('i-table') . '<span>Browse Data</span></button>'
            . '<button type="button" role="menuitem" data-overview-action="structure">' . $this->icon('i-sliders') . '<span>Structure</span></button>'
            . '<button type="button" role="menuitem" data-overview-action="insert">' . $this->icon('i-plus') . '<span>Insert Row</span></button>'
            . '<hr class="menu-sep">'
            . '<button type="button" role="menuitem" data-overview-action="export">' . $this->icon('i-download') . '<span>Export</span></button>'
            . '<button type="button" role="menuitem" data-overview-action="optimize">' . $this->icon('i-refresh') . '<span>Optimize</span></button>'
            . '<hr class="menu-sep">'
            . '<button type="button" role="menuitem" class="danger" data-overview-action="truncate">' . $this->icon('i-alert') . '<span>Truncate</span></button>'
            . '<button type="button" role="menuitem" class="danger" data-overview-action="drop">' . $this->icon('i-trash') . '<span>Drop</span></button>'
            . '</div>'
            . '<dialog id="row-crud-dialog" class="sheet-mobile" aria-labelledby="row-crud-title">'
            . '<div class="dialog-head"><h3 id="row-crud-title">Insert Row</h3>'
            . '<button type="button" class="btn btn-icon" data-close-dialog="row-crud-dialog" aria-label="Close">' . $this->icon('i-x') . '</button></div>'
            . '<form id="row-crud-form" class="dialog-body" enctype="multipart/form-data">'
            . '<div id="row-crud-fields" class="row-form-grid"></div>'
            . '</form>'
            . '<div class="modal-footer">'
            . '<button type="button" class="btn" data-close-dialog="row-crud-dialog">Cancel</button>'
            . '<button type="submit" form="row-crud-form" class="btn btn-primary" id="row-crud-submit">Save Row</button>'
            . '</div></dialog>'
            . '<dialog id="cell-inspector-dialog" class="dialog-drawer" aria-labelledby="cell-inspector-title">'
            . '<div class="dialog-head"><h3 id="cell-inspector-title">Cell Inspector</h3>'
            . '<button type="button" class="btn btn-icon" data-close-dialog="cell-inspector-dialog" aria-label="Close Cell Inspector">' . $this->icon('i-x') . '</button></div>'
            . '<div class="dialog-body">'
            . '<div class="cell-meta-bar" id="cell-inspector-meta"></div>'
            . '<div class="cell-toolbar" id="cell-inspector-toolbar">'
            . '<span class="badge" id="cell-inspector-format-badge">Text</span>'
            . '<button type="button" class="btn btn-sm" id="cell-inspector-copy">' . $this->icon('i-copy') . '<span>Copy</span></button>'
            . '<button type="button" class="btn btn-sm" id="cell-inspector-format" hidden>Format JSON</button>'
            . '<button type="button" class="btn btn-sm" id="cell-inspector-minify" hidden>Minify</button>'
            . '<button type="button" class="btn btn-sm btn-active" id="cell-inspector-wrap" aria-pressed="true">Wrap</button>'
            . '<button type="button" class="btn btn-sm" id="cell-inspector-null" hidden>Set NULL</button>'
            . '<button type="button" class="btn btn-sm" id="cell-inspector-download" hidden>Download BLOB</button>'
            . '</div>'
            . '<textarea id="cell-inspector-editor" class="cell-editor-area" spellcheck="false" aria-label="Cell value"></textarea>'
            . '<pre id="cell-inspector-pre" hidden style="max-height:60dvh;overflow:auto;background:var(--surface-2);padding:0.75rem;border-radius:var(--radius-sm);font-size:0.8125rem;white-space:pre-wrap;word-break:break-word;margin:0;"></pre>'
            . '</div>'
            . '<div class="modal-footer">'
            . '<button type="button" class="btn" data-close-dialog="cell-inspector-dialog">Close</button>'
            . '<button type="button" class="btn btn-primary" id="cell-inspector-save" hidden>Save</button>'
            . '</div></dialog>'
            . '<dialog id="bulk-edit-dialog" class="sheet-mobile" aria-labelledby="bulk-edit-title">'
            . '<div class="dialog-head"><h3 id="bulk-edit-title">Bulk Update Selected Rows</h3>'
            . '<button type="button" class="btn btn-icon" data-close-dialog="bulk-edit-dialog" aria-label="Close">' . $this->icon('i-x') . '</button></div>'
            . '<form id="bulk-edit-form" class="dialog-body">'
            . '<div class="field"><label for="bulk-edit-col">Column</label><select id="bulk-edit-col"></select></div>'
            . '<div class="field"><label for="bulk-edit-val">New Value</label><input id="bulk-edit-val" type="text"></div>'
            . '<div class="field"><label><input type="checkbox" id="bulk-edit-null"> Set to NULL</label></div>'
            . '</form>'
            . '<div class="modal-footer">'
            . '<button type="button" class="btn" data-close-dialog="bulk-edit-dialog">Cancel</button>'
            . '<button type="submit" form="bulk-edit-form" class="btn btn-primary">Apply to Selected</button>'
            . '</div></dialog>'
            . '<dialog id="create-db-dialog" class="sheet-mobile" aria-labelledby="create-db-title">'
            . '<div class="dialog-head"><h3 id="create-db-title">Create Database</h3>'
            . '<button type="button" class="btn btn-icon" data-close-dialog="create-db-dialog" aria-label="Close">' . $this->icon('i-x') . '</button></div>'
            . '<form id="create-db-form" class="dialog-body">'
            . '<div class="field"><label for="create-db-name">Database name</label><input id="create-db-name" type="text" placeholder="e.g. app_db or data.sqlite" required></div>'
            . '<div class="field"><label for="create-db-charset">Charset / Encoding (optional)</label><input id="create-db-charset" type="text" placeholder="e.g. utf8mb4"></div>'
            . '</form>'
            . '<div class="modal-footer">'
            . '<button type="button" class="btn" data-close-dialog="create-db-dialog">Cancel</button>'
            . '<button type="submit" form="create-db-form" class="btn btn-primary">Create Database</button>'
            . '</div></dialog>'
            . '<dialog id="drop-db-dialog" class="sheet-mobile" aria-labelledby="drop-db-title">'
            . '<div class="dialog-head"><h3 id="drop-db-title">Confirm Drop Database</h3>'
            . '<button type="button" class="btn btn-icon" data-close-dialog="drop-db-dialog" aria-label="Close">' . $this->icon('i-x') . '</button></div>'
            . '<form id="drop-db-form" class="dialog-body">'
            . '<p>Type the exact database name <strong id="drop-db-target"></strong> to permanently drop it.</p>'
            . '<div class="field"><label for="drop-db-confirm-input">Database name</label><input id="drop-db-confirm-input" type="text" required></div>'
            . '</form>'
            . '<div class="modal-footer">'
            . '<button type="button" class="btn" data-close-dialog="drop-db-dialog">Cancel</button>'
            . '<button type="submit" form="drop-db-form" class="btn btn-danger">Drop Database</button>'
            . '</div></dialog>'
            . '<dialog id="table-op-name-dialog" class="sheet-mobile" aria-labelledby="table-op-name-title">'
            . '<div class="dialog-head"><h3 id="table-op-name-title">Target Table Name</h3>'
            . '<button type="button" class="btn btn-icon" data-close-dialog="table-op-name-dialog" aria-label="Close">' . $this->icon('i-x') . '</button></div>'
            . '<form id="table-op-name-form" class="dialog-body">'
            . '<div class="field"><label for="table-op-new-name">New table name</label><input id="table-op-new-name" type="text" required></div>'
            . '<div class="field" id="table-op-with-data-wrap"><label><input type="checkbox" id="table-op-with-data" checked> Copy data rows</label></div>'
            . '</form>'
            . '<div class="modal-footer">'
            . '<button type="button" class="btn" data-close-dialog="table-op-name-dialog">Cancel</button>'
            . '<button type="submit" form="table-op-name-form" class="btn btn-primary">Confirm</button>'
            . '</div></dialog>';
        return $html;
    }

    /**
     * @param array $profile
     */
    private function profileDisplayLabel(array $profile, string $connectionId): string
    {
        $label = trim((string) ($profile['label'] ?? ''));
        if ($label !== '') {
            return $label;
        }
        $database = trim((string) ($profile['database'] ?? ''));
        if ($database !== '') {
            return $database;
        }
        $host = trim((string) ($profile['host'] ?? ''));
        if ($host !== '') {
            return $host;
        }
        $engine = trim((string) ($profile['engine'] ?? ''));
        if ($engine !== '') {
            return $engine;
        }
        return $connectionId !== '' ? $connectionId : 'Connection';
    }

    private function renderConnectDialog(string $selfUrl, string $csrfToken, bool $sqliteEnabled): string
    {
        $segHtml = '<button type="button" data-engine-seg="mysql" aria-pressed="true">MySQL / MariaDB</button>'
            . '<button type="button" data-engine-seg="postgresql" aria-pressed="false">PostgreSQL</button>';
        if ($sqliteEnabled) {
            $segHtml .= '<button type="button" data-engine-seg="sqlite" aria-pressed="false">SQLite 3</button>';
        }
        $html = '<dialog id="connect-dialog" class="sheet-mobile" aria-labelledby="connect-title">'
            . '<div class="dialog-head"><h2 id="connect-title">Connect to Database</h2>'
            . '<button type="button" class="btn btn-icon" data-close-dialog="connect-dialog" aria-label="Close connection dialog">' . $this->icon('i-x') . '</button></div>'
            . '<div class="dialog-body">'
            . '<p class="form-error" id="connect-error" role="alert" hidden></p>'
            . '<form id="connect-form" method="post" action="' . $this->esc($selfUrl) . '" class="form-grid">'
            . '<input type="hidden" name="action" value="connect">'
            . '<input type="hidden" name="csrf_token" value="' . $this->esc($csrfToken) . '">'
            . '<input type="hidden" id="conn-engine" name="engine" value="mysql">'
            . '<div class="field"><label for="preset-select">Saved presets (this device)</label>'
            . '<div class="password-row" style="gap:6px;"><select id="preset-select" name="preset_select"><option value="">Select a saved preset…</option></select>'
            . '<button type="button" class="btn btn-icon danger-hover" id="preset-delete" title="Delete selected preset" aria-label="Delete selected preset" disabled>' . $this->icon('i-trash') . '</button></div>'
            . '</div>'
            . '<div class="field"><span class="field-label" style="font-size:12px;font-weight:500;color:var(--muted);">Engine</span>'
            . '<div class="segmented segmented-full" id="conn-engine-seg" role="group" aria-label="Database engine">' . $segHtml . '</div></div>'
            . '<div class="two-col" data-conn-group="server">'
            . '<div class="field"><label for="conn-host">Host</label>'
            . '<input id="conn-host" type="text" name="host" value="localhost" placeholder="localhost" autocomplete="off"></div>'
            . '<div class="field"><label for="conn-port">Port</label>'
            . '<input id="conn-port" type="number" name="port" min="0" max="65535" inputmode="numeric" placeholder="3306"></div>'
            . '</div>'
            . '<div class="field"><label for="conn-database" id="conn-database-label">Database (optional)</label>'
            . '<input id="conn-database" type="text" name="database" placeholder="Leave blank to pick after connecting" autocomplete="off"></div>'
            . '<div class="field" id="sqlite-browse-field" hidden><span class="hint" id="sqlite-browse-status">Browse files inside the SQLite root, or type a new .sqlite file name to create it.</span>'
            . '<button type="button" class="btn btn-sm" id="sqlite-browse-btn">' . $this->icon('i-folder') . '<span>Browse SQLite files</span></button>'
            . '<div id="sqlite-browse-list" class="browse-list" aria-live="polite"></div></div>'
            . '<div class="two-col" data-conn-group="server">'
            . '<div class="field"><label for="conn-username">Username</label>'
            . '<input id="conn-username" type="text" name="username" autocomplete="off" data-lpignore="true" data-1p-ignore="true" readonly onfocus="this.removeAttribute(\'readonly\')"></div>'
            . '<div class="field"><label for="conn-password">Password</label>'
            . '<div class="password-row"><input id="conn-password" type="password" name="password" autocomplete="new-password" data-lpignore="true" data-1p-ignore="true" readonly onfocus="this.removeAttribute(\'readonly\')">'
            . '<button type="button" class="icon-btn" data-password-toggle data-target="conn-password" aria-label="Show password" aria-pressed="false">'
            . '<span data-pw-state="hidden">' . $this->icon('i-eye') . '</span><span data-pw-state="shown" hidden>' . $this->icon('i-eye-off') . '</span>'
            . '</button></div></div>'
            . '</div>'
            . '<details class="disclosure" id="conn-advanced">'
            . '<summary>Advanced options (Socket, SSL, Label)</summary>'
            . '<div class="disclosure-body form-grid">'
            . '<div class="field" data-conn-group="server"><label for="conn-socket">Unix socket</label>'
            . '<input id="conn-socket" type="text" name="socket" placeholder="/run/mysqld/mysqld.sock" autocomplete="off" list="socket-hints">'
            . '<datalist id="socket-hints"><option value="/run/mysqld/mysqld.sock"></option><option value="/var/run/mysqld/mysqld.sock"></option></datalist></div>'
            . '<div class="field" data-conn-group="pg" hidden><label for="conn-schema">Schema</label>'
            . '<input id="conn-schema" type="text" name="schema" placeholder="public" autocomplete="off"></div>'
            . '<div class="field"><label for="conn-label">Profile label</label>'
            . '<input id="conn-label" type="text" name="label" placeholder="e.g. Production" autocomplete="off"></div>'
            . '<div class="check-row" data-conn-group="server"><input id="conn-ssl" type="checkbox" name="ssl" value="1">'
            . '<label for="conn-ssl">Use SSL/TLS</label></div>'
            . '<div class="field" data-conn-group="pg" hidden><label for="conn-sslmode">SSL mode</label>'
            . '<select id="conn-sslmode" name="sslmode"><option value="prefer">Prefer</option><option value="require">Require</option><option value="disable">Disable</option><option value="verify-full">Verify full</option></select></div>'
            . '<div class="field" id="conn-sslca-wrap" data-conn-group="server" hidden><label for="conn-sslca">SSL CA path (optional)</label>'
            . '<input id="conn-sslca" type="text" name="ssl_ca" placeholder="/etc/ssl/certs/ca.pem" autocomplete="off"></div>'
            . '</div></details>'
            . '<div class="check-row"><input id="conn-save-preset" type="checkbox" name="save_preset" value="1" checked>'
            . '<label for="conn-save-preset">Save non-sensitive preset on this device</label></div>'
            . '</form></div>'
            . '<div class="modal-footer">'
            . '<button type="button" class="btn" data-close-dialog="connect-dialog">Cancel</button>'
            . '<button type="submit" form="connect-form" class="btn btn-primary" id="connect-submit">Connect</button>'
            . '</div></dialog>';
        return $html;
    }

    private function renderRuntimeDialog(): string
    {
        $html = '<dialog id="runtime-dialog" class="dialog-drawer" aria-labelledby="runtime-title">'
            . '<div class="dialog-head"><h2 id="runtime-title">Server &amp; PHP Environment</h2>'
            . '<button type="button" class="btn btn-icon" data-close-dialog="runtime-dialog" aria-label="Close runtime info">' . $this->icon('i-x') . '</button></div>'
            . '<div class="dialog-body"><div id="runtime-content" role="status"><p class="muted">Loading runtime information…</p></div></div>'
            . '</dialog>';
        return $html;
    }

    private function renderChangePasswordDialog(string $selfUrl, string $csrfToken): string
    {
        $html = '<dialog id="change-password-dialog" class="sheet-mobile" aria-labelledby="change-password-title">'
            . '<div class="dialog-head"><h2 id="change-password-title">Change Password</h2>'
            . '<button type="button" class="btn btn-icon" data-close-dialog="change-password-dialog" aria-label="Close change password dialog">' . $this->icon('i-x') . '</button></div>'
            . '<div class="dialog-body">'
            . '<p class="form-error" id="change-password-error" role="alert" hidden></p>'
            . '<form id="change-password-form" method="post" action="' . $this->esc($selfUrl) . '" class="form-grid">'
            . '<input type="hidden" name="action" value="change_password">'
            . '<input type="hidden" name="csrf_token" value="' . $this->esc($csrfToken) . '">'
            . '<input type="text" name="username" autocomplete="username" value="datadock-admin" class="sr-only" tabindex="-1" aria-hidden="true">';
        $fields = [
            ['cp-current', 'Current password', 'current_password'],
            ['cp-new', 'New password', 'new_password'],
            ['cp-confirm', 'Confirm new password', 'confirm'],
        ];
        foreach ($fields as $field) {
            $html .= '<div class="field"><label for="' . $this->esc($field[0]) . '">' . $this->esc($field[1]) . '</label>'
                . '<div class="password-row"><input id="' . $this->esc($field[0]) . '" type="password" name="' . $this->esc($field[2]) . '" minlength="8" required autocomplete="current-password">'
                . '<button type="button" class="icon-btn" data-password-toggle data-target="' . $this->esc($field[0]) . '" aria-label="Show password" aria-pressed="false">'
                . '<span data-pw-state="hidden">' . $this->icon('i-eye') . '</span><span data-pw-state="shown" hidden>' . $this->icon('i-eye-off') . '</span>'
                . '</button></div></div>';
        }
        $html .= '</form></div>'
            . '<div class="modal-footer">'
            . '<button type="button" class="btn" data-close-dialog="change-password-dialog">Cancel</button>'
            . '<button type="submit" form="change-password-form" class="btn btn-primary" id="change-password-submit">Change password</button>'
            . '</div></dialog>';
        return $html;
    }

    private function renderConfirmDialog(): string
    {
        $html = '<dialog id="confirm-dialog" class="sheet-mobile" aria-labelledby="confirm-title">'
            . '<div class="dialog-head"><h2 id="confirm-title">Confirm</h2>'
            . '<button type="button" class="btn btn-icon" id="confirm-close" aria-label="Cancel confirmation">' . $this->icon('i-x') . '</button></div>'
            . '<div class="dialog-body"><p id="confirm-message" style="margin:0"></p></div>'
            . '<div class="modal-footer">'
            . '<button type="button" class="btn" id="confirm-cancel">Cancel</button>'
            . '<button type="button" class="btn btn-danger" id="confirm-ok">Confirm</button>'
            . '</div></dialog>';
        return $html;
    }

    private function renderJs(): string
    {
        $js = <<<'JS'
(function () {
  'use strict';

  function metaContent(name) {
    var meta = document.querySelector('meta[name="' + name + '"]');
    return meta ? meta.getAttribute('content') || '' : '';
  }

  function syncVisualViewport() {
    var h = (window.visualViewport && window.visualViewport.height) ? window.visualViewport.height : window.innerHeight;
    if (h > 0) {
      document.documentElement.style.setProperty('--vvh', h + 'px');
    }
  }
  syncVisualViewport();
  if (window.visualViewport) {
    window.visualViewport.addEventListener('resize', syncVisualViewport);
  }
  window.addEventListener('resize', syncVisualViewport);

  var selfUrl = metaContent('datadock-self-url') || window.location.pathname;
  var csrfToken = metaContent('csrf-token');

  function byId(id) {
    return document.getElementById(id);
  }

  function closeAllPopovers(exceptEl) {
    var target = exceptEl || null;
    var crumbPop = byId('crumb-popover');
    if (crumbPop && crumbPop !== target && !crumbPop.hidden) {
      crumbPop.hidden = true;
      var cb = byId('crumb-switcher-btn');
      if (cb) cb.setAttribute('aria-expanded', 'false');
    }
    document.querySelectorAll('.col-vis-pop').forEach(function (el) {
      if (el !== target && !el.hidden) {
        el.hidden = true;
        if (el.id === 'grid-colvis-pop' && byId('grid-colvis-btn')) {
          byId('grid-colvis-btn').setAttribute('aria-expanded', 'false');
        }
      }
    });
    document.querySelectorAll('.row-menu').forEach(function (el) {
      if (el !== target && !el.hidden) {
        el.hidden = true;
      }
    });
    var accMenu = byId('account-menu');
    if (accMenu && accMenu !== target && !accMenu.hidden) {
      accMenu.hidden = true;
      var ab = byId('account-btn');
      if (ab) ab.setAttribute('aria-expanded', 'false');
    }
    document.querySelectorAll('.autocomplete-pop').forEach(function (el) {
      if (el !== target && !el.hidden) {
        el.hidden = true;
      }
    });
    var secTools = byId('secondary-tools');
    if (secTools && secTools !== target && secTools.classList.contains('open')) {
      secTools.classList.remove('open');
      if (byId('btn-more')) byId('btn-more').setAttribute('aria-expanded', 'false');
    }
  }
  document.addEventListener('pointerdown', function (event) {
    if (!event.target.closest('#crumb-wrap, .col-vis-menu, .row-menu, .account-wrap, .autocomplete-pop, [data-row-menu], #btn-more, #secondary-tools')) {
      closeAllPopovers(null);
    }
  });
  var btnMore = byId('btn-more');
  var secTools = byId('secondary-tools');
  if (btnMore && secTools) {
    btnMore.addEventListener('click', function () {
      var opening = !secTools.classList.contains('open');
      if (opening) closeAllPopovers(secTools);
      secTools.classList.toggle('open', opening);
      btnMore.setAttribute('aria-expanded', opening ? 'true' : 'false');
    });
    secTools.addEventListener('click', function (ev) {
      if (ev.target.closest('button') && !ev.target.closest('#account-btn')) {
        secTools.classList.remove('open');
        btnMore.setAttribute('aria-expanded', 'false');
      }
    });
  }

  function getActiveConnId() {
    var pop = byId('crumb-popover');
    return pop ? (pop.dataset.activeConn || '') : '';
  }

  function getActiveDbName() {
    var pop = byId('crumb-popover');
    return pop ? (pop.dataset.currentDatabase || '') : '';
  }

  function getActiveConnLabel() {
    var activeItem = document.querySelector('[data-crumb-conn][aria-current="true"]');
    if (activeItem) {
      var firstSpan = activeItem.querySelector('span');
      return firstSpan ? firstSpan.textContent : activeItem.textContent;
    }
    return '';
  }

  function updateCrumbPill() {
    var pill = byId('crumb-pill-text');
    if (!pill) return;
    var cid = getActiveConnId();
    if (!cid) {
      pill.textContent = 'Not connected';
      return;
    }
    var label = getActiveConnLabel() || cid;
    var db = getActiveDbName();
    pill.textContent = db ? (label + ' / ' + db) : (label + ' / Select database');
  }

  function updateDocumentTitle(table, db) {
    var t = table || '';
    var d = db || getActiveDbName();
    if (d && t) {
      document.title = 'DataDock \u2014 ' + d + ' / ' + t;
    } else if (d) {
      document.title = 'DataDock \u2014 ' + d;
    } else if (t) {
      document.title = 'DataDock \u2014 ' + t;
    } else {
      document.title = 'DataDock';
    }
  }

  function syncWorkspaceAvailability() {
    var hasConn = !!getActiveConnId();
    var hasDb = !!getActiveDbName();
    document.querySelectorAll('[data-view-tab], [data-table-tab]').forEach(function (tab) {
      var id = tab.getAttribute('data-view-tab') || tab.getAttribute('data-table-tab');
      if (id === 'browse') return;
      var allowNoDb = (id === 'operations');
      tab.disabled = !hasConn || (!hasDb && !allowNoDb);
    });
    document.querySelectorAll('[data-open-view]').forEach(function (btn) {
      btn.disabled = !hasConn || !hasDb;
    });
    if (byId('topbar-sql-btn')) byId('topbar-sql-btn').disabled = !hasConn || !hasDb;
    if (byId('topbar-monitor-btn')) byId('topbar-monitor-btn').disabled = !hasConn;
    if (byId('topbar-privileges-btn')) byId('topbar-privileges-btn').disabled = !hasConn;
    if (byId('crumb-switcher-btn')) byId('crumb-switcher-btn').classList.toggle('needs-db-highlight', hasConn && !hasDb);
    if (byId('quick-filter')) byId('quick-filter').disabled = !hasConn || !hasDb;
    if (byId('reload-objects-btn')) byId('reload-objects-btn').disabled = !hasConn || !hasDb;
    if (byId('sidebar-new-table-btn')) byId('sidebar-new-table-btn').disabled = !hasConn || !hasDb;
    if (byId('overview-new-table-btn')) byId('overview-new-table-btn').disabled = !hasConn || !hasDb;
    if (hasConn && !hasDb) {
      document.querySelectorAll('[data-tree-empty]').forEach(function (el) {
        el.hidden = false;
        el.textContent = 'Select a database first.';
      });
      var detail = byId('browse-detail');
      if (detail) detail.textContent = 'Select a database from the switcher above (or create one in Operations) to get started.';
    }
  }
  syncWorkspaceAvailability();

  function showErrorRegion(region, message) {
    if (!region) {
      return;
    }
    region.textContent = message || '';
    region.hidden = !message;
  }

  function showPopoverContainer(container) {
    if (!container || typeof container.showPopover !== 'function') {
      return;
    }
    try {
      if (!container.matches(':popover-open')) {
        container.showPopover();
      }
    } catch (error) {
      container.style.display = 'flex';
    }
  }

  function hidePopoverContainer(container) {
    if (!container || typeof container.hidePopover !== 'function') {
      return;
    }
    try {
      container.hidePopover();
    } catch (error) {
      container.style.display = '';
    }
  }

  function toast(message, kind) {
    var container = byId('toasts');
    if (!container) {
      return;
    }
    var item = document.createElement('div');
    item.className = 'toast';
    item.setAttribute('role', 'status');
    var isErr = kind === 'error';
    item.dataset.kind = isErr ? 'error' : 'ok';
    var ico = document.createElement('span');
    ico.className = 'toast-ico';
    ico.setAttribute('aria-hidden', 'true');
    ico.innerHTML = isErr
      ? '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>'
      : '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>';
    var text = document.createElement('span');
    text.className = 'toast-msg';
    text.textContent = message;
    var closeButton = document.createElement('button');
    closeButton.type = 'button';
    closeButton.className = 'toast-x';
    closeButton.setAttribute('aria-label', 'Dismiss notification');
    closeButton.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>';
    item.appendChild(ico);
    item.appendChild(text);
    item.appendChild(closeButton);
    container.appendChild(item);
    showPopoverContainer(container);
    function dismiss() {
      if (item.parentNode) {
        item.parentNode.removeChild(item);
      }
      if (container.children.length === 0) {
        hidePopoverContainer(container);
      }
    }
    closeButton.addEventListener('click', dismiss);
    if (item.dataset.kind !== 'error') {
      window.setTimeout(dismiss, 5000);
    }
  }
  function showToast(message, kind) {
    toast(message, kind === 'error' ? 'error' : 'ok');
  }

  function parseResponse(response) {
    return response.json().catch(function () {
      return { ok: false, error: 'Unexpected server response.' };
    });
  }

  function apiPost(action, fields) {
    var body = new FormData();
    body.set('action', action);
    body.set('csrf_token', csrfToken);
    Object.keys(fields || {}).forEach(function (key) {
      body.set(key, fields[key]);
    });
    return fetch(selfUrl, {
      method: 'POST',
      body: body,
      credentials: 'same-origin',
      headers: { Accept: 'application/json' }
    }).then(function (response) {
      return parseResponse(response).then(function (data) {
        if (!response.ok || !data.ok) {
          var error = new Error(data.error || 'Request failed.');
          error.status = response.status;
          error.data = data;
          throw error;
        }
        if (data.csrf_token) {
          csrfToken = data.csrf_token;
        }
        return data;
      });
    });
  }

  function apiPostForm(form) {
    var body = new FormData(form);
    if (!body.get('csrf_token')) {
      body.set('csrf_token', csrfToken);
    }
    return fetch(selfUrl, {
      method: 'POST',
      body: body,
      credentials: 'same-origin',
      headers: { Accept: 'application/json' }
    }).then(function (response) {
      return parseResponse(response).then(function (data) {
        if (!response.ok || !data.ok) {
          var error = new Error(data.error || 'Request failed.');
          error.status = response.status;
          error.data = data;
          throw error;
        }
        if (data.csrf_token) {
          csrfToken = data.csrf_token;
        }
        return data;
      });
    });
  }

  function setBusy(button, busy, busyText) {
    if (!button) {
      return;
    }
    if (busy) {
      button.dataset.originalText = button.textContent;
      button.disabled = true;
      button.textContent = busyText || 'Please wait…';
    } else {
      button.disabled = false;
      if (button.dataset.originalText) {
        button.textContent = button.dataset.originalText;
      }
    }
  }

  function reloadWithNotice(message) {
    try {
      window.sessionStorage.setItem('datadock_notice', message);
    } catch (error) {}
    window.location.reload();
  }

  function resolveEffectiveTheme() {
    var current = document.documentElement.dataset.theme || 'auto';
    if (current === 'light' || current === 'dark') {
      return current;
    }
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function syncThemeButtons() {
    var effective = resolveEffectiveTheme();
    var nextLabel = effective === 'dark' ? 'Switch to light theme' : 'Switch to dark theme';
    var iconHref = effective === 'dark' ? '#i-sun' : '#i-moon';
    document.querySelectorAll('[data-theme-toggle]').forEach(function (button) {
      button.setAttribute('aria-label', nextLabel);
      button.setAttribute('title', nextLabel);
      var use = button.querySelector('use');
      if (use) {
        use.setAttribute('href', iconHref);
      }
    });
    var lightMeta = document.querySelector('meta[data-theme-meta="light"]');
    var darkMeta = document.querySelector('meta[data-theme-meta="dark"]');
    var themeSetting = document.documentElement.dataset.theme || 'auto';
    if (lightMeta && darkMeta) {
      if (themeSetting === 'light') {
        lightMeta.setAttribute('content', '#f6f7f9');
        darkMeta.setAttribute('content', '#f6f7f9');
      } else if (themeSetting === 'dark') {
        lightMeta.setAttribute('content', '#0c0e11');
        darkMeta.setAttribute('content', '#0c0e11');
      } else {
        lightMeta.setAttribute('content', '#f6f7f9');
        darkMeta.setAttribute('content', '#0c0e11');
      }
    }
  }

  document.querySelectorAll('[data-theme-toggle]').forEach(function (button) {
    button.addEventListener('click', function () {
      var effective = resolveEffectiveTheme();
      var next = effective === 'dark' ? 'light' : 'dark';
      document.documentElement.dataset.theme = next;
      try {
        localStorage.setItem('dd_theme', next);
      } catch (error) {}
      syncThemeButtons();
    });
  });
  syncThemeButtons();

  document.querySelectorAll('[data-password-toggle]').forEach(function (button) {
    button.addEventListener('click', function () {
      var input = byId(button.getAttribute('data-target') || '');
      if (!input) {
        return;
      }
      var showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      button.setAttribute('aria-pressed', showing ? 'false' : 'true');
      button.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
      button.querySelectorAll('[data-pw-state]').forEach(function (span) {
        if (showing) {
          span.hidden = span.getAttribute('data-pw-state') !== 'hidden';
        } else {
          span.hidden = span.getAttribute('data-pw-state') !== 'shown';
        }
      });
    });
  });

  var authForm = byId('auth-form');
  if (authForm) {
    authForm.addEventListener('submit', function (event) {
      event.preventDefault();
      var submit = byId('auth-submit');
      var errorRegion = byId('auth-error');
      showErrorRegion(errorRegion, '');
      setBusy(submit, true, 'Please wait…');
      apiPostForm(authForm).then(function () {
        window.location.reload();
      }).catch(function (error) {
        setBusy(submit, false);
        showErrorRegion(errorRegion, error.message);
        var password = byId('dd-pw');
        if (password) {
          password.setAttribute('aria-invalid', 'true');
          password.focus();
          password.select();
        }
      });
    });
  }

  try {
    var notice = window.sessionStorage.getItem('datadock_notice');
    if (notice) {
      window.sessionStorage.removeItem('datadock_notice');
      toast(notice, 'ok');
    }
  } catch (error) {}

  var sidebar = byId('sidebar');
  var shell = byId('shell');
  var scrim = byId('sidebar-scrim');
  var sidebarToggle = byId('sidebar-toggle');
  var sidebarCollapse = byId('sidebar-collapse');
  var sidebarClose = byId('sidebar-close');
  var lastSidebarTrigger = null;

  function isMobileLayout() {
    return window.matchMedia('(max-width: 47.99rem)').matches;
  }

  function syncSidebarInert() {
    if (!sidebar || !('inert' in sidebar)) {
      return;
    }
    sidebar.inert = isMobileLayout() && !sidebar.classList.contains('open');
  }

  function openMobileSidebar() {
    if (!sidebar) {
      return;
    }
    lastSidebarTrigger = document.activeElement;
    sidebar.classList.add('open');
    syncSidebarInert();
    if (scrim) {
      scrim.hidden = false;
    }
    if (sidebarToggle) {
      sidebarToggle.setAttribute('aria-expanded', 'true');
      sidebarToggle.setAttribute('aria-label', 'Close navigation');
    }
    if (sidebarClose) {
      sidebarClose.setAttribute('aria-expanded', 'true');
      sidebarClose.focus();
    }
  }

  function closeMobileSidebar(restoreFocus) {
    if (!sidebar) {
      return;
    }
    var wasOpen = sidebar.classList.contains('open');
    sidebar.classList.remove('open');
    syncSidebarInert();
    if (scrim) {
      scrim.hidden = true;
    }
    if (sidebarToggle) {
      sidebarToggle.setAttribute('aria-expanded', 'false');
      sidebarToggle.setAttribute('aria-label', 'Open navigation');
    }
    if (wasOpen && restoreFocus && lastSidebarTrigger && typeof lastSidebarTrigger.focus === 'function') {
      lastSidebarTrigger.focus();
    }
  }

  if (sidebarToggle) {
    sidebarToggle.addEventListener('click', function () {
      if (!isMobileLayout()) {
        return;
      }
      if (sidebar.classList.contains('open')) {
        closeMobileSidebar(true);
      } else {
        openMobileSidebar();
      }
    });
  }

  if (sidebarClose) {
    sidebarClose.addEventListener('click', function () {
      closeMobileSidebar(true);
    });
  }

  if (scrim) {
    scrim.addEventListener('click', function () {
      closeMobileSidebar(true);
    });
  }

  function setSidebarCollapsed(collapsed) {
    if (!shell) return;
    shell.classList.toggle('sidebar-collapsed', !!collapsed);
    if (sidebarCollapse) {
      sidebarCollapse.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
      sidebarCollapse.setAttribute('aria-label', collapsed ? 'Expand sidebar' : 'Collapse sidebar');
      sidebarCollapse.setAttribute('title', collapsed ? 'Expand sidebar' : 'Collapse sidebar');
    }
  }
  if (sidebarCollapse && shell) {
    sidebarCollapse.addEventListener('click', function () {
      setSidebarCollapsed(!shell.classList.contains('sidebar-collapsed'));
    });
  }

  syncSidebarInert();
  var wasMobile = isMobileLayout();
  window.addEventListener('resize', function () {
    var nowMobile = isMobileLayout();
    if (nowMobile === wasMobile) {
      return;
    }
    wasMobile = nowMobile;
    if (nowMobile) {
      setSidebarCollapsed(false);
      syncSidebarInert();
    } else {
      closeMobileSidebar(false);
    }
  });

  var accountButton = byId('account-btn');
  var accountMenu = byId('account-menu');
  function closeAccountMenu(restoreFocus) {
    if (!accountMenu || accountMenu.hidden) {
      return;
    }
    accountMenu.hidden = true;
    if (accountButton) {
      accountButton.setAttribute('aria-expanded', 'false');
    }
    if (restoreFocus && accountButton) {
      accountButton.focus();
    }
  }
  function openAccountMenu(focusItem) {
    if (!accountMenu) {
      return;
    }
    closeAllPopovers(accountMenu);
    accountMenu.hidden = false;
    if (accountButton) {
      accountButton.setAttribute('aria-expanded', 'true');
    }
    if (focusItem) {
      var first = accountMenu.querySelector('[role="menuitem"]');
      if (first) {
        first.focus();
      }
    }
  }
  if (accountButton && accountMenu) {
    accountButton.addEventListener('click', function () {
      if (accountMenu.hidden) {
        openAccountMenu(false);
      } else {
        closeAccountMenu(false);
      }
    });
    accountMenu.addEventListener('keydown', function (event) {
      var items = Array.prototype.slice.call(accountMenu.querySelectorAll('[role="menuitem"]'));
      var index = items.indexOf(document.activeElement);
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        var nextIndex = event.key === 'ArrowDown'
          ? (index + 1) % items.length
          : (index - 1 + items.length) % items.length;
        items[nextIndex].focus();
      } else if (event.key === 'Home') {
        event.preventDefault();
        items[0].focus();
      } else if (event.key === 'End') {
        event.preventDefault();
        items[items.length - 1].focus();
      }
    });
    document.addEventListener('pointerdown', function (event) {
      if (!accountMenu.hidden && !event.target.closest('.account-wrap')) {
        closeAccountMenu(false);
      }
    });
  }

  var dialogTriggers = new WeakMap();
  function openDialog(dialog, trigger) {
    if (!dialog) {
      return;
    }
    closeAllPopovers(null);
    if (trigger) {
      dialogTriggers.set(dialog, trigger);
    }
    if (typeof dialog.showModal === 'function') {
      if (!dialog.open) {
        dialog.showModal();
      }
    } else {
      dialog.setAttribute('open', '');
    }
    var focusTarget = dialog.querySelector('input:not([type="hidden"]), select, textarea, button:not([data-close-dialog])');
    if (focusTarget && typeof focusTarget.focus === 'function') {
      focusTarget.focus();
    }
  }
  function closeDialog(dialog) {
    if (!dialog) {
      return;
    }
    if (typeof dialog.close === 'function') {
      dialog.close();
    } else {
      dialog.removeAttribute('open');
    }
  }
  document.querySelectorAll('dialog').forEach(function (dialog) {
    var backdropPointerDown = false;
    dialog.addEventListener('pointerdown', function (event) {
      backdropPointerDown = event.target === dialog;
    });
    dialog.addEventListener('click', function (event) {
      var shouldClose = backdropPointerDown && event.target === dialog;
      backdropPointerDown = false;
      if (!shouldClose) {
        return;
      }
      if (dialog.id === 'confirm-dialog') {
        settleConfirm(false);
      } else {
        closeDialog(dialog);
      }
    });
    dialog.addEventListener('close', function () {
      var trigger = dialogTriggers.get(dialog);
      if (trigger && typeof trigger.focus === 'function' && document.contains(trigger)) {
        trigger.focus();
      }
    });
    dialog.querySelectorAll('[data-close-dialog]').forEach(function (button) {
      button.addEventListener('click', function () {
        closeDialog(dialog);
      });
    });
  });

  var confirmDialog = byId('confirm-dialog');
  var confirmResolve = null;
  function confirmAction(message, confirmLabel) {
    if (!confirmDialog) {
      return Promise.resolve(window.confirm(message));
    }
    return new Promise(function (resolve) {
      confirmResolve = resolve;
      byId('confirm-message').textContent = message;
      var okButton = byId('confirm-ok');
      okButton.textContent = confirmLabel || 'Confirm';
      openDialog(confirmDialog, document.activeElement);
      var cancelButton = byId('confirm-cancel');
      if (cancelButton) {
        cancelButton.focus();
      }
    });
  }
  function settleConfirm(value) {
    if (!confirmResolve) {
      return;
    }
    var resolve = confirmResolve;
    confirmResolve = null;
    closeDialog(confirmDialog);
    resolve(value);
  }
  if (confirmDialog) {
    confirmDialog.addEventListener('cancel', function (event) {
      event.preventDefault();
      settleConfirm(false);
    });
    byId('confirm-ok').addEventListener('click', function () {
      settleConfirm(true);
    });
    byId('confirm-cancel').addEventListener('click', function () {
      settleConfirm(false);
    });
    byId('confirm-close').addEventListener('click', function () {
      settleConfirm(false);
    });
  }

  var tabs = Array.prototype.slice.call(document.querySelectorAll('[data-view-tab]'));
  var tableTabs = Array.prototype.slice.call(document.querySelectorAll('[data-table-tab]'));
  var panels = Array.prototype.slice.call(document.querySelectorAll('[data-view-panel]'));
  var activeViewId = 'browse';
  var lastNonServerView = 'browse';
  var dbSummaryState = { database: '', tableCount: 0, totalBytes: 0, engine: '' };

  function updateOverviewHeading() {
    var title = byId('browse-title');
    var detail = byId('browse-detail');
    var dbName = dbSummaryState.database || getActiveDbName();
    if (title) {
      title.textContent = dbName || 'Tables';
    }
    if (detail) {
      if (dbName) {
        var tblWord = dbSummaryState.tableCount === 1 ? 'table' : 'tables';
        var parts = [dbSummaryState.tableCount + ' ' + tblWord];
        if (typeof formatBytes === 'function') {
          parts.push(formatBytes(dbSummaryState.totalBytes));
        }
        if (dbSummaryState.engine) {
          parts.push(dbSummaryState.engine);
        }
        detail.textContent = parts.join(' \u00b7 ');
      } else if (getActiveConnId()) {
        detail.textContent = 'Select a database from the switcher above (or create one in Operations) to get started.';
      }
    }
  }

  function syncNavContext(viewId) {
    var inTable = typeof gridState !== 'undefined' && !!gridState.table;
    var dbNav = byId('view-tabs');
    var tblNav = byId('table-nav-bar');
    var srvNav = byId('server-nav-bar');
    var backChip = byId('db-nav-back-chip');
    var srvBackBtn = byId('server-back-btn');
    var isServerView = viewId === 'monitor' || viewId === 'privileges';
    var isDbTab = viewId === 'sql' || viewId === 'search' || viewId === 'import' || viewId === 'export' || viewId === 'schema';
    if (isServerView) {
      if (dbNav) dbNav.hidden = true;
      if (tblNav) tblNav.hidden = true;
      if (srvNav) srvNav.hidden = false;
      if (srvBackBtn) {
        var dbLabel = getActiveDbName() || 'Tables';
        srvBackBtn.textContent = '\u2190 Back to ' + dbLabel;
      }
    } else if (isDbTab) {
      if (dbNav) dbNav.hidden = false;
      if (tblNav) tblNav.hidden = true;
      if (srvNav) srvNav.hidden = true;
      if (backChip) {
        backChip.hidden = !inTable;
        if (inTable) backChip.textContent = '\u2190 ' + gridState.table;
      }
    } else {
      if (dbNav) dbNav.hidden = inTable;
      if (tblNav) tblNav.hidden = !inTable;
      if (srvNav) srvNav.hidden = true;
      if (backChip) backChip.hidden = true;
    }
    if (inTable) {
      var crumbDb = byId('table-crumb-db');
      var crumbTbl = byId('table-crumb-name');
      if (crumbDb) crumbDb.textContent = gridState.database || getActiveDbName() || 'Tables';
      if (crumbTbl) crumbTbl.textContent = gridState.table;
    }
    if (byId('topbar-sql-btn')) byId('topbar-sql-btn').classList.toggle('btn-active', viewId === 'sql');
    if (byId('topbar-monitor-btn')) byId('topbar-monitor-btn').classList.toggle('btn-active', viewId === 'monitor');
    if (byId('topbar-privileges-btn')) byId('topbar-privileges-btn').classList.toggle('btn-active', viewId === 'privileges');
  }

  function exitTableContext() {
    closeAllPopovers(null);
    if (typeof gridState !== 'undefined') {
      gridState.table = '';
    }
    if (byId('browse-workspace')) byId('browse-workspace').hidden = true;
    if (byId('browse-overview-wrap')) byId('browse-overview-wrap').hidden = false;
    if (byId('browse-overview')) byId('browse-overview').hidden = false;
    document.querySelectorAll('.tree-item[aria-current="true"]').forEach(function (item) {
      item.removeAttribute('aria-current');
    });
    updateOverviewHeading();
    updateDocumentTitle('', getActiveDbName());
    activateTab('browse', false);
  }

  function activateTab(viewId, focusTab) {
    closeAllPopovers(null);
    activeViewId = viewId;
    if (viewId !== 'monitor' && viewId !== 'privileges') {
      lastNonServerView = viewId;
    }
    if (viewId === 'browse' && (typeof gridState === 'undefined' || !gridState.table)) {
      updateOverviewHeading();
    }
    var targetTab = null;
    tabs.forEach(function (tab) {
      var active = tab.getAttribute('data-view-tab') === viewId;
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
      tab.tabIndex = active ? 0 : -1;
      if (active) targetTab = tab;
    });
    tableTabs.forEach(function (tab) {
      var active = tab.getAttribute('data-table-tab') === viewId;
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
      tab.tabIndex = active ? 0 : -1;
      if (active && !byId('table-nav-bar').hidden) targetTab = tab;
    });
    panels.forEach(function (panel) {
      panel.hidden = panel.getAttribute('data-view-panel') !== viewId;
    });
    syncNavContext(viewId);
    if (focusTab && targetTab) {
      targetTab.focus();
    }
    if (viewId === 'structure' && typeof loadStructureForActiveTable === 'function') {
      loadStructureForActiveTable();
    } else if (viewId === 'insert' && typeof renderInsertTabForm === 'function') {
      renderInsertTabForm();
    } else if (viewId === 'operations' && typeof loadOpsOverview === 'function') {
      loadOpsOverview();
    } else if (viewId === 'privileges' && typeof loadPrivileges === 'function') {
      loadPrivileges();
    } else if (viewId === 'monitor' && typeof loadMonitor === 'function') {
      loadMonitor();
    } else if (viewId === 'schema' && typeof loadSchemaEr === 'function') {
      loadSchemaEr();
    }
    return targetTab;
  }
  tabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      var viewId = tab.getAttribute('data-view-tab');
      if (viewId === 'browse' && typeof gridState !== 'undefined' && gridState.table) {
        exitTableContext();
        return;
      }
      activateTab(viewId, false);
    });
  });
  tableTabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      activateTab(tab.getAttribute('data-table-tab'), false);
    });
  });
  if (byId('table-crumb-db')) {
    byId('table-crumb-db').addEventListener('click', exitTableContext);
  }
  if (byId('db-nav-back-chip')) {
    byId('db-nav-back-chip').addEventListener('click', function () {
      activateTab('browse', false);
    });
  }
  if (byId('server-back-btn')) {
    byId('server-back-btn').addEventListener('click', function () {
      activateTab(lastNonServerView || 'browse', false);
    });
  }
  if (byId('table-quick-sql')) {
    byId('table-quick-sql').addEventListener('click', function () {
      var ta = byId('sql-textarea');
      if (ta && typeof gridState !== 'undefined' && gridState.table) {
        ta.value = 'SELECT * FROM ' + gridState.table + ' LIMIT 50;';
        if (typeof updateSqlGutter === 'function') updateSqlGutter();
      }
      activateTab('sql', false);
      if (ta) ta.focus();
    });
  }
  if (byId('table-quick-export')) {
    byId('table-quick-export').addEventListener('click', function () {
      activateTab('export', false);
    });
  }
  if (byId('topbar-sql-btn')) {
    byId('topbar-sql-btn').addEventListener('click', function () {
      activateTab('sql', false);
      var ta = byId('sql-textarea');
      if (ta) ta.focus();
    });
  }
  if (byId('topbar-monitor-btn')) {
    byId('topbar-monitor-btn').addEventListener('click', function () {
      activateTab('monitor', false);
    });
  }
  if (byId('topbar-privileges-btn')) {
    byId('topbar-privileges-btn').addEventListener('click', function () {
      activateTab('privileges', false);
    });
  }
  function openCreateTableMode() {
    activateTab('structure', false);
    if (byId('struct-new-table-btn')) {
      byId('struct-new-table-btn').click();
    }
  }
  if (byId('sidebar-new-table-btn')) {
    byId('sidebar-new-table-btn').addEventListener('click', function (ev) {
      ev.preventDefault();
      ev.stopPropagation();
      openCreateTableMode();
    });
  }
  if (byId('overview-new-table-btn')) {
    byId('overview-new-table-btn').addEventListener('click', openCreateTableMode);
  }
  var tabList = byId('view-tabs');
  if (tabList) {
    tabList.addEventListener('keydown', function (event) {
      var currentIndex = tabs.indexOf(document.activeElement);
      if (currentIndex < 0) {
        return;
      }
      var nextIndex = null;
      if (event.key === 'ArrowRight') {
        nextIndex = (currentIndex + 1) % tabs.length;
      } else if (event.key === 'ArrowLeft') {
        nextIndex = (currentIndex - 1 + tabs.length) % tabs.length;
      } else if (event.key === 'Home') {
        nextIndex = 0;
      } else if (event.key === 'End') {
        nextIndex = tabs.length - 1;
      }
      if (nextIndex !== null) {
        event.preventDefault();
        activateTab(tabs[nextIndex].getAttribute('data-view-tab'), true);
      }
    });
  }
  document.querySelectorAll('[data-open-view]').forEach(function (button) {
    button.addEventListener('click', function () {
      activateTab(button.getAttribute('data-open-view'), true);
      closeMobileSidebar(false);
    });
  });

  var quickFilter = byId('quick-filter');
  function applyObjectFilter() {
    var query = quickFilter ? quickFilter.value.trim().toLowerCase() : '';
    document.querySelectorAll('.tree-section').forEach(function (section) {
      var visible = 0;
      section.querySelectorAll('.tree-item').forEach(function (item) {
        var matches = !query || item.dataset.name.toLowerCase().indexOf(query) !== -1;
        var row = item.closest('li');
        if (row) {
          row.hidden = !matches;
        }
        if (matches) {
          visible += 1;
        }
      });
      if (query && section.tagName === 'DETAILS') {
        section.open = visible > 0;
      }
      var empty = section.querySelector('[data-tree-empty]');
      if (empty) {
        if (visible === 0) {
          empty.hidden = false;
          empty.textContent = query ? 'No matches.' : 'No objects.';
        } else {
          empty.hidden = true;
        }
      }
    });
  }
  if (quickFilter) {
    quickFilter.addEventListener('input', applyObjectFilter);
  }

  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape') {
      var hadCrumb = byId('crumb-popover') && !byId('crumb-popover').hidden;
      var hadAcc = accountMenu && !accountMenu.hidden;
      var anyPopOpen = hadCrumb || hadAcc
        || (secTools && secTools.classList.contains('open'))
        || (byId('overview-context-menu') && !byId('overview-context-menu').hidden)
        || (byId('row-context-menu') && !byId('row-context-menu').hidden)
        || (byId('grid-colvis-pop') && !byId('grid-colvis-pop').hidden)
        || (byId('sql-autocomplete') && !byId('sql-autocomplete').hidden);
      if (anyPopOpen) {
        var hadMore = secTools && secTools.classList.contains('open');
        closeAllPopovers(null);
        if (hadCrumb && byId('crumb-switcher-btn')) byId('crumb-switcher-btn').focus();
        else if (hadAcc && accountButton) accountButton.focus();
        else if (hadMore && btnMore) btnMore.focus();
        return;
      }
      if (sidebar && sidebar.classList.contains('open')) {
        closeMobileSidebar(true);
        return;
      }
    }
    if ((event.ctrlKey && event.key === '`') || (event.altKey && (event.key === 'q' || event.key === 'Q'))) {
      if (getActiveConnId() && getActiveDbName()) {
        event.preventDefault();
        activateTab('sql', false);
        var ta = byId('sql-textarea');
        if (ta) ta.focus();
      }
      return;
    }
    if (event.key === '/' && quickFilter) {
      var target = event.target;
      var tag = target && target.tagName ? target.tagName.toLowerCase() : '';
      var editing = tag === 'input' || tag === 'textarea' || tag === 'select' || (target && target.isContentEditable);
      var dialogOpen = document.querySelector('dialog[open]');
      if (!editing && !dialogOpen) {
        event.preventDefault();
        if (isMobileLayout() && sidebar && !sidebar.classList.contains('open')) {
          openMobileSidebar();
        }
        quickFilter.focus();
        quickFilter.select();
      }
    }
  });

  var PRESET_KEY = 'dd_presets';
  function loadPresets() {
    try {
      var parsed = JSON.parse(localStorage.getItem(PRESET_KEY) || '[]');
      return Array.isArray(parsed) ? parsed : [];
    } catch (error) {
      return [];
    }
  }
  function storePresets(presets) {
    try {
      localStorage.setItem(PRESET_KEY, JSON.stringify(presets.slice(0, 10)));
    } catch (error) {}
  }
  function renderPresetOptions() {
    var select = byId('preset-select');
    if (!select) {
      return;
    }
    var current = select.value;
    select.innerHTML = '';
    var placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = 'Select a saved preset…';
    select.appendChild(placeholder);
    loadPresets().forEach(function (preset, index) {
      var option = document.createElement('option');
      option.value = String(index);
      option.textContent = preset.label || preset.database || preset.engine || 'Preset';
      select.appendChild(option);
    });
    select.value = current && select.querySelector('option[value="' + current + '"]') ? current : '';
    var deleteButton = byId('preset-delete');
    if (deleteButton) {
      deleteButton.disabled = select.value === '';
    }
  }
  function setFieldValue(id, value) {
    var field = byId(id);
    if (field) {
      field.value = value || '';
    }
  }
  function syncConnectEngine() {
    var engineSelect = byId('conn-engine');
    if (!engineSelect) {
      return;
    }
    var engine = engineSelect.value;
    var isSqlite = engine === 'sqlite';
    var isPostgres = engine === 'postgresql';
    document.querySelectorAll('[data-conn-group="server"]').forEach(function (group) {
      group.hidden = isSqlite;
    });
    document.querySelectorAll('[data-conn-group="pg"]').forEach(function (group) {
      group.hidden = !isPostgres;
    });
    var browseField = byId('sqlite-browse-field');
    if (browseField) {
      browseField.hidden = !isSqlite;
    }
    var databaseLabel = byId('conn-database-label');
    var databaseInput = byId('conn-database');
    if (databaseLabel && databaseInput) {
      if (isSqlite) {
        databaseLabel.textContent = 'SQLite file path';
        databaseInput.placeholder = 'data/app.sqlite';
        databaseInput.required = true;
      } else if (isPostgres) {
        databaseLabel.textContent = 'Database';
        databaseInput.placeholder = 'app';
        databaseInput.required = false;
      } else {
        databaseLabel.textContent = 'Database (optional)';
        databaseInput.placeholder = 'Leave blank to pick after connecting';
        databaseInput.required = false;
      }
    }
    document.querySelectorAll('[data-engine-seg]').forEach(function (btn) {
      btn.setAttribute('aria-pressed', btn.getAttribute('data-engine-seg') === engine ? 'true' : 'false');
    });
    var sslCb = byId('conn-ssl');
    var sslCaWrap = byId('conn-sslca-wrap');
    if (sslCaWrap && sslCb) {
      sslCaWrap.hidden = isSqlite || !sslCb.checked;
    }
    var portInput = byId('conn-port');
    if (portInput) {
      portInput.value = isSqlite ? '' : isPostgres ? '5432' : '3306';
    }
    var hostInput = byId('conn-host');
    var presetSel = byId('preset-select');
    if (hostInput && !isSqlite && (!presetSel || !presetSel.value) && !hostInput.value.trim()) {
      hostInput.value = 'localhost';
    }
    var passwordInput = byId('conn-password');
    if (passwordInput) {
      passwordInput.required = !isSqlite;
    }
  }
  function applyPreset(preset) {
    var engineSelect = byId('conn-engine');
    if (engineSelect && preset.engine) {
      var segBtn = document.querySelector('[data-engine-seg="' + preset.engine + '"]');
      if (segBtn) {
        engineSelect.value = preset.engine;
      }
    }
    syncConnectEngine();
    setFieldValue('conn-host', preset.host || '');
    setFieldValue('conn-port', preset.port ? String(preset.port) : '');
    setFieldValue('conn-socket', preset.socket || '');
    setFieldValue('conn-database', preset.database || '');
    setFieldValue('conn-schema', preset.schema || '');
    setFieldValue('conn-username', preset.username || '');
    setFieldValue('conn-label', preset.label || '');
  }
  function savePresetFromForm() {
    var label = byId('conn-label').value.trim();
    var engine = byId('conn-engine').value;
    var database = byId('conn-database').value.trim();
    var host = byId('conn-host').value.trim();
    var username = byId('conn-username').value.trim();
    if (!label) {
      label = database || host || engine;
    }
    var portValue = parseInt(byId('conn-port').value, 10);
    var preset = {
      label: label,
      engine: engine,
      host: host,
      port: isNaN(portValue) ? '' : portValue,
      socket: byId('conn-socket').value.trim(),
      database: database,
      schema: byId('conn-schema') ? byId('conn-schema').value.trim() : '',
      username: username
    };
    var presets = loadPresets().filter(function (existing) {
      return !(existing.label === preset.label && existing.engine === preset.engine && existing.host === preset.host && existing.database === preset.database && existing.username === preset.username);
    });
    presets.unshift(preset);
    storePresets(presets);
    renderPresetOptions();
  }

  var presetSelect = byId('preset-select');
  if (presetSelect) {
    presetSelect.addEventListener('change', function () {
      var deleteButton = byId('preset-delete');
      if (deleteButton) {
        deleteButton.disabled = presetSelect.value === '';
      }
      if (presetSelect.value === '') {
        return;
      }
      var preset = loadPresets()[parseInt(presetSelect.value, 10)];
      if (preset) {
        applyPreset(preset);
      }
    });
    renderPresetOptions();
  }
  var presetDelete = byId('preset-delete');
  if (presetDelete && presetSelect) {
    presetDelete.addEventListener('click', function () {
      if (presetSelect.value === '') {
        return;
      }
      var presets = loadPresets();
      presets.splice(parseInt(presetSelect.value, 10), 1);
      storePresets(presets);
      presetSelect.value = '';
      renderPresetOptions();
      toast('Saved preset deleted.', 'ok');
    });
  }

  var connectDialog = byId('connect-dialog');
  var connectForm = byId('connect-form');
  var sqliteBrowseCurrent = '';
  function formatBytes(size) {
    if (!size || isNaN(size)) {
      return '0 B';
    }
    var units = ['B', 'KB', 'MB', 'GB'];
    var value = Number(size);
    var unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
      value = value / 1024;
      unit += 1;
    }
    return Math.round(value) + ' ' + units[unit];
  }
  function loadSqliteBrowse(path) {
    var list = byId('sqlite-browse-list');
    var status = byId('sqlite-browse-status');
    if (!list) {
      return;
    }
    if (status) {
      status.textContent = 'Loading SQLite files…';
    }
    apiPost('sqlite_browse', { path: path || '' }).then(function (data) {
      sqliteBrowseCurrent = data.current || '';
      if (status) {
        status.textContent = sqliteBrowseCurrent ? ('Folder: ' + sqliteBrowseCurrent) : 'Root SQLite directory';
      }
      list.innerHTML = '';
      if (data.has_parent) {
        var upButton = document.createElement('button');
        upButton.type = 'button';
        upButton.className = 'browse-item';
        var upIcon = document.createElement('span');
        upIcon.innerHTML = '<svg class="icon" aria-hidden="true" focusable="false"><use href="#i-folder"></use></svg>';
        var upText = document.createElement('span');
        upText.className = 'browse-path';
        upText.textContent = '../';
        upButton.appendChild(upIcon);
        upButton.appendChild(upText);
        upButton.addEventListener('click', function () {
          loadSqliteBrowse(data.parent || '');
        });
        list.appendChild(upButton);
      }
      (data.entries || []).forEach(function (entry) {
        var button = document.createElement('button');
        button.type = 'button';
        button.className = 'browse-item';
        var iconWrap = document.createElement('span');
        iconWrap.innerHTML = '<svg class="icon" aria-hidden="true" focusable="false"><use href="#i-' + (entry.type === 'dir' ? 'folder' : 'database') + '"></use></svg>';
        var pathText = document.createElement('span');
        pathText.className = 'browse-path';
        pathText.textContent = entry.type === 'dir' ? entry.name + '/' : entry.path;
        button.appendChild(iconWrap);
        button.appendChild(pathText);
        if (entry.type === 'file') {
          var badge = document.createElement('span');
          badge.className = 'badge tabular';
          badge.textContent = formatBytes(entry.size);
          button.appendChild(badge);
        }
        button.addEventListener('click', function () {
          if (entry.type === 'dir') {
            loadSqliteBrowse(entry.path);
          } else {
            setFieldValue('conn-database', entry.path);
            if (status) {
              status.textContent = 'Selected: ' + entry.path;
            }
            toast('Selected SQLite file ' + entry.name + '.', 'ok');
          }
        });
        list.appendChild(button);
      });
      if (!data.entries || data.entries.length === 0) {
        var emptyItem = document.createElement('p');
        emptyItem.className = 'tree-empty';
        emptyItem.textContent = 'No SQLite files or folders here yet. Type a new file name above to create one.';
        list.appendChild(emptyItem);
      }
    }).catch(function (error) {
      if (status) {
        status.textContent = error.message;
      }
      toast(error.message, 'error');
    });
  }

  var sqliteBrowseButton = byId('sqlite-browse-btn');
  if (sqliteBrowseButton) {
    sqliteBrowseButton.addEventListener('click', function () {
      var typed = byId('conn-database').value.trim();
      var startPath = '';
      if (typed.indexOf('/') !== -1) {
        startPath = typed.substring(0, typed.lastIndexOf('/'));
      }
      loadSqliteBrowse(startPath || sqliteBrowseCurrent || '');
    });
  }

  var engineSelect = byId('conn-engine');
  document.querySelectorAll('[data-engine-seg]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      if (engineSelect) {
        engineSelect.value = btn.getAttribute('data-engine-seg') || 'mysql';
      }
      showErrorRegion(byId('connect-error'), '');
      syncConnectEngine();
    });
  });
  var connSslCb = byId('conn-ssl');
  if (connSslCb) {
    connSslCb.addEventListener('change', syncConnectEngine);
  }
  if (engineSelect) {
    syncConnectEngine();
  }

  function openConnectDialog(trigger) {
    showErrorRegion(byId('connect-error'), '');
    renderPresetOptions();
    var presetSel = byId('preset-select');
    var hostInput = byId('conn-host');
    var engInput = byId('conn-engine');
    if (hostInput && (!presetSel || !presetSel.value) && (!engInput || engInput.value !== 'sqlite')) {
      hostInput.value = 'localhost';
    }
    openDialog(connectDialog, trigger);
    var segBtn = document.querySelector('[data-engine-seg][aria-pressed="true"]');
    if (segBtn) {
      segBtn.focus();
    }
  }
  var newConnectionButton = byId('new-connection-btn');
  if (newConnectionButton) {
    newConnectionButton.addEventListener('click', function () {
      openConnectDialog(newConnectionButton);
    });
  }
  var bannerConnectButton = byId('banner-connect-btn');
  if (bannerConnectButton) {
    bannerConnectButton.addEventListener('click', function () {
      openConnectDialog(bannerConnectButton);
    });
  }

  if (connectForm) {
    connectForm.addEventListener('submit', function (event) {
      event.preventDefault();
      var submit = byId('connect-submit');
      var errorRegion = byId('connect-error');
      showErrorRegion(errorRegion, '');
      setBusy(submit, true, 'Connecting…');
      apiPostForm(connectForm).then(function (data) {
        setBusy(submit, false);
        if (byId('conn-save-preset').checked) {
          savePresetFromForm();
        }
        closeDialog(connectDialog);
        var label = data.profile && data.profile.label ? data.profile.label : 'database';
        reloadWithNotice('Connected to ' + label + '.');
      }).catch(function (error) {
        setBusy(submit, false);
        showErrorRegion(errorRegion, error.message);
        var isSqlite = byId('conn-engine').value === 'sqlite';
        var focusField = byId(isSqlite ? 'conn-database' : 'conn-password');
        if (focusField) {
          focusField.setAttribute('aria-invalid', 'true');
          focusField.focus();
        }
      });
    });
  }

  var crumbBtn = byId('crumb-switcher-btn');
  var crumbPopover = byId('crumb-popover');
  var crumbDbFilter = byId('crumb-db-filter');
  var crumbDbList = byId('crumb-db-list');

  function closeCrumbPopover(restoreFocus) {
    if (!crumbPopover || crumbPopover.hidden) return;
    crumbPopover.hidden = true;
    if (crumbBtn) {
      crumbBtn.setAttribute('aria-expanded', 'false');
      if (restoreFocus) crumbBtn.focus();
    }
  }
  if (crumbBtn && crumbPopover) {
    crumbBtn.addEventListener('click', function () {
      var opening = crumbPopover.hidden;
      if (opening) {
        closeAllPopovers(crumbPopover);
      }
      crumbPopover.hidden = !opening;
      crumbBtn.setAttribute('aria-expanded', opening ? 'true' : 'false');
      if (opening && crumbDbFilter && !crumbDbFilter.hidden) {
        crumbDbFilter.focus();
      }
    });
  }
  document.querySelectorAll('[data-crumb-conn]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var nextId = btn.getAttribute('data-crumb-conn') || '';
      if (!nextId || nextId === getActiveConnId()) {
        closeCrumbPopover(false);
        return;
      }
      apiPost('switch_connection', { connection_id: nextId }).then(function (data) {
        var label = data.profile && data.profile.label ? data.profile.label : 'connection';
        reloadWithNotice('Switched to ' + label + '.');
      }).catch(function (error) {
        toast(error.message, 'error');
      });
    });
  });
  document.querySelectorAll('[data-crumb-disconnect]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var cid = btn.getAttribute('data-crumb-disconnect') || '';
      var row = btn.closest('.crumb-row');
      var labelEl = row ? (row.querySelector('[data-crumb-conn] span span') || row.querySelector('[data-crumb-conn] span')) : null;
      var label = labelEl ? labelEl.textContent : 'this connection';
      closeCrumbPopover(false);
      confirmAction('Disconnect ' + label + '? Unsaved server credentials for this profile will be removed from this session.', 'Disconnect').then(function (confirmed) {
        if (!confirmed) return;
        return apiPost('disconnect_connection', { connection_id: cid }).then(function () {
          reloadWithNotice('Disconnected from ' + label + '.');
        });
      }).catch(function (error) {
        if (error) toast(error.message, 'error');
      });
    });
  });

  function renderCrumbDatabases(databases, currentDb) {
    if (!crumbDbList) return;
    crumbDbList.innerHTML = '';
    var q = crumbDbFilter ? crumbDbFilter.value.trim().toLowerCase() : '';
    var list = databases || [];
    if (crumbDbFilter) {
      crumbDbFilter.hidden = list.length <= 5;
    }
    var lockedDb = crumbPopover ? (crumbPopover.dataset.lockedDb || '') : '';
    list.forEach(function (database) {
      var dName = database && database.name ? String(database.name) : '';
      if (!dName) return;
      if (q && dName.toLowerCase().indexOf(q) === -1) return;
      var item = document.createElement('button');
      item.type = 'button';
      item.className = 'crumb-item';
      item.setAttribute('data-crumb-db', dName);
      item.setAttribute('aria-current', dName === currentDb ? 'true' : 'false');
      var span = document.createElement('span');
      span.textContent = dName;
      item.appendChild(span);
      if (lockedDb && dName === lockedDb) {
        var lockSub = document.createElement('span');
        lockSub.className = 'crumb-item-sub';
        lockSub.textContent = 'Locked';
        item.appendChild(lockSub);
      }
      item.addEventListener('click', function () {
        if (lockedDb && dName !== lockedDb) return;
        var activeId = getActiveConnId();
        if (!activeId) return;
        closeCrumbPopover(false);
        closeAllPopovers(null);
        if (dName === getActiveDbName()) return;
        apiPost('switch_connection', { connection_id: activeId, database: dName }).then(function () {
          reloadWithNotice('Switched database to ' + dName + '.');
        }).catch(function (error) {
          toast(error.message, 'error');
          loadObjects();
        });
      });
      crumbDbList.appendChild(item);
    });
  }

  var cachedCrumbDbs = [];
  if (crumbDbFilter) {
    crumbDbFilter.addEventListener('input', function () {
      renderCrumbDatabases(cachedCrumbDbs, getActiveDbName());
    });
  }

  function loadDatabases() {
    var activeId = getActiveConnId();
    if (!activeId) {
      return Promise.resolve();
    }
    return apiPost('list_databases', { connection_id: activeId }).then(function (data) {
      cachedCrumbDbs = data.databases || [];
      var current = getActiveDbName();
      if (!current && data.database && crumbPopover) {
        crumbPopover.dataset.currentDatabase = data.database;
        current = data.database;
      }
      renderCrumbDatabases(cachedCrumbDbs, current);
      updateCrumbPill();
      syncWorkspaceAvailability();
    }).catch(function (error) {
      throw error;
    });
  }

  var overviewMenuTarget = '';
  var overviewCtxMenu = byId('overview-context-menu');
  function closeOverviewMenu() {
    if (overviewCtxMenu) overviewCtxMenu.hidden = true;
  }
  function openOverviewMenu(x, y, tableName) {
    if (!overviewCtxMenu) return;
    closeAllPopovers(overviewCtxMenu);
    overviewMenuTarget = tableName;
    overviewCtxMenu.style.left = Math.min(x, window.innerWidth - 190) + 'px';
    overviewCtxMenu.style.top = Math.min(y, window.innerHeight - 240) + 'px';
    overviewCtxMenu.hidden = false;
  }
  if (overviewCtxMenu) {
    document.addEventListener('click', function (ev) {
      if (!overviewCtxMenu.hidden && !overviewCtxMenu.contains(ev.target)) {
        closeOverviewMenu();
      }
    });
    overviewCtxMenu.addEventListener('click', function (ev) {
      var btn = ev.target.closest('button[data-overview-action]');
      if (!btn || !overviewMenuTarget) return;
      var act = btn.getAttribute('data-overview-action');
      var tName = overviewMenuTarget;
      closeOverviewMenu();
      var db = getActiveDbName();
      var sch = (typeof gridState !== 'undefined' && gridState.schema) ? gridState.schema : '';
      if (act === 'browse') {
        if (typeof window.ddOpenTable === 'function') window.ddOpenTable(tName, db, sch);
      } else if (act === 'structure') {
        if (typeof window.ddOpenTable === 'function') window.ddOpenTable(tName, db, sch);
        activateTab('structure', false);
      } else if (act === 'insert') {
        if (typeof window.ddOpenTable === 'function') {
          Promise.resolve(window.ddOpenTable(tName, db, sch)).then(function () {
            openRowCrudModal('insert', null);
          });
        }
      } else if (act === 'export') {
        if (typeof window.ddOpenTable === 'function') window.ddOpenTable(tName, db, sch);
        activateTab('export', false);
      } else if (act === 'optimize' || act === 'truncate' || act === 'drop') {
        runOverviewTableOp(act, [tName]);
      }
    });
  }

  function updateOverviewBulkBar() {
    var checks = document.querySelectorAll('input[data-overview-table]:checked');
    var bar = byId('overview-bulk-bar');
    var countEl = byId('overview-bulk-count');
    if (bar) bar.hidden = checks.length === 0;
    if (countEl) countEl.textContent = checks.length + ' selected';
  }

  function runOverviewTableOp(op, tables) {
    if (!tables || !tables.length) return;
    var doExec = function () {
      apiPost('table_op', {
        database: getActiveDbName(),
        schema: (typeof gridState !== 'undefined' ? gridState.schema : ''),
        op: op,
        tables: JSON.stringify(tables)
      }).then(function () {
        toast('Operation ' + op + ' completed on ' + tables.length + ' table(s).', 'ok');
        loadObjects();
      }).catch(function (err) {
        toast(err.message, 'error');
      });
    };
    if (op === 'truncate' || op === 'drop') {
      confirmAction(op.toUpperCase() + ' ' + tables.length + ' table(s) (' + tables.join(', ') + ')? This cannot be undone.', op === 'drop' ? 'Drop' : 'Truncate').then(function (ok) {
        if (ok) doExec();
      });
    } else {
      doExec();
    }
  }

  if (byId('overview-bulk-clear')) {
    byId('overview-bulk-clear').addEventListener('click', function () {
      if (byId('overview-select-all')) byId('overview-select-all').checked = false;
      document.querySelectorAll('input[data-overview-table]').forEach(function (cb) { cb.checked = false; });
      updateOverviewBulkBar();
    });
  }
  if (byId('overview-select-all')) {
    byId('overview-select-all').addEventListener('change', function () {
      var checked = this.checked;
      document.querySelectorAll('input[data-overview-table]').forEach(function (cb) {
        cb.checked = checked;
      });
      updateOverviewBulkBar();
    });
  }
  document.querySelectorAll('[data-overview-bulk]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var op = btn.getAttribute('data-overview-bulk');
      var tables = Array.prototype.map.call(document.querySelectorAll('input[data-overview-table]:checked'), function (cb) {
        return cb.getAttribute('data-overview-table');
      }).filter(Boolean);
      if (!tables.length) return;
      if (op === 'export') {
        activateTab('export', false);
        return;
      }
      runOverviewTableOp(op, tables);
    });
  });

  function loadObjects() {
    var activeId = getActiveConnId();
    if (!activeId) {
      return Promise.resolve();
    }
    var fields = { connection_id: activeId };
    var currentDb = getActiveDbName();
    if (currentDb) {
      fields.database = currentDb;
    }
    var sbLoad = byId('sidebar-loading');
    if (sbLoad) {
      sbLoad.hidden = false;
    }
    return apiPost('list_objects', fields).then(function (data) {
      if (sbLoad) {
        sbLoad.hidden = true;
      }
      var banner = byId('conn-banner');
      if (banner) {
        banner.hidden = true;
      }
      var browseEmpty = byId('browse-empty');
      if (browseEmpty) {
        browseEmpty.hidden = true;
      }
      if (crumbPopover && data.database) {
        crumbPopover.dataset.currentDatabase = data.database;
        updateCrumbPill();
      }
      updateDocumentTitle((typeof gridState !== 'undefined' ? gridState.table : ''), data.database || currentDb);
      var connSummary = byId('conn-summary');
      if (connSummary) {
        var engLabel = data.engine || '';
        var dbLabel = data.database || currentDb || '';
        connSummary.textContent = engLabel && dbLabel ? (engLabel + ' \u00b7 ' + dbLabel) : (dbLabel || engLabel || 'Connected');
      }
      var overviewWrap = byId('browse-overview');
      var overviewBody = byId('browse-overview-body');
      var tableList = Array.isArray(data.tables) ? data.tables : [];
      var sumBytes = 0;
      tableList.forEach(function (tbl) {
        sumBytes += Number(tbl && tbl.data_bytes ? tbl.data_bytes : 0) + Number(tbl && tbl.index_bytes ? tbl.index_bytes : 0);
      });
      dbSummaryState = {
        database: data.database || currentDb || '',
        tableCount: tableList.length,
        totalBytes: sumBytes,
        engine: data.engine || ''
      };
      if (typeof gridState === 'undefined' || !gridState.table) {
        updateOverviewHeading();
      }
      if (overviewWrap && overviewBody) {
        overviewBody.innerHTML = '';
        if (byId('overview-select-all')) byId('overview-select-all').checked = false;
        updateOverviewBulkBar();
        tableList.forEach(function (tbl) {
          var tName = tbl && tbl.name ? String(tbl.name) : '';
          if (!tName) return;
          var tr = document.createElement('tr');
          tr.addEventListener('contextmenu', function (ev) {
            ev.preventDefault();
            openOverviewMenu(ev.clientX, ev.clientY, tName);
          });
          var tdCb = document.createElement('td');
          var cb = document.createElement('input');
          cb.type = 'checkbox';
          cb.setAttribute('data-overview-table', tName);
          cb.setAttribute('aria-label', 'Select table ' + tName);
          cb.addEventListener('change', updateOverviewBulkBar);
          tdCb.appendChild(cb);
          var tdName = document.createElement('td');
          var nameBtn = document.createElement('button');
          nameBtn.type = 'button';
          nameBtn.className = 'fk-link overview-name';
          nameBtn.style.textDecoration = 'none';
          nameBtn.style.color = 'var(--text)';
          nameBtn.innerHTML = '<span class="overview-ico"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-table"></use></svg></span>';
          var nameTxt = document.createElement('span');
          nameTxt.textContent = tName;
          nameBtn.appendChild(nameTxt);
          nameBtn.addEventListener('click', function () {
            if (typeof window.ddOpenTable === 'function') {
              window.ddOpenTable(tName, data.database || '', data.schema || '');
            }
          });
          tdName.appendChild(nameBtn);
          var tdRows = document.createElement('td');
          tdRows.className = 'num-col';
          tdRows.textContent = (tbl.rows_estimate !== undefined && tbl.rows_estimate !== null && tbl.rows_estimate !== '') ? String(tbl.rows_estimate) : '—';
          var tdSize = document.createElement('td');
          tdSize.className = 'num-col';
          var dBytes = Number(tbl.data_bytes || 0);
          var iBytes = Number(tbl.index_bytes || 0);
          tdSize.textContent = (dBytes > 0 || iBytes > 0) ? formatBytes(dBytes + iBytes) : '—';
          var tdEng = document.createElement('td');
          tdEng.textContent = tbl.engine ? String(tbl.engine) : (data.engine || '—');
          var tdCol = document.createElement('td');
          tdCol.className = 'muted';
          tdCol.textContent = tbl.collation ? String(tbl.collation) : '—';
          var tdAct = document.createElement('td');
          var menuBtn = document.createElement('button');
          menuBtn.type = 'button';
          menuBtn.className = 'btn btn-icon row-menu-btn';
          menuBtn.setAttribute('aria-label', 'Actions for ' + tName);
          menuBtn.innerHTML = '<svg class="icon" aria-hidden="true" focusable="false"><use href="#i-more"></use></svg>';
          menuBtn.addEventListener('click', function (ev) {
            ev.stopPropagation();
            var rect = menuBtn.getBoundingClientRect();
            openOverviewMenu(Math.max(8, rect.right - 175), rect.bottom + 4, tName);
          });
          tdAct.appendChild(menuBtn);
          tr.appendChild(tdCb);
          tr.appendChild(tdName);
          tr.appendChild(tdRows);
          tr.appendChild(tdSize);
          tr.appendChild(tdEng);
          tr.appendChild(tdCol);
          tr.appendChild(tdAct);
          overviewBody.appendChild(tr);
        });
        var browseWs = byId('browse-workspace');
        overviewWrap.hidden = tableList.length === 0 || (browseWs && !browseWs.hidden);
      }
      var categories = [
        { key: 'tables', label: 'Tables', icon: 'i-table' },
        { key: 'views', label: 'Views', icon: 'i-eye' },
        { key: 'routines', label: 'Routines', icon: 'i-terminal' },
        { key: 'triggers', label: 'Triggers', icon: 'i-key' },
        { key: 'events', label: 'Events', icon: 'i-refresh' }
      ];
      categories.forEach(function (category) {
        var section = document.querySelector('[data-tree-kind="' + category.key + '"]');
        if (!section) {
          return;
        }
        var rows = Array.isArray(data[category.key]) ? data[category.key] : [];
        var countBadge = section.querySelector('[data-tree-count]');
        if (countBadge) {
          countBadge.textContent = String(rows.length);
        }
        var list = section.querySelector('[data-tree-list]');
        if (list) {
          list.innerHTML = '';
        }
        rows.forEach(function (row) {
          var name = row && row.name ? String(row.name) : '';
          if (!name || !list) {
            return;
          }
          var listItem = document.createElement('li');
          var button = document.createElement('button');
          button.type = 'button';
          button.className = 'tree-item';
          button.dataset.name = name;
          button.dataset.kind = category.key;
          button.setAttribute('aria-label', category.label.slice(0, -1) + ' ' + name);
          var iconWrap = document.createElement('span');
          iconWrap.innerHTML = '<svg class="icon" aria-hidden="true" focusable="false"><use href="#' + category.icon + '"></use></svg>';
          var nameSpan = document.createElement('span');
          nameSpan.className = 'tree-name';
          nameSpan.textContent = name;
          button.appendChild(iconWrap);
          button.appendChild(nameSpan);
          if (row.rows_estimate !== undefined && row.rows_estimate !== null && row.rows_estimate !== '') {
            var rawRows = Number(row.rows_estimate);
            var exactRows = isFinite(rawRows) ? Math.max(0, Math.floor(rawRows)) : null;
            var badgeText = String(row.rows_estimate);
            if (exactRows !== null) {
              if (exactRows >= 1000000) {
                badgeText = (exactRows / 1000000).toFixed(1).replace(/\.0$/, '') + 'M';
              } else if (exactRows >= 10000) {
                badgeText = (exactRows / 1000).toFixed(1).replace(/\.0$/, '') + 'K';
              } else {
                badgeText = String(exactRows);
              }
            }
            var badge = document.createElement('span');
            badge.className = 'badge tabular';
            badge.textContent = badgeText;
            var exactLabel = (exactRows !== null ? exactRows.toLocaleString() : String(row.rows_estimate)) + ' rows';
            badge.title = exactLabel;
            badge.setAttribute('aria-label', exactLabel);
            button.appendChild(badge);
          }
          button.addEventListener('click', function () {
            document.querySelectorAll('.tree-item[aria-current="true"]').forEach(function (item) {
              item.removeAttribute('aria-current');
            });
            button.setAttribute('aria-current', 'true');
            if (typeof window.ddOpenTable === 'function') {
              window.ddOpenTable(name, data.database || '', data.schema || '');
            }
            activateTab('browse', false);
            closeMobileSidebar(false);
          });
          listItem.appendChild(button);
          list.appendChild(listItem);
        });
        if (section.tagName === 'DETAILS') {
          section.open = rows.length > 0;
        }
        var empty = section.querySelector('[data-tree-empty]');
        if (empty) {
          empty.hidden = rows.length > 0;
          empty.textContent = rows.length > 0 ? '' : 'No objects.';
        }
      });
      if (typeof renderExportTables === 'function') {
        renderExportTables(tableList);
      }
      applyObjectFilter();
    });
  }

  var reloadObjectsButton = byId('reload-objects-btn');
  if (reloadObjectsButton) {
    reloadObjectsButton.addEventListener('click', function () {
      reloadObjectsButton.disabled = true;
      reloadObjectsButton.setAttribute('aria-busy', 'true');
      loadDatabases().catch(function () {}).then(function () {
        return loadObjects();
      }).then(function () {
        reloadObjectsButton.disabled = false;
        reloadObjectsButton.removeAttribute('aria-busy');
        toast('Objects refreshed.', 'ok');
      }).catch(function (error) {
        reloadObjectsButton.disabled = false;
        reloadObjectsButton.removeAttribute('aria-busy');
        toast(error.message, 'error');
      });
    });
  }

  var runtimeDialog = byId('runtime-dialog');
  var runtimeLoaded = false;
  function renderRuntimeInfo(data) {
    var container = byId('runtime-content');
    if (!container) {
      return;
    }
    container.innerHTML = '';
    function addKvSection(title, rows) {
      var sec = document.createElement('div');
      sec.className = 'drawer-section';
      var heading = document.createElement('h3');
      heading.textContent = title;
      sec.appendChild(heading);
      var list = document.createElement('div');
      list.className = 'kv-list';
      rows.forEach(function (pair) {
        var row = document.createElement('div');
        row.className = 'kv-row';
        var key = document.createElement('span');
        key.className = 'kv-key';
        key.textContent = pair[0];
        var val = document.createElement('span');
        val.className = 'kv-val';
        val.textContent = pair[1];
        row.appendChild(key);
        row.appendChild(val);
        list.appendChild(row);
      });
      sec.appendChild(list);
      container.appendChild(sec);
    }
    function dedupWords(str) {
      if (!str) return '—';
      var parts = String(str).trim().split(/\s+/);
      var out = [];
      parts.forEach(function (w) {
        if (out.length === 0 || out[out.length - 1].toLowerCase() !== w.toLowerCase()) {
          out.push(w);
        }
      });
      return out.join(' ') || '—';
    }
    if (data.db_server) {
      var dbRows = [
        ['Engine', data.db_server.engine || '—'],
        ['Version', data.db_server.version || '—'],
        ['Active Database', data.db_server.database || '—'],
        ['User', data.db_server.user || '—']
      ];
      if (data.db_server.charset) dbRows.push(['Charset', data.db_server.charset]);
      if (data.db_server.collation) dbRows.push(['Collation', data.db_server.collation]);
      addKvSection('Database Server', dbRows);
    }
    var limits = data.limits || {};
    addKvSection('PHP Runtime', [
      ['PHP Version', data.php_version || '—'],
      ['SAPI', data.sapi || '—'],
      ['OS', dedupWords(data.os || '')],
      ['Server Software', dedupWords(data.server_software || '')],
      ['App Auth', data.app_auth_enabled ? 'Enabled' : 'Disabled'],
      ['SQLite 3', data.sqlite_enabled ? 'Enabled' : 'Disabled']
    ]);
    addKvSection('php.ini Limits', [
      ['upload_max_filesize', limits.upload_max_filesize_raw || String(limits.upload_max_filesize || 0)],
      ['post_max_size', limits.post_max_size_raw || String(limits.post_max_size || 0)],
      ['memory_limit', limits.memory_limit_raw || String(limits.memory_limit || 0)],
      ['max_execution_time', String(limits.max_execution_time || 0) + 's'],
      ['max_input_vars', String(limits.max_input_vars || 0)],
      ['open_basedir', limits.open_basedir || '(none)'],
      ['open_basedir allows app', data.open_basedir_allowed ? 'Yes' : 'No'],
      ['Temp dir', limits.temp_dir || '(none)']
    ]);
    var exts = limits.extensions || {};
    var extNames = Object.keys(exts);
    var loadedCount = extNames.filter(function (n) { return Boolean(exts[n]); }).length;
    var extSec = document.createElement('div');
    extSec.className = 'drawer-section';
    var extH3 = document.createElement('h3');
    extH3.textContent = 'Extensions (' + loadedCount + '/' + extNames.length + ' Loaded)';
    extSec.appendChild(extH3);
    var extGrid = document.createElement('div');
    extGrid.className = 'ext-grid';
    extNames.forEach(function (name) {
      var pill = document.createElement('span');
      pill.className = 'ext-pill';
      var dot = document.createElement('span');
      dot.className = 'dot ' + (exts[name] ? 'dot-ok' : 'dot-err');
      pill.appendChild(dot);
      pill.appendChild(document.createTextNode(name));
      extGrid.appendChild(pill);
    });
    if (!extNames.length) {
      var emptyMsg = document.createElement('p');
      emptyMsg.className = 'muted';
      emptyMsg.textContent = 'No extension data.';
      extSec.appendChild(emptyMsg);
    } else {
      extSec.appendChild(extGrid);
    }
    container.appendChild(extSec);
  }
  var runtimeButton = byId('runtime-btn');
  if (runtimeButton) {
    runtimeButton.addEventListener('click', function () {
      openDialog(runtimeDialog, runtimeButton);
      if (runtimeLoaded) {
        return;
      }
      apiPost('runtime_info', {}).then(function (data) {
        runtimeLoaded = true;
        renderRuntimeInfo(data);
      }).catch(function (error) {
        var container = byId('runtime-content');
        if (container) {
          container.innerHTML = '';
          var message = document.createElement('p');
          message.className = 'form-error';
          message.setAttribute('role', 'alert');
          message.textContent = error.message;
          container.appendChild(message);
        }
      });
    });
  }

  var changePasswordDialog = byId('change-password-dialog');
  var changePasswordForm = byId('change-password-form');
  if (changePasswordForm) {
    if (changePasswordForm.getAttribute('action') === '') {
      changePasswordForm.setAttribute('action', selfUrl);
    }
    changePasswordForm.addEventListener('submit', function (event) {
      event.preventDefault();
      var submit = byId('change-password-submit');
      var errorRegion = byId('change-password-error');
      showErrorRegion(errorRegion, '');
      setBusy(submit, true, 'Please wait…');
      apiPostForm(changePasswordForm).then(function () {
        setBusy(submit, false);
        changePasswordForm.reset();
        closeDialog(changePasswordDialog);
        toast('Password changed successfully.', 'ok');
      }).catch(function (error) {
        setBusy(submit, false);
        showErrorRegion(errorRegion, error.message);
        var current = byId('cp-current');
        if (current) {
          current.focus();
        }
      });
    });
  }
  var accountChangeButton = byId('account-change-password');
  function triggerChangePassword(trigger) {
    closeAccountMenu(false);
    openDialog(changePasswordDialog, trigger);
  }
  if (accountChangeButton) {
    accountChangeButton.addEventListener('click', function () {
      triggerChangePassword(accountButton);
    });
  }
  if (byId('mobile-change-password')) {
    byId('mobile-change-password').addEventListener('click', function () {
      triggerChangePassword(btnMore || byId('mobile-change-password'));
    });
  }
  var accountSignOutButton = byId('account-sign-out');
  function triggerSignOut() {
    closeAccountMenu(false);
    confirmAction('Sign out of DataDock? Active database connections in this session will be closed.', 'Sign Out').then(function (confirmed) {
      if (!confirmed) {
        return null;
      }
      return apiPost('logout', {});
    }).then(function (result) {
      if (result) {
        window.location.reload();
      }
    }).catch(function (error) {
      if (error) {
        toast(error.message, 'error');
      }
    });
  }
  if (accountSignOutButton) {
    accountSignOutButton.addEventListener('click', triggerSignOut);
  }
  if (byId('mobile-sign-out')) {
    byId('mobile-sign-out').addEventListener('click', triggerSignOut);
  }

  if (getActiveConnId()) {
    loadDatabases().catch(function (error) {
      toast(error.message, 'error');
    }).then(function () {
      return loadObjects();
    }).catch(function (error) {
      toast(error.message, 'error');
    });
  }
  var gridState = {
    table: '',
    database: '',
    schema: '',
    page: 1,
    limit: 50,
    orderBy: [],
    filters: [],
    columns: [],
    foreignKeys: [],
    keyColumns: [],
    rows: [],
    total: 0,
    hiddenCols: {},
    selectedIndices: {},
    activeRowIndex: -1
  };
  var erState = { tables: [], edges: [], inferredEdges: [], showInferred: true, positions: {}, zoom: 1, panX: 0, panY: 0, filter: '', selectedTable: '' };

  function isNumericCol(col) {
    var t = String((col && col.type) || '').toUpperCase();
    return /INT|DECIMAL|NUMERIC|FLOAT|DOUBLE|REAL|BIT|SERIAL/.test(t);
  }

  function isBlobCol(col) {
    var t = String((col && col.type) || '').toUpperCase();
    return /BLOB|BYTEA|BINARY/.test(t);
  }

  function formatBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  }

  function buildRowKey(row) {
    var key = {};
    if (!gridState.keyColumns.length) return null;
    for (var i = 0; i < gridState.keyColumns.length; i++) {
      var k = gridState.keyColumns[i];
      if (!Object.prototype.hasOwnProperty.call(row, k)) return null;
      key[k] = row[k];
    }
    return key;
  }

  function updateBulkBar() {
    var bar = byId('grid-bulk-bar');
    var countEl = byId('grid-bulk-count');
    var count = Object.keys(gridState.selectedIndices).length;
    if (bar) bar.hidden = count === 0;
    if (countEl) countEl.textContent = count + ' selected';
  }

  function setBrowseViewState(mode, errMsg) {
    var loading = byId('browse-loading');
    var empty = byId('browse-empty');
    var err = byId('browse-error');
    var filtEmpty = byId('browse-filtered-empty');
    var wrap = byId('browse-table-wrap');
    if (loading) loading.hidden = mode !== 'loading';
    if (empty) empty.hidden = mode !== 'empty';
    if (err) err.hidden = mode !== 'error';
    if (filtEmpty) filtEmpty.hidden = mode !== 'filtered-empty';
    if (wrap) wrap.hidden = mode !== 'data';
    if (mode === 'error' && byId('browse-error-msg')) {
      byId('browse-error-msg').textContent = errMsg || 'Unknown error';
    }
  }

  function renderColVisMenu() {
    var pop = byId('grid-colvis-pop');
    if (!pop) return;
    pop.innerHTML = '';
    gridState.columns.forEach(function (col) {
      var lbl = document.createElement('label');
      lbl.style.display = 'flex';
      lbl.style.alignItems = 'center';
      lbl.style.gap = '0.4rem';
      lbl.style.fontSize = '0.8125rem';
      var cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = !gridState.hiddenCols[col.name];
      cb.addEventListener('change', function () {
        if (cb.checked) delete gridState.hiddenCols[col.name];
        else gridState.hiddenCols[col.name] = true;
        renderDataGrid();
      });
      lbl.appendChild(cb);
      lbl.appendChild(document.createTextNode(col.name));
      pop.appendChild(lbl);
    });
  }

  function renderDataGrid() {
    var head = byId('browse-grid-head');
    var body = byId('browse-grid-body');
    if (!head || !body) return;
    head.innerHTML = '';
    body.innerHTML = '';
    gridState.selectedIndices = {};
    updateBulkBar();

    var visibleCols = gridState.columns.filter(function (c) { return !gridState.hiddenCols[c.name]; });
    var fkMap = {};
    gridState.foreignKeys.forEach(function (fk) {
      if (fk && fk.column) fkMap[fk.column] = fk;
    });

    var thSel = document.createElement('th');
    var cbAll = document.createElement('input');
    cbAll.type = 'checkbox';
    cbAll.setAttribute('aria-label', 'Select all rows');
    cbAll.addEventListener('change', function () {
      var checks = body.querySelectorAll('input[data-row-select]');
      checks.forEach(function (c) {
        c.checked = cbAll.checked;
        var idx = parseInt(c.getAttribute('data-row-select'), 10);
        if (cbAll.checked) gridState.selectedIndices[idx] = true;
        else delete gridState.selectedIndices[idx];
        var tr = c.closest('tr');
        if (tr) tr.classList.toggle('is-selected', cbAll.checked);
      });
      updateBulkBar();
    });
    thSel.appendChild(cbAll);
    head.appendChild(thSel);

    visibleCols.forEach(function (col) {
      var th = document.createElement('th');
      if (isNumericCol(col)) th.className = 'num-col';
      var sortEntry = null;
      for (var i = 0; i < gridState.orderBy.length; i++) {
        if (gridState.orderBy[i].column === col.name) { sortEntry = gridState.orderBy[i]; break; }
      }
      th.setAttribute('aria-sort', sortEntry ? (sortEntry.dir === 'DESC' ? 'descending' : 'ascending') : 'none');
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sort-btn';
      btn.textContent = col.name + (sortEntry ? (sortEntry.dir === 'DESC' ? ' ↓' : ' ↑') : '');
      btn.addEventListener('click', function (ev) {
        var nextDir = sortEntry && sortEntry.dir === 'ASC' ? 'DESC' : 'ASC';
        if (ev.shiftKey) {
          var found = false;
          for (var j = 0; j < gridState.orderBy.length; j++) {
            if (gridState.orderBy[j].column === col.name) {
              gridState.orderBy[j].dir = nextDir;
              found = true;
            }
          }
          if (!found) gridState.orderBy.push({ column: col.name, dir: nextDir });
        } else {
          gridState.orderBy = [{ column: col.name, dir: nextDir }];
        }
        gridState.page = 1;
        loadBrowseGrid();
      });
      th.appendChild(btn);
      head.appendChild(th);
    });

    var thAct = document.createElement('th');
    thAct.textContent = 'Actions';
    head.appendChild(thAct);

    gridState.rows.forEach(function (row, rowIdx) {
      var tr = document.createElement('tr');
      tr.addEventListener('contextmenu', function (ev) {
        ev.preventDefault();
        openRowContextMenu(ev.clientX, ev.clientY, rowIdx);
      });

      var tdSel = document.createElement('td');
      var cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.setAttribute('data-row-select', String(rowIdx));
      cb.setAttribute('aria-label', 'Select row ' + (rowIdx + 1));
      cb.addEventListener('change', function () {
        if (cb.checked) gridState.selectedIndices[rowIdx] = true;
        else delete gridState.selectedIndices[rowIdx];
        tr.classList.toggle('is-selected', cb.checked);
        updateBulkBar();
      });
      tdSel.appendChild(cb);
      tr.appendChild(tdSel);

      visibleCols.forEach(function (col) {
        var td = document.createElement('td');
        if (isNumericCol(col)) td.className = 'num-col';
        var val = Object.prototype.hasOwnProperty.call(row, col.name) ? row[col.name] : null;
        renderGridCell(td, col, val, row, rowIdx, fkMap[col.name] || null);
        tr.appendChild(td);
      });

      var tdAct = document.createElement('td');
      var menuBtn = document.createElement('button');
      menuBtn.type = 'button';
      menuBtn.className = 'btn btn-icon row-menu-btn';
      menuBtn.innerHTML = '<svg class="icon" aria-hidden="true" focusable="false"><use href="#i-more"></use></svg>';
      menuBtn.setAttribute('aria-label', 'Row actions');
      menuBtn.addEventListener('click', function (ev) {
        ev.stopPropagation();
        var rect = menuBtn.getBoundingClientRect();
        openRowContextMenu(Math.max(8, rect.right - 175), rect.bottom + 4, rowIdx);
      });
      tdAct.appendChild(menuBtn);
      tr.appendChild(tdAct);

      body.appendChild(tr);
    });
  }

  function renderGridCell(td, col, val, row, rowIdx, fk) {
    td.innerHTML = '';
    var canEdit = gridState.keyColumns.length > 0 && !(val && typeof val === 'object' && val.__blob);
    if (canEdit) {
      td.classList.add('cell-editable');
      td.tabIndex = 0;
      td.ondblclick = function () { startInlineEdit(td, col, val, row); };
      td.onkeydown = function (ev) {
        if (ev.key === 'Enter' && ev.target === td) {
          ev.preventDefault();
          startInlineEdit(td, col, val, row);
        }
      };
    }

    if (val === null) {
      var pill = document.createElement('span');
      pill.className = 'null-pill';
      pill.textContent = 'NULL';
      td.appendChild(pill);
      return;
    }

    if (typeof val === 'object' && val.__blob) {
      var badge = document.createElement('button');
      badge.type = 'button';
      badge.className = 'blob-badge';
      badge.textContent = '[BLOB · ' + formatBytes(val.size || 0) + ']';
      badge.addEventListener('click', function (ev) {
        ev.stopPropagation();
        openBlobInspector(col.name, row);
      });
      td.appendChild(badge);
      return;
    }

    var str = String(val);
    if (fk && fk.ref_table && fk.ref_column) {
      var fkBtn = document.createElement('button');
      fkBtn.type = 'button';
      fkBtn.className = 'fk-link';
      fkBtn.textContent = str;
      fkBtn.title = 'Jump to ' + fk.ref_table + '.' + fk.ref_column + ' = ' + str;
      fkBtn.addEventListener('click', function (ev) {
        ev.stopPropagation();
        gridState.filters = [{ column: fk.ref_column, operator: '=', value: str }];
        gridState.page = 1;
        gridState.orderBy = [];
        window.ddOpenTable(fk.ref_table, gridState.database, gridState.schema, true);
      });
      td.appendChild(fkBtn);
      return;
    }

    if (str.length > 80 || str.indexOf('\n') !== -1 || str.charAt(0) === '{' || str.charAt(0) === '[') {
      var wrap = document.createElement('span');
      wrap.className = 'cell-inspect-wrap';
      var span = document.createElement('span');
      span.className = 'cell-inspect-text';
      span.textContent = str.length > 80 ? str.slice(0, 80) + '…' : str;
      span.title = 'Click inspect icon to view or edit full value';
      var inspBtn = document.createElement('button');
      inspBtn.type = 'button';
      inspBtn.className = 'cell-inspect-btn';
      inspBtn.title = 'Inspect / Edit Cell';
      inspBtn.setAttribute('aria-label', 'Inspect ' + col.name);
      inspBtn.innerHTML = '<svg width="13" height="13" aria-hidden="true" focusable="false"><use href="#i-code"></use></svg>';
      inspBtn.addEventListener('click', function (ev) {
        ev.stopPropagation();
        openCellInspector(col, val, row);
      });
      wrap.appendChild(span);
      wrap.appendChild(inspBtn);
      td.appendChild(wrap);
      return;
    }

    td.textContent = str;
  }

  function startInlineEdit(td, col, val, row) {
    var key = buildRowKey(row);
    if (!key) {
      showToast('Inline edit requires a Primary or Unique key.', 'error');
      return;
    }
    td.innerHTML = '';
    var wrap = document.createElement('div');
    wrap.className = 'inline-editor';
    var input = document.createElement('input');
    input.type = 'text';
    input.value = val === null ? '' : String(val);
    var nullCb = document.createElement('input');
    nullCb.type = 'checkbox';
    nullCb.checked = val === null;
    nullCb.title = 'NULL';
    if (nullCb.checked) input.disabled = true;
    nullCb.addEventListener('change', function () {
      input.disabled = nullCb.checked;
    });

    function cancel() {
      renderGridCell(td, col, val, row, 0, null);
    }

    function save() {
      var fd = new FormData();
      fd.append('action', 'inline_update');
      fd.append('csrf_token', csrfToken);
      fd.append('database', gridState.database);
      fd.append('schema', gridState.schema);
      fd.append('table', gridState.table);
      fd.append('column', col.name);
      fd.append('key', JSON.stringify(key));
      fd.append('is_null', nullCb.checked ? '1' : '0');
      fd.append('value', input.value);
      return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (res) {
          if (!res.ok) throw new Error(res.error || 'Update failed');
          row[col.name] = res.is_null ? null : res.value;
          renderGridCell(td, col, row[col.name], row, 0, null);
          showToast('Cell updated.', 'success');
        })
        .catch(function (err) {
          showToast(err.message, 'error');
          cancel();
        });
    }

    input.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') { ev.preventDefault(); save(); }
      else if (ev.key === 'Escape') { ev.preventDefault(); cancel(); }
    });

    wrap.appendChild(input);
    if (col.nullable) wrap.appendChild(nullCb);
    td.appendChild(wrap);
    input.focus();
  }

  var cellInspectorCtx = { col: null, row: null, isNull: false };
  function detectCellFormatLabel(val, isNull) {
    if (isNull) return 'NULL';
    var trimmed = String(val || '').trim();
    if (trimmed && (trimmed.charAt(0) === '{' || trimmed.charAt(0) === '[')) {
      try { JSON.parse(trimmed); return 'JSON'; } catch (e) {}
    }
    if (/^(?:[aOsibd]:\d+:|N;)/.test(trimmed)) {
      return 'PHP Serialized';
    }
    return 'Text';
  }
  function updateCellInspectorMeta() {
    var meta = byId('cell-inspector-meta');
    var editor = byId('cell-inspector-editor');
    var fmtBadge = byId('cell-inspector-format-badge');
    if (!meta || !cellInspectorCtx.col) return;
    var val = editor ? editor.value : '';
    var bytes = typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(val).length : val.length;
    var typeLabel = cellInspectorCtx.col.type || 'text';
    meta.textContent = typeLabel + ' · ' + val.length + ' chars · ' + bytes + ' bytes' + (cellInspectorCtx.isNull ? ' · NULL' : '');
    if (fmtBadge) fmtBadge.textContent = detectCellFormatLabel(val, cellInspectorCtx.isNull);
  }
  function syncCellInspectorJsonButtons() {
    var editor = byId('cell-inspector-editor');
    var fmtBtn = byId('cell-inspector-format');
    var minBtn = byId('cell-inspector-minify');
    if (!editor || !fmtBtn || !minBtn) return;
    var validJson = false;
    var trimmed = editor.value.trim();
    if (trimmed && (trimmed.charAt(0) === '{' || trimmed.charAt(0) === '[')) {
      try {
        JSON.parse(trimmed);
        validJson = true;
      } catch (e) {}
    }
    fmtBtn.hidden = !validJson;
    minBtn.hidden = !validJson;
  }

  function openCellInspector(col, val, row) {
    var dlg = byId('cell-inspector-dialog');
    var editor = byId('cell-inspector-editor');
    var pre = byId('cell-inspector-pre');
    var dl = byId('cell-inspector-download');
    var saveBtn = byId('cell-inspector-save');
    var nullBtn = byId('cell-inspector-null');
    var copyBtn = byId('cell-inspector-copy');
    cellInspectorCtx = { col: col, row: row, isNull: val === null };
    if (byId('cell-inspector-title')) byId('cell-inspector-title').textContent = col.name;
    if (pre) pre.hidden = true;
    if (dl) dl.hidden = true;
    if (editor) {
      editor.hidden = false;
      var text = val === null ? '' : String(val);
      try {
        var parsed = JSON.parse(text);
        if (parsed && typeof parsed === 'object') {
          text = JSON.stringify(parsed, null, 2);
        }
      } catch (e) {}
      editor.value = text;
      var canSave = gridState.keyColumns.length > 0 && !!buildRowKey(row);
      editor.readOnly = !canSave;
      if (saveBtn) saveBtn.hidden = !canSave;
      if (nullBtn) nullBtn.hidden = !canSave || !col.nullable;
    }
    if (copyBtn) copyBtn.hidden = false;
    var wrapBtn = byId('cell-inspector-wrap');
    if (wrapBtn && editor) {
      var isWrapped = !editor.classList.contains('no-wrap');
      wrapBtn.classList.toggle('btn-active', isWrapped);
      wrapBtn.setAttribute('aria-pressed', isWrapped ? 'true' : 'false');
    }
    updateCellInspectorMeta();
    syncCellInspectorJsonButtons();
    openDialog(dlg, document.activeElement);
  }

  if (byId('cell-inspector-editor')) {
    byId('cell-inspector-editor').addEventListener('input', function () {
      cellInspectorCtx.isNull = false;
      updateCellInspectorMeta();
      syncCellInspectorJsonButtons();
    });
  }
  if (byId('cell-inspector-copy')) {
    byId('cell-inspector-copy').addEventListener('click', function () {
      var editor = byId('cell-inspector-editor');
      var pre = byId('cell-inspector-pre');
      var text = (editor && !editor.hidden) ? editor.value : (pre ? pre.textContent : '');
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          showToast('Copied to clipboard.', 'ok');
        }).catch(function () {});
      }
    });
  }
  if (byId('cell-inspector-format')) {
    byId('cell-inspector-format').addEventListener('click', function () {
      var editor = byId('cell-inspector-editor');
      if (!editor) return;
      try {
        editor.value = JSON.stringify(JSON.parse(editor.value), null, 2);
        cellInspectorCtx.isNull = false;
        updateCellInspectorMeta();
      } catch (e) {
        showToast('Invalid JSON.', 'error');
      }
    });
  }
  if (byId('cell-inspector-minify')) {
    byId('cell-inspector-minify').addEventListener('click', function () {
      var editor = byId('cell-inspector-editor');
      if (!editor) return;
      try {
        editor.value = JSON.stringify(JSON.parse(editor.value));
        cellInspectorCtx.isNull = false;
        updateCellInspectorMeta();
      } catch (e) {
        showToast('Invalid JSON.', 'error');
      }
    });
  }
  if (byId('cell-inspector-null')) {
    byId('cell-inspector-null').addEventListener('click', function () {
      var editor = byId('cell-inspector-editor');
      if (editor) editor.value = '';
      cellInspectorCtx.isNull = true;
      updateCellInspectorMeta();
    });
  }
  if (byId('cell-inspector-wrap')) {
    byId('cell-inspector-wrap').addEventListener('click', function () {
      var editor = byId('cell-inspector-editor');
      if (!editor) return;
      var isWrapped = !editor.classList.toggle('no-wrap');
      this.classList.toggle('btn-active', isWrapped);
      this.setAttribute('aria-pressed', isWrapped ? 'true' : 'false');
    });
  }
  if (byId('cell-inspector-dialog')) {
    byId('cell-inspector-dialog').addEventListener('keydown', function (ev) {
      if ((ev.ctrlKey || ev.metaKey) && ev.key && ev.key.toLowerCase() === 's') {
        var saveBtn = byId('cell-inspector-save');
        if (saveBtn && !saveBtn.hidden) {
          ev.preventDefault();
          saveBtn.click();
        }
      }
    });
  }
  if (byId('cell-inspector-save')) {
    byId('cell-inspector-save').addEventListener('click', function () {
      if (!cellInspectorCtx.col || !cellInspectorCtx.row) return;
      var key = buildRowKey(cellInspectorCtx.row);
      if (!key) { showToast('Primary/Unique key required.', 'error'); return; }
      var editor = byId('cell-inspector-editor');
      var fd = new FormData();
      fd.append('action', 'inline_update');
      fd.append('csrf_token', csrfToken);
      fd.append('database', gridState.database);
      fd.append('schema', gridState.schema);
      fd.append('table', gridState.table);
      fd.append('column', cellInspectorCtx.col.name);
      fd.append('key', JSON.stringify(key));
      fd.append('is_null', cellInspectorCtx.isNull ? '1' : '0');
      fd.append('value', editor ? editor.value : '');
      return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (res) {
          if (!res.ok) throw new Error(res.error || 'Update failed');
          closeDialog(byId('cell-inspector-dialog'));
          showToast('Cell saved.', 'ok');
          loadBrowseGrid();
        })
        .catch(function (err) {
          showToast(err.message, 'error');
        });
    });
  }

  function openBlobInspector(colName, row) {
    var key = buildRowKey(row);
    if (!key) { showToast('Key required to inspect BLOB.', 'error'); return; }
    var fd = new FormData();
    fd.append('action', 'blob_hex');
    fd.append('csrf_token', csrfToken);
    fd.append('database', gridState.database);
    fd.append('schema', gridState.schema);
    fd.append('table', gridState.table);
    fd.append('column', colName);
    fd.append('key', JSON.stringify(key));
    return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (!res.ok) throw new Error(res.error || 'Failed to load BLOB');
        var dlg = byId('cell-inspector-dialog');
        var pre = byId('cell-inspector-pre');
        var editor = byId('cell-inspector-editor');
        var dl = byId('cell-inspector-download');
        if (byId('cell-inspector-title')) byId('cell-inspector-title').textContent = colName + ' (BLOB · ' + formatBytes(res.size || 0) + ')';
        if (byId('cell-inspector-meta')) byId('cell-inspector-meta').textContent = 'BLOB · ' + formatBytes(res.size || 0);
        if (editor) editor.hidden = true;
        if (byId('cell-inspector-format')) byId('cell-inspector-format').hidden = true;
        if (byId('cell-inspector-minify')) byId('cell-inspector-minify').hidden = true;
        if (byId('cell-inspector-null')) byId('cell-inspector-null').hidden = true;
        if (byId('cell-inspector-save')) byId('cell-inspector-save').hidden = true;
        if (pre) {
          pre.hidden = false;
          pre.textContent = (res.hex || '').replace(/(.{2})/g, '$1 ').trim() + (res.truncated ? '\n… (truncated)' : '');
        }
        if (dl) {
          dl.hidden = false;
          dl.onclick = function () {
            var dlForm = document.createElement('form');
            dlForm.method = 'POST';
            dlForm.action = selfUrl;
            [['action', 'blob_download'], ['csrf_token', csrfToken], ['database', gridState.database], ['schema', gridState.schema], ['table', gridState.table], ['column', colName], ['key', JSON.stringify(key)]].forEach(function (pair) {
              var inp = document.createElement('input');
              inp.type = 'hidden';
              inp.name = pair[0];
              inp.value = pair[1];
              dlForm.appendChild(inp);
            });
            document.body.appendChild(dlForm);
            dlForm.submit();
            document.body.removeChild(dlForm);
          };
        }
        openDialog(dlg, document.activeElement);
      })
      .catch(function (err) {
        showToast(err.message, 'error');
      });
  }

  var rowCtxIdx = -1;
  var rowCtxMenu = byId('row-context-menu');
  function openRowContextMenu(x, y, rowIdx) {
    if (!rowCtxMenu) return;
    closeAllPopovers(rowCtxMenu);
    rowCtxIdx = rowIdx;
    rowCtxMenu.style.left = Math.min(x, window.innerWidth - 190) + 'px';
    rowCtxMenu.style.top = Math.min(y, window.innerHeight - 200) + 'px';
    rowCtxMenu.hidden = false;
  }
  if (rowCtxMenu) {
    document.addEventListener('click', function (ev) {
      if (!rowCtxMenu.hidden && !rowCtxMenu.contains(ev.target)) {
        rowCtxMenu.hidden = true;
      }
    });
    rowCtxMenu.addEventListener('click', function (ev) {
      var btn = ev.target.closest('button[data-row-action]');
      if (!btn || rowCtxIdx < 0 || !gridState.rows[rowCtxIdx]) return;
      var row = gridState.rows[rowCtxIdx];
      rowCtxMenu.hidden = true;
      var act = btn.getAttribute('data-row-action');
      if (act === 'inspect') {
        var targetCol = gridState.columns.find(function (c) {
          var v = row[c.name];
          return v !== null && typeof v !== 'object' && (String(v).length > 80 || String(v).charAt(0) === '{' || String(v).charAt(0) === '[');
        }) || gridState.columns[0];
        if (targetCol) {
          var v = row[targetCol.name];
          if (v && typeof v === 'object' && v.__blob) openBlobInspector(targetCol.name, row);
          else openCellInspector(targetCol, v, row);
        }
      } else if (act === 'edit') openRowCrudModal('edit', row);
      else if (act === 'clone') openRowCrudModal('clone', row);
      else if (act === 'copy') {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(JSON.stringify(row, null, 2));
          showToast('Row JSON copied.', 'success');
        }
      } else if (act === 'delete') {
        var key = buildRowKey(row);
        if (!key) { showToast('Primary/Unique key required to delete.', 'error'); return; }
        deleteRowKeys([key]);
      }
    });
  }

  function deleteRowKeys(keys) {
    var fd = new FormData();
    fd.append('action', 'delete_rows');
    fd.append('csrf_token', csrfToken);
    fd.append('database', gridState.database);
    fd.append('schema', gridState.schema);
    fd.append('table', gridState.table);
    fd.append('keys', JSON.stringify(keys));
    return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (!res.ok) throw new Error(res.error || 'Delete failed');
        showToast('Deleted ' + (res.affected || 0) + ' row(s).', 'success');
        loadBrowseGrid();
      })
      .catch(function (err) {
        var loadingEl = byId('struct-loading');
        if (loadingEl) loadingEl.hidden = true;
        showToast(err.message, 'error');
      });
  }

  function openRowCrudModal(mode, row) {
    var dlg = byId('row-crud-dialog');
    var fields = byId('row-crud-fields');
    var title = byId('row-crud-title');
    if (!dlg || !fields) return;
    title.textContent = mode === 'edit' ? 'Edit Row' : (mode === 'clone' ? 'Clone Row' : 'Insert Row');
    fields.innerHTML = '';

    gridState.columns.forEach(function (col) {
      var wrap = document.createElement('div');
      wrap.className = 'row-field';
      var head = document.createElement('div');
      head.className = 'row-field-head';
      head.innerHTML = '<strong>' + col.name + '</strong><span class="muted">' + (col.type || '') + (col.nullable ? ' · NULL' : '') + '</span>';
      wrap.appendChild(head);

      var controls = document.createElement('div');
      controls.className = 'row-field-controls';
      var val = row && Object.prototype.hasOwnProperty.call(row, col.name) ? row[col.name] : (col.default !== undefined ? col.default : null);
      var isNull = val === null;

      var input;
      var colTypeUpper = String(col.type || '').toUpperCase();
      var isTextAreaCol = /^(TEXT|MEDIUMTEXT|LONGTEXT|TINYTEXT|JSON)$/.test(colTypeUpper);
      if (isBlobCol(col)) {
        input = document.createElement('input');
        input.type = 'file';
        input.setAttribute('data-blob-col', col.name);
      } else if (isTextAreaCol) {
        input = document.createElement('textarea');
        input.rows = 3;
        input.style.flex = '1';
        input.setAttribute('data-col-input', col.name);
        input.value = isNull ? '' : String(val);
        if (col.nullable) input.placeholder = 'NULL';
        if (isNull) {
          input.disabled = true;
          input.style.opacity = '0.55';
        }
      } else {
        input = document.createElement('input');
        input.type = 'text';
        input.style.flex = '1';
        input.setAttribute('data-col-input', col.name);
        input.value = isNull ? '' : String(val);
        if (col.auto_increment) {
          input.placeholder = 'Auto-increment (leave blank)';
        } else if (col.nullable) {
          input.placeholder = 'NULL';
        }
        if (isNull) {
          input.disabled = true;
          input.style.opacity = '0.55';
        }
      }
      controls.appendChild(input);

      if (col.nullable) {
        var nullLbl = document.createElement('label');
        nullLbl.style.display = 'inline-flex';
        nullLbl.style.alignItems = 'center';
        nullLbl.style.gap = '6px';
        nullLbl.style.fontSize = '0.75rem';
        var nullCb = document.createElement('input');
        nullCb.type = 'checkbox';
        nullCb.setAttribute('data-col-null', col.name);
        nullCb.checked = isNull;
        nullCb.addEventListener('change', function () {
          input.disabled = nullCb.checked;
          input.style.opacity = nullCb.checked ? '0.55' : '';
        });
        nullLbl.appendChild(nullCb);
        nullLbl.appendChild(document.createTextNode('NULL'));
        controls.appendChild(nullLbl);
      }

      if (!isBlobCol(col)) {
        var fnSel = document.createElement('select');
        fnSel.setAttribute('data-col-fn', col.name);
        ['', 'NOW', 'UUID', 'MD5', 'SHA1', 'SHA2', 'UNHEX', 'CURRENT_TIMESTAMP'].forEach(function (fn) {
          var opt = document.createElement('option');
          opt.value = fn;
          opt.textContent = fn === '' ? 'Value' : fn + '()';
          fnSel.appendChild(opt);
        });
        controls.appendChild(fnSel);
      }

      wrap.appendChild(controls);
      fields.appendChild(wrap);
    });

    byId('row-crud-form').onsubmit = function (ev) {
      ev.preventDefault();
      var fd = new FormData();
      fd.append('action', mode === 'edit' ? 'update_row' : 'insert_row');
      fd.append('csrf_token', csrfToken);
      fd.append('database', gridState.database);
      fd.append('schema', gridState.schema);
      fd.append('table', gridState.table);
      if (mode === 'edit') {
        var key = buildRowKey(row);
        if (!key) { showToast('Key required for update.', 'error'); return; }
        fd.append('key', JSON.stringify(key));
      }
      var dataObj = {};
      var nullsArr = [];
      var funcsObj = {};
      gridState.columns.forEach(function (col) {
        var blobInp = fields.querySelector('input[data-blob-col="' + col.name + '"]');
        if (blobInp && blobInp.files && blobInp.files[0]) {
          fd.append('blob_' + col.name, blobInp.files[0]);
          return;
        }
        var nullCb = fields.querySelector('input[data-col-null="' + col.name + '"]');
        if (nullCb && nullCb.checked) {
          nullsArr.push(col.name);
          return;
        }
        var fnSel = fields.querySelector('select[data-col-fn="' + col.name + '"]');
        var inp = fields.querySelector('[data-col-input="' + col.name + '"]');
        if (fnSel && fnSel.value) {
          funcsObj[col.name] = { name: fnSel.value, value: inp ? inp.value : '' };
          return;
        }
        if (inp) dataObj[col.name] = inp.value;
      });
      fd.append('data', JSON.stringify(dataObj));
      fd.append('nulls', JSON.stringify(nullsArr));
      fd.append('functions', JSON.stringify(funcsObj));

      return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (res) {
          if (!res.ok) throw new Error(res.error || 'Save failed');
          dlg.close();
          showToast(mode === 'edit' ? 'Row updated.' : 'Row inserted.', 'success');
          loadBrowseGrid();
        })
        .catch(function (err) { showToast(err.message, 'error'); });
    };

    closeAllPopovers(null);
    if (dlg.showModal) dlg.showModal();
  }

  function addFilterRow(initial) {
    var container = byId('grid-filter-rows');
    if (!container) return;
    var row = document.createElement('div');
    row.className = 'filter-row';

    var colSel = document.createElement('select');
    gridState.columns.forEach(function (c) {
      var o = document.createElement('option');
      o.value = c.name;
      o.textContent = c.name;
      if (initial && initial.column === c.name) o.selected = true;
      colSel.appendChild(o);
    });

    var opSel = document.createElement('select');
    ['=', '!=', '<', '<=', '>', '>=', 'LIKE', 'LIKE %...%', 'NOT LIKE', 'IN', 'NOT IN', 'IS NULL', 'IS NOT NULL', 'BETWEEN', 'REGEXP'].forEach(function (op) {
      var o = document.createElement('option');
      o.value = op;
      o.textContent = op;
      if (initial && initial.operator === op) o.selected = true;
      opSel.appendChild(o);
    });

    var valInp = document.createElement('input');
    valInp.type = 'text';
    valInp.placeholder = 'Value';
    valInp.value = (initial && initial.value !== undefined) ? String(initial.value) : '';

    var rmBtn = document.createElement('button');
    rmBtn.type = 'button';
    rmBtn.className = 'btn';
    rmBtn.textContent = '×';
    rmBtn.setAttribute('aria-label', 'Remove filter');
    rmBtn.addEventListener('click', function () { row.remove(); });

    row.appendChild(colSel);
    row.appendChild(opSel);
    row.appendChild(valInp);
    row.appendChild(rmBtn);
    container.appendChild(row);
  }

  function loadBrowseGrid() {
    if (!gridState.table) return;
    var ws = byId('browse-workspace');
    if (ws) ws.hidden = false;
    setBrowseViewState('loading');

    var fd = new FormData();
    fd.append('action', 'browse_rows');
    fd.append('csrf_token', csrfToken);
    fd.append('database', gridState.database);
    fd.append('schema', gridState.schema);
    fd.append('table', gridState.table);
    fd.append('page', String(gridState.page));
    fd.append('limit', String(gridState.limit));
    fd.append('order_by', JSON.stringify(gridState.orderBy));
    fd.append('filters', JSON.stringify(gridState.filters));

    return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (!res.ok) throw new Error(res.error || 'Failed to browse rows');
        gridState.columns = res.columns || [];
        gridState.foreignKeys = res.foreign_keys || [];
        gridState.keyColumns = res.key_columns || [];
        gridState.rows = res.rows || [];
        gridState.total = res.total || 0;

        renderColVisMenu();
        var meta = byId('grid-meta');
        if (meta) meta.hidden = false;
        if (byId('grid-count-label')) byId('grid-count-label').textContent = gridState.total + ' total rows';
        if (byId('grid-timing-label')) byId('grid-timing-label').textContent = (res.duration_ms || 0) + ' ms';
        if (byId('grid-sql-preview')) byId('grid-sql-preview').textContent = res.sql_preview || '';

        var totalPages = Math.max(1, Math.ceil(gridState.total / gridState.limit));
        if (byId('grid-top-page-label')) byId('grid-top-page-label').textContent = gridState.page + ' / ' + totalPages;
        if (byId('grid-top-prev-btn')) byId('grid-top-prev-btn').disabled = gridState.page <= 1;
        if (byId('grid-top-next-btn')) byId('grid-top-next-btn').disabled = gridState.page >= totalPages;

        if (gridState.rows.length === 0) {
          setBrowseViewState(gridState.filters.length > 0 ? 'filtered-empty' : 'empty');
          return;
        }
        renderDataGrid();
        setBrowseViewState('data');
      })
      .catch(function (err) {
        setBrowseViewState('error', err.message);
      });
  }

  window.ddOpenTable = function (table, database, schema, keepFilters) {
    closeAllPopovers(null);
    if (byId('browse-overview-wrap')) byId('browse-overview-wrap').hidden = true;
    if (byId('browse-overview')) byId('browse-overview').hidden = true;
    gridState.table = table;
    gridState.database = database || '';
    gridState.schema = schema || '';
    gridState.page = 1;
    updateDocumentTitle(table, gridState.database);
    syncNavContext('browse');
    if (!keepFilters) {
      gridState.filters = [];
      gridState.orderBy = [];
      if (byId('grid-filter-rows')) byId('grid-filter-rows').innerHTML = '';
    }
    return loadBrowseGrid();
  };

  if (byId('grid-insert-btn')) byId('grid-insert-btn').addEventListener('click', function () { openRowCrudModal('insert', null); });
  if (byId('grid-refresh-btn')) byId('grid-refresh-btn').addEventListener('click', loadBrowseGrid);
  if (byId('browse-retry-btn')) byId('browse-retry-btn').addEventListener('click', loadBrowseGrid);
  if (byId('grid-limit-select')) {
    byId('grid-limit-select').addEventListener('change', function () {
      gridState.limit = parseInt(this.value, 10) || 50;
      gridState.page = 1;
      loadBrowseGrid();
    });
  }
  if (byId('grid-top-prev-btn')) byId('grid-top-prev-btn').addEventListener('click', function () { if (gridState.page > 1) { gridState.page--; loadBrowseGrid(); } });
  if (byId('grid-top-next-btn')) byId('grid-top-next-btn').addEventListener('click', function () { gridState.page++; loadBrowseGrid(); });
  if (byId('grid-bulk-clear')) {
    byId('grid-bulk-clear').addEventListener('click', function () {
      gridState.selectedIndices = {};
      document.querySelectorAll('#browse-grid-body input[data-row-select]').forEach(function (cb) {
        cb.checked = false;
        var tr = cb.closest('tr');
        if (tr) tr.classList.remove('is-selected');
      });
      var selAll = document.querySelector('#browse-grid-head input[type="checkbox"]');
      if (selAll) selAll.checked = false;
      updateBulkBar();
    });
  }
  if (byId('grid-filter-toggle')) {
    byId('grid-filter-toggle').addEventListener('click', function () {
      var b = byId('grid-filter-builder');
      if (!b) return;
      b.hidden = !b.hidden;
      this.setAttribute('aria-expanded', b.hidden ? 'false' : 'true');
      if (!b.hidden && byId('grid-filter-rows') && byId('grid-filter-rows').children.length === 0) {
        addFilterRow();
      }
    });
  }
  if (byId('grid-add-filter-btn')) byId('grid-add-filter-btn').addEventListener('click', function () { addFilterRow(); });
  if (byId('grid-apply-filter-btn')) {
    byId('grid-apply-filter-btn').addEventListener('click', function () {
      var rows = byId('grid-filter-rows') ? byId('grid-filter-rows').querySelectorAll('.filter-row') : [];
      var next = [];
      rows.forEach(function (r) {
        var sels = r.querySelectorAll('select');
        var inp = r.querySelector('input');
        if (sels.length >= 2) {
          next.push({ column: sels[0].value, operator: sels[1].value, value: inp ? inp.value : '' });
        }
      });
      gridState.filters = next;
      gridState.page = 1;
      loadBrowseGrid();
    });
  }
  function clearFiltersAndReload() {
    gridState.filters = [];
    gridState.page = 1;
    if (byId('grid-filter-rows')) byId('grid-filter-rows').innerHTML = '';
    loadBrowseGrid();
  }
  if (byId('grid-clear-filter-btn')) byId('grid-clear-filter-btn').addEventListener('click', clearFiltersAndReload);
  if (byId('browse-clear-filters-btn')) byId('browse-clear-filters-btn').addEventListener('click', clearFiltersAndReload);
  if (byId('grid-colvis-btn')) {
    byId('grid-colvis-btn').addEventListener('click', function () {
      var pop = byId('grid-colvis-pop');
      if (!pop) return;
      var opening = pop.hidden;
      if (opening) {
        closeAllPopovers(pop);
        pop.style.insetInlineStart = '';
        pop.style.insetInlineEnd = '';
      }
      pop.hidden = !opening;
      this.setAttribute('aria-expanded', opening ? 'true' : 'false');
      if (opening) {
        var rect = pop.getBoundingClientRect();
        if (rect.right > window.innerWidth - 8) {
          pop.style.insetInlineStart = 'auto';
          pop.style.insetInlineEnd = '0';
        }
      }
    });
  }
  if (byId('bulk-delete-btn')) {
    byId('bulk-delete-btn').addEventListener('click', function () {
      var keys = [];
      Object.keys(gridState.selectedIndices).forEach(function (idx) {
        var k = buildRowKey(gridState.rows[parseInt(idx, 10)]);
        if (k) keys.push(k);
      });
      if (!keys.length) { showToast('Primary/Unique key required for bulk delete.', 'error'); return; }
      deleteRowKeys(keys);
    });
  }
  if (byId('bulk-clone-btn')) {
    byId('bulk-clone-btn').addEventListener('click', function () {
      var firstIdx = Object.keys(gridState.selectedIndices)[0];
      if (firstIdx !== undefined) openRowCrudModal('clone', gridState.rows[parseInt(firstIdx, 10)]);
    });
  }
  if (byId('bulk-edit-btn')) {
    byId('bulk-edit-btn').addEventListener('click', function () {
      var dlg = byId('bulk-edit-dialog');
      var sel = byId('bulk-edit-col');
      if (!dlg || !sel) return;
      sel.innerHTML = '';
      gridState.columns.forEach(function (c) {
        var o = document.createElement('option');
        o.value = c.name;
        o.textContent = c.name;
        sel.appendChild(o);
      });
      byId('bulk-edit-form').onsubmit = function (ev) {
        ev.preventDefault();
        var keys = [];
        Object.keys(gridState.selectedIndices).forEach(function (idx) {
          var k = buildRowKey(gridState.rows[parseInt(idx, 10)]);
          if (k) keys.push(k);
        });
        if (!keys.length) { showToast('Key required for bulk edit.', 'error'); return; }
        var fd = new FormData();
        fd.append('action', 'bulk_update_rows');
        fd.append('csrf_token', csrfToken);
        fd.append('database', gridState.database);
        fd.append('schema', gridState.schema);
        fd.append('table', gridState.table);
        fd.append('keys', JSON.stringify(keys));
        fd.append('column', sel.value);
        fd.append('is_null', byId('bulk-edit-null').checked ? '1' : '0');
        fd.append('value', byId('bulk-edit-val').value);
        return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
          .then(function (r) { return r.json(); })
          .then(function (res) {
            if (!res.ok) throw new Error(res.error || 'Bulk update failed');
            dlg.close();
            showToast('Updated ' + (res.affected || 0) + ' row(s).', 'success');
            loadBrowseGrid();
          })
          .catch(function (err) { showToast(err.message, 'error'); });
      };
      closeAllPopovers(null);
      if (dlg.showModal) dlg.showModal();
    });
  }
  if (byId('bulk-export-btn')) {
    byId('bulk-export-btn').addEventListener('click', function () {
      var selected = [];
      Object.keys(gridState.selectedIndices).forEach(function (idx) {
        selected.push(gridState.rows[parseInt(idx, 10)]);
      });
      var blob = new Blob([JSON.stringify(selected, null, 2)], { type: 'application/json' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = (gridState.table || 'rows') + '-selected.json';
      a.click();
      URL.revokeObjectURL(url);
    });
  }

  // Structure Designer, Database-Wide Search & Operations Overview
  var structCreateCols = [];
  var structOriginalCols = [];
  var structDesignerMode = 'create';

  function parseColumnTypeSpec(rawType) {
    var s = String(rawType || '').trim();
    var m = s.match(/^([a-zA-Z0-9_ ]+?)(?:\s*\(([^)]+)\))?(?:\s+(unsigned|zerofill))*\s*$/i);
    if (!m) {
      return { type: s.toUpperCase() || 'VARCHAR', length: '', unsigned: /\bunsigned\b/i.test(s), zerofill: /\bzerofill\b/i.test(s) };
    }
    var base = (m[1] || 'VARCHAR').trim().toUpperCase();
    var len = (m[2] || '').trim();
    return { type: base, length: len, unsigned: /\bunsigned\b/i.test(s), zerofill: /\bzerofill\b/i.test(s) };
  }

  function formatColumnTypeSpec(col) {
    var base = String(col.type || 'TEXT').trim();
    var len = String(col.length || '').trim();
    if (len && base.indexOf('(') === -1) {
      return base + '(' + len + ')';
    }
    return base;
  }

  function syncStructHeaderMode() {
    var isEdit = structDesignerMode === 'edit' && !!gridState.table;
    var isSqliteEngine = (dbSummaryState.engine || '').toLowerCase() === 'sqlite';
    if (byId('struct-new-table-btn')) byId('struct-new-table-btn').hidden = isEdit;
    if (byId('struct-existing-add-col-btn')) byId('struct-existing-add-col-btn').hidden = !isEdit;
    if (byId('struct-existing-save-btn')) byId('struct-existing-save-btn').hidden = !isEdit;
    if (byId('struct-strict-wrap')) byId('struct-strict-wrap').hidden = !isSqliteEngine;
    if (!isSqliteEngine && byId('struct-strict-cb')) byId('struct-strict-cb').checked = false;
    if (byId('struct-title')) byId('struct-title').textContent = isEdit ? ('Structure: ' + gridState.table) : 'Structure Designer';
  }

  function renderStructCreateCols() {
    var tbody = byId('struct-cols-body');
    var wrap = byId('struct-cols-wrap');
    if (!tbody || !wrap) return;
    wrap.hidden = false;
    tbody.innerHTML = '';
    var hasPk = false;
    structCreateCols.forEach(function (col, idx) {
      if (col.primary_key) hasPk = true;
      var tr = document.createElement('tr');
      tr.innerHTML = '<td><input type="text" value="' + (col.name || '') + '" data-sc="name" style="min-width:110px;"></td>'
        + '<td><input type="text" value="' + (col.type || 'VARCHAR') + '" data-sc="type" style="min-width:100px;"></td>'
        + '<td><input type="text" value="' + (col.length || '') + '" data-sc="length" style="width:70px;"></td>'
        + '<td><input type="checkbox" data-sc="nullable"' + (col.nullable ? ' checked' : '') + '></td>'
        + '<td><input type="checkbox" data-sc="primary_key"' + (col.primary_key ? ' checked' : '') + '></td>'
        + '<td><input type="checkbox" data-sc="auto_increment"' + (col.auto_increment ? ' checked' : '') + '></td>'
        + '<td><input type="text" value="' + (col.default || '') + '" data-sc="default" style="width:90px;"></td>'
        + '<td><input type="text" value="' + (col.comment || '') + '" placeholder="Comment" data-sc="comment" style="width:100px;"></td>'
        + '<td><button type="button" class="btn" data-sc-rm="' + idx + '">×</button></td>';
      tr.querySelectorAll('input').forEach(function (inp) {
        inp.addEventListener('change', function () {
          var key = inp.getAttribute('data-sc');
          structCreateCols[idx][key] = inp.type === 'checkbox' ? inp.checked : inp.value;
          updateStructWarning();
        });
      });
      var rmBtn = tr.querySelector('button[data-sc-rm]');
      if (rmBtn) rmBtn.addEventListener('click', function () {
        var targetCol = structCreateCols[idx];
        if (structDesignerMode === 'edit' && targetCol && !targetCol._isNew && targetCol._origName) {
          confirmAction('Drop column "' + targetCol._origName + '" from ' + gridState.table + '? This cannot be undone.', 'Drop Column').then(function (ok) {
            if (!ok) return;
            var remaining = structCreateCols.filter(function (_, i) { return i !== idx; }).map(function (c) {
              return Object.assign({}, c, { type: formatColumnTypeSpec(c) });
            });
            var spec = (dbSummaryState.engine || '').toLowerCase() === 'sqlite'
              ? { op: 'rebuild', columns: remaining }
              : { op: 'drop_column', column: targetCol._origName };
            apiPost('alter_table', {
              database: gridState.database,
              schema: gridState.schema,
              table: gridState.table,
              spec: JSON.stringify(spec)
            }).then(function () {
              toast('Column dropped: ' + targetCol._origName, 'ok');
              loadStructureForActiveTable();
            }).catch(function (err) { toast(err.message, 'error'); });
          });
          return;
        }
        structCreateCols.splice(idx, 1);
        renderStructCreateCols();
      });
      tbody.appendChild(tr);
    });
    updateStructWarning(hasPk);
  }

  function updateStructWarning(hasPk) {
    var warn = byId('struct-warning');
    if (!warn) return;
    if (typeof hasPk !== 'boolean') {
      hasPk = structCreateCols.some(function (c) { return !!c.primary_key; });
    }
    if (structCreateCols.length > 0 && !hasPk) {
      warn.hidden = false;
      warn.textContent = 'Tip: InnoDB/SQL tables perform best with a Primary Key.';
    } else {
      warn.hidden = true;
    }
  }

  function loadStructureForActiveTable() {
    if (!gridState.database || !gridState.table) return;
    var loadingEl = byId('struct-loading');
    if (loadingEl) loadingEl.hidden = false;
    var fd = new FormData();
    fd.append('action', 'get_ddl');
    fd.append('csrf_token', csrfToken);
    fd.append('database', gridState.database);
    fd.append('schema', gridState.schema);
    fd.append('table', gridState.table);
    return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (loadingEl) loadingEl.hidden = true;
        if (!res.ok) throw new Error(res.error || 'Failed to load structure');
        structDesignerMode = 'edit';
        syncStructHeaderMode();
        if (byId('struct-create-bar')) byId('struct-create-bar').hidden = true;
        if (byId('struct-subpanels')) byId('struct-subpanels').hidden = false;
        if (byId('struct-ddl-pre')) byId('struct-ddl-pre').textContent = res.ddl || '';

        structCreateCols = (res.columns || []).map(function (c) {
          var parsed = parseColumnTypeSpec(c.type);
          return {
            _origName: c.name,
            _isNew: false,
            name: c.name, type: parsed.type, length: parsed.length, nullable: !!c.nullable,
            unsigned: !!parsed.unsigned, zerofill: !!parsed.zerofill,
            on_update: /on\s+update\s+current_timestamp/i.test(String(c.extra || '')),
            primary_key: !!(c.primary_key || c.primary), auto_increment: !!c.auto_increment,
            default: c.default || '', comment: c.comment || ''
          };
        });
        structOriginalCols = structCreateCols.map(function (c) { return Object.assign({}, c); });
        renderStructCreateCols();

        var idxBody = byId('struct-idx-body');
        if (idxBody) {
          idxBody.innerHTML = '';
          (res.indexes || []).forEach(function (idx) {
            var idxKind = (idx.primary || String(idx.name || '').toUpperCase() === 'PRIMARY')
              ? 'PRIMARY'
              : (idx.unique ? 'UNIQUE' : 'INDEX');
            var tr = document.createElement('tr');
            tr.innerHTML = '<td>' + (idx.name || '') + '</td><td>' + idxKind + '</td><td>' + ((idx.columns || []).join(', ')) + '</td><td><button type="button" class="btn btn-sm btn-soft-danger">Drop</button></td>';
            tr.querySelector('button').addEventListener('click', function () {
              confirmAction('Drop index "' + (idx.name || idxKind) + '" from ' + gridState.table + '?', 'Drop Index').then(function (ok) {
                if (ok) manageIndexReq({ action: 'drop', name: idx.name });
              });
            });
            idxBody.appendChild(tr);
          });
        }

        var fkBody = byId('struct-fk-body');
        if (fkBody) {
          fkBody.innerHTML = '';
          (res.foreign_keys || []).forEach(function (fk) {
            var tr = document.createElement('tr');
            tr.innerHTML = '<td>' + (fk.name || '') + '</td><td>' + (fk.column || '') + '</td><td>' + (fk.ref_table || '') + '.' + (fk.ref_column || '') + '</td><td>' + (fk.on_delete || 'RESTRICT') + ' / ' + (fk.on_update || 'RESTRICT') + '</td><td><button type="button" class="btn btn-sm btn-soft-danger">Drop</button></td>';
            tr.querySelector('button').addEventListener('click', function () {
              confirmAction('Drop foreign key "' + (fk.name || fk.column) + '" from ' + gridState.table + '?', 'Drop FK').then(function (ok) {
                if (ok) manageFkReq({ action: 'drop', name: fk.name, column: fk.column });
              });
            });
            fkBody.appendChild(tr);
          });
        }
      })
      .catch(function (err) {
        var loadingEl = byId('struct-loading');
        if (loadingEl) loadingEl.hidden = true;
        showToast(err.message, 'error');
      });
  }

  function manageIndexReq(spec) {
    var fd = new FormData();
    fd.append('action', 'manage_index');
    fd.append('csrf_token', csrfToken);
    fd.append('database', gridState.database);
    fd.append('schema', gridState.schema);
    fd.append('table', gridState.table);
    fd.append('spec', JSON.stringify(spec));
    return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (!res.ok) throw new Error(res.error || 'Index operation failed');
        showToast('Index updated.', 'success');
        loadStructureForActiveTable();
      })
      .catch(function (err) {
        var loadingEl = byId('struct-loading');
        if (loadingEl) loadingEl.hidden = true;
        showToast(err.message, 'error');
      });
  }

  function manageFkReq(spec) {
    var fd = new FormData();
    fd.append('action', 'manage_fk');
    fd.append('csrf_token', csrfToken);
    fd.append('database', gridState.database);
    fd.append('schema', gridState.schema);
    fd.append('table', gridState.table);
    fd.append('spec', JSON.stringify(spec));
    return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (!res.ok) throw new Error(res.error || 'Foreign key operation failed');
        showToast('Foreign key updated.', 'success');
        loadStructureForActiveTable();
      })
      .catch(function (err) {
        var loadingEl = byId('struct-loading');
        if (loadingEl) loadingEl.hidden = true;
        showToast(err.message, 'error');
      });
  }

  if (byId('struct-new-table-btn')) {
    byId('struct-new-table-btn').addEventListener('click', function () {
      structDesignerMode = 'create';
      syncStructHeaderMode();
      if (byId('struct-new-table-btn')) byId('struct-new-table-btn').hidden = true;
      if (byId('struct-create-bar')) byId('struct-create-bar').hidden = false;
      if (byId('struct-subpanels')) byId('struct-subpanels').hidden = false;
      structCreateCols = [
        { name: 'id', type: 'INTEGER', length: '', nullable: false, primary_key: true, auto_increment: true, default: '', comment: '' },
        { name: 'name', type: 'TEXT', length: '', nullable: false, primary_key: false, auto_increment: false, default: '', comment: '' }
      ];
      renderStructCreateCols();
    });
  }
  if (byId('struct-existing-add-col-btn')) {
    byId('struct-existing-add-col-btn').addEventListener('click', function () {
      structCreateCols.push({ _isNew: true, name: '', type: 'VARCHAR', length: '255', nullable: true, primary_key: false, auto_increment: false, default: '', comment: '' });
      renderStructCreateCols();
    });
  }
  if (byId('struct-existing-save-btn')) {
    byId('struct-existing-save-btn').addEventListener('click', function () {
      if (!gridState.table) return;
      var eng = (dbSummaryState.engine || '').toLowerCase();
      if (eng === 'sqlite') {
        var colsPayload = structCreateCols.map(function (c) {
          return Object.assign({}, c, { type: formatColumnTypeSpec(c) });
        });
        apiPost('alter_table', {
          database: gridState.database,
          schema: gridState.schema,
          table: gridState.table,
          spec: JSON.stringify({ op: 'rebuild', columns: colsPayload })
        }).then(function () {
          toast('Structure changes saved.', 'ok');
          loadStructureForActiveTable();
        }).catch(function (err) { toast(err.message, 'error'); });
        return;
      }
      var ops = [];
      structCreateCols.forEach(function (c, i) {
        var colSpec = {
          name: (c.name || '').trim(),
          type: formatColumnTypeSpec(c),
          nullable: !!c.nullable,
          unsigned: !!c.unsigned,
          zerofill: !!c.zerofill,
          auto_increment: !!c.auto_increment,
          on_update: !!c.on_update,
          default: c.default,
          comment: c.comment
        };
        if (!colSpec.name) return;
        if (c._isNew) {
          ops.push({ op: 'add_column', column: colSpec });
        } else {
          var orig = structOriginalCols[i];
          if (orig && orig._origName && orig._origName !== colSpec.name) {
            ops.push({ op: 'rename_column', from: orig._origName, to: colSpec.name });
          }
          if (!orig || formatColumnTypeSpec(orig) !== colSpec.type || !!orig.nullable !== colSpec.nullable
              || !!orig.auto_increment !== colSpec.auto_increment || String(orig.default || '') !== String(colSpec.default || '')
              || String(orig.comment || '') !== String(colSpec.comment || '')) {
            ops.push({ op: 'modify_column', column: colSpec });
          }
        }
      });
      if (!ops.length) {
        toast('No column changes to save.', 'ok');
        return;
      }
      var chain = Promise.resolve();
      ops.forEach(function (spec) {
        chain = chain.then(function () {
          return apiPost('alter_table', {
            database: gridState.database,
            schema: gridState.schema,
            table: gridState.table,
            spec: JSON.stringify(spec)
          });
        });
      });
      chain.then(function () {
        toast('Structure changes saved.', 'ok');
        loadStructureForActiveTable();
      }).catch(function (err) { toast(err.message, 'error'); });
    });
  }
  if (byId('struct-add-col-btn')) {
    byId('struct-add-col-btn').addEventListener('click', function () {
      structCreateCols.push({ name: '', type: 'TEXT', length: '', nullable: true, primary_key: false, auto_increment: false, default: '', comment: '' });
      renderStructCreateCols();
    });
  }
  if (byId('struct-preview-ddl-btn')) {
    byId('struct-preview-ddl-btn').addEventListener('click', function () {
      var fd = new FormData();
      fd.append('action', 'create_table');
      fd.append('csrf_token', csrfToken);
      fd.append('preview_only', '1');
      fd.append('table', (byId('struct-table-name') && byId('struct-table-name').value) || 'new_table');
      fd.append('columns', JSON.stringify(structCreateCols));
      fd.append('options', JSON.stringify({ strict: !!(byId('struct-strict-cb') && byId('struct-strict-cb').checked) }));
      return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (res) {
          if (!res.ok) throw new Error(res.error || 'Preview failed');
          if (byId('struct-ddl-pre')) byId('struct-ddl-pre').textContent = res.ddl || '';
        })
        .catch(function (err) { showToast(err.message, 'error'); });
    });
  }
  if (byId('struct-save-table-btn')) {
    byId('struct-save-table-btn').addEventListener('click', function () {
      var tName = (byId('struct-table-name') && byId('struct-table-name').value.trim()) || '';
      if (!tName) { showToast('Table name is required.', 'error'); return; }
      var fd = new FormData();
      fd.append('action', 'create_table');
      fd.append('csrf_token', csrfToken);
      fd.append('database', gridState.database);
      fd.append('schema', gridState.schema);
      fd.append('table', tName);
      fd.append('columns', JSON.stringify(structCreateCols));
      fd.append('options', JSON.stringify({ strict: !!(byId('struct-strict-cb') && byId('struct-strict-cb').checked) }));
      return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (res) {
          if (!res.ok) throw new Error(res.error || 'Create table failed');
          showToast('Table created: ' + tName, 'success');
          window.ddOpenTable(tName, gridState.database, gridState.schema);
          loadStructureForActiveTable();
        })
        .catch(function (err) { showToast(err.message, 'error'); });
    });
  }
  if (byId('struct-refresh-btn')) byId('struct-refresh-btn').addEventListener('click', loadStructureForActiveTable);
  if (byId('idx-create-btn')) {
    byId('idx-create-btn').addEventListener('click', function () {
      var cols = (byId('idx-cols').value || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean).map(function (c) { return { column: c, direction: 'ASC' }; });
      manageIndexReq({ action: 'create', name: byId('idx-name').value.trim(), type: byId('idx-type').value, columns: cols });
    });
  }
  if (byId('fk-create-btn')) {
    byId('fk-create-btn').addEventListener('click', function () {
      manageFkReq({
        action: 'create',
        column: byId('fk-col').value.trim(),
        ref_table: byId('fk-ref-table').value.trim(),
        ref_column: byId('fk-ref-col').value.trim(),
        on_delete: byId('fk-on-del').value,
        on_update: byId('fk-on-upd').value
      });
    });
  }

  if (byId('db-search-form')) {
    byId('db-search-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var fd = new FormData();
      fd.append('action', 'db_search');
      fd.append('csrf_token', csrfToken);
      fd.append('database', gridState.database);
      fd.append('schema', gridState.schema);
      fd.append('pattern', byId('db-search-pattern').value);
      fd.append('mode', byId('db-search-mode').value);
      return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (res) {
          if (!res.ok) throw new Error(res.error || 'Search failed');
          var tbody = byId('db-search-tbody');
          var wrap = byId('db-search-results');
          var empty = byId('db-search-empty');
          tbody.innerHTML = '';
          var items = res.results || [];
          wrap.hidden = items.length === 0;
          empty.hidden = items.length > 0;
          items.forEach(function (item) {
            var tr = document.createElement('tr');
            var firstCol = (item.columns && item.columns[0]) || null;
            tr.innerHTML = '<td>' + item.table + '</td><td class="num-col">' + item.matches + '</td><td>' + (item.columns || []).map(function (c) { return c.column + ' (' + c.count + ')'; }).join(', ') + '</td><td><button type="button" class="btn">Browse</button></td>';
            tr.querySelector('button').addEventListener('click', function () {
              if (firstCol) {
                gridState.filters = [{ column: firstCol.column, operator: firstCol.operator, value: firstCol.value }];
              }
              window.ddOpenTable(item.table, gridState.database, gridState.schema, !!firstCol);
              activateTab('browse', true);
            });
            tbody.appendChild(tr);
          });
        })
        .catch(function (err) { showToast(err.message, 'error'); });
    });
  }

  function syncOpsEngineVisibility(engine) {
    var eng = (engine || dbSummaryState.engine || '').toLowerCase();
    var isMysql = !eng || eng === 'mysql' || eng === 'mariadb';
    document.querySelectorAll('[data-ops-mysql]').forEach(function (el) { el.hidden = !isMysql; });
    document.querySelectorAll('[data-ops-vac]').forEach(function (el) { el.hidden = isMysql; });
  }

  function loadOpsOverview() {
    var inTable = typeof gridState !== 'undefined' && !!gridState.table;
    var tblScope = byId('ops-table-scope');
    var dbScope = byId('ops-db-scope');
    syncOpsEngineVisibility(dbSummaryState.engine);
    if (tblScope) tblScope.hidden = !inTable;
    if (dbScope) dbScope.hidden = inTable;
    if (inTable) {
      if (byId('ops-table-title')) byId('ops-table-title').textContent = 'Operations: ' + gridState.table;
      if (byId('ops-single-rename-input')) byId('ops-single-rename-input').value = gridState.table + '_renamed';
      if (byId('ops-single-copy-input')) byId('ops-single-copy-input').value = gridState.table + '_copy';
      return Promise.resolve();
    }
    var loadingEl = byId('ops-loading');
    if (loadingEl) loadingEl.hidden = false;
    var fd = new FormData();
    fd.append('action', 'table_overview');
    fd.append('csrf_token', csrfToken);
    fd.append('database', gridState.database);
    fd.append('schema', gridState.schema);
    return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (loadingEl) loadingEl.hidden = true;
        if (!res.ok) throw new Error(res.error || 'Failed to load overview');
        if (res.engine) {
          dbSummaryState.engine = res.engine;
          syncOpsEngineVisibility(res.engine);
        }
        var tbody = byId('ops-overview-body');
        if (!tbody) return;
        tbody.innerHTML = '';
        if (byId('ops-select-all')) {
          byId('ops-select-all').checked = false;
          byId('ops-select-all').indeterminate = false;
        }
        (res.tables || []).forEach(function (t) {
          var tr = document.createElement('tr');
          var rowsVal = t.rows_estimate !== undefined && t.rows_estimate !== null ? t.rows_estimate : (t.rows !== undefined ? t.rows : '0');
          var dataVal = Number(t.data_bytes !== undefined ? t.data_bytes : (t.data_length || 0));
          var idxVal = Number(t.index_bytes !== undefined ? t.index_bytes : (t.index_length || 0));
          var freeVal = Number(t.data_free || 0);
          tr.innerHTML = '<td><input type="checkbox" data-ops-table="' + t.name + '"></td>'
            + '<td>' + t.name + '</td><td>' + (t.engine || '') + '</td>'
            + '<td class="num-col">' + rowsVal + '</td>'
            + '<td class="num-col">' + formatBytes(dataVal) + '</td>'
            + '<td class="num-col">' + formatBytes(idxVal) + '</td>'
            + '<td class="num-col">' + formatBytes(freeVal) + '</td>'
            + '<td>' + (t.collation || '') + '</td><td>' + (t.comment || '') + '</td>';
          tr.querySelector('input[data-ops-table]').addEventListener('change', function () {
            var all = document.querySelectorAll('input[data-ops-table]');
            var chk = document.querySelectorAll('input[data-ops-table]:checked');
            var sa = byId('ops-select-all');
            if (sa) {
              sa.checked = all.length > 0 && chk.length === all.length;
              sa.indeterminate = chk.length > 0 && chk.length < all.length;
            }
          });
          tbody.appendChild(tr);
        });
      })
      .catch(function (err) {
        var loadingEl = byId('ops-loading');
        if (loadingEl) loadingEl.hidden = true;
        showToast(err.message, 'error');
      });
  }

  if (byId('ops-select-all')) {
    byId('ops-select-all').addEventListener('change', function () {
      var checked = this.checked;
      document.querySelectorAll('input[data-ops-table]').forEach(function (cb) {
        cb.checked = checked;
      });
    });
  }
  if (byId('ops-refresh-btn')) byId('ops-refresh-btn').addEventListener('click', loadOpsOverview);
  if (byId('crumb-new-db-btn')) {
    byId('crumb-new-db-btn').addEventListener('click', function () {
      var dlg = byId('create-db-dialog');
      if (byId('create-db-name')) byId('create-db-name').value = '';
      if (byId('create-db-charset')) byId('create-db-charset').value = '';
      openDialog(dlg, byId('crumb-new-db-btn'));
    });
  }
  if (byId('create-db-form')) {
    byId('create-db-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var dbName = byId('create-db-name') ? byId('create-db-name').value.trim() : '';
      if (!dbName) return;
      apiPost('create_database', {
        name: dbName,
        charset: byId('create-db-charset') ? byId('create-db-charset').value.trim() : ''
      }).then(function () {
        closeDialog(byId('create-db-dialog'));
        toast('Database created: ' + dbName, 'ok');
        loadDatabases();
      }).catch(function (err) { toast(err.message, 'error'); });
    });
  }
  if (byId('crumb-drop-db-btn')) {
    byId('crumb-drop-db-btn').addEventListener('click', function () {
      var targetDb = getActiveDbName() || gridState.database || '';
      if (!targetDb) { toast('Select a database first.', 'error'); return; }
      var dlg = byId('drop-db-dialog');
      if (byId('drop-db-target')) byId('drop-db-target').textContent = targetDb;
      if (byId('drop-db-confirm-input')) byId('drop-db-confirm-input').value = '';
      openDialog(dlg, byId('crumb-drop-db-btn'));
    });
  }
  if (byId('drop-db-form')) {
    byId('drop-db-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var targetDb = getActiveDbName() || gridState.database || '';
      apiPost('drop_database', {
        name: targetDb,
        confirm_name: byId('drop-db-confirm-input').value.trim()
      }).then(function () {
        closeDialog(byId('drop-db-dialog'));
        reloadWithNotice('Database dropped.');
      }).catch(function (err) { toast(err.message, 'error'); });
    });
  }
  function runSingleTableOp(op, extraFields) {
    if (!gridState.table) return;
    var payload = {
      database: getActiveDbName() || gridState.database,
      schema: gridState.schema || '',
      op: op,
      tables: JSON.stringify([gridState.table])
    };
    Object.keys(extraFields || {}).forEach(function (k) { payload[k] = extraFields[k]; });
    apiPost('table_op', payload).then(function () {
      toast('Operation ' + op + ' completed on ' + gridState.table + '.', 'ok');
      if (op === 'drop') {
        exitTableContext();
        loadObjects();
      } else if (op === 'rename' && extraFields && extraFields.new_name) {
        loadObjects();
        window.ddOpenTable(extraFields.new_name, payload.database, payload.schema);
      } else {
        loadBrowseGrid();
      }
    }).catch(function (err) { toast(err.message, 'error'); });
  }
  if (byId('ops-single-maint')) {
    byId('ops-single-maint').addEventListener('click', function (ev) {
      var btn = ev.target.closest('button[data-table-op-single]');
      if (!btn) return;
      runSingleTableOp(btn.getAttribute('data-table-op-single'), {});
    });
  }
  if (byId('ops-single-rename-btn')) {
    byId('ops-single-rename-btn').addEventListener('click', function () {
      var newName = byId('ops-single-rename-input') ? byId('ops-single-rename-input').value.trim() : '';
      if (!newName) { toast('New table name is required.', 'error'); return; }
      runSingleTableOp('rename', { new_name: newName });
    });
  }
  if (byId('ops-single-copy-btn')) {
    byId('ops-single-copy-btn').addEventListener('click', function () {
      var newName = byId('ops-single-copy-input') ? byId('ops-single-copy-input').value.trim() : '';
      if (!newName) { toast('Copy target table name is required.', 'error'); return; }
      var withData = byId('ops-single-copy-data') && byId('ops-single-copy-data').checked ? '1' : '0';
      runSingleTableOp('copy', { new_name: newName, with_data: withData });
    });
  }
  if (byId('ops-single-engine-btn')) {
    byId('ops-single-engine-btn').addEventListener('click', function () {
      var eng = byId('ops-single-engine') ? byId('ops-single-engine').value.trim() : '';
      if (!eng) { toast('Engine name is required.', 'error'); return; }
      runSingleTableOp('change_engine', { engine: eng });
    });
  }
  if (byId('ops-single-collation-btn')) {
    byId('ops-single-collation-btn').addEventListener('click', function () {
      var col = byId('ops-single-collation') ? byId('ops-single-collation').value.trim() : '';
      if (!col) { toast('Collation is required.', 'error'); return; }
      runSingleTableOp('change_collation', { collation: col });
    });
  }
  if (byId('ops-single-ai-btn')) {
    byId('ops-single-ai-btn').addEventListener('click', function () {
      var val = byId('ops-single-ai') ? byId('ops-single-ai').value.trim() : '';
      if (!val) { toast('AUTO_INCREMENT value is required.', 'error'); return; }
      runSingleTableOp('set_auto_increment', { value: val });
    });
  }
  if (byId('ops-single-truncate-btn')) {
    byId('ops-single-truncate-btn').addEventListener('click', function () {
      confirmAction('TRUNCATE table ' + gridState.table + '? All rows will be permanently deleted.', 'Truncate').then(function (ok) {
        if (ok) runSingleTableOp('truncate', {});
      });
    });
  }
  if (byId('ops-single-drop-btn')) {
    byId('ops-single-drop-btn').addEventListener('click', function () {
      confirmAction('DROP table ' + gridState.table + '? This permanently deletes the table and all its data.', 'Drop Table').then(function (ok) {
        if (ok) runSingleTableOp('drop', {});
      });
    });
  }
  if (byId('ops-table-actions')) {
    byId('ops-table-actions').addEventListener('click', function (ev) {
      var btn = ev.target.closest('button[data-table-op]');
      if (!btn) return;
      var op = btn.getAttribute('data-table-op');
      var tables = [];
      document.querySelectorAll('input[data-ops-table]:checked').forEach(function (cb) {
        tables.push(cb.getAttribute('data-ops-table'));
      });
      if (!tables.length) { showToast('Select at least one table.', 'error'); return; }
      var fd = new FormData();
      fd.append('action', 'table_op');
      fd.append('csrf_token', csrfToken);
      fd.append('database', gridState.database);
      fd.append('schema', gridState.schema);
      fd.append('op', op);
      fd.append('tables', JSON.stringify(tables));
      if (op === 'rename' || op === 'copy') {
        var opDlg = byId('table-op-name-dialog');
        var opInp = byId('table-op-new-name');
        var withDataWrap = byId('table-op-with-data-wrap');
        if (byId('table-op-name-title')) byId('table-op-name-title').textContent = (op === 'rename' ? 'Rename Table: ' : 'Copy Table: ') + tables[0];
        if (withDataWrap) withDataWrap.hidden = op !== 'copy';
        if (opInp) opInp.value = tables[0] + (op === 'copy' ? '_copy' : '_renamed');
        if (opDlg && opDlg.showModal) {
          byId('table-op-name-form').onsubmit = function (ev2) {
            ev2.preventDefault();
            var targetName = opInp ? opInp.value.trim() : '';
            if (!targetName) return;
            fd.append('new_name', targetName);
            if (op === 'copy' && byId('table-op-with-data')) {
              fd.append('with_data', byId('table-op-with-data').checked ? '1' : '0');
            }
            opDlg.close();
            return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
              .then(function (r) { return r.json(); })
              .then(function (res) {
                if (!res.ok) throw new Error(res.error || 'Operation failed');
                showToast('Operation ' + op + ' completed.', 'success');
                loadOpsOverview();
              })
              .catch(function (err) { showToast(err.message, 'error'); });
          };
          closeAllPopovers(null);
          opDlg.showModal();
        }
        return;
      }
      return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (res) {
          if (!res.ok) throw new Error(res.error || 'Operation failed');
          showToast('Operation ' + op + ' completed.', 'success');
          loadOpsOverview();
        })
        .catch(function (err) { showToast(err.message, 'error'); });
    });
  }

  // Line-Numbered SQL Console, Chunked Import & Streaming Export
  var sqlTextarea = byId('sql-textarea');
  var sqlGutter = byId('sql-gutter');
  function syncSqlGutter() {
    if (!sqlTextarea || !sqlGutter) return;
    var lines = sqlTextarea.value.split('\n').length;
    var nums = [];
    for (var i = 1; i <= lines; i++) nums.push(i);
    sqlGutter.textContent = nums.join('\n');
    sqlGutter.scrollTop = sqlTextarea.scrollTop;
  }

  function encodeUtf8Hex(str) {
    var bytes = new TextEncoder().encode(str);
    var hex = '';
    for (var i = 0; i < bytes.length; i++) {
      var h = bytes[i].toString(16);
      hex += h.length === 1 ? '0' + h : h;
    }
    return hex;
  }

  function loadSqlStorage(key) {
    try {
      var raw = localStorage.getItem(key);
      var parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed : [];
    } catch (e) { return []; }
  }

  function makeSavedAction(iconId, label, onClick) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sql-saved-act';
    btn.title = label;
    btn.setAttribute('aria-label', label);
    btn.innerHTML = '<svg class="icon" aria-hidden="true" focusable="false"><use href="#' + iconId + '"></use></svg>';
    btn.addEventListener('click', function (ev) {
      ev.stopPropagation();
      onClick();
    });
    return btn;
  }

  function copySqlText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        showToast('SQL copied.', 'success');
      }).catch(function () {});
    }
  }

  function renderSqlLists() {
    var hList = byId('sql-history-list');
    var bList = byId('sql-bookmarks-list');
    if (hList) {
      hList.innerHTML = '';
      var histItems = loadSqlStorage('dd_sql_history').slice(0, 20);
      if (!histItems.length) {
        var hEmpty = document.createElement('p');
        hEmpty.className = 'sql-saved-empty';
        hEmpty.textContent = 'No query history yet.';
        hList.appendChild(hEmpty);
      } else {
        histItems.forEach(function (item) {
          var rawSql = item.sql || '';
          var row = document.createElement('div');
          row.className = 'sql-saved-row';
          var loadBtn = document.createElement('button');
          loadBtn.type = 'button';
          loadBtn.className = 'sql-saved-load';
          loadBtn.textContent = rawSql.replace(/\s+/g, ' ').trim();
          loadBtn.title = rawSql;
          loadBtn.addEventListener('click', function () {
            if (sqlTextarea) { sqlTextarea.value = rawSql; syncSqlGutter(); sqlTextarea.focus(); }
          });
          var msBadge = document.createElement('span');
          msBadge.className = 'sql-saved-ms';
          msBadge.textContent = (item.ms || 0) + ' ms';
          row.appendChild(loadBtn);
          row.appendChild(msBadge);
          row.appendChild(makeSavedAction('i-plus', 'Bookmark query', function () {
            var list = loadSqlStorage('dd_sql_bookmarks');
            list.unshift({ sql: rawSql, at: new Date().toISOString() });
            try { localStorage.setItem('dd_sql_bookmarks', JSON.stringify(list.slice(0, 50))); } catch (e) {}
            renderSqlLists();
            showToast('Query bookmarked.', 'success');
          }));
          row.appendChild(makeSavedAction('i-copy', 'Copy SQL', function () {
            copySqlText(rawSql);
          }));
          hList.appendChild(row);
        });
      }
    }
    if (bList) {
      bList.innerHTML = '';
      var bmItems = loadSqlStorage('dd_sql_bookmarks');
      if (!bmItems.length) {
        var bEmpty = document.createElement('p');
        bEmpty.className = 'sql-saved-empty';
        bEmpty.textContent = 'No saved bookmarks yet.';
        bList.appendChild(bEmpty);
      } else {
        bmItems.forEach(function (item, idx) {
          var rawSql = item.sql || '';
          var row = document.createElement('div');
          row.className = 'sql-saved-row';
          var loadBtn = document.createElement('button');
          loadBtn.type = 'button';
          loadBtn.className = 'sql-saved-load';
          loadBtn.textContent = rawSql.replace(/\s+/g, ' ').trim();
          loadBtn.title = rawSql;
          loadBtn.addEventListener('click', function () {
            if (sqlTextarea) { sqlTextarea.value = rawSql; syncSqlGutter(); sqlTextarea.focus(); }
          });
          row.appendChild(loadBtn);
          row.appendChild(makeSavedAction('i-copy', 'Copy SQL', function () {
            copySqlText(rawSql);
          }));
          row.appendChild(makeSavedAction('i-x', 'Remove bookmark', function () {
            var list = loadSqlStorage('dd_sql_bookmarks');
            list.splice(idx, 1);
            try { localStorage.setItem('dd_sql_bookmarks', JSON.stringify(list)); } catch (e) {}
            renderSqlLists();
          }));
          bList.appendChild(row);
        });
      }
    }
  }
  renderSqlLists();

  function stripLeadingSqlComments(s) {
    return String(s || '').replace(/^(?:\s|--[^\n]*(?:\n|$)|#[^\n]*(?:\n|$)|\/\*[\s\S]*?\*\/)+/g, '');
  }

  function runSqlConsole(explainMode) {
    if (!sqlTextarea) return;
    var selStart = sqlTextarea.selectionStart;
    var selEnd = sqlTextarea.selectionEnd;
    var sql = (selEnd > selStart) ? sqlTextarea.value.slice(selStart, selEnd) : sqlTextarea.value;
    if (!sql.trim()) { showToast('Enter SQL to run.', 'error'); return; }
    var fd = new FormData();
    fd.append('action', explainMode ? 'explain_sql' : 'run_sql');
    fd.append('csrf_token', csrfToken);
    fd.append('sql_hex', encodeUtf8Hex(sql));

    return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (!res.ok) throw new Error(res.error || 'SQL execution failed');
        var area = byId('sql-results-area');
        if (!area) return;
        area.innerHTML = '';

        if (explainMode) {
          var plan = res.plan || [];
          var wrap = document.createElement('div');
          wrap.className = 'table-wrap';
          var tbl = document.createElement('table');
          tbl.className = 'data-grid';
          if (plan.length) {
            var cols = Object.keys(plan[0]);
            var thead = document.createElement('thead');
            var htr = document.createElement('tr');
            cols.forEach(function (c) {
              var th = document.createElement('th');
              th.textContent = c;
              htr.appendChild(th);
            });
            thead.appendChild(htr);
            tbl.appendChild(thead);
            var tb = document.createElement('tbody');
            plan.forEach(function (row) {
              var tr = document.createElement('tr');
              var txt = JSON.stringify(row);
              if (/"type":"ALL"|Seq Scan|filesort|SCAN /.test(txt)) tr.className = 'plan-warn';
              cols.forEach(function (c) {
                var td = document.createElement('td');
                if (row[c] === null) {
                  var np = document.createElement('span');
                  np.className = 'null-pill';
                  np.textContent = 'NULL';
                  td.appendChild(np);
                } else {
                  td.textContent = String(row[c]);
                }
                tr.appendChild(td);
              });
              tb.appendChild(tr);
            });
            tbl.appendChild(tb);
          }
          wrap.appendChild(tbl);
          area.appendChild(wrap);
          return;
        }

        var hist = loadSqlStorage('dd_sql_history');
        var results = res.results || [];
        var totalMs = 0;
        var totalAffected = 0;
        var hasDdl = false;
        var execLogs = [];
        var resultSets = [];

        results.forEach(function (r, idx) {
          totalMs += r.duration_ms || 0;
          totalAffected += Number(r.affected || 0);
          if (/^(?:CREATE|ALTER|DROP|RENAME|TRUNCATE)\b/i.test(stripLeadingSqlComments(r.sql))) {
            hasDdl = true;
          }
          if (r.columns && r.columns.length) {
            resultSets.push({ index: idx + 1, result: r });
          } else {
            execLogs.push({ index: idx + 1, result: r });
          }
        });

        var summaryBar = document.createElement('div');
        summaryBar.className = 'sql-summary-bar';
        var dot = document.createElement('span');
        dot.className = 'dot dot-ok';
        dot.setAttribute('aria-hidden', 'true');
        var summaryText = document.createElement('span');
        summaryText.className = 'tabular';
        summaryText.textContent = results.length + (results.length === 1 ? ' statement executed' : ' statements executed')
          + ' \u00b7 ' + totalAffected + (totalAffected === 1 ? ' row affected' : ' rows affected')
          + ' \u00b7 ' + totalMs + ' ms total';
        summaryBar.appendChild(dot);
        summaryBar.appendChild(summaryText);
        area.appendChild(summaryBar);

        if (execLogs.length) {
          var logWrap = document.createElement('div');
          logWrap.className = 'table-wrap';
          var logTbl = document.createElement('table');
          logTbl.className = 'sql-log-table';
          logTbl.innerHTML = '<thead><tr><th class="sql-log-num">#</th><th>Statement</th><th>Result</th><th class="sql-log-time">Time</th></tr></thead>';
          var logBody = document.createElement('tbody');
          execLogs.forEach(function (entry) {
            var r = entry.result;
            var rawStmt = String(r.sql || '').trim();
            var tr = document.createElement('tr');
            var tdNum = document.createElement('td');
            tdNum.className = 'sql-log-num';
            tdNum.textContent = String(entry.index);
            var tdStmt = document.createElement('td');
            tdStmt.className = 'sql-log-stmt';
            var codeEl = document.createElement('code');
            codeEl.className = 'sql-log-code';
            codeEl.textContent = rawStmt.replace(/\s+/g, ' ');
            codeEl.title = rawStmt;
            tdStmt.appendChild(codeEl);
            var tdRes = document.createElement('td');
            tdRes.className = 'sql-log-res';
            var badge = document.createElement('span');
            badge.className = 'badge tabular';
            var aff = Number(r.affected || 0);
            badge.textContent = aff > 0 ? (aff + (aff === 1 ? ' row affected' : ' rows affected')) : 'OK';
            tdRes.appendChild(badge);
            var tdTime = document.createElement('td');
            tdTime.className = 'sql-log-time';
            tdTime.textContent = (r.duration_ms || 0) + ' ms';
            tr.appendChild(tdNum);
            tr.appendChild(tdStmt);
            tr.appendChild(tdRes);
            tr.appendChild(tdTime);
            logBody.appendChild(tr);
          });
          logTbl.appendChild(logBody);
          logWrap.appendChild(logTbl);
          area.appendChild(logWrap);
        }

        resultSets.forEach(function (entry) {
          var r = entry.result;
          var card = document.createElement('div');
          card.style.display = 'grid';
          card.style.gap = '0.4rem';
          var meta = document.createElement('div');
          meta.className = 'grid-meta tabular';
          var rowCount = r.rows ? r.rows.length : 0;
          meta.textContent = (results.length > 1 ? ('#' + entry.index + ' \u00b7 ') : '')
            + rowCount + (rowCount === 1 ? ' row' : ' rows') + ' \u00b7 ' + (r.duration_ms || 0) + ' ms';
          card.appendChild(meta);
          var wrap = document.createElement('div');
          wrap.className = 'table-wrap';
          var tbl = document.createElement('table');
          tbl.className = 'data-grid';
          var thead = document.createElement('thead');
          var htr = document.createElement('tr');
          r.columns.forEach(function (c) {
            var th = document.createElement('th');
            th.textContent = c;
            htr.appendChild(th);
          });
          thead.appendChild(htr);
          tbl.appendChild(thead);
          var tb = document.createElement('tbody');
          (r.rows || []).forEach(function (row) {
            var tr = document.createElement('tr');
            r.columns.forEach(function (c) {
              var td = document.createElement('td');
              var v = row[c];
              if (v === null) {
                var np = document.createElement('span');
                np.className = 'null-pill';
                np.textContent = 'NULL';
                td.appendChild(np);
              } else {
                td.textContent = String(v);
              }
              tr.appendChild(td);
            });
            tb.appendChild(tr);
          });
          tbl.appendChild(tb);
          wrap.appendChild(tbl);
          card.appendChild(wrap);
          area.appendChild(card);
        });

        hist.unshift({ sql: sql.slice(0, 2000), ms: totalMs, at: new Date().toISOString() });
        try { localStorage.setItem('dd_sql_history', JSON.stringify(hist.slice(0, 100))); } catch (e) {}
        renderSqlLists();
        if (hasDdl && typeof loadObjects === 'function') {
          loadObjects();
        }
      })
      .catch(function (err) {
        var loadingEl = byId('struct-loading');
        if (loadingEl) loadingEl.hidden = true;
        showToast(err.message, 'error');
      });
  }

  if (sqlTextarea) {
    sqlTextarea.addEventListener('input', syncSqlGutter);
    sqlTextarea.addEventListener('scroll', function () {
      if (sqlGutter) sqlGutter.scrollTop = sqlTextarea.scrollTop;
    });
    sqlTextarea.addEventListener('keydown', function (ev) {
      if (ev.key === 'Tab') {
        ev.preventDefault();
        var s = sqlTextarea.selectionStart;
        var e = sqlTextarea.selectionEnd;
        sqlTextarea.value = sqlTextarea.value.slice(0, s) + '    ' + sqlTextarea.value.slice(e);
        sqlTextarea.selectionStart = sqlTextarea.selectionEnd = s + 4;
        syncSqlGutter();
      } else if ((ev.ctrlKey || ev.metaKey) && ev.key === 'Enter') {
        ev.preventDefault();
        runSqlConsole(false);
      } else if (ev.ctrlKey && ev.code === 'Space') {
        ev.preventDefault();
        var pop = byId('sql-autocomplete');
        if (!pop) return;
        var items = ['SELECT', 'FROM', 'WHERE', 'INSERT INTO', 'UPDATE', 'DELETE FROM', 'JOIN', 'ORDER BY', 'GROUP BY', 'LIMIT', 'EXPLAIN'];
        if (gridState.table) items.unshift(gridState.table);
        gridState.columns.forEach(function (c) { items.push(c.name); });
        pop.innerHTML = '';
        items.slice(0, 15).forEach(function (tok) {
          var b = document.createElement('button');
          b.type = 'button';
          b.textContent = tok;
          b.addEventListener('click', function () {
            var pos = sqlTextarea.selectionStart;
            sqlTextarea.value = sqlTextarea.value.slice(0, pos) + tok + ' ' + sqlTextarea.value.slice(pos);
            pop.hidden = true;
            sqlTextarea.focus();
            syncSqlGutter();
          });
          pop.appendChild(b);
        });
        pop.hidden = false;
      } else if (ev.key === 'Escape' && byId('sql-autocomplete')) {
        byId('sql-autocomplete').hidden = true;
      }
    });
  }
  if (byId('sql-clear-btn')) {
    byId('sql-clear-btn').addEventListener('click', function () {
      if (sqlTextarea) {
        sqlTextarea.value = '';
        syncSqlGutter();
        sqlTextarea.focus();
      }
      if (byId('sql-results-area')) byId('sql-results-area').innerHTML = '';
    });
  }
  if (byId('sql-run-btn')) byId('sql-run-btn').addEventListener('click', function () { runSqlConsole(false); });
  if (byId('sql-explain-btn')) byId('sql-explain-btn').addEventListener('click', function () { runSqlConsole(true); });
  if (byId('sql-bookmark-btn')) {
    byId('sql-bookmark-btn').addEventListener('click', function () {
      if (!sqlTextarea || !sqlTextarea.value.trim()) return;
      var list = loadSqlStorage('dd_sql_bookmarks');
      list.unshift({ sql: sqlTextarea.value.trim(), at: new Date().toISOString() });
      try { localStorage.setItem('dd_sql_bookmarks', JSON.stringify(list.slice(0, 50))); } catch (e) {}
      renderSqlLists();
      showToast('Query bookmarked.', 'success');
    });
  }

  // Chunked Import UI
  var importState = { jobId: '', paused: false, aborted: false, droppedFile: null };
  function updateImportFileMeta(file) {
    var metaEl = byId('import-file-meta');
    if (!metaEl) return;
    if (file) {
      metaEl.textContent = file.name + ' (' + formatBytes(file.size) + ')';
    }
  }
  var importFileInp = byId('import-file-input');
  var importDropzone = byId('import-dropzone');
  if (importFileInp) {
    importFileInp.addEventListener('change', function () {
      importState.droppedFile = null;
      if (importFileInp.files && importFileInp.files[0]) {
        updateImportFileMeta(importFileInp.files[0]);
      }
    });
  }
  if (importDropzone) {
    importDropzone.addEventListener('dragover', function (ev) {
      ev.preventDefault();
      importDropzone.classList.add('is-dragover');
    });
    importDropzone.addEventListener('dragleave', function () {
      importDropzone.classList.remove('is-dragover');
    });
    importDropzone.addEventListener('drop', function (ev) {
      ev.preventDefault();
      importDropzone.classList.remove('is-dragover');
      var f = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
      if (f) {
        importState.droppedFile = f;
        updateImportFileMeta(f);
      }
    });
  }
  if (byId('import-start-btn')) {
    byId('import-start-btn').addEventListener('click', async function () {
      var inp = byId('import-file-input');
      var file = importState.droppedFile || (inp && inp.files && inp.files[0]);
      if (!file) { showToast('Select a .sql, .sql.gz, or .sql.zip file.', 'error'); return; }
      importState.paused = false;
      importState.aborted = false;
      byId('import-progress-box').hidden = false;
      byId('import-pause-btn').hidden = false;
      byId('import-abort-btn').hidden = false;
      byId('import-phase-label').textContent = 'Initializing...';

      try {
        var initFd = new FormData();
        initFd.append('action', 'import_init');
        initFd.append('csrf_token', csrfToken);
        initFd.append('filename', file.name);
        var initRes = await (await fetch(selfUrl, { method: 'POST', body: initFd, credentials: 'same-origin' })).json();
        if (!initRes.ok) throw new Error(initRes.error || 'Import init failed');
        importState.jobId = initRes.job_id;
        var chunkSize = initRes.chunk_size || 524288;

        var offset = 0;
        while (offset < file.size) {
          if (importState.aborted) return;
          var slice = file.slice(offset, offset + chunkSize);
          var upFd = new FormData();
          upFd.append('action', 'import_upload_chunk');
          upFd.append('csrf_token', csrfToken);
          upFd.append('job_id', importState.jobId);
          upFd.append('chunk', slice, file.name);
          var upRes = await (await fetch(selfUrl, { method: 'POST', body: upFd, credentials: 'same-origin' })).json();
          if (!upRes.ok) throw new Error(upRes.error || 'Chunk upload failed');
          offset += slice.size;
          var pct = Math.min(100, Math.round((offset / file.size) * 100));
          byId('import-phase-label').textContent = 'Uploading (' + pct + '%)';
          byId('import-progress-fill').style.width = pct + '%';
        }

        while (true) {
          if (importState.aborted) return;
          if (importState.paused) {
            await new Promise(function (r) { setTimeout(r, 300); });
            continue;
          }
          var exFd = new FormData();
          exFd.append('action', 'import_execute_step');
          exFd.append('csrf_token', csrfToken);
          exFd.append('job_id', importState.jobId);
          exFd.append('continue_on_error', byId('import-continue-cb').checked ? '1' : '0');
          exFd.append('disable_fk_checks', byId('import-fk-cb').checked ? '1' : '0');
          exFd.append('wrap_transaction', byId('import-tx-cb').checked ? '1' : '0');
          var exRes = await (await fetch(selfUrl, { method: 'POST', body: exFd, credentials: 'same-origin' })).json();
          if (!exRes.ok) throw new Error(exRes.error || 'Import step failed');
          byId('import-phase-label').textContent = exRes.done ? 'Completed' : 'Executing (' + exRes.percent + '%)';
          byId('import-progress-fill').style.width = exRes.percent + '%';
          byId('import-stats-label').textContent = exRes.statements_ok + ' ok, ' + exRes.statements_failed + ' failed';
          if (exRes.done) {
            showToast('Import finished: ' + exRes.statements_ok + ' statements.', 'success');
            break;
          }
        }
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  }
  if (byId('import-pause-btn')) {
    byId('import-pause-btn').addEventListener('click', function () {
      importState.paused = !importState.paused;
      this.textContent = importState.paused ? 'Resume' : 'Pause';
    });
  }
  if (byId('import-abort-btn')) {
    byId('import-abort-btn').addEventListener('click', function () {
      importState.aborted = true;
      if (importState.jobId) {
        var fd = new FormData();
        fd.append('action', 'import_abort');
        fd.append('csrf_token', csrfToken);
        fd.append('job_id', importState.jobId);
        return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' });
      }
      byId('import-phase-label').textContent = 'Aborted';
    });
  }
  function syncExportOptions() {
    var fmtSel = byId('export-format');
    var fmt = fmtSel ? fmtSel.value : 'sql';
    document.querySelectorAll('[data-export-opt="sql"]').forEach(function (el) {
      el.hidden = fmt !== 'sql';
    });
    document.querySelectorAll('[data-export-opt="csv"]').forEach(function (el) {
      el.hidden = fmt !== 'csv' && fmt !== 'tsv';
    });
  }
  if (byId('export-format')) {
    byId('export-format').addEventListener('change', syncExportOptions);
    syncExportOptions();
  }
  var exportTablesCache = [];
  function syncExportTablesSummary() {
    var allCb = byId('export-tables-all');
    var sumEl = byId('export-tables-summary');
    var checks = document.querySelectorAll('#export-tables-list input[type="checkbox"]');
    var checked = document.querySelectorAll('#export-tables-list input[type="checkbox"]:checked');
    if (allCb && checks.length) {
      allCb.checked = checked.length === checks.length;
    }
    if (sumEl) {
      sumEl.textContent = (!checks.length || checked.length === checks.length)
        ? 'All tables'
        : (checked.length + ' of ' + checks.length + ' selected');
    }
  }
  function renderExportTables(tableList) {
    exportTablesCache = (tableList || []).map(function (t) { return t && t.name ? String(t.name) : ''; }).filter(Boolean);
    var listEl = byId('export-tables-list');
    if (!listEl) return;
    listEl.innerHTML = '';
    exportTablesCache.forEach(function (tName) {
      var lbl = document.createElement('label');
      lbl.className = 'check-pill';
      lbl.dataset.exportTableName = tName.toLowerCase();
      var cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.value = tName;
      cb.checked = true;
      cb.addEventListener('change', syncExportTablesSummary);
      lbl.appendChild(cb);
      lbl.appendChild(document.createTextNode(tName));
      listEl.appendChild(lbl);
    });
    syncExportTablesSummary();
  }
  if (byId('export-tables-all')) {
    byId('export-tables-all').addEventListener('change', function () {
      var checked = this.checked;
      document.querySelectorAll('#export-tables-list input[type="checkbox"]').forEach(function (cb) { cb.checked = checked; });
      syncExportTablesSummary();
    });
  }
  if (byId('export-tables-select-all')) {
    byId('export-tables-select-all').addEventListener('click', function () {
      document.querySelectorAll('#export-tables-list input[type="checkbox"]').forEach(function (cb) { cb.checked = true; });
      syncExportTablesSummary();
    });
  }
  if (byId('export-tables-select-none')) {
    byId('export-tables-select-none').addEventListener('click', function () {
      document.querySelectorAll('#export-tables-list input[type="checkbox"]').forEach(function (cb) { cb.checked = false; });
      syncExportTablesSummary();
    });
  }
  if (byId('export-tables-filter')) {
    byId('export-tables-filter').addEventListener('input', function () {
      var q = this.value.trim().toLowerCase();
      document.querySelectorAll('#export-tables-list label').forEach(function (lbl) {
        lbl.hidden = !!q && (lbl.dataset.exportTableName || '').indexOf(q) === -1;
      });
    });
  }
  if (byId('export-form')) {
    byId('export-form').addEventListener('submit', function () {
      if (byId('export-db-input')) byId('export-db-input').value = gridState.database || '';
      if (byId('export-schema-input')) byId('export-schema-input').value = gridState.schema || '';
      var tblInput = byId('export-tables-input');
      if (tblInput) {
        var allCb = byId('export-tables-all');
        if (allCb && allCb.checked) {
          tblInput.value = '[]';
        } else {
          var sel = Array.prototype.map.call(document.querySelectorAll('#export-tables-list input[type="checkbox"]:checked'), function (cb) { return cb.value; });
          tblInput.value = JSON.stringify(sel);
        }
      }
    });
  }

  // Privileges, Server Monitor & Interactive SVG ER Diagram
  function loadPrivileges() {
    var loadingEl = byId('priv-loading');
    if (loadingEl) loadingEl.hidden = false;
    var fd = new FormData();
    fd.append('action', 'manage_privileges');
    fd.append('csrf_token', csrfToken);
    fd.append('op', 'list');
    return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (loadingEl) loadingEl.hidden = true;
        if (!res.ok) throw new Error(res.error || 'Failed to load privileges');
        var notice = byId('priv-notice');
        if (notice) {
          notice.hidden = !res.notice;
          notice.textContent = res.notice || '';
        }
        var tbody = byId('priv-users-body');
        if (!tbody) return;
        tbody.innerHTML = '';
        (res.users || []).forEach(function (u) {
          var tr = document.createElement('tr');
          var badges = (u.risks || []).map(function (rk) { return '<span class="risk-badge">' + rk + '</span>'; }).join(' ');
          tr.innerHTML = '<td>' + (u.user || '(anonymous)') + '</td><td>' + (u.host || '') + '</td><td>' + badges + '</td>';
          tbody.appendChild(tr);
        });
      })
      .catch(function (err) {
        var loadingEl = byId('priv-loading');
        if (loadingEl) loadingEl.hidden = true;
        showToast(err.message, 'error');
      });
  }

  function submitPrivilegeDdl(previewOnly) {
    var fd = new FormData();
    fd.append('action', 'manage_privileges');
    fd.append('csrf_token', csrfToken);
    fd.append('op', byId('priv-op').value);
    fd.append('user', byId('priv-user').value.trim());
    fd.append('host', byId('priv-host').value.trim());
    fd.append('password', byId('priv-pass').value);
    fd.append('privilege', byId('priv-grant').value.trim());
    fd.append('target_db', byId('priv-db').value.trim());
    fd.append('preview_only', previewOnly ? '1' : '0');
    return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (!res.ok) throw new Error(res.error || 'Privilege command failed');
        var pre = byId('priv-ddl-pre');
        if (pre) { pre.hidden = false; pre.textContent = res.ddl_preview || ''; }
        if (res.executed) { showToast('Privilege DDL applied.', 'success'); loadPrivileges(); }
      })
      .catch(function (err) {
        var loadingEl = byId('struct-loading');
        if (loadingEl) loadingEl.hidden = true;
        showToast(err.message, 'error');
      });
  }
  if (byId('priv-refresh-btn')) byId('priv-refresh-btn').addEventListener('click', loadPrivileges);
  if (byId('priv-preview-btn')) byId('priv-preview-btn').addEventListener('click', function () { submitPrivilegeDdl(true); });
  if (byId('priv-ddl-form')) byId('priv-ddl-form').addEventListener('submit', function (ev) { ev.preventDefault(); submitPrivilegeDdl(false); });

  var monTimer = null;
  var monVarsCache = [];
  function renderMonitorVars(filterText) {
    var tbody = byId('mon-vars-body');
    if (!tbody) return;
    tbody.innerHTML = '';
    var q = (filterText || '').toLowerCase();
    monVarsCache.filter(function (v) { return !q || String(v.name || '').toLowerCase().indexOf(q) !== -1; }).slice(0, 250).forEach(function (v) {
      var tr = document.createElement('tr');
      tr.innerHTML = '<td>' + (v.name || '') + '</td><td style="font-variant-numeric:tabular-nums;">' + (v.value || '') + '</td>';
      tbody.appendChild(tr);
    });
  }

  function loadMonitor() {
    var loadingEl = byId('mon-loading');
    if (loadingEl) loadingEl.hidden = false;
    var fd = new FormData();
    fd.append('action', 'monitor_snapshot');
    fd.append('csrf_token', csrfToken);
    fd.append('database', gridState.database || '');
    return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (loadingEl) loadingEl.hidden = true;
        if (!res.ok) throw new Error(res.error || 'Monitor failed');
        var restWrap = byId('mon-restricted-wrap');
        var rest = byId('mon-restricted');
        var restCnt = byId('mon-restricted-count');
        if (restWrap && rest) {
          var notes = res.restricted || [];
          restWrap.hidden = notes.length === 0;
          if (restCnt) restCnt.textContent = String(notes.length);
          rest.textContent = notes.join('\n');
        }
        var kpisEl = byId('mon-kpis');
        if (kpisEl) {
          kpisEl.innerHTML = '';
          var rawKpis = res.kpis || {};
          var fmtCompact = function (n) {
            var num = Number(n);
            if (!isFinite(num)) return String(n);
            if (num >= 1000000000) return (num / 1000000000).toFixed(1) + 'B';
            if (num >= 1000000) return (num / 1000000).toFixed(1) + 'M';
            if (num >= 1000) return (num / 1000).toFixed(1) + 'K';
            return num.toLocaleString();
          };
          var fmtUptime = function (sec) {
            var s = Math.max(0, Math.floor(Number(sec) || 0));
            var d = Math.floor(s / 86400);
            var h = Math.floor((s % 86400) / 3600);
            var m = Math.floor((s % 3600) / 60);
            if (d > 0) return d + 'd ' + h + 'h ' + m + 'm';
            if (h > 0) return h + 'h ' + m + 'm';
            return m + 'm ' + (s % 60) + 's';
          };
          var addKpiCard = function (label, displayVal, titleVal) {
            var card = document.createElement('div');
            card.className = 'kpi-card';
            var lblEl = document.createElement('div');
            lblEl.className = 'kpi-label';
            lblEl.textContent = label;
            var valEl = document.createElement('div');
            valEl.className = 'kpi-value';
            valEl.textContent = displayVal;
            if (titleVal) valEl.title = titleVal;
            card.appendChild(lblEl);
            card.appendChild(valEl);
            kpisEl.appendChild(card);
          };
          var hasMysqlPool = Object.prototype.hasOwnProperty.call(rawKpis, 'innodb_buffer_pool_read_requests');
          Object.keys(rawKpis).forEach(function (k) {
            if (k === 'innodb_buffer_pool_reads' || k === 'innodb_buffer_pool_read_requests') return;
            var v = rawKpis[k];
            if (k === 'uptime_sec') {
              addKpiCard('Uptime', fmtUptime(v), Number(v).toLocaleString() + 's');
            } else if (k === 'threads_connected') {
              addKpiCard('Connections', Number(v).toLocaleString(), '');
            } else if (k === 'questions') {
              addKpiCard('Queries', fmtCompact(v), Number(v).toLocaleString());
            } else if (k === 'slow_queries') {
              addKpiCard('Slow Queries', fmtCompact(v), Number(v).toLocaleString());
            } else if (k === 'database_size_bytes') {
              addKpiCard('Database Size', formatBytes(Number(v || 0)), Number(v).toLocaleString() + ' B');
            } else {
              addKpiCard(k.replace(/_/g, ' '), String(v), '');
            }
          });
          if (hasMysqlPool) {
            var reqs = Number(rawKpis.innodb_buffer_pool_read_requests || 0);
            var reads = Number(rawKpis.innodb_buffer_pool_reads || 0);
            var ratio = reqs > 0 ? ((1 - (reads / reqs)) * 100).toFixed(2) + '%' : '—';
            addKpiCard('Buffer Pool Hit Ratio', ratio, 'Reads: ' + reads.toLocaleString() + ' / Requests: ' + reqs.toLocaleString());
          }
        }
        var pHead = byId('mon-proc-head');
        var pBody = byId('mon-proc-body');
        if (pHead && pBody) {
          pHead.innerHTML = '';
          pBody.innerHTML = '';
          var procs = res.processlist || [];
          if (procs.length) {
            var cols = Object.keys(procs[0]);
            pHead.innerHTML = '<tr>' + cols.map(function (c) { return '<th>' + c + '</th>'; }).join('') + '<th>Action</th></tr>';
            procs.forEach(function (row) {
              var tr = document.createElement('tr');
              var pid = row.Id || row.id || row.pid || 0;
              tr.innerHTML = cols.map(function (c) { return '<td>' + (row[c] === null ? '' : String(row[c])) + '</td>'; }).join('') + '<td><button type="button" class="btn btn-danger">Kill</button></td>';
              tr.querySelector('button').addEventListener('click', function () {
                var kfd = new FormData();
                kfd.append('action', 'monitor_kill');
                kfd.append('csrf_token', csrfToken);
                kfd.append('pid', String(pid));
                fetch(selfUrl, { method: 'POST', body: kfd, credentials: 'same-origin' })
                  .then(function (r2) { return r2.json(); })
                  .then(function (r2d) {
                    if (!r2d.ok) throw new Error(r2d.error || 'Kill failed');
                    showToast(r2d.message || 'Killed', 'success');
                    loadMonitor();
                  })
                  .catch(function (e) { showToast(e.message, 'error'); });
              });
              pBody.appendChild(tr);
            });
          }
        }
        monVarsCache = res.variables || [];
        renderMonitorVars(byId('mon-var-filter') ? byId('mon-var-filter').value : '');
      })
      .catch(function (err) {
        var loadingEl = byId('mon-loading');
        if (loadingEl) loadingEl.hidden = true;
        showToast(err.message, 'error');
      });
  }
  if (byId('mon-refresh-btn')) byId('mon-refresh-btn').addEventListener('click', loadMonitor);
  if (byId('mon-var-filter')) byId('mon-var-filter').addEventListener('input', function () { renderMonitorVars(this.value); });
  if (byId('mon-autorefresh-btn')) {
    byId('mon-autorefresh-btn').addEventListener('click', function () {
      if (monTimer) {
        clearInterval(monTimer);
        monTimer = null;
        this.textContent = 'Auto-refresh: Off';
      } else {
        monTimer = setInterval(loadMonitor, 5000);
        this.textContent = 'Auto-refresh: 5s';
      }
    });
  }

  // Interactive SVG ER Diagram
  function inferErEdges(tables, explicitEdges) {
    var explicitKeys = {};
    explicitEdges.forEach(function (e) {
      explicitKeys[e.from_table + '.' + e.from_column + '->' + e.to_table] = true;
    });
    var tableByLower = {};
    var strippedIndex = {};
    tables.forEach(function (t) {
      var low = t.name.toLowerCase();
      tableByLower[low] = t;
      var stripped = low.replace(/^[a-z0-9]+_(?:\d+_)?/, '');
      if (!strippedIndex[stripped]) strippedIndex[stripped] = [];
      strippedIndex[stripped].push(t);
    });
    function findTargetCol(targetTable, preferred, requireKey) {
      var cols = targetTable.columns || [];
      var prefLow = preferred ? preferred.toLowerCase() : '';
      for (var i = 0; i < cols.length; i++) {
        var isKey = !!(cols[i].primary_key || cols[i].primary || cols[i].key === 'PRI' || cols[i].key === 'UNI');
        if (prefLow && cols[i].name.toLowerCase() === prefLow && (!requireKey || isKey || prefLow === 'id')) return cols[i].name;
      }
      for (var j = 0; j < cols.length; j++) {
        if (cols[j].primary_key || cols[j].primary) return cols[j].name;
      }
      for (var k = 0; k < cols.length; k++) {
        if (cols[k].name.toLowerCase() === 'id') return cols[k].name;
      }
      return requireKey ? '' : (cols.length ? cols[0].name : '');
    }
    var wpHints = {
      comment_post_id: { stems: ['posts'], col: 'ID' },
      post_id: { stems: ['posts'], col: 'ID' },
      object_id: { stems: ['posts'], col: 'ID' },
      user_id: { stems: ['users'], col: 'ID' },
      post_author: { stems: ['users'], col: 'ID' },
      link_owner: { stems: ['users'], col: 'ID' },
      comment_user_id: { stems: ['users'], col: 'ID' },
      blog_id: { stems: ['blogs'], col: 'blog_id' },
      site_id: { stems: ['site'], col: 'id' },
      term_id: { stems: ['terms'], col: 'term_id' },
      term_taxonomy_id: { stems: ['term_taxonomy'], col: 'term_taxonomy_id' },
      comment_id: { stems: ['comments'], col: 'comment_ID' }
    };
    var inferred = [];
    tables.forEach(function (t) {
      (t.columns || []).forEach(function (c) {
        var colLow = String(c.name || '').toLowerCase();
        if (c.primary_key || c.primary) return;
        var candidates = [];
        var preferredCol = '';
        if (wpHints[colLow]) {
          candidates = wpHints[colLow].stems;
          preferredCol = wpHints[colLow].col;
        } else if (colLow.length > 3 && colLow.slice(-3) === '_id') {
          var stem = colLow.slice(0, -3);
          var parts = stem.split('_');
          candidates = [stem, stem + 's', stem + 'es'];
          if (parts.length > 1) {
            var last = parts[parts.length - 1];
            candidates.push(last, last + 's', last + 'es');
          }
          preferredCol = colLow;
        }
        var target = null;
        for (var ci = 0; ci < candidates.length && !target; ci++) {
          var cand = candidates[ci];
          if (tableByLower[cand] && tableByLower[cand].name !== t.name) {
            target = tableByLower[cand];
          } else if (strippedIndex[cand]) {
            for (var si = 0; si < strippedIndex[cand].length; si++) {
              if (strippedIndex[cand][si].name !== t.name) {
                target = strippedIndex[cand][si];
                break;
              }
            }
          }
        }
        if (target) {
          var key = t.name + '.' + c.name + '->' + target.name;
          if (!explicitKeys[key]) {
            explicitKeys[key] = true;
            var toCol = findTargetCol(target, preferredCol, !wpHints[colLow]);
            if (toCol) {
              inferred.push({
                from_table: t.name,
                from_column: c.name,
                to_table: target.name,
                to_column: toCol,
                inferred: true
              });
            }
          }
        }
      });
    });
    return inferred;
  }

  function renderErSvg() {
    var svg = byId('er-svg');
    if (!svg) return;
    var ns = 'http://www.w3.org/2000/svg';
    svg.innerHTML = '';

    var defs = document.createElementNS(ns, 'defs');
    function makeMarker(id, color) {
      var m = document.createElementNS(ns, 'marker');
      m.setAttribute('id', id);
      m.setAttribute('viewBox', '0 0 10 10');
      m.setAttribute('refX', '9');
      m.setAttribute('refY', '5');
      m.setAttribute('markerWidth', '7');
      m.setAttribute('markerHeight', '7');
      m.setAttribute('orient', 'auto-start-reverse');
      var p = document.createElementNS(ns, 'path');
      p.setAttribute('d', 'M 0 1.5 L 9 5 L 0 8.5 z');
      p.setAttribute('fill', color);
      m.appendChild(p);
      return m;
    }
    defs.appendChild(makeMarker('er-arrow', '#94a3b8'));
    defs.appendChild(makeMarker('er-arrow-active', '#2563eb'));
    defs.appendChild(makeMarker('er-arrow-inferred', '#64748b'));
    svg.appendChild(defs);

    var gRoot = document.createElementNS(ns, 'g');
    gRoot.setAttribute('transform', 'translate(' + erState.panX + ',' + erState.panY + ') scale(' + erState.zoom + ')');
    svg.appendChild(gRoot);

    var q = erState.filter.toLowerCase();
    var visible = erState.tables.filter(function (t) { return !q || t.name.toLowerCase().indexOf(q) !== -1; });
    var visibleMap = {};
    var colsPerRow = Math.max(2, Math.min(4, Math.ceil(Math.sqrt(Math.max(1, visible.length)))));
    var rowHeights = [];
    visible.forEach(function (t, i) {
      var r = Math.floor(i / colsPerRow);
      var colCount = Math.min(8, (t.columns || []).length);
      var h = 38 + colCount * 20;
      rowHeights[r] = Math.max(rowHeights[r] || 0, h);
    });
    var rowY = [36];
    for (var ri = 1; ri < rowHeights.length; ri++) {
      rowY[ri] = rowY[ri - 1] + rowHeights[ri - 1] + 44;
    }
    visible.forEach(function (t, i) {
      visibleMap[t.name] = t;
      if (!erState.positions[t.name]) {
        var r = Math.floor(i / colsPerRow);
        var c = i % colsPerRow;
        erState.positions[t.name] = { x: 36 + c * 280, y: rowY[r] };
      }
    });
    var maxX = 960;
    var maxY = 520;
    visible.forEach(function (t) {
      var p = erState.positions[t.name];
      var h = 38 + Math.min(8, (t.columns || []).length) * 20;
      if (p) {
        maxX = Math.max(maxX, p.x + 280);
        maxY = Math.max(maxY, p.y + h + 48);
      }
    });
    var svgW = Math.max(960, Math.ceil(maxX * erState.zoom + Math.max(0, erState.panX)));
    var svgH = Math.max(520, Math.ceil(maxY * erState.zoom + Math.max(0, erState.panY)));
    svg.setAttribute('width', String(svgW));
    svg.setAttribute('height', String(svgH));
    svg.setAttribute('viewBox', '0 0 ' + svgW + ' ' + svgH);

    function colOffsetY(table, colName) {
      var cols = (table.columns || []).slice(0, 8);
      for (var i = 0; i < cols.length; i++) {
        if (cols[i].name === colName) return 40 + i * 20;
      }
      return 16;
    }

    var edgesToDraw = erState.edges.slice();
    if (erState.showInferred && erState.inferredEdges.length) {
      edgesToDraw = edgesToDraw.concat(erState.inferredEdges);
    }

    edgesToDraw.forEach(function (e) {
      var t1 = visibleMap[e.from_table];
      var t2 = visibleMap[e.to_table];
      if (!t1 || !t2) return;
      var p1 = erState.positions[e.from_table];
      var p2 = erState.positions[e.to_table];
      var w = 245;
      var y1 = p1.y + colOffsetY(t1, e.from_column);
      var y2 = p2.y + colOffsetY(t2, e.to_column);
      var x1, x2, c1x, c2x;
      if (p2.x >= p1.x + w - 20) {
        x1 = p1.x + w;
        x2 = p2.x;
        var midR = (x1 + x2) / 2;
        c1x = midR;
        c2x = midR;
      } else if (p1.x >= p2.x + w - 20) {
        x1 = p1.x;
        x2 = p2.x + w;
        var midL = (x1 + x2) / 2;
        c1x = midL;
        c2x = midL;
      } else {
        x1 = p1.x + w;
        x2 = p2.x + w;
        var bulge = Math.max(x1, x2) + 48;
        c1x = bulge;
        c2x = bulge;
      }
      var path = document.createElementNS(ns, 'path');
      path.setAttribute('d', 'M ' + x1 + ' ' + y1 + ' C ' + c1x + ' ' + y1 + ', ' + c2x + ' ' + y2 + ', ' + x2 + ' ' + y2);
      path.setAttribute('fill', 'none');
      var active = erState.selectedTable && (erState.selectedTable === e.from_table || erState.selectedTable === e.to_table);
      if (e.inferred) {
        path.setAttribute('stroke', active ? '#2563eb' : '#64748b');
        path.setAttribute('stroke-width', active ? '2' : '1.35');
        path.setAttribute('stroke-dasharray', '5,4');
        path.setAttribute('opacity', active ? '0.95' : '0.68');
        path.setAttribute('marker-end', active ? 'url(#er-arrow-active)' : 'url(#er-arrow-inferred)');
      } else {
        path.setAttribute('stroke', active ? '#2563eb' : '#94a3b8');
        path.setAttribute('stroke-width', active ? '2.5' : '1.75');
        path.setAttribute('marker-end', active ? 'url(#er-arrow-active)' : 'url(#er-arrow)');
      }
      var titleEl = document.createElementNS(ns, 'title');
      titleEl.textContent = e.from_table + '.' + (e.from_column || '') + ' -> ' + e.to_table + '.' + (e.to_column || '') + (e.inferred ? ' (inferred)' : ' (FK)');
      path.appendChild(titleEl);
      gRoot.appendChild(path);
    });

    visible.forEach(function (t) {
      var pos = erState.positions[t.name];
      var cols = (t.columns || []).slice(0, 8);
      var h = 38 + cols.length * 20;
      var g = document.createElementNS(ns, 'g');
      g.setAttribute('transform', 'translate(' + pos.x + ',' + pos.y + ')');
      g.style.cursor = 'move';

      var rect = document.createElementNS(ns, 'rect');
      rect.setAttribute('width', '245');
      rect.setAttribute('height', String(h));
      rect.setAttribute('rx', '8');
      rect.setAttribute('fill', 'var(--surface)');
      rect.setAttribute('stroke', erState.selectedTable === t.name ? 'var(--accent)' : 'var(--border)');
      rect.setAttribute('stroke-width', erState.selectedTable === t.name ? '2' : '1');
      g.appendChild(rect);

      var hdr = document.createElementNS(ns, 'rect');
      hdr.setAttribute('width', '245');
      hdr.setAttribute('height', '26');
      hdr.setAttribute('rx', '8');
      hdr.setAttribute('fill', 'var(--surface-2)');
      g.appendChild(hdr);

      var title = document.createElementNS(ns, 'text');
      title.setAttribute('x', '10');
      title.setAttribute('y', '17');
      title.setAttribute('font-size', '12');
      title.setAttribute('font-weight', '700');
      title.setAttribute('fill', 'var(--text)');
      title.textContent = t.name.length > 26 ? t.name.slice(0, 25) + '…' : t.name;
      g.appendChild(title);

      cols.forEach(function (c, ci) {
        var txt = document.createElementNS(ns, 'text');
        txt.setAttribute('x', '10');
        txt.setAttribute('y', String(44 + ci * 20));
        txt.setAttribute('font-size', '11');
        txt.setAttribute('fill', 'var(--text-2)');
        var pkMark = (c.primary_key || c.primary) ? 'PK ' : '';
        var label = pkMark + c.name + ' : ' + (c.type || '');
        txt.textContent = label.length > 30 ? label.slice(0, 29) + '…' : label;
        g.appendChild(txt);
      });

      g.addEventListener('pointerdown', function (ev) {
        ev.stopPropagation();
        erState.selectedTable = t.name;
        var startX = ev.clientX;
        var startY = ev.clientY;
        var origX = pos.x;
        var origY = pos.y;
        function onMove(mv) {
          pos.x = origX + (mv.clientX - startX) / erState.zoom;
          pos.y = origY + (mv.clientY - startY) / erState.zoom;
          renderErSvg();
        }
        function onUp() {
          window.removeEventListener('pointermove', onMove);
          window.removeEventListener('pointerup', onUp);
        }
        window.addEventListener('pointermove', onMove);
        window.addEventListener('pointerup', onUp);
        renderErSvg();
      });
      gRoot.appendChild(g);
    });
  }

  function loadSchemaEr() {
    var loadingEl = byId('er-loading');
    if (loadingEl) loadingEl.hidden = false;
    var fd = new FormData();
    fd.append('action', 'schema_graph');
    fd.append('csrf_token', csrfToken);
    fd.append('database', gridState.database || '');
    fd.append('schema', gridState.schema || '');
    return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (loadingEl) loadingEl.hidden = true;
        if (!res.ok) throw new Error(res.error || 'Failed to load schema graph');
        erState.tables = res.tables || [];
        erState.edges = res.edges || [];
        erState.inferredEdges = inferErEdges(erState.tables, erState.edges);
        erState.positions = {};
        renderErSvg();
      })
      .catch(function (err) {
        if (loadingEl) loadingEl.hidden = true;
        showToast(err.message, 'error');
      });
  }
  if (byId('er-svg')) {
    byId('er-svg').addEventListener('pointerdown', function (ev) {
      var startX = ev.clientX;
      var startY = ev.clientY;
      var origX = erState.panX;
      var origY = erState.panY;
      function onPanMove(mv) {
        erState.panX = origX + (mv.clientX - startX);
        erState.panY = origY + (mv.clientY - startY);
        renderErSvg();
      }
      function onPanUp() {
        window.removeEventListener('pointermove', onPanMove);
        window.removeEventListener('pointerup', onPanUp);
      }
      window.addEventListener('pointermove', onPanMove);
      window.addEventListener('pointerup', onPanUp);
    });
  }
  if (byId('er-show-inferred')) {
    byId('er-show-inferred').addEventListener('change', function () {
      erState.showInferred = this.checked;
      renderErSvg();
    });
  }
  if (byId('er-zoom-in')) byId('er-zoom-in').addEventListener('click', function () { erState.zoom = Math.min(2.5, erState.zoom + 0.15); renderErSvg(); });
  if (byId('er-zoom-out')) byId('er-zoom-out').addEventListener('click', function () { erState.zoom = Math.max(0.35, erState.zoom - 0.15); renderErSvg(); });
  if (byId('er-zoom-reset')) byId('er-zoom-reset').addEventListener('click', function () { erState.zoom = 1; erState.panX = 0; erState.panY = 0; renderErSvg(); });
  if (byId('er-filter')) byId('er-filter').addEventListener('input', function () { erState.filter = this.value; renderErSvg(); });
  if (byId('er-download-svg')) {
    byId('er-download-svg').addEventListener('click', function () {
      var svg = byId('er-svg');
      if (!svg) return;
      var blob = new Blob([svg.outerHTML], { type: 'image/svg+xml;charset=utf-8' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = (gridState.database || 'schema') + '-er.svg';
      a.click();
      URL.revokeObjectURL(url);
    });
  }

  function renderInsertTabForm() {
    var empty = byId('insert-tab-empty');
    var form = byId('insert-tab-form');
    var fields = byId('insert-tab-fields');
    if (!empty || !form || !fields) return;
    if (!gridState.table || !gridState.columns.length) {
      empty.hidden = false;
      form.hidden = true;
      return;
    }
    empty.hidden = true;
    form.hidden = false;
    fields.innerHTML = '';
    gridState.columns.forEach(function (col) {
      var wrap = document.createElement('div');
      wrap.className = 'row-field';
      var head = document.createElement('div');
      head.className = 'row-field-head';
      head.innerHTML = '<strong>' + col.name + '</strong><span class="muted">' + (col.type || '') + (col.nullable ? ' · NULL' : '') + '</span>';
      wrap.appendChild(head);
      var controls = document.createElement('div');
      controls.className = 'row-field-controls';
      var input = document.createElement('input');
      input.type = isBlobCol(col) ? 'file' : 'text';
      if (isBlobCol(col)) input.setAttribute('data-it-blob', col.name);
      else {
        input.style.flex = '1';
        input.setAttribute('data-it-input', col.name);
        if (col.default !== undefined && col.default !== null) input.value = String(col.default);
      }
      controls.appendChild(input);
      if (col.nullable) {
        var lbl = document.createElement('label');
        var cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.setAttribute('data-it-null', col.name);
        cb.addEventListener('change', function () { input.disabled = cb.checked; });
        lbl.appendChild(cb);
        lbl.appendChild(document.createTextNode(' NULL'));
        controls.appendChild(lbl);
      }
      wrap.appendChild(controls);
      fields.appendChild(wrap);
    });
    form.onsubmit = function (ev) {
      ev.preventDefault();
      var fd = new FormData();
      fd.append('action', 'insert_row');
      fd.append('csrf_token', csrfToken);
      fd.append('database', gridState.database);
      fd.append('schema', gridState.schema);
      fd.append('table', gridState.table);
      var dataObj = {};
      var nullsArr = [];
      gridState.columns.forEach(function (col) {
        var blobInp = fields.querySelector('input[data-it-blob="' + col.name + '"]');
        if (blobInp && blobInp.files && blobInp.files[0]) {
          fd.append('blob_' + col.name, blobInp.files[0]);
          return;
        }
        var nullCb = fields.querySelector('input[data-it-null="' + col.name + '"]');
        if (nullCb && nullCb.checked) { nullsArr.push(col.name); return; }
        var inp = fields.querySelector('input[data-it-input="' + col.name + '"]');
        if (inp) dataObj[col.name] = inp.value;
      });
      fd.append('data', JSON.stringify(dataObj));
      fd.append('nulls', JSON.stringify(nullsArr));
      fd.append('functions', '{}');
      return fetch(selfUrl, { method: 'POST', body: fd, credentials: 'same-origin' })
        .then(function (r) { return r.json(); })
        .then(function (res) {
          if (!res.ok) throw new Error(res.error || 'Insert failed');
          showToast('Row inserted (ID: ' + (res.insert_id || '') + ').', 'success');
          loadBrowseGrid();
        })
        .catch(function (err) { showToast(err.message, 'error'); });
    };
  }
  if (byId('insert-tab-reload')) byId('insert-tab-reload').addEventListener('click', renderInsertTabForm);
})();
JS;
        return $js;
    }

    /**
     * @param array $payload
     */
    private function jsonResponse(int $status, array $payload): void
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=UTF-8');
        echo json_encode(
            $payload,
            JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP | JSON_INVALID_UTF8_SUBSTITUTE
        );
    }

    private function sendSecurityHeaders(): void
    {
        if (headers_sent()) {
            return;
        }
        header('X-Frame-Options: DENY');
        header('X-Content-Type-Options: nosniff');
        header('X-Robots-Tag: noindex, nofollow, noarchive');
        header('Referrer-Policy: no-referrer');
        header('Cache-Control: no-store, no-cache, must-revalidate');
    }

    private function isHttps(): bool
    {
        $https = strtolower((string) ($_SERVER['HTTPS'] ?? ''));
        if ($https !== '' && $https !== 'off') {
            return true;
        }
        return ((string) ($_SERVER['SERVER_PORT'] ?? '')) === '443';
    }
}

if (PHP_SAPI !== 'cli') {
    $resolver = new ConfigResolver($CONFIG);
    $authManager = new AuthManager($resolver);
    $vault = new CredentialVault();
    $controller = new DataDockController($resolver, $authManager, $vault);
    $controller->handle();
}
