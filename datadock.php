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
