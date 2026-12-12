<?php
declare(strict_types=1);

/**
 * Gate 1: syntax lint, declare(strict_types=1), and token-level anti-malware /
 * PHP 7.4 compatibility audit of datadock.php (token_get_all; comments and
 * string literals are ignored so docblocks cannot false-trigger).
 */
final class ComplianceTest
{
    public static function run(TestContext $ctx, string $rootDir): void
    {
        $target = $rootDir . DIRECTORY_SEPARATOR . 'datadock.php';

        $ctx->assertTrue(is_file($target), 'datadock.php exists');
        if (!is_file($target)) {
            return;
        }

        foreach (['datadock.php'] as $name) {
            $ctx->assertContains('No syntax errors', self::lint($rootDir . DIRECTORY_SEPARATOR . $name), 'php -l ' . $name);
        }
        foreach (['run.php', 'TestContext.php', 'ComplianceTest.php', 'UnitTest.php', 'HttpE2ETest.php'] as $name) {
            $file = $rootDir . DIRECTORY_SEPARATOR . 'tests' . DIRECTORY_SEPARATOR . $name;
            $ctx->assertContains('No syntax errors', self::lint($file), 'php -l tests/' . $name);
        }

        $source = (string) file_get_contents($target);
        $ctx->assertSame(
            "<?php\ndeclare(strict_types=1);",
            substr($source, 0, strlen("<?php\ndeclare(strict_types=1);")),
            'datadock.php starts with declare(strict_types=1);'
        );

        self::auditTokens($ctx, $source);
        self::auditExternalLoads($ctx, $source);
    }

    private static function lint(string $file): string
    {
        $proc = proc_open(
            [PHP_BINARY, '-l', $file],
            [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']],
            $pipes
        );
        if (!is_resource($proc)) {
            return 'proc_open failed';
        }
        $out = (string) stream_get_contents($pipes[1]);
        $err = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($proc);
        return $out . $err;
    }

    private static function auditTokens(TestContext $ctx, string $source): void
    {
        $bannedFunctions = [
            'exec' => true, 'shell_exec' => true, 'system' => true, 'passthru' => true,
            'popen' => true, 'pcntl_exec' => true, 'proc_open' => true, 'assert' => true,
            'create_function' => true, 'base64_decode' => true, 'base64_encode' => true,
            'gzinflate' => true, 'gzuncompress' => true, 'str_rot13' => true,
            'call_user_func' => true, 'call_user_func_array' => true, 'extract' => true,
            'unserialize' => true, 'fsockopen' => true, 'stream_socket_client' => true,
            'utf8_encode' => true, 'utf8_decode' => true,
            'str_contains' => true, 'str_starts_with' => true, 'str_ends_with' => true,
        ];

        $tokens = token_get_all($source);
        $meaningful = [];
        foreach ($tokens as $token) {
            if (is_array($token) && in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }
            $meaningful[] = $token;
        }

        $violations = [];
        $count = count($meaningful);
        $inParamList = false;
        $paramDepth = 0;
        $expectParamList = false;

        for ($i = 0; $i < $count; $i++) {
            $token = $meaningful[$i];
            $id = is_array($token) ? $token[0] : null;
            $text = is_array($token) ? $token[1] : $token;
            $next = $i + 1 < $count ? $meaningful[$i + 1] : null;
            $nextText = is_array($next) ? $next[1] : $next;
            $prev = $i - 1 >= 0 ? $meaningful[$i - 1] : null;
            $prevText = is_array($prev) ? $prev[1] : $prev;

            if ($id === T_FUNCTION) {
                $expectParamList = true;
            }
            if ($expectParamList && $text === '(') {
                $inParamList = true;
                $paramDepth = 1;
                $expectParamList = false;
            } elseif ($inParamList) {
                if ($text === '(') {
                    $paramDepth++;
                } elseif ($text === ')') {
                    $paramDepth--;
                    if ($paramDepth === 0) {
                        $inParamList = false;
                    }
                } elseif ($text === '|' && $paramDepth === 1) {
                    $violations[] = 'possible PHP 8 union type in parameter list';
                }
            }

            if ($text === '`') {
                $violations[] = 'backtick shell execution';
            }
            if ($text === '$' && is_array($next) && $next[0] === T_VARIABLE) {
                $violations[] = 'variable-variable ($$var) usage';
            }
            if ($id === T_VARIABLE && $text === '$_REQUEST') {
                $violations[] = '$_REQUEST usage';
            }
            if ($id === T_VARIABLE && $nextText === '(') {
                $violations[] = 'variable function call ' . $text . '(...)';
            }
            if ($id === T_EVAL) {
                $violations[] = 'eval usage';
            }
            if ($id !== null && defined('T_MATCH') && $id === T_MATCH) {
                $violations[] = 'match expression';
            }
            if ($id !== null && defined('T_ATTRIBUTE') && $id === T_ATTRIBUTE) {
                $violations[] = 'attribute syntax';
            }
            if ($id !== null && defined('T_READONLY') && $id === T_READONLY) {
                $violations[] = 'readonly syntax';
            }
            if ($id !== null && defined('T_ENUM') && $id === T_ENUM) {
                $violations[] = 'enum syntax';
            }
            if ($id !== null && defined('T_NULLSAFE_OBJECT_OPERATOR') && $id === T_NULLSAFE_OBJECT_OPERATOR) {
                $violations[] = 'nullsafe operator (PHP 8)';
            }
            if ($id !== null && defined('T_DOLLAR_OPEN_CURLY_BRACES') && $id === T_DOLLAR_OPEN_CURLY_BRACES) {
                $violations[] = '${var} interpolation';
            }

            if ($id === T_STRING) {
                $lower = strtolower($text);
                if (($lower === 'mixed' || $lower === 'readonly' || $lower === 'enum')
                    && $prevText !== '::' && $nextText !== '::'
                ) {
                    $violations[] = 'PHP 8-only type/keyword: ' . $text;
                }
                if (isset($bannedFunctions[$lower]) && $nextText === '(') {
                    $violations[] = 'banned function call: ' . $text . '()';
                }
                if (strpos($lower, 'curl_') === 0 && $nextText === '(') {
                    $violations[] = 'banned network function call: ' . $text . '()';
                }
                // Named argument heuristic: name ':' directly after '(' or ',' in a call.
                $prev2 = $i - 2 >= 0 ? $meaningful[$i - 2] : null;
                $prev2Text = is_array($prev2) ? $prev2[1] : $prev2;
                if ($nextText === ':' && ($prevText === '(' || $prevText === ',') && ($prev2Text === '(' || is_string($prev2Text))) {
                    if ($prevText === '(' || ($prev2Text !== null && $prev2Text !== '?' && $prevText === ',')) {
                        $violations[] = 'possible named argument: ' . $text . ':';
                    }
                }
            }
        }

        $ctx->assertSame([], $violations, 'token audit: zero banned/PHP8-only constructs in datadock.php'
            . ($violations === [] ? '' : ' [' . implode('; ', $violations) . ']'));
    }

    private static function auditExternalLoads(TestContext $ctx, string $source): void
    {
        $ctx->assertSame(0, preg_match('/<script[^>]*\ssrc\s*=/i', $source), 'no external <script src> loads');
        $ctx->assertSame(0, preg_match('/<link(?![^>]*rel=["\']icon["\'])[^>]*\shref\s*=/i', $source), 'no external <link href> loads');
        $ctx->assertSame(0, preg_match('/url\s*\(\s*[\'"]?\s*https?:\/\//i', $source), 'no external CSS url(...) loads');
        $ctx->assertSame(0, preg_match('/(src|href)\s*=\s*[\'"]\s*https?:\/\//i', $source), 'no external src=/href= loads');
    }
}

