<?php
declare(strict_types=1);

/**
 * Assertion counter and gate reporter for the DataDock zero-dependency test harness.
 */
final class TestContext
{
    private string $gate = 'Gate';
    private int $passed = 0;
    private int $failed = 0;

    /** @var string[] */
    private array $failures = [];

    public function setGate(string $gate): void
    {
        $this->gate = $gate;
        echo "\n== Gate: " . $gate . " ==\n";
    }

    public function assertTrue(bool $condition, string $label): void
    {
        $this->record($condition, $label);
    }

    public function assertFalse(bool $condition, string $label): void
    {
        $this->record(!$condition, $label);
    }

    /**
     * @param mixed $expected
     * @param mixed $actual
     */
    public function assertSame($expected, $actual, string $label): void
    {
        $this->record($expected === $actual, $label);
    }

    public function assertContains(string $needle, string $haystack, string $label): void
    {
        $this->record(strpos($haystack, $needle) !== false, $label);
    }

    public function assertNotContains(string $needle, string $haystack, string $label): void
    {
        $this->record(strpos($haystack, $needle) === false, $label);
    }

    public function assertThrows(callable $fn, string $label): void
    {
        try {
            $fn();
        } catch (Throwable $e) {
            $this->record(true, $label . ' (threw ' . get_class($e) . ')');
            return;
        }
        $this->record(false, $label . ' (no exception thrown)');
    }

    public function recordFailure(string $label): void
    {
        $this->record(false, $label);
    }

    public function summary(): int
    {
        echo "\n== Summary ==\n";
        echo 'Passed: ' . $this->passed . "\n";
        echo 'Failed: ' . $this->failed . "\n";
        foreach ($this->failures as $failure) {
            echo '  FAIL: ' . $failure . "\n";
        }
        return $this->failed;
    }

    public static function removeTree(string $path): void
    {
        if (is_link($path) || is_file($path)) {
            unlink($path);
            return;
        }
        if (!is_dir($path)) {
            return;
        }
        $entries = scandir($path);
        if ($entries !== false) {
            foreach ($entries as $entry) {
                if ($entry === '.' || $entry === '..') {
                    continue;
                }
                self::removeTree($path . DIRECTORY_SEPARATOR . $entry);
            }
        }
        rmdir($path);
    }

    private function record(bool $ok, string $label): void
    {
        if ($ok) {
            $this->passed++;
            echo '[PASS] ' . $this->gate . ' :: ' . $label . "\n";
            return;
        }
        $this->failed++;
        $this->failures[] = $this->gate . ' :: ' . $label;
        echo '[FAIL] ' . $this->gate . ' :: ' . $label . "\n";
    }
}
