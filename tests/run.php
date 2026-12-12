<?php
declare(strict_types=1);

/**
 * DataDock zero-dependency test gate runner.
 *
 * Usage: php tests/run.php
 * Gates: 1 Compliance, 2 Unit, 3 HTTP E2E. Exits non-zero on any failure.
 */

require_once __DIR__ . DIRECTORY_SEPARATOR . 'TestContext.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'ComplianceTest.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'UnitTest.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'HttpE2ETest.php';

$rootDir = dirname(__DIR__);
$ctx = new TestContext();

$ctx->setGate('Compliance');
try {
    ComplianceTest::run($ctx, $rootDir);
} catch (Throwable $e) {
    $ctx->recordFailure('Compliance gate threw: ' . $e->getMessage());
}

$ctx->setGate('Unit');
try {
    UnitTest::run($ctx, $rootDir);
} catch (Throwable $e) {
    $ctx->recordFailure('Unit gate threw: ' . $e->getMessage());
}

$ctx->setGate('HttpE2E');
try {
    HttpE2ETest::run($ctx, $rootDir);
} catch (Throwable $e) {
    $ctx->recordFailure('HttpE2E gate threw: ' . $e->getMessage());
}

exit($ctx->summary() > 0 ? 1 : 0);
