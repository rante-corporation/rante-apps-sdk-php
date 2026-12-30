<?php

// An external Rante app on PHP's built-in server: the page gets an access token from Rante and calls /api/me, which
// checks it with the Rante Apps server SDK. POST /rante/events receives the app's lifecycle events.
//   composer install            (in the repository root)
//   RANTE_CLIENT_ID=<your app's client ID> php -S localhost:3000 -t examples/builtin-server/public examples/builtin-server/public/index.php

declare(strict_types=1);

require __DIR__ . '/../../../vendor/autoload.php';

use Rante\Apps\BearerToken;
use Rante\Apps\RanteAppEvent;
use Rante\Apps\RanteApps;
use Rante\Apps\RanteAppsException;
use Rante\Apps\RanteAppTokenVerifier;
use Rante\Apps\RanteEventException;
use Rante\Apps\RanteEventVerifier;

/** How long an event ID is remembered: Rante retries and resends an event within days, with the same ID. */
const SEEN_EVENTS_FOR = 7 * 24 * 3600;

/**
 * Changes the event IDs seen in the last 7 days (ID => Unix time) and returns them as they were before. PHP keeps
 * nothing in memory between requests, so this example keeps them in a file; use your database.
 *
 * @param callable(array<string, int>): array<string, int> $change
 * @return array<string, int>
 */
function changeSeenEvents(callable $change): array
{
    $file = fopen(sys_get_temp_dir() . '/rante-example-seen-events.json', 'c+');
    if ($file === false) {
        throw new RuntimeException('The seen events file cannot be opened.');
    }
    try {
        flock($file, LOCK_EX);
        $now = time();
        $stored = json_decode((string) stream_get_contents($file), true);
        $seen = array_filter(is_array($stored) ? $stored : [], static fn (mixed $at): bool => is_int($at) && $now - $at < SEEN_EVENTS_FOR);
        ftruncate($file, 0);
        rewind($file);
        fwrite($file, (string) json_encode((object) $change($seen)));
        return $seen;
    } finally {
        flock($file, LOCK_UN);
        fclose($file);
    }
}

/** Acts on an event, once. */
function handleEvent(RanteAppEvent $event): void
{
    // Act on $event->type here; for app.uninstalled, delete the tenant's data. Events of types you don't know yet are
    // answered 202 like the others.
    error_log("Rante event {$event->type} for tenant {$event->tenantId} (seq {$event->sequence})");
}

$clientId = getenv('RANTE_CLIENT_ID');
if ($clientId === false || $clientId === '') {
    http_response_code(500);
    exit("Set RANTE_CLIENT_ID to your app's Application (client) ID.");
}
$tenants = getenv('RANTE_TENANTS');

header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: strict-origin-when-cross-origin');

$path = (string) parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$files = ['/app.js' => 'text/javascript', '/style.css' => 'text/css', '/rante-sdk.js' => 'text/javascript'];

if ($path === '/') {
    // Only Rante may frame the app; everything else loads from this server.
    header('Content-Security-Policy: ' . RanteApps::FRAME_ANCESTORS . "; default-src 'self'; object-src 'none'; base-uri 'none'");
    header('Content-Type: text/html; charset=utf-8');
    echo str_replace('__RANTE_CLIENT_ID__', strtolower($clientId), (string) file_get_contents(__DIR__ . '/index.html'));
    return;
}

if (isset($files[$path])) {
    header('Content-Type: ' . $files[$path] . '; charset=utf-8');
    readfile(__DIR__ . $path);
    return;
}

if ($path === '/api/me') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    try {
        // Rante Login's keys are kept in memory for this request only; give the verifier a PSR-16 cache
        // (APCu, Redis, files...) so that requests share them.
        $verifier = new RanteAppTokenVerifier($clientId, tenants: $tenants ? array_map('trim', explode(',', $tenants)) : []);
        $p = $verifier->verify(BearerToken::fromAuthorizationHeader($_SERVER['HTTP_AUTHORIZATION'] ?? null));
        echo json_encode([
            'userId' => $p->userId,
            'tenantId' => $p->tenantId,
            'name' => $p->name,
            'username' => $p->username,
            'scopes' => $p->scopes,
            'expiresAt' => $p->expiresAt->format(DATE_ATOM),
        ]);
    } catch (RanteAppsException $error) {
        http_response_code($error->status());
        if ($error->wwwAuthenticate() !== null) {
            header('WWW-Authenticate: ' . $error->wwwAuthenticate());
        }
        echo json_encode(['error' => $error->errorCode, 'message' => $error->getMessage()]);
    }
    return;
}

if ($path === '/rante/events') {
    // Rante's lifecycle events (docs/events.md of rante-apps-sdk): register https://<your server>/rante/events as the
    // app's event endpoint.
    header('Cache-Control: no-store');
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
        http_response_code(405);
        header('Allow: POST');
        return;
    }
    $body = (string) file_get_contents('php://input', false, null, 0, RanteApps::MAX_EVENT_TOKEN_LENGTH + 1);
    try {
        // Rante's event keys are kept in memory for this request only; give the verifier a PSR-16 cache
        // (APCu, Redis, files...) so that requests share them.
        $event = (new RanteEventVerifier($clientId))->verify($body);
        if ($event->type === RanteApps::VERIFY_EVENT_TYPE) {
            // Rante checks the endpoint: answer the challenge.
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(RanteEventVerifier::challengeResponse($event));
            return;
        }
    } catch (RanteEventException $error) {
        http_response_code($error->status());
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode($error->body());
        return;
    }
    // The same event is sent again when an answer is lost: act on each event ID once.
    $seenBefore = changeSeenEvents(static fn (array $seen): array => $seen + [$event->id => time()]);
    if (!isset($seenBefore[$event->id])) {
        try {
            handleEvent($event);
        } catch (Throwable $failure) {
            // Not handled: forget the ID so that Rante's retry is handled.
            changeSeenEvents(static function (array $seen) use ($event): array {
                unset($seen[$event->id]);
                return $seen;
            });
            throw $failure;
        }
    }
    http_response_code(202);
    return;
}

http_response_code(404);
echo 'Not found';
