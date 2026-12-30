<?php

declare(strict_types=1);

namespace Rante\Apps;

use Psr\SimpleCache\CacheInterface;
use Rante\Apps\Http\CurlHttpClient;
use Rante\Apps\Http\HttpClient;

/**
 * Checks the lifecycle events Rante sends to one app: Security Event Tokens (RFC 8417) signed with ES256, as described
 * in docs/events.md of github.com/rante-corporation/rante-apps-sdk. Refused events are answered as in RFC 8935 (400 with
 * {"err", "description"}). Create one per app and reuse it: it keeps Rante's event signing keys for 10 minutes, and an
 * unknown kid fetches them again at most once every 30 seconds (in memory, and in a PSR-16 cache when one is given, so
 * PHP-FPM requests share them).
 */
final class RanteEventVerifier
{
    private const GUID = '/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/D';
    private const JWS_SHAPE = '/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/D';
    private const FORBIDDEN_HEADERS = ['jku', 'x5u', 'jwk', 'x5c', 'crit', 'zip'];
    private const LOCAL_HOSTS = ['localhost', '127.0.0.1', '[::1]', '::1'];
    private const KEYS_MAX_AGE = 600;
    private const KEYS_COOLDOWN = 30;
    private const MAX_SEQUENCE = 9007199254740991;
    private const MAX_TIME = 253402300799; // 9999-12-31T23:59:59Z
    /** The DER SubjectPublicKeyInfo of a P-256 key up to its uncompressed point (x || y follow). */
    private const P256_SPKI_PREFIX = "\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04";

    private readonly string $appId;
    private readonly string $jwksUrl;
    private readonly HttpClient $http;
    private readonly \Closure $clock;
    private readonly string $cacheKey;

    /** @var array{keys: array<string, string>, fetchedAt: int|float}|null the keys (kid => PEM) and when they were fetched */
    private ?array $snapshot = null;
    private int|float|null $triedAt = null;

    /**
     * @param string $appId your app's Application (client) ID: events for another app are refused
     * @param string $jwksUrl where Rante publishes the event signing keys; http is accepted for localhost only, for tests
     * @param string $issuer the exact iss of every event
     * @param int $maxAge seconds after its iat an event is accepted
     * @param int $clockSkew seconds an iat may be in the future (it does not extend maxAge)
     * @param float $timeout seconds for each key fetch
     * @param \Closure|null $clock returns the current Unix time in seconds (int or float), for tests; microtime(true) by default
     * @throws RanteAppsException invalid_configuration
     */
    public function __construct(
        string $appId,
        string $jwksUrl = RanteApps::DEFAULT_EVENTS_JWKS_URL,
        private readonly string $issuer = RanteApps::DEFAULT_EVENTS_ISSUER,
        private readonly int $maxAge = 300,
        private readonly int $clockSkew = 60,
        float $timeout = 5.0,
        ?HttpClient $httpClient = null,
        private readonly ?CacheInterface $cache = null,
        ?\Closure $clock = null,
    ) {
        if (preg_match(self::GUID, $appId) !== 1) {
            throw self::config("appId must be your app's Application (client) ID, a GUID.");
        }
        $this->appId = strtolower($appId);
        $parts = parse_url($jwksUrl);
        $scheme = is_array($parts) ? strtolower($parts['scheme'] ?? '') : '';
        $host = is_array($parts) ? strtolower($parts['host'] ?? '') : '';
        if ($host === '' || !($scheme === 'https' || ($scheme === 'http' && in_array($host, self::LOCAL_HOSTS, true)))) {
            throw self::config('jwksUrl must be an https URL (http is accepted only for localhost, for tests).');
        }
        $this->jwksUrl = $jwksUrl;
        if ($issuer === '') {
            throw self::config('issuer must not be empty.');
        }
        if ($maxAge < 1 || $maxAge > 86400) {
            throw self::config('maxAge must be a number of seconds from 1 to 86400.');
        }
        if ($clockSkew < 0 || $clockSkew > 600) {
            throw self::config('clockSkew must be a number of seconds from 0 to 600.');
        }
        if ($timeout <= 0) {
            throw self::config('timeout must be positive.');
        }
        $this->http = $httpClient ?? new CurlHttpClient($timeout);
        $this->clock = $clock ?? static fn (): float => microtime(true);
        $this->cacheKey = 'rante-apps.event-keys.' . sha1($this->jwksUrl);
    }

    /** Your app ID, in lower case. */
    public function appId(): string
    {
        return $this->appId;
    }

    /** Where the event signing keys are fetched. */
    public function jwksUrl(): string
    {
        return $this->jwksUrl;
    }

    /** The iss every event must carry. */
    public function issuer(): string
    {
        return $this->issuer;
    }

    /**
     * Verifies the body of an event request (the compact JWS) and returns the event.
     *
     * @throws RanteEventException the event is refused: answer status() (400) with body() as JSON
     */
    public function verify(?string $token): RanteAppEvent
    {
        if ($token === null || $token === '') {
            throw self::request('The request carries no event.');
        }
        if (strlen($token) > RanteApps::MAX_EVENT_TOKEN_LENGTH) {
            throw self::request('The event is longer than ' . RanteApps::MAX_EVENT_TOKEN_LENGTH . ' characters.');
        }
        if (preg_match(self::JWS_SHAPE, $token) !== 1) {
            throw self::request('The event is not a JSON Web Token in compact form.');
        }
        [$encodedHeader, $encodedClaims, $encodedSignature] = explode('.', $token);
        $header = self::jsonObject($encodedHeader);
        if ($header === null) {
            throw self::request('The event header cannot be read.');
        }
        $headerValues = $header[1];
        if (!self::isEventTyp($headerValues['typ'] ?? null)) {
            throw self::request('The token is not a Security Event Token (typ secevent+jwt).');
        }
        foreach (self::FORBIDDEN_HEADERS as $name) {
            if (array_key_exists($name, $headerValues)) {
                throw self::request('The event header may not carry ' . $name . '.');
            }
        }
        if (($headerValues['alg'] ?? null) !== 'ES256') {
            throw self::request('The event must be signed with ES256 (alg).');
        }
        $claims = self::jsonObject($encodedClaims);
        if ($claims === null) {
            throw self::request('The event claims cannot be read.');
        }
        $signature = self::b64($encodedSignature);
        if ($signature === null) {
            throw self::request('The event signature cannot be read.');
        }
        $kid = $headerValues['kid'] ?? null;
        if (!is_string($kid) || $kid === '') {
            throw new RanteEventException('invalid_key', 'The event names no signing key (kid).');
        }
        $now = (float) ($this->clock)();
        $key = $this->signingKey($kid, $now);
        if (strlen($signature) !== 64
            || openssl_verify($encodedHeader . '.' . $encodedClaims, self::rawToDer($signature), $key, OPENSSL_ALGO_SHA256) !== 1) {
            throw new RanteEventException('authentication_failed', 'The event signature is not valid.');
        }
        return $this->event($claims[0], $claims[1], $now);
    }

    /**
     * The JSON body to answer an app.events.verify event with (status 200): ['challenge' => its challenge].
     *
     * @return array{challenge: string}
     * @throws \InvalidArgumentException the event is of another type
     * @throws RanteEventException invalid_request: the verify event carries no challenge
     */
    public static function challengeResponse(RanteAppEvent $event): array
    {
        if ($event->type !== RanteApps::VERIFY_EVENT_TYPE) {
            throw new \InvalidArgumentException('Only an ' . RanteApps::VERIFY_EVENT_TYPE . ' event carries a challenge.');
        }
        $challenge = $event->data['challenge'] ?? null;
        if (!is_string($challenge) || $challenge === '') {
            throw self::request('The verify event carries no challenge.');
        }
        return ['challenge' => $challenge];
    }

    /**
     * @param \stdClass $claims the claims, JSON objects as \stdClass (to tell objects from arrays)
     * @param array<string, mixed> $values the same claims, JSON objects as arrays
     */
    private function event(\stdClass $claims, array $values, float $now): RanteAppEvent
    {
        $iss = $claims->iss ?? null;
        if (!is_string($iss) || $iss !== $this->issuer) {
            throw new RanteEventException('invalid_issuer', 'The event was not issued by Rante (iss).');
        }
        if (!$this->audienceMatches($claims->aud ?? null)) {
            throw new RanteEventException('invalid_audience', 'The event is for another app (aud).');
        }
        $iat = $claims->iat ?? null;
        if (!is_int($iat) && !is_float($iat)) {
            throw self::request('The event has no signing time (iat).');
        }
        if ($iat > $now + $this->clockSkew) {
            throw self::request('The event was signed in the future (iat).');
        }
        if ($now - $iat > $this->maxAge) {
            throw self::request('The event was signed more than ' . $this->maxAge . ' seconds ago (iat).');
        }
        $jti = $claims->jti ?? null;
        if (!is_string($jti) || $jti === '') {
            throw self::request('The event has no ID (jti).');
        }
        $toe = $claims->toe ?? null;
        if ((!is_int($toe) && !is_float($toe)) || $toe < 0 || $toe > self::MAX_TIME) {
            throw self::request('The event has no time of the change (toe).');
        }
        $tid = $claims->tid ?? null;
        if (!is_string($tid) || preg_match(self::GUID, $tid) !== 1) {
            throw self::request('The event names no valid tenant (tid).');
        }
        $seq = $claims->seq ?? null;
        if (is_float($seq) && floor($seq) === $seq && abs($seq) <= self::MAX_SEQUENCE) {
            $seq = (int) $seq;
        }
        if (!is_int($seq) || $seq < 0 || $seq > self::MAX_SEQUENCE) {
            throw self::request('The event has no valid sequence number (seq).');
        }
        $events = $claims->events ?? null;
        $members = $events instanceof \stdClass ? get_object_vars($events) : [];
        if (count($members) !== 1) {
            throw self::request('The token must carry exactly one event (events).');
        }
        $name = (string) array_key_first($members);
        if (!str_starts_with($name, RanteApps::EVENT_TYPE_PREFIX) || strlen($name) === strlen(RanteApps::EVENT_TYPE_PREFIX)) {
            throw self::request('The event type is not a Rante app event (events).');
        }
        $data = $values['events'][$name] ?? null;
        if (!($members[$name] instanceof \stdClass) || !is_array($data)) {
            throw self::request('The event data is not a JSON object (events).');
        }
        return new RanteAppEvent(
            id: $jti,
            type: substr($name, strlen(RanteApps::EVENT_TYPE_PREFIX)),
            tenantId: strtolower($tid),
            sequence: $seq,
            issuedAt: self::time($iat),
            occurredAt: self::time($toe),
            data: $data,
        );
    }

    private function audienceMatches(mixed $aud): bool
    {
        if (is_string($aud)) {
            return strtolower($aud) === $this->appId;
        }
        if (is_array($aud)) {
            foreach ($aud as $value) {
                if (is_string($value) && strtolower($value) === $this->appId) {
                    return true;
                }
            }
        }
        return false;
    }

    // ------------------------------------------------------------------------------------------- keys

    private function signingKey(string $kid, float $now): \OpenSSLAsymmetricKey
    {
        if ($this->snapshot === null && $this->cache !== null) {
            $cached = $this->cache->get($this->cacheKey);
            if (is_array($cached) && is_array($cached['keys'] ?? null) && (is_int($cached['fetchedAt'] ?? null) || is_float($cached['fetchedAt'] ?? null))) {
                $this->snapshot = $cached;
            }
        }
        $snapshot = $this->snapshot;
        $lastTry = $this->triedAt;
        if ($snapshot !== null && ($lastTry === null || $snapshot['fetchedAt'] > $lastTry)) {
            $lastTry = $snapshot['fetchedAt'];
        }
        $stale = $snapshot === null || $now - $snapshot['fetchedAt'] >= self::KEYS_MAX_AGE;
        $known = $snapshot !== null && isset($snapshot['keys'][$kid]);
        if ($stale || (!$known && ($lastTry === null || $now - $lastTry >= self::KEYS_COOLDOWN))) {
            // Keys older than 10 minutes, or an unknown kid (the keys may have rotated) at most every 30 seconds. A failed
            // fetch is invalid_key for this call and keeps the keys (stale ones are fetched again on the next call).
            $this->triedAt = $now;
            $snapshot = ['keys' => $this->fetchKeys(), 'fetchedAt' => $now];
            $this->snapshot = $snapshot;
            $this->cache?->set($this->cacheKey, $snapshot, self::KEYS_MAX_AGE);
        }
        $pem = $snapshot['keys'][$kid] ?? null;
        $key = is_string($pem) ? openssl_pkey_get_public($pem) : false;
        if ($key === false) {
            throw new RanteEventException('invalid_key', "No event signing key of Rante has the event's key ID (kid).");
        }
        return $key;
    }

    /** @return array<string, string> kid => PEM public key, for the P-256 signing keys of the set */
    private function fetchKeys(): array
    {
        try {
            $response = $this->http->get($this->jwksUrl);
        } catch (\RuntimeException $e) {
            throw new RanteEventException('invalid_key', "Rante's event signing keys could not be fetched.", $e);
        }
        if ($response->status !== 200) {
            throw new RanteEventException('invalid_key', "Rante's event signing keys answered " . $response->status . '.');
        }
        $set = $response->json();
        if ($set === null || !is_array($set['keys'] ?? null) || !array_is_list($set['keys'])) {
            throw new RanteEventException('invalid_key', "Rante's event signing keys are not a JSON Web Key Set.");
        }
        $keys = [];
        foreach ($set['keys'] as $jwk) {
            if (!is_array($jwk) || ($jwk['kty'] ?? null) !== 'EC' || ($jwk['crv'] ?? null) !== 'P-256') {
                continue; // a key type this SDK does not use
            }
            $kid = $jwk['kid'] ?? null;
            if (!is_string($kid) || $kid === '' || isset($keys[$kid])) {
                continue;
            }
            if ((isset($jwk['use']) && $jwk['use'] !== 'sig') || (isset($jwk['alg']) && $jwk['alg'] !== 'ES256')) {
                continue;
            }
            $pem = self::p256Pem($jwk['x'] ?? null, $jwk['y'] ?? null);
            if ($pem !== null) {
                $keys[$kid] = $pem;
            }
        }
        return $keys;
    }

    /** The PEM public key of base64url P-256 coordinates, or null when they are not a point of the curve. */
    private static function p256Pem(mixed $x, mixed $y): ?string
    {
        $xBytes = is_string($x) ? self::b64($x) : null;
        $yBytes = is_string($y) ? self::b64($y) : null;
        if ($xBytes === null || $yBytes === null || strlen($xBytes) !== 32 || strlen($yBytes) !== 32) {
            return null;
        }
        $pem = "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode(self::P256_SPKI_PREFIX . $xBytes . $yBytes), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
        // OpenSSL refuses a point that is not on the curve.
        return openssl_pkey_get_public($pem) === false ? null : $pem;
    }

    // ------------------------------------------------------------------------------------------- helpers

    /**
     * Decodes a base64url segment holding a JSON object.
     *
     * @return array{\stdClass, array<string, mixed>}|null the object with JSON objects as \stdClass, and as arrays
     */
    private static function jsonObject(string $segment): ?array
    {
        $json = self::b64($segment);
        if ($json === null) {
            return null;
        }
        try {
            $object = json_decode($json, false, 512, JSON_THROW_ON_ERROR);
            $values = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }
        return $object instanceof \stdClass && is_array($values) ? [$object, $values] : null;
    }

    /** Decodes unpadded base64url, or returns null. */
    private static function b64(string $value): ?string
    {
        if (strlen($value) % 4 === 1 || preg_match('/^[A-Za-z0-9_-]*$/D', $value) !== 1) {
            return null;
        }
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);
        return $decoded === false ? null : $decoded;
    }

    /** Converts a raw r || s ECDSA signature (JWS) to the DER form OpenSSL verifies. */
    private static function rawToDer(string $raw): string
    {
        $der = '';
        foreach (str_split($raw, 32) as $integer) {
            $integer = ltrim($integer, "\0");
            if ($integer === '' || ord($integer[0]) > 0x7f) {
                $integer = "\0" . $integer;
            }
            $der .= "\x02" . chr(strlen($integer)) . $integer;
        }
        return "\x30" . chr(strlen($der)) . $der;
    }

    /** Whether a typ is secevent+jwt (a lifecycle event), in any case, with or without the application/ prefix. */
    private static function isEventTyp(mixed $typ): bool
    {
        if (!is_string($typ)) {
            return false;
        }
        $typ = strtolower($typ);
        return (str_starts_with($typ, 'application/') ? substr($typ, strlen('application/')) : $typ) === 'secevent+jwt';
    }

    private static function time(int|float $seconds): \DateTimeImmutable
    {
        $time = \DateTimeImmutable::createFromFormat('U.u', sprintf('%.6F', $seconds));
        return $time instanceof \DateTimeImmutable ? $time : new \DateTimeImmutable('@' . (int) $seconds);
    }

    private static function request(string $description): RanteEventException
    {
        return new RanteEventException('invalid_request', $description);
    }

    private static function config(string $message): RanteAppsException
    {
        return new RanteAppsException('invalid_configuration', $message);
    }
}
