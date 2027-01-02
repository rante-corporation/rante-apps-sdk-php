<?php

declare(strict_types=1);

namespace Rante\Apps\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Rante\Apps\RanteAppEvent;
use Rante\Apps\RanteApps;
use Rante\Apps\RanteAppsException;
use Rante\Apps\RanteAppTokenVerifier;
use Rante\Apps\RanteEventException;
use Rante\Apps\RanteEventVerifier;

final class EventVerifierTest extends TestCase
{
    private LocalEvents $local;
    private \stdClass $doc;
    private int $now;

    protected function setUp(): void
    {
        $this->local = new LocalEvents();
        $this->doc = LocalEvents::document();
        $this->now = time();
    }

    /** @param array<string, mixed> $options */
    private function verifier(array $options = []): RanteEventVerifier
    {
        return new RanteEventVerifier($this->doc->appId, ...($options + ['jwksUrl' => LocalEvents::JWKS_URL, 'httpClient' => $this->local]));
    }

    /** @param array<string, mixed> $case header, claims (as \stdClass) or sign */
    private function token(array $case = [], ?int $now = null): string
    {
        return $this->local->buildToken($this->doc, (object) $case, $now ?? $this->now);
    }

    private function assertErr(string $err, callable $action): void
    {
        try {
            $action();
            $this->fail('expected ' . $err);
        } catch (RanteEventException $e) {
            $this->assertSame($err, $e->err, $e->getMessage());
        }
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function badOptions(): array
    {
        return [
            'app id' => [['appId' => 'contoso-app']],
            'http jwks url' => [['jwksUrl' => 'http://keys.example.com/keys']],
            'relative jwks url' => [['jwksUrl' => '/keys']],
            'empty issuer' => [['issuer' => '']],
            'max age' => [['maxAge' => 0]],
            'clock skew' => [['clockSkew' => -1]],
            'timeout' => [['timeout' => 0.0]],
        ];
    }

    /** @param array<string, mixed> $options */
    #[DataProvider('badOptions')]
    public function testTheOptionsAreChecked(array $options): void
    {
        $appId = $options['appId'] ?? '3f2b8c1e-7d4a-4e9b-a6c5-1d2e3f4a5b6c';
        unset($options['appId']);
        try {
            new RanteEventVerifier($appId, ...$options);
            $this->fail('expected invalid_configuration');
        } catch (RanteAppsException $e) {
            $this->assertSame('invalid_configuration', $e->errorCode, $e->getMessage());
        }
    }

    public function testTheDefaults(): void
    {
        $verifier = new RanteEventVerifier(strtoupper($this->doc->appId));
        $this->assertSame($this->doc->appId, $verifier->appId());
        $this->assertSame('https://api.rante.com/api/v1/app-events/keys', $verifier->jwksUrl());
        $this->assertSame('https://api.rante.com/app-events', $verifier->issuer());
        $this->assertSame('http://localhost:8080/keys', (new RanteEventVerifier($this->doc->appId, jwksUrl: 'http://localhost:8080/keys'))->jwksUrl());
        $this->assertSame(65536, RanteApps::MAX_EVENT_TOKEN_LENGTH);
    }

    public function testTheKeysAreKeptAndAnUnknownKidRefetchesAtMostEvery30Seconds(): void
    {
        $start = $this->now;
        $now = $start;
        $verifier = $this->verifier(['clock' => static function () use (&$now): int {
            return $now;
        }]);
        $valid = function () use (&$now): string {
            return $this->token([], $now);
        };
        $unknown = function () use (&$now): string {
            return $this->token(['header' => (object) ['kid' => 'made-up']], $now);
        };

        $verifier->verify($valid());
        $this->assertSame(1, $this->local->count);
        $token = $unknown();
        $this->assertErr('invalid_key', static fn () => $verifier->verify($token));
        $this->assertSame(1, $this->local->count, 'an unknown kid right after a fetch');

        $now = $start + 29;
        $token = $unknown();
        $this->assertErr('invalid_key', static fn () => $verifier->verify($token));
        $this->assertSame(1, $this->local->count, 'an unknown kid within 30 seconds');

        $now = $start + 30;
        $token = $unknown();
        $this->assertErr('invalid_key', static fn () => $verifier->verify($token));
        $this->assertSame(2, $this->local->count, 'an unknown kid after 30 seconds');
        $verifier->verify($valid());
        $this->assertSame(2, $this->local->count);

        $now = $start + 30 + 599;
        $verifier->verify($valid());
        $this->assertSame(2, $this->local->count, 'keys younger than 10 minutes');

        $now = $start + 30 + 600;
        $verifier->verify($valid());
        $this->assertSame(3, $this->local->count, 'keys 10 minutes old');
    }

    public function testAKeySourceFailureIsInvalidKey(): void
    {
        $verifier = $this->verifier();
        $token = $this->token();
        $this->local->mode = 'down';
        $this->assertErr('invalid_key', static fn () => $verifier->verify($token));
        $this->local->mode = 'error';
        $this->assertErr('invalid_key', static fn () => $verifier->verify($token));
        $this->local->mode = 'not-json';
        $this->assertErr('invalid_key', static fn () => $verifier->verify($token));
        $this->assertSame(2, $this->local->count);
        $this->local->mode = 'ok';
        $this->assertSame(strtolower($this->doc->tenantId), $verifier->verify($token)->tenantId);
        $this->assertSame(3, $this->local->count);
    }

    public function testACacheSharesTheKeysBetweenVerifiers(): void
    {
        $cache = new ArrayCache();
        $this->verifier(['cache' => $cache])->verify($this->token());
        $this->verifier(['cache' => $cache])->verify($this->token());
        $this->assertSame(1, $this->local->count);
    }

    public function testTheEventCarriesItsFields(): void
    {
        $event = $this->verifier()->verify($this->token());
        $this->assertSame('6f1c2b8e-3d4a-4c5b-9e6f-7a8b9c0d1e2f', $event->id);
        $this->assertSame('app.uninstalled', $event->type);
        $this->assertSame(48213, $event->sequence);
        $this->assertSame($this->now, $event->issuedAt->getTimestamp());
        $this->assertSame($this->now - 5, $event->occurredAt->getTimestamp());
        $this->assertSame('+00:00', $event->occurredAt->format('P'));
        $this->assertSame(['purgeAfter' => '2027-01-29T13:34:15Z'], $event->data['appData']);
    }

    public function testTheChallengeResponse(): void
    {
        $events = (object) ['urn:rante:app-events:app.events.verify' => (object) ['challenge' => 'abc123']];
        $verify = $this->verifier()->verify($this->token(['claims' => (object) ['seq' => 0, 'events' => $events]]));
        $this->assertSame(['challenge' => 'abc123'], RanteEventVerifier::challengeResponse($verify));

        $other = $this->verifier()->verify($this->token());
        try {
            RanteEventVerifier::challengeResponse($other);
            $this->fail('expected InvalidArgumentException');
        } catch (\InvalidArgumentException $e) {
            $this->assertStringContainsString('app.events.verify', $e->getMessage());
        }

        $empty = new RanteAppEvent('id-1', 'app.events.verify', $this->doc->tenantId, 0, new \DateTimeImmutable(), new \DateTimeImmutable(), []);
        $this->assertErr('invalid_request', static fn () => RanteEventVerifier::challengeResponse($empty));
    }

    public function testAnErrorCarriesItsAnswer(): void
    {
        $error = new RanteEventException('invalid_key', 'No key.');
        $this->assertSame(400, $error->status());
        $this->assertSame('No key.', $error->description());
        $this->assertSame(['err' => 'invalid_key', 'description' => 'No key.'], $error->body());
    }

    public function testTheTokenVerifierRefusesEvents(): void
    {
        $login = new LocalLogin();
        $doc = LocalLogin::cases();
        $verifier = new RanteAppTokenVerifier($doc['clientId'], authority: LocalLogin::ORIGIN, httpClient: $login);
        foreach (['secevent+jwt', 'application/secevent+jwt', 'SecEvent+JWT', 'APPLICATION/SECEVENT+JWT'] as $typ) {
            $token = $login->buildToken($doc, ['header' => ['typ' => $typ]], time());
            try {
                $verifier->verify($token);
                $this->fail('expected invalid_token for ' . $typ);
            } catch (RanteAppsException $e) {
                $this->assertSame('invalid_token', $e->errorCode, $typ);
            }
        }
        foreach (['JWT', 'at+jwt', 'secevent'] as $typ) {
            $token = $login->buildToken($doc, ['header' => ['typ' => $typ]], time());
            $this->assertSame($doc['tenantId'], $verifier->verify($token)->tenantId, $typ);
        }
    }
}
