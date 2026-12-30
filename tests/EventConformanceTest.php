<?php

declare(strict_types=1);

namespace Rante\Apps\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Rante\Apps\RanteEventException;
use Rante\Apps\RanteEventVerifier;

/**
 * Runs conformance/events.json (a copy of rante-apps-sdk/conformance/events.json): the lifecycle event cases every
 * Rante Apps server SDK passes, in every language.
 */
final class EventConformanceTest extends TestCase
{
    private static ?LocalEvents $local = null;
    private static ?RanteEventVerifier $shared = null;

    public static function setUpBeforeClass(): void
    {
        $doc = LocalEvents::document();
        self::$local = new LocalEvents();
        self::$shared = new RanteEventVerifier($doc->appId, jwksUrl: LocalEvents::JWKS_URL, issuer: $doc->issuer, httpClient: self::$local);
    }

    /** @return array<string, array{\stdClass}> */
    public static function cases(): array
    {
        $out = [];
        foreach (LocalEvents::document()->cases as $case) {
            $out[$case->name] = [$case];
        }
        return $out;
    }

    /** Converts JSON objects (\stdClass) to arrays, as the verifier returns them. */
    private static function plain(mixed $value): mixed
    {
        return json_decode((string) json_encode($value, JSON_UNESCAPED_SLASHES), true, 512, JSON_THROW_ON_ERROR);
    }

    #[DataProvider('cases')]
    public function testCase(\stdClass $case): void
    {
        $doc = LocalEvents::document();
        $now = time();
        $local = self::$local;
        $verifier = self::$shared;
        if (isset($case->options)) {
            $options = $local->resolve($doc, $case->options, $now);
            $verifier = new RanteEventVerifier(
                $options->appId ?? $doc->appId,
                jwksUrl: LocalEvents::JWKS_URL,
                issuer: $options->issuer ?? $doc->issuer,
                maxAge: $options->maxAgeSeconds ?? 300,
                clockSkew: $options->clockSkewSeconds ?? 60,
                httpClient: $local,
            );
        }
        $token = $local->buildToken($doc, $case, $now);
        if ($case->expect === null) {
            $event = $verifier->verify($token);
            $this->assertSame(strtolower($doc->tenantId), $event->tenantId);
            $expected = $local->resolve($doc, $case->event ?? new \stdClass(), $now);
            foreach (get_object_vars($expected) as $field => $value) {
                if ($field === 'issuedAt') {
                    continue;
                }
                $actual = match ($field) {
                    'occurredAt' => $event->occurredAt->getTimestamp(),
                    'data' => $event->data,
                    default => $event->{$field},
                };
                $this->assertSame(self::plain($value), $actual, (string) $field);
            }
            if (isset($case->challengeResponse)) {
                $this->assertSame(self::plain($local->resolve($doc, $case->challengeResponse, $now)), RanteEventVerifier::challengeResponse($event));
            }
            return;
        }
        try {
            $verifier->verify($token);
            $this->fail('expected ' . $case->expect);
        } catch (RanteEventException $e) {
            $this->assertSame($case->expect, $e->err, $e->getMessage());
        }
    }
}
