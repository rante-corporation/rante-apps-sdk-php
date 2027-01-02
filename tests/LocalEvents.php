<?php

declare(strict_types=1);

namespace Rante\Apps\Tests;

use Firebase\JWT\JWT;
use Rante\Apps\Http\HttpClient;
use Rante\Apps\Http\HttpResponse;

/**
 * A stand-in for Rante's event key publishing that answers in process (no network): the JWKS of conformance/events.json,
 * with keys generated for the run, plus a signer that builds its tokens. The document is read with JSON objects as
 * \stdClass, so that {} and [] stay apart in the tokens.
 */
final class LocalEvents implements HttpClient
{
    public const JWKS_URL = 'https://events.test/api/v1/app-events/keys';

    /** The key requests answered. */
    public int $count = 0;
    /** ok, error (the keys answer 500), not-json (they answer HTML) or down (the request fails). */
    public string $mode = 'ok';

    /** ec-1's RFC 7638 thumbprint. */
    public readonly string $kid;
    /** ec-2's RFC 7638 thumbprint. */
    public readonly string $kid2;

    private \OpenSSLAsymmetricKey $ec1;
    private \OpenSSLAsymmetricKey $ec2;
    private \OpenSSLAsymmetricKey $other;
    private \OpenSSLAsymmetricKey $rsa1;
    /** @var list<array<string, string>> */
    private array $published;

    public function __construct()
    {
        $this->ec1 = Keys::ec();
        $this->ec2 = Keys::ec();
        $this->other = Keys::ec();
        $this->rsa1 = Keys::rsa();
        $jwk1 = self::ecJwk($this->ec1);
        $jwk2 = self::ecJwk($this->ec2);
        $this->kid = self::thumbprint($jwk1);
        $this->kid2 = self::thumbprint($jwk2);
        $rsa = openssl_pkey_get_details($this->rsa1)['rsa'];
        $this->published = [
            $jwk1 + ['kid' => $this->kid, 'alg' => 'ES256', 'use' => 'sig'],
            $jwk2 + ['kid' => $this->kid2, 'alg' => 'ES256', 'use' => 'sig'],
            ['kty' => 'RSA', 'n' => JWT::urlsafeB64Encode($rsa['n']), 'e' => JWT::urlsafeB64Encode($rsa['e']), 'kid' => 'rsa-1', 'alg' => 'RS256', 'use' => 'sig'],
        ];
    }

    public function get(string $url): HttpResponse
    {
        if ($this->mode === 'down') {
            throw new \RuntimeException('connection refused');
        }
        if ($url !== self::JWKS_URL) {
            return new HttpResponse(404, '');
        }
        $this->count++;
        return match ($this->mode) {
            'error' => new HttpResponse(500, ''),
            'not-json' => new HttpResponse(200, '<html><body>Sign in</body></html>'),
            default => new HttpResponse(200, (string) json_encode(['keys' => $this->published], JSON_UNESCAPED_SLASHES)),
        };
    }

    /** @return array<string, string> */
    private static function ecJwk(\OpenSSLAsymmetricKey $key): array
    {
        $ec = openssl_pkey_get_details($key)['ec'];
        return [
            'kty' => 'EC', 'crv' => 'P-256',
            'x' => JWT::urlsafeB64Encode(str_pad($ec['x'], 32, "\0", STR_PAD_LEFT)),
            'y' => JWT::urlsafeB64Encode(str_pad($ec['y'], 32, "\0", STR_PAD_LEFT)),
        ];
    }

    /**
     * The RFC 7638 thumbprint of an EC key: SHA-256 of its required members in lexicographic order, without whitespace.
     *
     * @param array<string, string> $jwk
     */
    public static function thumbprint(array $jwk): string
    {
        $members = ['crv' => $jwk['crv'], 'kty' => $jwk['kty'], 'x' => $jwk['x'], 'y' => $jwk['y']];
        return JWT::urlsafeB64Encode(hash('sha256', (string) json_encode($members, JSON_UNESCAPED_SLASHES), true));
    }

    private static function es256(string $input, \OpenSSLAsymmetricKey $key): string
    {
        if (!openssl_sign($input, $der, $key, OPENSSL_ALGO_SHA256)) {
            throw new \RuntimeException('Signing failed: ' . openssl_error_string());
        }
        // DER to the raw r || s form JWS uses.
        $offset = 2;
        if (ord($der[1]) & 0x80) {
            $offset += ord($der[1]) & 0x7f;
        }
        $parts = [];
        for ($i = 0; $i < 2; $i++) {
            $length = ord($der[$offset + 1]);
            $value = ltrim(substr($der, $offset + 2, $length), "\0");
            $parts[] = str_pad($value, 32, "\0", STR_PAD_LEFT);
            $offset += 2 + $length;
        }
        return $parts[0] . $parts[1];
    }

    private static function encode(\stdClass $value): string
    {
        return JWT::urlsafeB64Encode((string) json_encode($value, JSON_UNESCAPED_SLASHES));
    }

    /** Signs header + claims. how: es256 | es256-second | other-key | rs256 | hs256-public-key | none. */
    public function token(\stdClass $header, \stdClass $claims, string $how = 'es256'): string
    {
        switch ($how) {
            case 'es256-second':
                $header->kid = $this->kid2;
                break;
            case 'rs256':
                $header->alg = 'RS256';
                $header->kid = 'rsa-1';
                break;
            case 'hs256-public-key':
                $header->alg = 'HS256';
                break;
            case 'none':
                $header->alg = 'none';
                break;
        }
        $input = self::encode($header) . '.' . self::encode($claims);
        $signature = '';
        switch ($how) {
            case 'none':
                break;
            case 'es256-second':
                $signature = self::es256($input, $this->ec2);
                break;
            case 'other-key':
                $signature = self::es256($input, $this->other);
                break;
            case 'rs256':
                openssl_sign($input, $signature, $this->rsa1, OPENSSL_ALGO_SHA256);
                break;
            case 'hs256-public-key':
                $signature = hash_hmac('sha256', $input, Keys::publicPem($this->ec1), true);
                break;
            default:
                $signature = self::es256($input, $this->ec1);
        }
        return $input . '.' . JWT::urlsafeB64Encode($signature);
    }

    // ------------------------------------------------------------------------------------------- conformance cases

    public static function document(): \stdClass
    {
        return json_decode((string) file_get_contents(__DIR__ . '/conformance/events.json'), false, 512, JSON_THROW_ON_ERROR);
    }

    /** Replaces the placeholders of conformance/events.json (see its description) in a copy of value. */
    public function resolve(\stdClass $doc, mixed $value, int $now): mixed
    {
        if (is_string($value)) {
            if (preg_match('/^\$now([+-]\d+)?$/D', $value, $m) === 1) {
                return $now + (isset($m[1]) ? (int) $m[1] : 0);
            }
            return strtr($value, [
                '$APPID' => strtoupper($doc->appId),
                '$appId' => $doc->appId,
                '$tenantId' => $doc->tenantId,
                '$issuer' => $doc->issuer,
                '$kid2' => $this->kid2,
                '$kid' => $this->kid,
            ]);
        }
        if (is_array($value)) {
            $out = [];
            foreach ($value as $k => $v) {
                $out[$k] = $this->resolve($doc, $v, $now);
            }
            return $out;
        }
        if ($value instanceof \stdClass) {
            $out = new \stdClass();
            foreach (get_object_vars($value) as $k => $v) {
                $out->{$k} = $this->resolve($doc, $v, $now);
            }
            return $out;
        }
        return $value;
    }

    /** Applies a case's header or claims to the base: a member replaces the base member, null removes it. */
    private static function merge(\stdClass $base, mixed $changes): \stdClass
    {
        if ($changes instanceof \stdClass) {
            foreach (get_object_vars($changes) as $k => $v) {
                if ($v === null) {
                    unset($base->{$k});
                } else {
                    $base->{$k} = $v;
                }
            }
        }
        return $base;
    }

    /** Builds the token of one conformance case. */
    public function buildToken(\stdClass $doc, \stdClass $case, int $now): string
    {
        if (property_exists($case, 'raw')) {
            return (string) $case->raw;
        }
        $header = self::merge($this->resolve($doc, $doc->header, $now), $this->resolve($doc, $case->header ?? null, $now));
        $claims = self::merge($this->resolve($doc, $doc->claims, $now), $this->resolve($doc, $case->claims ?? null, $now));
        if (isset($case->pad)) {
            $claims->pad = str_repeat('a', (int) $case->pad);
        }
        $token = $this->token($header, $claims, $case->sign ?? 'es256');
        if (($case->tamper ?? false) === true) {
            $parts = explode('.', $token);
            $claims->seq = 1;
            $parts[1] = self::encode($claims);
            $token = implode('.', $parts);
        }
        return $token;
    }
}
