<?php

declare(strict_types=1);

namespace Rante\Apps;

/**
 * A refused lifecycle event, with the RFC 8935 error code to answer with: status() 400 and the JSON body() (docs/events.md).
 */
final class RanteEventException extends \RuntimeException
{
    /**
     * @param string $err invalid_request, invalid_key, authentication_failed, invalid_issuer or invalid_audience
     * @param string $description a short description of the problem, for the sender
     */
    public function __construct(
        public readonly string $err,
        string $description,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($description, 0, $previous);
    }

    /** A short description of the problem, for the sender. */
    public function description(): string
    {
        return $this->getMessage();
    }

    /** The HTTP status to answer with: 400. */
    public function status(): int
    {
        return 400;
    }

    /**
     * The JSON body of the 400 answer.
     *
     * @return array{err: string, description: string}
     */
    public function body(): array
    {
        return ['err' => $this->err, 'description' => $this->getMessage()];
    }
}
