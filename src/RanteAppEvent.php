<?php

declare(strict_types=1);

namespace Rante\Apps;

/** A verified lifecycle event. */
final class RanteAppEvent
{
    /**
     * @param string $id the event ID (jti): the same on every retry and resend, so use it to skip repeats
     * @param string $type the event type without urn:rante:app-events:, such as app.uninstalled
     * @param string $tenantId the customer's tenant (tid), in lower case
     * @param int $sequence the event's position among the events of this installation (seq); 0 for app.events.*
     * @param \DateTimeImmutable $issuedAt when Rante signed this delivery (iat), in UTC
     * @param \DateTimeImmutable $occurredAt when the change happened (toe), in UTC
     * @param array<string, mixed> $data the event's data (JSON objects are arrays)
     */
    public function __construct(
        public readonly string $id,
        public readonly string $type,
        public readonly string $tenantId,
        public readonly int $sequence,
        public readonly \DateTimeImmutable $issuedAt,
        public readonly \DateTimeImmutable $occurredAt,
        public readonly array $data,
    ) {
    }
}
