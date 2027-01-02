<?php

declare(strict_types=1);

namespace Rante\Apps;

/** Constants of the Rante Apps server SDK. */
final class RanteApps
{
    public const VERSION = '0.1.0';

    /** Rante Login, which issues app access tokens. */
    public const DEFAULT_AUTHORITY = 'https://login.rante.com';

    /** The Content-Security-Policy directive an external app's pages send so that only Rante can frame them. */
    public const FRAME_ANCESTORS = 'frame-ancestors https://portal.rante.com';

    /** Where Rante publishes the keys that sign lifecycle events. */
    public const DEFAULT_EVENTS_JWKS_URL = 'https://api.rante.com/api/v1/app-events/keys';

    /** The iss of every lifecycle event. */
    public const DEFAULT_EVENTS_ISSUER = 'https://api.rante.com/app-events';

    /** The prefix of every event type in the events claim; RanteAppEvent::$type is the rest. */
    public const EVENT_TYPE_PREFIX = 'urn:rante:app-events:';

    /** The type of the event Rante sends to check an event endpoint; answer it with RanteEventVerifier::challengeResponse(). */
    public const VERIFY_EVENT_TYPE = 'app.events.verify';

    /** The longest event token accepted, in characters. */
    public const MAX_EVENT_TOKEN_LENGTH = 65536;
}
