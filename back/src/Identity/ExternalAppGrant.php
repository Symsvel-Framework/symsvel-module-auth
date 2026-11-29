<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Identity;

use SymSvel\Module\Auth\Token\TokenSubject;

/** Internal primary authentication proof. Never serialized to the browser. */
final readonly class ExternalAppGrant
{
    public function __construct(public string $provider, public TokenSubject $subject, public string $reference)
    {
        if (!preg_match('/^[a-z][a-z0-9-]{0,31}$/D', $provider)
            || !preg_match('/^[a-f0-9]{64}$/D', $reference)) {
            throw new \InvalidArgumentException('Invalid external grant.');
        }
    }
}
