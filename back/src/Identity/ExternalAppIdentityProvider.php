<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Identity;

use SymSvel\Module\Auth\Token\TokenSubject;

/** A trusted installed module, not an identity asserted by the browser. */
interface ExternalAppIdentityProvider
{
    public function providerId(): string;

    /**
     * Verify and consume the provider's single-use, browser-bound authorization.
     * The implementation owns all protocol, account association and replay checks.
     * Return only an authenticated App principal, or null. Never return a BO subject.
     */
    public function redeem(string $code, string $state, string $browserProof, \DateTimeImmutable $now): ?TokenSubject;
}
