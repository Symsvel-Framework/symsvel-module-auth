<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Identity;

use SymSvel\Module\Auth\Token\TokenSubject;

/** A trusted installed module, not an identity asserted by the browser. */
interface ExternalAppIdentityProvider
{
    public function providerId(): string;

    /** Verify and consume a single-use browser-bound authorization. */
    public function redeem(string $code, string $state, string $browserProof, \DateTimeImmutable $now): ?ExternalAppGrant;

    /**
     * Revalidate the exact grant, association and current provider configuration.
     * Runs within the caller's transaction AFTER the active App owner row lock.
     * No external effects or network. Must fail closed for expired/revoked grants.
     */
    public function allows(TokenSubject $subject, string $reference, \DateTimeImmutable $now): bool;
}
