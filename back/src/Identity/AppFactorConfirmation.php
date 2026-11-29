<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Identity;

use SymSvel\Module\Auth\Token\TokenSubject;

/** Existing native factor provider, not a second challenge/token system. */
interface AppFactorConfirmation extends LoginSecondFactorInterface
{
    /**
     * Caller holds the active App account lock. Verify current factor policy,
     * consume a valid fresh factor if required, reject incomplete enrollment.
     * No session issuance, enrollment, remote calls or nested transaction.
     */
    public function confirmAppFactor(TokenSubject $subject, #[\SensitiveParameter] ?string $code, \DateTimeImmutable $now): bool;
}
