<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Identity;

/** External primary proofs must survive and be revalidated at native 2FA completion. */
interface GuardedLoginSecondFactorInterface extends LoginSecondFactorInterface
{
    /**
     * Lock the App identity and validate the external grant in the challenge
     * transaction. Persist provider and reference on any challenge created.
     * complete() must recheck that grant under the owner lock before issuing.
     * False = rejected; null = no second factor required.
     */
    public function beginExternal(ExternalAppGrant $grant, \DateTimeImmutable $now): SecondFactorChallenge|false|null;
}
