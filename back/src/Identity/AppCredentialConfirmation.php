<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Identity;

use SymSvel\Module\Auth\Token\AccessTokenVerifier;
use SymSvel\Module\Auth\Token\DbalTokenStore;
use SymSvel\Module\Auth\Token\TokenSubject;

/** Internal step-up for one local account mutation. No reusable proof or new session. */
final readonly class AppCredentialConfirmation
{
    /** @var list<LoginSecondFactorInterface> */
    private array $factors;

    public function __construct(
        private AccessTokenVerifier $access,
        private DbalTokenStore $store,
        private ContextIdentityProvider $identities,
        private PasswordResetLimiter $limiter,
        iterable $factors = [],
    ) {
        $registered = [];
        foreach ($factors as $factor) {
            if (!$factor instanceof LoginSecondFactorInterface) throw new \LogicException('Invalid factor provider.');
            $registered[] = $factor;
        }
        if (count($registered) > 1) throw new \LogicException('Multiple factor providers are not supported.');
        $this->factors = $registered;
    }

    /**
     * The caller must enforce the App origin and bind the operation to its
     * own single-use state, if any. The operation receives only the confirmed
     * subject, runs in this same transaction and must not perform remote I/O.
     * Return false only without partial writes; throw to roll back on failure.
     * Rate-limit reservations commit before password/factor checks.
     *
     * @param callable(TokenSubject): bool $operation
     */
    public function execute(
        #[\SensitiveParameter] string $rawAccess,
        #[\SensitiveParameter] string $password,
        #[\SensitiveParameter] ?string $factorCode,
        string $clientIp,
        \DateTimeImmutable $now,
        callable $operation,
    ): bool {
        if ($password === '' || strlen($password) > 4096 || str_contains($password, "\0")
            || ($factorCode !== null && strlen($factorCode) > 32)) return false;
        $subject = $this->access->verify($rawAccess, 'app', $now);
        if ($subject === null || !$this->limiter->allowSensitiveAction($subject, $clientIp, $now)) return false;

        return $this->store->transaction(function () use ($subject, $rawAccess, $password, $factorCode, $now, $operation): bool {
            if (!$this->identities->lockActive($subject)) return false;
            $record = $this->store->lockAccess(hash('sha256', $rawAccess));
            if ($record === null || $record->subject != $subject || $record->revokedAt !== null || $record->expiresAt <= $now
                || !$this->identities->confirmAppPassword($subject, $password)) return false;
            foreach ($this->factors as $factor) {
                if (!$factor instanceof AppFactorConfirmation || !$factor->confirmAppFactor($subject, $factorCode, $now)) return false;
            }
            return $operation($subject) === true;
        });
    }
}
