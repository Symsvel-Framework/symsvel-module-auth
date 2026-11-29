<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Identity;

use SymSvel\Module\Auth\Token\TokenPair;

/** No provider credentials, OAuth transport, registration or persistence in Auth. */
final readonly class ExternalAppLogin
{
    public function __construct(private PasswordLogin $login, private ExternalAppProviders $providers) {}

    public function login(string $provider, string $code, string $state, string $browserProof, \DateTimeImmutable $now): TokenPair|SecondFactorChallenge|null
    {
        if ($code === '' || strlen($code) > 4096
            || !preg_match('/^[A-Za-z0-9_-]{43}$/D', $state)
            || !preg_match('/^[A-Za-z0-9_-]{43}$/D', $browserProof)) return null;
        $grant = $this->providers->redeem($provider, $code, $state, $browserProof, $now);
        return $grant === null ? null : $this->login->loginVerifiedApp($grant, $this->providers, $now);
    }
}
