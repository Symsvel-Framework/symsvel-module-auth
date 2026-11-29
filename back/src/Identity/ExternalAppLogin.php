<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Identity;

use SymSvel\Module\Auth\Token\TokenPair;

/** No provider credentials, OAuth transport, registration or persistence in Auth. */
final readonly class ExternalAppLogin
{
    /** @var array<string, ExternalAppIdentityProvider> */
    private array $providers;

    /** @param iterable<ExternalAppIdentityProvider> $providers */
    public function __construct(private PasswordLogin $login, iterable $providers = [])
    {
        $registered = [];
        foreach ($providers as $provider) {
            if (!$provider instanceof ExternalAppIdentityProvider) {
                throw new \LogicException('Invalid external App identity provider.');
            }
            $id = $provider->providerId();
            if (!preg_match('/^[a-z][a-z0-9-]{0,31}$/D', $id) || isset($registered[$id])) {
                throw new \LogicException('Invalid or duplicate external App provider ID.');
            }
            $registered[$id] = $provider;
        }
        $this->providers = $registered;
    }

    public function login(string $provider, string $code, string $state, string $browserProof, \DateTimeImmutable $now): TokenPair|SecondFactorChallenge|null
    {
        if ($code === '' || strlen($code) > 4096
            || !preg_match('/^[A-Za-z0-9_-]{43}$/D', $state)
            || !preg_match('/^[A-Za-z0-9_-]{43}$/D', $browserProof)) {
            return null;
        }
        $owner = $this->providers[$provider] ?? null;
        if ($owner === null) {
            return null;
        }
        $subject = $owner->redeem($code, $state, $browserProof, $now);
        return $subject === null ? null : $this->login->loginVerifiedApp($subject, $now);
    }
}
