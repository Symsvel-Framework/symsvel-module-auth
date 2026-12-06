<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Identity;

/** Separate registry to avoid an Auth -> TwoFactor -> Auth service cycle. */
final readonly class ExternalAppProviders
{
    /** @var array<string, ExternalAppIdentityProvider> */
    private array $providers;

    /** @param iterable<ExternalAppIdentityProvider> $providers */
    public function __construct(iterable $providers = [])
    {
        $registered = [];
        foreach ($providers as $provider) {
            if (!$provider instanceof ExternalAppIdentityProvider) throw new \LogicException('Invalid external App identity provider.');
            $id = $provider->providerId();
            if (!preg_match('/^[a-z][a-z0-9-]{0,31}$/D', $id) || isset($registered[$id])) {
                throw new \LogicException('Invalid or duplicate external App provider ID.');
            }
            $registered[$id] = $provider;
        }
        $this->providers = $registered;
    }

    public function redeem(string $provider, string $code, string $state, string $proof, \DateTimeImmutable $now): ?ExternalAppGrant
    {
        $grant = ($this->providers[$provider] ?? null)?->redeem($code, $state, $proof, $now);
        return $grant !== null && $grant->provider === $provider && $grant->subject->context === 'app' ? $grant : null;
    }

    public function allows(ExternalAppGrant $grant, \DateTimeImmutable $now): bool
    {
        return $grant->subject->context === 'app'
            && (($this->providers[$grant->provider] ?? null)?->allows($grant->subject, $grant->reference, $now) ?? false);
    }
}
