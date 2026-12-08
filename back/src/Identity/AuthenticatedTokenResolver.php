<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Identity;

use SymSvel\Module\Auth\Token\AccessTokenVerifier;
use Symfony\Component\HttpFoundation\Request;
use SymSvel\Module\Auth\Token\TokenSubject;

/**
 * Verifies both the opaque token and the current account status.
 * Never treats a valid token as proof that an account still exists.
 */
final readonly class AuthenticatedTokenResolver implements RequestPrincipalResolver
{
    public function __construct(
        private AccessTokenVerifier $tokens,
        private PrincipalStatus $principals,
    ) {
    }

    public function resolveRequest(Request $request, string $context, \DateTimeImmutable $now): ?TokenSubject
    {
        if (!in_array($context, ['bo', 'app'], true)
            || count($request->headers->all('Authorization')) !== 1
            || !preg_match('/\ABearer ([A-Za-z0-9_-]{43})\z/D', $request->headers->get('Authorization', ''), $matches)) {
            return null;
        }
        return $this->resolve($matches[1], $context, $now);
    }

    public function resolve(string $rawAccess, string $context, \DateTimeImmutable $now): ?TokenSubject
    {
        $subject = $this->tokens->verify($rawAccess, $context, $now);
        if ($subject === null || !$this->principals->isActive($subject)) {
            return null;
        }

        return $subject;
    }
}
