<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Controller;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;
use SymSvel\Module\Auth\Browser\TrustedAppOrigin;
use SymSvel\Module\Auth\Identity\PasswordLogin;
use SymSvel\Module\Auth\Identity\ExternalAppLogin;
use SymSvel\Module\Auth\Token\TokenLogout;
use SymSvel\Module\Auth\Token\TokenRotation;

/** Browser transport dedicated to the APP identity context. */
final readonly class AppBrowserSessionController extends BrowserSessionController
{
    public function __construct(
        TrustedAppOrigin $origin,
        PasswordLogin $login,
        TokenRotation $rotation,
        TokenLogout $logout,
        private ?ExternalAppLogin $external = null,
    ) {
        parent::__construct($origin, 'app', $login, $rotation, $logout);
    }

    #[Route('/apiopen/auth/browser/login', name: 'symsvel_auth_app_browser_login', methods: ['POST'], format: 'json')]
    public function login(Request $request): JsonResponse
    {
        return parent::login($request);
    }

    #[Route('/apiopen/auth/browser/external/{provider}', name: 'symsvel_auth_app_browser_external', requirements: ['provider' => '[a-z][a-z0-9-]{0,31}'], methods: ['POST'], format: 'json')]
    public function external(Request $request, string $provider): JsonResponse
    {
        if (!$this->acceptsOrigin($request)) {
            return self::error(403, 'forbidden');
        }
        $payload = self::json($request);
        if ($payload === null || !is_string($payload['code'] ?? null)
            || !is_string($payload['state'] ?? null) || !is_string($payload['browser_proof'] ?? null)) {
            return self::error(400, 'invalid_request');
        }
        $pair = $this->external?->login($provider, $payload['code'], $payload['state'], $payload['browser_proof'],
            new \DateTimeImmutable('now', new \DateTimeZone('UTC')));
        return $this->loginResponse($pair, $request);
    }

    #[Route('/apiopen/auth/browser/second-factor', name: 'symsvel_auth_app_browser_second_factor', methods: ['POST'], format: 'json')]
    public function secondFactor(Request $request): JsonResponse
    {
        return parent::secondFactor($request);
    }

    #[Route('/apiopen/auth/browser/refresh', name: 'symsvel_auth_app_browser_refresh', methods: ['POST'], format: 'json')]
    public function refresh(Request $request): JsonResponse
    {
        return parent::refresh($request);
    }

    #[Route('/apiopen/auth/browser/logout', name: 'symsvel_auth_app_browser_logout', methods: ['POST'], format: 'json')]
    public function logout(Request $request): JsonResponse
    {
        return parent::logout($request);
    }
}
