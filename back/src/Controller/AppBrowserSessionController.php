<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Controller;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;
use SymSvel\Module\Auth\Browser\TrustedAppOrigin;
use SymSvel\Module\Auth\Identity\PasswordLogin;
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
    ) {
        parent::__construct($origin, 'app', $login, $rotation, $logout);
    }

    #[Route('/apiopen/auth/browser/login', name: 'symsvel_auth_app_browser_login', methods: ['POST'], format: 'json')]
    public function login(Request $request): JsonResponse
    {
        return parent::login($request);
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
