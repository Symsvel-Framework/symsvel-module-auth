<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Identity;

use Symfony\Component\HttpFoundation\Request;
use SymSvel\Module\Auth\Token\TokenSubject;

/** Identity only. Feature modules still enforce their own business/ACL authorization. */
interface RequestPrincipalResolver
{
    public function resolveRequest(Request $request, string $context, \DateTimeImmutable $now): ?TokenSubject;
}
