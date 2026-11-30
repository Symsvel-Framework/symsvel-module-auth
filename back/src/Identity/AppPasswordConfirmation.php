<?php

declare(strict_types=1);

namespace SymSvel\Module\Auth\Identity;

use SymSvel\Module\Auth\Token\TokenSubject;

/** Implemented by the App identity owner. Read current credentials, never an ORM cache. */
interface AppPasswordConfirmation
{
    /** Caller holds the active App account lock in the shared transaction. */
    public function confirmAppPassword(TokenSubject $subject, #[\SensitiveParameter] string $password): bool;
}
