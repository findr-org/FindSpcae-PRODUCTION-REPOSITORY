# ==========================#
# Account.py
# ==========================#

"""
Authentication account lifecycle management service.

This module manages the creation, activation, suspension,
reinstatement, and disabling of authentication accounts
within findspace.

It centralizes account-level lifecycle policies, eligibility
validation, and domain invariants shared by manual registration,
social authentication, password recovery, session management,
and administrative account management workflows.

Responsibilities:
- Create authentication accounts with valid account types.
- Initialize newly created accounts in the PENDING state.
- Enforce permitted account lifecycle transitions.
- Validate account activation prerequisites.
- Activate eligible pending authentication accounts.
- Suspend eligible authentication accounts.
- Reinstate previously suspended authentication accounts.
- Disable authentication accounts.
- Determine account-level authentication eligibility.
- Determine account-level password recovery eligibility.
- Enforce account-level lifecycle restrictions.
- Preserve account state consistency during concurrent operations.
- Record security-relevant account lifecycle transitions.

Not responsible for:
- Orchestrating manual or social registration workflows.
- Determining caller permissions or administrative authorization.
- Creating or managing authentication email addresses.
- Establishing or verifying email ownership.
- Creating or managing authentication identities.
- Hashing, validating, or resetting passwords.
- Generating or validating verification challenges.
- Validating external social authentication tokens.
- Linking external authentication providers.
- Generating access or refresh tokens.
- Creating, rotating, or revoking authentication sessions.
- Composing or delivering authentication emails.
- Creating or managing marketplace user profiles.
- Assigning marketplace roles or permissions.
- Performing agent identity verification or KYC.
- Managing HTTP requests or responses.
- Enforcing global request rate limits.
- Executing database queries directly.
- Committing or rolling back database transactions.

Invariants:
- Every authentication account must belong to a valid account type.
- Newly created accounts must begin in the PENDING state.
- Initial account status must not be controlled by the caller.
- Account types must not be arbitrarily modified.
- Only ACTIVE accounts are eligible for authentication.
- Initial account activation requires satisfied email and
  authentication identity prerequisites.
- Initial account activation must not bypass email ownership
  verification or authentication identity requirements.
- Suspended accounts must not be reactivated through
  registration or password recovery workflows.
- Suspended accounts may only return to the ACTIVE state
  through an explicit reinstatement operation.
- Reinstatement requires satisfied account activation
  prerequisites.
- Disabled accounts must not be eligible for authentication
  or password recovery.
- Disabled accounts must not be implicitly reactivated.
- Account lifecycle transitions must follow explicitly
  permitted state transitions.
- Repeated lifecycle operations must not produce unintended
  state changes or duplicate transition side effects.
- Account eligibility must be evaluated against sufficiently
  current account state.
- Lifecycle mutations must be concurrency-safe.
- Account lifecycle management must remain independent of
  authentication providers and registration methods.
- Account persistence must be delegated to repositories.
- Security-sensitive operations must use the primary database.
- Services must remain independent of HTTP and transport details.
- Transaction management must remain the responsibility of
  the calling operation.
- Lifecycle transitions requiring session revocation or
  challenge invalidation must be coordinated by the calling
  workflow within the appropriate transaction boundary.
- Sensitive authentication information must never be logged.
"""


from __future__ import annotations
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.auth.models import(
    AuthAccount
)

from app.modules.auth.schemas import(
    AccountCreateRequest
)

from app.modules.auth.repositories import(
    AuthAccountRepository
)

from app.modules.auth.enums import(
    AccountStatus,
)
from app.infrastructure.logging import get_logger
from app.infrastructure.exceptions import(
    ApplicationError,
    ErrorCategory,
)

logger = get_logger(__name__)




class AccountService:

    @staticmethod
    async def create_account(
        db: AsyncSession,
        payload: AccountCreateRequest,
    ) -> AuthAccount:

        account = AuthAccount(
            account_type=payload.account_type,
            status=AccountStatus.PENDING,
        )

        account = await AuthAccountRepository.create(
            db=db,
            account=account,
        )

        logger.info(
            "Authentication account creation prepared | "
            "account_id=%s | account_type=%s | status=%s",
            account.id,
            account.account_type.value,
            account.status.value,
        )

        return account

    @staticmethod
    def ensure_authentication_eligible(
        account: AuthAccount,
    ) -> None:
        account_status = account.status

        if account_status == AccountStatus.ACTIVE:
            return

        if account_status == AccountStatus.PENDING:
            raise ApplicationError(
                category=ErrorCategory.UNAUTHENTICATED,
                code="ACCOUNT_PENDING",
                message="Account has not completed activation.",
            )

        if account_status == AccountStatus.SUSPENDED:
            raise ApplicationError(
                category=ErrorCategory.UNAUTHENTICATED,
                code="ACCOUNT_SUSPENDED",
                message="Account is currently suspended.",
            )

        if account_status == AccountStatus.DISABLED:
            raise ApplicationError(
                category=ErrorCategory.UNAUTHENTICATED,
                code="ACCOUNT_DISABLED",
                message="Account has been disabled.",
            )

        raise ApplicationError(
            category=ErrorCategory.UNAUTHENTICATED,
            code="ACCOUNT_NOT_ELIGIBLE",
            message="Account is not eligible for authentication.",
        )



    @staticmethod
    def ensure_recovery_eligible(
        db : AsyncSession,
        account : AuthAccount
    ):

        if (
            account.status == AccountStatus.PENDING
            or account.status == AccountStatus.ACTIVE
        ):
            return None


        if account.status == AccountStatus.SUSPENDED:
            raise ApplicationError(
                category=ErrorCategory.FORBIDDEN,
                code = "ACCOUNT_SUSPENDED",
                message = "account has been suspended"
            )



        
        if account.status == AccountStatus.DISABLED:
            raise ApplicationError(
                category=ErrorCategory.FORBIDDEN,
                code = "ACCOUNT_DISABLED",
                message = "account has been disabled "
            )



        raise ApplicationError(
                category=ErrorCategory.UNAUTHENTICATED,
                code="ACCOUNT_NOT_ELIGIBLE",
                message="Account is not eligible for recovery",
        )