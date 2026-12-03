# ==========================#
# Verification.py
# ==========================#

"""
Authentication verification challenge lifecycle service.

This module orchestrates the issuance, delivery, verification,
resending, and invalidation of authentication verification
challenges within findspace.

It coordinates verification challenge persistence, email
persistence, security utilities, and the email engine to
establish proof of ownership over authentication channels.

Responsibilities:
- Generate secure one-time passwords (OTPs).
- Hash verification codes before persistence.
- Issue verification challenges for supported purposes.
- Coordinate verification code delivery through the email engine.
- Enforce verification challenge expiration.
- Enforce maximum verification attempt limits.
- Enforce verification code resend cooldowns.
- Replace superseded verification challenges.
- Validate submitted verification codes.
- Track failed verification attempts.
- Consume successfully verified challenges.
- Invalidate individual or multiple verification challenges.

Not responsible for:
- Registering or activating authentication accounts.
- Marking authentication email addresses as verified.
- Creating or managing authentication sessions.
- Changing or resetting account passwords.
- Verifying external social authentication tokens.
- Implementing email provider communication.
- Determining caller permissions or resource ownership.
- Managing HTTP requests or responses.
- Enforcing global request rate limits.
- Executing database queries directly.
- Committing or rolling back database transactions.

Invariants:
- Every verification challenge must belong to an existing
  authentication email address.
- Every challenge must have an explicitly defined purpose.
- Plaintext verification codes must never be persisted or logged.
- Verification codes must never appear in service responses.
- Verification challenges must be purpose-bound and email-bound.
- Expired, consumed, or invalidated challenges cannot be verified.
- Successfully verified challenges cannot be reused.
- Failed verification attempts must be persisted.
- Challenges exceeding the maximum attempt limit must become unusable.
- At most one usable challenge may exist per email and purpose.
- Replacement challenges must invalidate superseded challenges.
- Concurrent verification operations must preserve challenge consistency.
- Security-sensitive operations must use the primary database.
- Services must remain independent of HTTP and authorization policies.
- Challenge persistence and external email delivery must not be
  assumed to form a single atomic transaction.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.auth.schemas import (
    VerificationChallengeIssueRequest,
    VerificationChallengeResponse,
    VerificationChallengeResendRequest,
    VerificationConfirmRequest,
    VerificationResponse,
    VerificationChallengeInvalidateRequest,
    VerificationPendingChallengesInvalidateRequest,
    VerificationPendingChallengesInvalidateResponse,
)

from app.modules.auth.models import AuthVerificationChallenge
from app.modules.auth.enums import VerificationPurpose

from app.modules.auth.repositories import (
    AuthVerificationChallengeRepository,
    AuthEmailRepository,
)

from app.infrastructure.email_engine import EmailEngine
from app.infrastructure.exceptions import ApplicationError, ErrorCategory
from app.infrastructure.logging import get_logger
from app.infrastructure.config import settings

from app.infrastructure.security import (
    generate_otp,
    hash_otp,
    verify_otp,
)


logger = get_logger(__name__)


class VerificationService:
    """Orchestrates authentication verification challenge lifecycles."""

    @staticmethod
    async def issue_challenge(
        db: AsyncSession,
        payload: VerificationChallengeIssueRequest,
        email_engine: EmailEngine,
    ) -> VerificationChallengeResponse:
        """
        Issue a verification challenge for an authentication email.

        Enforces issuance cooldowns and invalidates superseded
        challenges before persisting a replacement challenge.

        The caller owns the database transaction.

        Email composition and delivery are currently deferred;
        this method must not be exposed to real users until implemented.
        """

        # Retrieve and lock the authentication email.
        email = await AuthEmailRepository.get_by_id(
            db=db,
            email_id=payload.email_id,
            lock=True,
        )

        if email is None:
            raise ApplicationError(
                category=ErrorCategory.NOT_FOUND,
                code="EMAIL_NOT_FOUND",
                message="Email address does not exist",
            )

        # Retrieve the most recently issued challenge.
        latest_challenge = (
            await AuthVerificationChallengeRepository.get_latest_by_email_and_purpose(
                db=db,
                email_id=email.id,
                purpose=payload.purpose,
            )
        )

        now = datetime.now(timezone.utc)

        cooldown_duration = timedelta(seconds=settings.OTP_RESEND_COOLDOWN_SECONDS)

        # Enforce challenge issuance cooldown.
        if latest_challenge is not None:
            resend_allowed_at = latest_challenge.created_at + cooldown_duration

            if now < resend_allowed_at:
                raise ApplicationError(
                    category=ErrorCategory.RATE_LIMITED,
                    code="OTP_RESEND_COOLDOWN",
                    message=("Please wait before requesting another verification code"),
                )

        # Bulk-invalidate outstanding challenges.
        await VerificationService._invalidate_pending_challenges(
            db=db,
            email_id=email.id,
            purpose=payload.purpose,
        )

        # Generate and hash the verification code.
        otp = generate_otp(length=settings.OTP_LENGTH)
        hashed_otp = hash_otp(otp_code=otp)

        # Calculate challenge issuance and expiration timestamps.
        issued_at = datetime.now(timezone.utc)

        expires_at = issued_at + timedelta(minutes=settings.OTP_EXPIRE_MINUTES)

        # Construct the verification challenge.
        challenge = AuthVerificationChallenge(
            email_id=email.id,
            purpose=payload.purpose,
            code_hash=hashed_otp,
            created_at=issued_at,
            expires_at=expires_at,
            attempt_count=0,
        )

        # Persist the verification challenge.
        challenge = await AuthVerificationChallengeRepository.create(
            db=db,
            challenge=challenge,
        )

        # ==========================================#
        # VERIFICATION EMAIL COMPOSITION AND DELIVERY
        # ==========================================#

        # TODO:
        # Implement purpose-specific email composition.
        # Construct the EmailRequest using the plaintext OTP.
        # Submit the prepared message through email_engine.
        # Translate email engine exceptions into ApplicationError.
        # Never log or expose the plaintext verification code.
        # The email_engine dependency is intentionally unused until then.

        # Calculate when another challenge may be requested.
        resend_available_at = challenge.created_at + cooldown_duration

        logger.info(
            "Verification challenge prepared | "
            "challenge_id=%s | email_id=%s | purpose=%s",
            challenge.id,
            email.id,
            challenge.purpose.value,
        )

        return VerificationChallengeResponse(
            challenge_id=challenge.id,
            email_id=challenge.email_id,
            purpose=challenge.purpose,
            expires_at=challenge.expires_at,
            resend_available_at=resend_available_at,
        )

    @staticmethod
    async def resend_challenge(
        db: AsyncSession,
        payload: VerificationChallengeResendRequest,
        email_engine: EmailEngine,
    ) -> VerificationChallengeResponse:
        email = await AuthEmailRepository.get_by_id(
            db=db, email_id=payload.email_id, lock=True
        )

        if email is None:
            raise ApplicationError(
                category=ErrorCategory.NOT_FOUND,
                code="EMAIL_NOT_FOUND",
                message="Email address does not exist",
            )

        challenge = await AuthVerificationChallengeRepository.get_by_id(
            db=db, challenge_id=payload.challenge_id, lock=True
        )

        if challenge is None:
            raise ApplicationError(
                category=ErrorCategory.NOT_FOUND,
                code="VERIFICATION_CHALLENGE_NOT_FOUND",
                message="Verification challenge does not exist",
            )

        if challenge.email_id != email.id or challenge.purpose != payload.purpose:
            raise ApplicationError(
                category=ErrorCategory.NOT_FOUND,
                code="VERIFICATION_CHALLENGE_NOT_FOUND",
                message="Verification challenge does not exist",
            )

        if challenge.consumed_at is not None:
            raise ApplicationError(
                category=ErrorCategory.CONFLICT,
                code="VERIFICATION_CHALLENGE_CONSUMED",
                message="Verification challenge has already been consumed",
            )

        if challenge.invalidated_at is not None:
            raise ApplicationError(
                category=ErrorCategory.CONFLICT,
                code="VERIFICATION_CHALLENGE_INVALIDATED",
                message="Verification challenge is no longer valid",
            )

        issue_payload = VerificationChallengeIssueRequest(
            email_id=email.id, purpose=challenge.purpose
        )

        # reuse the issuing logic instead of reimplementing the same operation
        response = await VerificationService.issue_challenge(
            db=db, payload=issue_payload, email_engine=email_engine
        )

        logger.info(
            "Verification challenge replacement prepared | "
            "previous_challenge_id=%s | "
            "new_challenge_id=%s | email_id=%s | purpose=%s",
            challenge.id,
            response.challenge_id,
            email.id,
            challenge.purpose.value,
        )

        return response

    @staticmethod
    async def verify_challenge(
        db: AsyncSession,
        payload: VerificationConfirmRequest,
    ) -> VerificationResponse:

        email = await AuthEmailRepository.get_by_id(
            db=db,
            email_id=payload.email_id,
            lock=True,
        )

        if email is None:
            raise ApplicationError(
                category=ErrorCategory.NOT_FOUND,
                code="EMAIL_NOT_FOUND",
                message="Email address does not exist",
            )

        challenge = await AuthVerificationChallengeRepository.get_by_id(
            db=db,
            challenge_id=payload.challenge_id,
            lock=True,
        )

        if (
            challenge is None
            or challenge.email_id != email.id
            or challenge.purpose != payload.purpose
        ):
            raise ApplicationError(
                category=ErrorCategory.NOT_FOUND,
                code="VERIFICATION_CHALLENGE_NOT_FOUND",
                message="Verification challenge does not exist",
            )

        if challenge.consumed_at is not None:
            raise ApplicationError(
                category=ErrorCategory.CONFLICT,
                code="VERIFICATION_CHALLENGE_CONSUMED",
                message="Verification challenge has already been consumed",
            )

        if challenge.invalidated_at is not None:
            raise ApplicationError(
                category=ErrorCategory.CONFLICT,
                code="VERIFICATION_CHALLENGE_INVALIDATED",
                message="Verification challenge is no longer valid",
            )

        now = datetime.now(timezone.utc)

        if challenge.expires_at <= now:
            raise ApplicationError(
                category=ErrorCategory.CONFLICT,
                code="VERIFICATION_CHALLENGE_EXPIRED",
                message="Verification challenge has expired",
            )

        if challenge.attempt_count >= settings.OTP_MAX_ATTEMPTS:
            raise ApplicationError(
                category=ErrorCategory.CONFLICT,
                code="VERIFICATION_CHALLENGE_MAX_ATTEMPTS_EXCEEDED",
                message="Verification challenge has exceeded maximum attempts",
            )

        # Verify the submitted OTP against the stored hash.
        is_valid = verify_otp(
            otp_code=payload.verification_code,
            hashed_otp=challenge.code_hash,
        )

        # The caller must preserve failed-attempt updates before
        # propagating the corresponding ApplicationError.
        # TO BE UPDATED WHEN REDIS INFRASTRUCTURE IS IMPLEMENTED FOR RATE LIMITING AND LOCKING
        if not is_valid:
            challenge.attempt_count += 1

            max_attempts_reached = challenge.attempt_count >= settings.OTP_MAX_ATTEMPTS

            if max_attempts_reached:
                challenge.invalidated_at = datetime.now(timezone.utc)

            await AuthVerificationChallengeRepository.save(
                db=db,
                challenge=challenge,
            )

            if max_attempts_reached:
                raise ApplicationError(
                    category=ErrorCategory.CONFLICT,
                    code="VERIFICATION_CHALLENGE_MAX_ATTEMPTS_EXCEEDED",
                    message="Verification challenge has exceeded maximum attempts",
                )

            raise ApplicationError(
                category=ErrorCategory.CONFLICT,
                code="VERIFICATION_CHALLENGE_INVALID_CODE",
                message="Verification code is invalid",
            )

        # Consume the successfully verified challenge.
        verified_at = datetime.now(timezone.utc)
        challenge.consumed_at = verified_at

        challenge = await AuthVerificationChallengeRepository.save(
            db=db,
            challenge=challenge,
        )

        logger.info(
            "Verification challenge consumption prepared | "
            "challenge_id=%s | email_id=%s | purpose=%s",
            challenge.id,
            email.id,
            challenge.purpose.value,
        )

        return VerificationResponse(
            challenge_id=challenge.id,
            email_id=challenge.email_id,
            purpose=challenge.purpose,
            verified_at=verified_at,
        )

    @staticmethod
    async def invalidate_challenge(
        db: AsyncSession, payload: VerificationChallengeInvalidateRequest
    ) -> None:
        email = await AuthEmailRepository.get_by_id(
            db=db, email_id=payload.email_id, lock=True
        )

        if email is None:
            raise ApplicationError(
                category=ErrorCategory.NOT_FOUND,
                code="EMAIL_NOT_FOUND",
                message="Email address does not exist",
            )

        challenge = await AuthVerificationChallengeRepository.get_by_id(
            db=db, challenge_id=payload.challenge_id, lock=True
        )

        if (
            challenge is None
            or challenge.email_id != email.id
            or challenge.purpose != payload.purpose
        ):
            raise ApplicationError(
                category=ErrorCategory.NOT_FOUND,
                code="VERIFICATION_CHALLENGE_NOT_FOUND",
                message="Verification challenge does not exist",
            )

        if challenge.consumed_at is not None or challenge.invalidated_at is not None:
            return None

        challenge.invalidated_at = datetime.now(timezone.utc)

        challenge = await AuthVerificationChallengeRepository.save(
            db=db, challenge=challenge
        )

        logger.info(
            "Verification challenge invalidation prepared | "
            "challenge_id=%s | email_id=%s | purpose=%s",
            challenge.id,
            email.id,
            challenge.purpose.value,
        )

        return None

    @staticmethod
    async def invalidate_pending_challenge(
        db: AsyncSession, payload: VerificationPendingChallengesInvalidateRequest
    ) -> VerificationPendingChallengesInvalidateResponse:
        email = await AuthEmailRepository.get_by_id(
            db=db, email_id=payload.email_id, lock=True
        )

        if email is None:
            raise ApplicationError(
                category=ErrorCategory.NOT_FOUND,
                code="EMAIL_NOT_FOUND",
                message="Email address does not exist",
            )

        invalidated_count = await VerificationService._invalidate_pending_challenges(
            db=db,
            email_id=email.id,
            purpose=payload.purpose,
        )

        logger.info(
            "Verification pending challenges invalidation prepared | "
            "email_id=%s | purpose=%s | invalidated_count=%s",
            email.id,
            payload.purpose.value,
            invalidated_count,
        )

        return VerificationPendingChallengesInvalidateResponse(
            email_id=email.id,
            purpose=payload.purpose,
            invalidated_count=invalidated_count,
        )

    @staticmethod
    async def _invalidate_pending_challenges(
        db: AsyncSession,
        email_id: UUID,
        purpose: VerificationPurpose,
    ) -> int:
        """Bulk-invalidate outstanding challenges while the caller holds the email lock."""
        outstanding_challenges = (
            await AuthVerificationChallengeRepository.list_pending_by_email_and_purpose(
                db=db,
                email_id=email_id,
                purpose=purpose,
                lock=True,
            )
        )

        outstanding_challenge_ids = [
            challenge.id for challenge in outstanding_challenges
        ]

        return await AuthVerificationChallengeRepository.update_invalidated_at_by_ids(
            db=db,
            challenge_ids=outstanding_challenge_ids,
            invalidated_at=datetime.now(timezone.utc),
        )
