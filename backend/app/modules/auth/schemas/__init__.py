# ==========================#
# __init__.py
# ==========================#

from app.modules.auth.schemas.session import (
    SessionCreateRequest,
    TokenPairResponse,
    SessionRefreshRequest,
    SessionValidationRequest,
    SessionValidationResponse,
    SessionRevokeRequest,
    SessionRevokeAllRequest,
    SessionRevokeAllResponse,
    SessionRevokeOtherRequest,
    SessionRevokeOtherResponse,
    SessionListRequest,
    SessionResponse,
    SessionListResponse,
)

from app.modules.auth.schemas.verification import (
    VerificationChallengeResponse,
    VerificationChallengeIssueRequest,
    VerificationChallengeResendRequest,
    VerificationConfirmRequest,
    VerificationResponse,
    VerificationChallengeInvalidateRequest,
    VerificationPendingChallengesInvalidateRequest,
    VerificationPendingChallengesInvalidateResponse,
)

from app.modules.auth.schemas.account import (
    AccountCreateRequest
)
from app.modules.auth.schemas.registration import (
    RegistrationRequest,
    RegistrationResponse,
)

__all__ = [
    # Session
    "SessionCreateRequest",
    "TokenPairResponse",
    "SessionRefreshRequest",
    "SessionValidationRequest",
    "SessionValidationResponse",
    "SessionRevokeRequest",
    "SessionRevokeAllRequest",
    "SessionRevokeAllResponse",
    "SessionRevokeOtherRequest",
    "SessionRevokeOtherResponse",
    "SessionListRequest",
    "SessionResponse",
    "SessionListResponse",
    # Verification
    "VerificationChallengeResponse",
    "VerificationChallengeIssueRequest",
    "VerificationChallengeResendRequest",
    "VerificationConfirmRequest",
    "VerificationResponse",
    "VerificationChallengeInvalidateRequest",
    "VerificationPendingChallengesInvalidateRequest",
    "VerificationPendingChallengesInvalidateResponse",
    #
    "AccountCreateRequest",
    # Registration
    "RegistrationRequest",
    "RegistrationResponse",
]
