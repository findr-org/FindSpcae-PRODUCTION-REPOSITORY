# ==========================#
# Registration.py
# ==========================#


from __future__ import annotations
from datetime import datetime, timedelta
from uuid import UUID

from pydantic import BaseModel, ConfigDict , EmailStr, Field

from app.modules.auth.enums import AccountStatus
from app.modules.auth.schemas import VerificationChallengeResponse





class InputBase(BaseModel):
    model_config = ConfigDict(extra="forbid")


class OutputBase(BaseModel):
    model_config = ConfigDict(use_enum_values=True, extra="forbid")





class RegistrationRequest(InputBase):
    email : EmailStr = Field(max_length=254 , description="The email address of the user to be registered.")
    password : str = Field(min_length=8 , max_length=128 , description="The password for the user to be registered.")


class RegistrationResponse(OutputBase):
    account_id : UUID
    email_id : UUID
    status : AccountStatus
    verification : VerificationChallengeResponse