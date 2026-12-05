# ==========================#
# Account.py
# ==========================#


from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from dataclasses import dataclass

from app.modules.auth.enums import AccountType



@dataclass(frozen=True , slots=True)
class AccountCreateRequest:
    account_type: AccountType

