from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, EmailStr, Field


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    permissions: List[str]
    username: str
    full_name: str
    department: Optional[str] = "Information Security"
    preferred_language: Optional[str] = "pt-BR"
    timezone: Optional[str] = "America/Sao_Paulo"


class LoginRequest(BaseModel):
    username_or_email: str
    password: str


class PasskeyAuthRequest(BaseModel):
    credential_id: str
    client_data_json: str
    authenticator_data: str
    signature: str
    username_or_email: Optional[str] = None


class UserCreateRequest(BaseModel):
    email: EmailStr
    username: str = Field(..., min_length=3, max_length=60)
    full_name: str = Field(..., min_length=2, max_length=150)
    password: str = Field(..., min_length=8)
    role: str = "viewer"
    passkey_registered: bool = False


class UserResponse(BaseModel):
    id: int
    email: EmailStr
    username: str
    full_name: str
    role: str
    department: Optional[str] = "Information Security"
    preferred_language: Optional[str] = "pt-BR"
    timezone: Optional[str] = "America/Sao_Paulo"
    is_active: bool
    mfa_enabled: Optional[bool] = True
    passkey_registered: bool
    last_login: Optional[datetime] = None

    model_config = {"from_attributes": True}


class UserPreferencesUpdate(BaseModel):
    preferred_language: Optional[str] = None  # pt-BR, en-US, es-ES
    timezone: Optional[str] = None


class UserAdminUpdate(BaseModel):
    full_name: Optional[str] = None
    role: Optional[str] = None
    department: Optional[str] = None
    preferred_language: Optional[str] = None
    timezone: Optional[str] = None
    is_active: Optional[bool] = None
    mfa_enabled: Optional[bool] = None
    passkey_registered: Optional[bool] = None
    unlock_account: Optional[bool] = None
    new_password: Optional[str] = Field(default=None, min_length=8)


class RoleDefinitionUpdate(BaseModel):
    display_name: Optional[str] = None
    description: Optional[str] = None
    permissions: Optional[List[str]] = None
    incompatible_roles: Optional[List[str]] = None
    department_scope: Optional[str] = None
