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
    must_change_password: Optional[bool] = False
    account_status: Optional[str] = "active"
    onboarding_step: Optional[str] = "complete"
    avatar_url: Optional[str] = None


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
    must_change_password: bool = False
    department: Optional[str] = "Information Security"


class UserResponse(BaseModel):
    id: int
    email: EmailStr
    username: str
    full_name: str
    role: str
    department: Optional[str] = "Information Security"
    preferred_language: Optional[str] = "pt-BR"
    timezone: Optional[str] = "America/Sao_Paulo"
    must_change_password: Optional[bool] = False
    account_status: Optional[str] = "active"
    onboarding_step: Optional[str] = "complete"
    avatar_url: Optional[str] = None
    is_active: bool
    mfa_enabled: Optional[bool] = True
    passkey_registered: bool
    last_login: Optional[datetime] = None
    account_status: Optional[str] = "active"
    suspended_reason: Optional[str] = None
    must_change_password: Optional[bool] = False
    password_changed_at: Optional[datetime] = None
    external_idp_id: Optional[str] = None
    provisioned_via: Optional[str] = "local"
    avatar_url: Optional[str] = None
    avatar_object_key: Optional[str] = None
    onboarding_step: Optional[str] = "complete"

    model_config = {"from_attributes": True}


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8)


class ProgressiveSignupRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(..., min_length=2, max_length=150)
    password: str = Field(..., min_length=8)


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
    must_change_password: Optional[bool] = None
    account_status: Optional[str] = None
    suspended_reason: Optional[str] = None
    new_password: Optional[str] = Field(default=None, min_length=8)


class RoleDefinitionUpdate(BaseModel):
    display_name: Optional[str] = None
    description: Optional[str] = None
    permissions: Optional[List[str]] = None
    incompatible_roles: Optional[List[str]] = None
    department_scope: Optional[str] = None
