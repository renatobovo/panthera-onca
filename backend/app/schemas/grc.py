from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class GRCControlCreate(BaseModel):
    framework: str
    category: str
    control_id: str
    title: str
    description: str
    status: str = "partial"
    compliance_score: float = Field(default=0.0, ge=0.0, le=100.0)
    evidence_url: Optional[str] = None
    evidence_notes: Optional[str] = None
    assigned_owner: Optional[str] = None
    is_critical: bool = False


class GRCControlUpdate(BaseModel):
    status: Optional[str] = None
    compliance_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    evidence_url: Optional[str] = None
    evidence_notes: Optional[str] = None
    assigned_owner: Optional[str] = None
    title: Optional[str] = None
    is_critical: Optional[bool] = None


class GRCControlResponse(GRCControlCreate):
    id: int

    model_config = {"from_attributes": True}


class GRCRiskCreate(BaseModel):
    risk_code: str
    title: str
    description: str
    category: str = "Cyber Operational"
    likelihood: int = Field(default=3, ge=1, le=5)
    impact: int = Field(default=4, ge=1, le=5)
    residual_score: Optional[float] = Field(default=None, ge=0.0, le=25.0)
    treatment: str = "Mitigate"
    status: str = "Open"
    linked_control_id: Optional[str] = None
    owner: str = "CISO Office"
    mitigation_plan: Optional[str] = None


class GRCRiskUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    category: Optional[str] = None
    likelihood: Optional[int] = Field(default=None, ge=1, le=5)
    impact: Optional[int] = Field(default=None, ge=1, le=5)
    residual_score: Optional[float] = Field(default=None, ge=0.0, le=25.0)
    treatment: Optional[str] = None
    status: Optional[str] = None
    linked_control_id: Optional[str] = None
    owner: Optional[str] = None
    mitigation_plan: Optional[str] = None


class GRCRiskResponse(BaseModel):
    id: int
    risk_code: str
    title: str
    description: str
    category: str
    likelihood: int
    impact: int
    inherent_score: float
    residual_score: float
    risk_tier: str
    treatment: str
    status: str
    linked_control_id: Optional[str] = None
    owner: str
    mitigation_plan: Optional[str] = None
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}
