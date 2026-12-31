import datetime
from sqlalchemy import Column, String, Integer, Text, Boolean, DateTime
from app.models.base import BaseModel


class RoleDefinition(BaseModel):
    """Customizable RBAC role definitions with Segregation of Duties metadata."""
    __tablename__ = "role_definitions"

    role_key = Column(String(50), unique=True, index=True, nullable=False)
    display_name = Column(String(120), nullable=False)
    description = Column(Text, nullable=False)
    permissions_csv = Column(Text, nullable=False)  # comma-separated permissions
    incompatible_roles_csv = Column(Text, default="")  # SoD conflict keys
    department_scope = Column(String(100), default="Security Department")
    is_system = Column(Boolean, default=True)


class NotificationChannel(BaseModel):
    """Channels to dispatch security alerts & executive briefings to business & tech peers."""
    __tablename__ = "notification_channels"

    channel_key = Column(String(50), unique=True, index=True, nullable=False)
    name = Column(String(120), nullable=False)
    channel_type = Column(String(30), index=True, nullable=False)  # Email, Slack, Teams, Webhook, PagerDuty
    target_audience = Column(String(80), default="IT Operations")  # Executive / Board, IT Operations, Engineering / DevOps, Legal / DPO, SOC, Business Peers
    endpoint_or_address = Column(String(255), nullable=False)
    secret_masked = Column(String(100), default="configured_••••••••")
    min_severity = Column(String(20), default="Medium")  # Info, Low, Medium, High, Critical
    is_active = Column(Boolean, default=True)
    total_dispatched = Column(Integer, default=0)


class DispatchMessage(BaseModel):
    """Audit log of information dispatched to business and technology peers."""
    __tablename__ = "dispatch_messages"

    dispatch_code = Column(String(50), unique=True, index=True, nullable=False)
    template_key = Column(String(50), default="custom")
    subject = Column(String(255), nullable=False)
    body = Column(Text, nullable=False)
    severity = Column(String(20), default="High")
    target_audience = Column(String(80), nullable=False)
    channels_sent = Column(String(255), nullable=False)  # comma-separated channel names
    linked_resource_type = Column(String(50), nullable=True)  # INCIDENT, CVE, RISK, GRC, REPORT
    linked_resource_id = Column(String(100), nullable=True)
    language = Column(String(10), default="pt-BR")
    status = Column(String(30), default="Delivered")  # Delivered, Queued, Failed
    sent_by = Column(String(100), default="system")
    sent_at = Column(DateTime, default=datetime.datetime.utcnow)


class ITSMIntegration(BaseModel):
    """External ITSM connectors (ServiceNow, Jira Service Management, GLPI, Zendesk, Freshservice, ManageEngine)."""
    __tablename__ = "itsm_integrations"

    integration_key = Column(String(50), unique=True, index=True, nullable=False)
    provider = Column(String(50), index=True, nullable=False)  # ServiceNow, Jira SM, GLPI, Zendesk, Freshservice, ManageEngine
    name = Column(String(120), nullable=False)
    instance_url = Column(String(255), nullable=False)
    project_or_queue = Column(String(100), default="SEC-OPS")
    auth_type = Column(String(40), default="API Token / OAuth2")
    token_masked = Column(String(100), default="itsm_••••••••••••")
    auto_create_for_critical = Column(Boolean, default=True)
    auto_create_for_kev = Column(Boolean, default=True)
    bidirectional_sync = Column(Boolean, default=True)
    status = Column(String(30), default="Connected")  # Connected, Degraded, Disabled
    last_sync_at = Column(DateTime, default=datetime.datetime.utcnow)
    tickets_synced_count = Column(Integer, default=0)


class ITSMTicket(BaseModel):
    """Bi-directional synchronized tickets with external ITSM tools."""
    __tablename__ = "itsm_tickets"

    ticket_key = Column(String(60), unique=True, index=True, nullable=False)  # e.g. INC-SN-001042 or SEC-204
    external_id = Column(String(80), nullable=True)
    integration_key = Column(String(50), index=True, nullable=False)
    provider = Column(String(50), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    priority = Column(String(20), index=True, default="High")  # Critical, High, Medium, Low
    status = Column(String(30), index=True, default="Open")  # Open, In Progress, Pending Peer, Resolved, Closed
    ticket_type = Column(String(40), default="Security Incident")  # Security Incident, Vulnerability Remediation, Change Request, Privacy/LGPD, Audit Finding
    assigned_team = Column(String(100), default="IT Operations")
    assignee = Column(String(100), nullable=True)
    linked_resource_type = Column(String(50), nullable=True)
    linked_resource_id = Column(String(100), nullable=True)
    sla_target = Column(String(40), default="4h")
    created_by = Column(String(100), default="system")
    synced_at = Column(DateTime, default=datetime.datetime.utcnow)
