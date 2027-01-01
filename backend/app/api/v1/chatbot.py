from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import require_permission
from app.services.chatbot_service import SUGGESTIONS_BY_LANG, SecurityCopilotService

router = APIRouter(prefix="/chatbot", tags=["AI Security Copilot Chatbot"])


class ChatMessageRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    language: str = "pt-BR"


@router.get("/suggestions")
def get_chat_suggestions(language: str = Query("pt-BR")):
    lang = language if language in SUGGESTIONS_BY_LANG else "pt-BR"
    return {"language": lang, "suggestions": SUGGESTIONS_BY_LANG[lang]}


@router.post("/message")
def send_chat_message(
    payload: ChatMessageRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_permission("dashboard:read")),
):
    return SecurityCopilotService.handle_message(
        db=db,
        message=payload.message,
        current_user=current_user,
        language=payload.language,
    )
