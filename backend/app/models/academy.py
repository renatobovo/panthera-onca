from sqlalchemy import Column, DateTime, Float, Integer, String, Text

from app.models.base import BaseModel


class TrainingCourse(BaseModel):
    """Structured security academy course executable directly inside Panthera onca."""
    __tablename__ = "training_courses"

    course_code = Column(String(40), unique=True, index=True, nullable=False)
    title = Column(String(200), nullable=False)
    category = Column(String(60), index=True, nullable=False)  # Conceitos Atuais, Uso por Papel
    track = Column(String(60), default="Foundations")  # Architecture, Cloud & DevSecOps, Operations, AI & PQC, Governance, Role Playbook
    target_roles_csv = Column(String(255), default="*")  # e.g. ciso_grc,grc_auditor or *
    difficulty = Column(String(30), default="Intermediário")  # Essencial, Intermediário, Avançado
    duration_minutes = Column(Integer, default=25)
    summary = Column(Text, nullable=False)
    related_tab = Column(String(40), default="cockpit")
    lessons_json = Column(Text, nullable=False)  # JSON list of lessons
    quiz_json = Column(Text, nullable=False)  # JSON list of quiz questions (incl. correct_index)
    pass_score_pct = Column(Float, default=70.0)


class TrainingEnrollment(BaseModel):
    """Per-user progress, quiz score, and completion certificate."""
    __tablename__ = "training_enrollments"

    enrollment_key = Column(String(120), unique=True, index=True, nullable=False)  # username::course_code
    username = Column(String(100), index=True, nullable=False)
    course_code = Column(String(40), index=True, nullable=False)
    completed_lessons_json = Column(Text, default="[]")
    progress_pct = Column(Float, default=0.0)
    quiz_score_pct = Column(Float, nullable=True)
    quiz_attempts = Column(Integer, default=0)
    status = Column(String(30), default="in_progress")  # in_progress, completed
    certificate_code = Column(String(60), nullable=True)
    completed_at = Column(DateTime, nullable=True)
