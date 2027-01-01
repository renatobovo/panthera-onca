import json
import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rbac import get_current_user_token
from app.core.time_utils import utc_now_naive
from app.models.academy import TrainingCourse, TrainingEnrollment
from app.services.sod_service import append_chained_audit_log

router = APIRouter(prefix="/academy", tags=["Panthera Academy (LMS & Role Training)"])


class QuizSubmitRequest(BaseModel):
    answers: List[int]  # selected option index per question


def _actor_key(current_user: dict) -> str:
    return current_user.get("username") or current_user.get("sub", "operator")


def _get_or_create_enrollment(db: Session, username: str, course_code: str) -> TrainingEnrollment:
    key = f"{username}::{course_code}"
    enr = db.query(TrainingEnrollment).filter(TrainingEnrollment.enrollment_key == key).first()
    if not enr:
        enr = TrainingEnrollment(
            enrollment_key=key,
            username=username,
            course_code=course_code,
            completed_lessons_json="[]",
            progress_pct=0.0,
            status="in_progress",
        )
        db.add(enr)
        db.flush()
    return enr


def _is_recommended_for_role(course: TrainingCourse, role: str) -> bool:
    roles = [r.strip() for r in (course.target_roles_csv or "*").split(",") if r.strip()]
    return "*" in roles or role == "admin" or role in roles


@router.get("/courses", response_model=List[dict])
def list_courses(
    category: Optional[str] = Query(None),
    recommended_only: bool = Query(False),
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user_token),
):
    username = _actor_key(current_user)
    role = current_user.get("role", "viewer")
    q = db.query(TrainingCourse)
    if category:
        q = q.filter(TrainingCourse.category == category)
    courses = q.order_by(TrainingCourse.id.asc()).all()

    enrollments = {
        e.course_code: e
        for e in db.query(TrainingEnrollment).filter(TrainingEnrollment.username == username).all()
    }

    output = []
    for c in courses:
        rec = _is_recommended_for_role(c, role)
        if recommended_only and not rec:
            continue
        lessons = json.loads(c.lessons_json or "[]")
        quiz = json.loads(c.quiz_json or "[]")
        enr = enrollments.get(c.course_code)
        completed_lessons = json.loads(enr.completed_lessons_json) if enr else []
        output.append({
            "course_code": c.course_code,
            "title": c.title,
            "category": c.category,
            "track": c.track,
            "target_roles": [r.strip() for r in (c.target_roles_csv or "*").split(",") if r.strip()],
            "recommended_for_me": rec,
            "difficulty": c.difficulty,
            "duration_minutes": c.duration_minutes,
            "summary": c.summary,
            "related_tab": c.related_tab,
            "lessons_count": len(lessons),
            "quiz_count": len(quiz),
            "completed_lessons_count": len(completed_lessons),
            "progress_pct": enr.progress_pct if enr else 0.0,
            "quiz_score_pct": enr.quiz_score_pct if enr else None,
            "status": enr.status if enr else "not_started",
            "certificate_code": enr.certificate_code if enr else None,
        })
    return output


@router.get("/courses/{course_code}")
def get_course_detail(
    course_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user_token),
):
    course = db.query(TrainingCourse).filter(TrainingCourse.course_code == course_code).first()
    if not course:
        raise HTTPException(status_code=404, detail=f"Course '{course_code}' not found.")

    username = _actor_key(current_user)
    enr = db.query(TrainingEnrollment).filter(
        TrainingEnrollment.enrollment_key == f"{username}::{course_code}"
    ).first()
    completed_lessons = json.loads(enr.completed_lessons_json) if enr else []

    lessons = json.loads(course.lessons_json or "[]")
    raw_quiz = json.loads(course.quiz_json or "[]")
    # Never leak correct_index to the client prior to submission
    safe_quiz = [
        {"index": idx, "question": q["question"], "options": q["options"]}
        for idx, q in enumerate(raw_quiz)
    ]

    return {
        "course_code": course.course_code,
        "title": course.title,
        "category": course.category,
        "track": course.track,
        "difficulty": course.difficulty,
        "duration_minutes": course.duration_minutes,
        "summary": course.summary,
        "related_tab": course.related_tab,
        "pass_score_pct": course.pass_score_pct,
        "lessons": lessons,
        "quiz": safe_quiz,
        "completed_lessons": completed_lessons,
        "progress_pct": enr.progress_pct if enr else 0.0,
        "quiz_score_pct": enr.quiz_score_pct if enr else None,
        "status": enr.status if enr else "not_started",
        "certificate_code": enr.certificate_code if enr else None,
    }


@router.post("/courses/{course_code}/lessons/{lesson_number}/complete")
def complete_lesson(
    course_code: str,
    lesson_number: int,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user_token),
):
    course = db.query(TrainingCourse).filter(TrainingCourse.course_code == course_code).first()
    if not course:
        raise HTTPException(status_code=404, detail=f"Course '{course_code}' not found.")
    lessons = json.loads(course.lessons_json or "[]")
    valid_nums = {lesson["number"] for lesson in lessons}
    if lesson_number not in valid_nums:
        raise HTTPException(status_code=404, detail=f"Lesson {lesson_number} not found in '{course_code}'.")

    username = _actor_key(current_user)
    enr = _get_or_create_enrollment(db, username, course_code)
    done = set(json.loads(enr.completed_lessons_json or "[]"))
    done.add(lesson_number)
    enr.completed_lessons_json = json.dumps(sorted(done))

    # Lessons count for 80% of progress; passing the quiz grants 100%
    lesson_pct = (len(done) / max(1, len(lessons))) * 80.0
    if enr.status == "completed":
        enr.progress_pct = 100.0
    else:
        enr.progress_pct = round(lesson_pct, 1)

    db.commit()
    return {
        "success": True,
        "course_code": course_code,
        "completed_lessons": sorted(done),
        "progress_pct": enr.progress_pct,
        "status": enr.status,
    }


@router.post("/courses/{course_code}/submit-quiz")
def submit_course_quiz(
    course_code: str,
    payload: QuizSubmitRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user_token),
):
    course = db.query(TrainingCourse).filter(TrainingCourse.course_code == course_code).first()
    if not course:
        raise HTTPException(status_code=404, detail=f"Course '{course_code}' not found.")
    quiz = json.loads(course.quiz_json or "[]")
    if len(payload.answers) != len(quiz):
        raise HTTPException(status_code=400, detail=f"Expected {len(quiz)} answer(s), received {len(payload.answers)}.")

    correct_count = 0
    feedback = []
    for idx, q in enumerate(quiz):
        selected = payload.answers[idx]
        is_ok = selected == q["correct_index"]
        if is_ok:
            correct_count += 1
        feedback.append({
            "question_index": idx,
            "selected": selected,
            "correct": is_ok,
            "explanation": q.get("explanation", ""),
        })

    score_pct = round((correct_count / max(1, len(quiz))) * 100.0, 1)
    passed = score_pct >= course.pass_score_pct

    username = _actor_key(current_user)
    enr = _get_or_create_enrollment(db, username, course_code)
    enr.quiz_attempts = (enr.quiz_attempts or 0) + 1
    enr.quiz_score_pct = score_pct

    if passed:
        lessons = json.loads(course.lessons_json or "[]")
        enr.completed_lessons_json = json.dumps([lesson["number"] for lesson in lessons])
        enr.progress_pct = 100.0
        enr.status = "completed"
        if not enr.certificate_code:
            enr.certificate_code = f"CERT-PO-{uuid.uuid4().hex[:8].upper()}"
        enr.completed_at = utc_now_naive()
        append_chained_audit_log(
            db=db,
            actor_username=username,
            actor_role=current_user.get("role", "unknown"),
            action="ACADEMY_COURSE_COMPLETED",
            resource_type="TRAINING_COURSE",
            resource_id=course_code,
            details=f"Passed [{course.title}] score={score_pct}% cert={enr.certificate_code}.",
        )

    db.commit()
    return {
        "success": True,
        "course_code": course_code,
        "score_pct": score_pct,
        "pass_score_pct": course.pass_score_pct,
        "passed": passed,
        "correct_count": correct_count,
        "total_questions": len(quiz),
        "certificate_code": enr.certificate_code if passed else None,
        "feedback": feedback,
    }


@router.get("/my-progress")
def get_my_training_progress(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user_token),
):
    username = _actor_key(current_user)
    courses = db.query(TrainingCourse).all()
    enrollments = db.query(TrainingEnrollment).filter(TrainingEnrollment.username == username).all()
    completed = [e for e in enrollments if e.status == "completed"]
    lessons_done = sum(len(json.loads(e.completed_lessons_json or "[]")) for e in enrollments)
    scores = [e.quiz_score_pct for e in enrollments if e.quiz_score_pct is not None]
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0
    certs = [
        {"course_code": e.course_code, "certificate_code": e.certificate_code, "score_pct": e.quiz_score_pct}
        for e in completed
        if e.certificate_code
    ]
    return {
        "username": username,
        "role": current_user.get("role", "viewer"),
        "total_courses": len(courses),
        "enrolled_count": len(enrollments),
        "completed_count": len(completed),
        "lessons_completed": lessons_done,
        "certificates_count": len(certs),
        "avg_quiz_score_pct": avg_score,
        "certificates": certs,
    }


@router.get("/courses/{course_code}/certificate")
def download_course_certificate(
    course_code: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user_token),
):
    """Printable HTML/PDF-ready certificate for a completed course."""
    import html as html_lib

    from fastapi.responses import HTMLResponse

    course = db.query(TrainingCourse).filter(TrainingCourse.course_code == course_code).first()
    if not course:
        raise HTTPException(status_code=404, detail=f"Course '{course_code}' not found.")
    username = _actor_key(current_user)
    enr = db.query(TrainingEnrollment).filter(
        TrainingEnrollment.enrollment_key == f"{username}::{course_code}"
    ).first()
    if not enr or enr.status != "completed" or not enr.certificate_code:
        raise HTTPException(status_code=400, detail="Curso ainda não concluído com aprovação no quiz.")

    completed_str = enr.completed_at.strftime("%d/%m/%Y %H:%M UTC") if enr.completed_at else utc_now_naive().strftime("%d/%m/%Y %H:%M UTC")
    full_name = current_user.get("full_name") or username
    page = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8" />
<title>Certificado {html_lib.escape(enr.certificate_code)} — Panthera onca</title>
<style>
  body {{ margin: 0; font-family: Georgia, "Times New Roman", serif; background: #0B0F17; color: #F9FAFB; display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 24px; }}
  .cert {{ max-width: 820px; width: 100%; background: radial-gradient(circle at top, #1A1610, #0F172A); border: 4px double #F59E0B; border-radius: 18px; padding: 48px 44px; text-align: center; box-shadow: 0 25px 60px rgba(0,0,0,.6); }}
  .brand {{ font-family: -apple-system, sans-serif; font-size: 13px; letter-spacing: .18em; text-transform: uppercase; color: #F59E0B; font-weight: 800; }}
  h1 {{ font-size: 36px; margin: 14px 0 8px; color: #FFFFFF; }}
  .lead {{ font-size: 15px; color: #D1D5DB; margin-top: 22px; }}
  .student {{ font-size: 30px; font-weight: 700; color: #FCD34D; margin: 10px 0 18px; border-bottom: 1px solid rgba(245,158,11,.35); display: inline-block; padding: 0 28px 6px; }}
  .course {{ font-size: 22px; font-weight: 700; color: #FFFFFF; margin: 10px 0 6px; }}
  .meta {{ font-family: -apple-system, sans-serif; font-size: 12.5px; color: #9CA3AF; margin-top: 26px; display: flex; flex-wrap: wrap; justify-content: center; gap: 22px; }}
  .code {{ font-family: monospace; color: #34D399; font-weight: 700; font-size: 14px; margin-top: 22px; }}
  .btn {{ font-family: -apple-system, sans-serif; margin-top: 28px; background: #F59E0B; color: #0B0F17; border: 0; border-radius: 8px; padding: 10px 20px; font-weight: 700; cursor: pointer; }}
  @media print {{
    body {{ background: #FFFFFF !important; color: #111827 !important; }}
    .cert {{ background: #FFFFFF !important; color: #111827 !important; border-color: #B45309 !important; box-shadow: none !important; }}
    h1, .course {{ color: #111827 !important; }}
    .student, .brand {{ color: #92400E !important; }}
    .code {{ color: #047857 !important; }}
    .lead, .meta {{ color: #374151 !important; }}
    .btn {{ display: none !important; }}
  }}
</style>
</head>
<body>
  <div class="cert">
    <div class="brand">Panthera onca Academy • Pantanal Edition</div>
    <h1>Certificado de Conclusão</h1>
    <div class="lead">Certificamos que</div>
    <div class="student">{html_lib.escape(str(full_name))}</div>
    <div class="lead">concluiu com êxito o curso</div>
    <div class="course">{html_lib.escape(course.title)}</div>
    <div class="lead">({html_lib.escape(course.category)} • {html_lib.escape(course.difficulty)} • {course.duration_minutes} minutos)</div>
    <div class="meta">
      <span>Nota Final: <strong>{enr.quiz_score_pct}%</strong></span>
      <span>Data: <strong>{html_lib.escape(completed_str)}</strong></span>
      <span>Usuário: <strong>{html_lib.escape(username)}</strong></span>
    </div>
    <div class="code">Código de Verificação: {html_lib.escape(enr.certificate_code)}</div>
    <button class="btn" onclick="window.print()">Imprimir / Salvar PDF</button>
  </div>
</body>
</html>"""
    return HTMLResponse(content=page)
