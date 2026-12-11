"""
TaskTracker Transactional Email Helpers (apps/tasktracker/emails.py)
"""

import html
from typing import Any, Dict, Optional

from apps.tasktracker.deps import TaskTrackerMailer


def send_task_assignment_email(
    email_svc: TaskTrackerMailer,
    recipient_email: str,
    recipient_name: Optional[str] = None,
    task_title: Optional[str] = "Untitled Task",
    task_description: Optional[str] = None,
    priority: Optional[str] = "medium",
    due_date: Optional[str] = None,
    assigned_by: Optional[str] = "Workspace Admin",
    task_id: Optional[str] = None,
    workspace_name: Optional[str] = "TaskTracker Workspace",
) -> Dict[str, Any]:
    clean_recipient = (recipient_email or "").strip()
    safe_name = (recipient_name or clean_recipient.split("@")[0] or "Team Member").strip()
    safe_title = (task_title or "Untitled Task").strip()
    safe_priority = (priority or "medium").strip().lower()
    safe_assigned_by = (assigned_by or "Workspace Admin").strip()
    safe_due_date = due_date.strip() if due_date else None
    safe_task_id = str(task_id).strip() if task_id else None

    board_url = f"{email_svc.frontend_url}/?task={safe_task_id}" if safe_task_id else f"{email_svc.frontend_url}/"
    subject = f"New Task Assigned: {safe_title}"
    deadline_text = f"Due: {safe_due_date}" if safe_due_date else "No deadline set"

    text_content = (
        f"Hello {safe_name},\n\n"
        f"{safe_assigned_by} assigned you a new deliverable in {workspace_name}:\n"
        f"Task: {safe_title}\nPriority: {safe_priority.upper()}\nDeadline: {deadline_text}\n\n"
        f"{task_description or 'No description provided.'}\n\n{board_url}\n"
    )
    html_content = (
        f"<p>Hello <strong>{html.escape(safe_name)}</strong>,</p>"
        f"<p><strong>{html.escape(safe_assigned_by)}</strong> assigned you: "
        f"<strong>{html.escape(safe_title)}</strong> ({html.escape(safe_priority.upper())})</p>"
        f"<p><a href=\"{html.escape(board_url)}\">Open Task on Board</a></p>"
    )
    return email_svc.dispatch_mime_email(clean_recipient, subject, text_content, html_content)


def send_deadline_reminder_email(
    email_svc: TaskTrackerMailer,
    recipient_email: str,
    recipient_name: Optional[str] = None,
    task_title: Optional[str] = "Upcoming Task",
    due_date: Optional[str] = None,
    priority: Optional[str] = "medium",
    task_id: Optional[str] = None,
) -> Dict[str, Any]:
    clean_recipient = (recipient_email or "").strip()
    safe_name = (recipient_name or clean_recipient.split("@")[0] or "Team Member").strip()
    safe_title = (task_title or "Upcoming Task").strip()
    safe_priority = (priority or "medium").strip().lower()
    safe_due_date = (due_date or "Soon").strip()
    safe_task_id = str(task_id).strip() if task_id else None

    board_url = f"{email_svc.frontend_url}/?task={safe_task_id}" if safe_task_id else f"{email_svc.frontend_url}/"
    subject = f"Deadline Reminder: {safe_title} (Due: {safe_due_date})"

    text_content = (
        f"Hello {safe_name},\n\nReminder: '{safe_title}' ({safe_priority.upper()}) "
        f"is due {safe_due_date}.\n{board_url}\n"
    )
    html_content = (
        f"<p>Hello <strong>{html.escape(safe_name)}</strong>,</p>"
        f"<p>Deadline approaching for <strong>{html.escape(safe_title)}</strong> "
        f"(Due: {html.escape(safe_due_date)}).</p>"
        f"<p><a href=\"{html.escape(board_url)}\">Open Task</a></p>"
    )
    return email_svc.dispatch_mime_email(clean_recipient, subject, text_content, html_content)
