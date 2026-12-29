"""
TaskFlow Backend REST API (Kelompok Uchimayo - IF-12-05)
Ketentuan Tugas 9: TIDAK menggunakan database.
Seluruh data disimpan secara hardcoded menggunakan Python dict & file JSON.
"""

from datetime import date
import json
from pathlib import Path
from flask import Flask, jsonify, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

DATA_FILE = Path(__file__).parent / "data.json"


def load_data() -> dict:
    with open(DATA_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_data(data: dict) -> None:
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


# Data in-memory dictionary (tanpa database)
DB: dict = load_data()


def next_id(items: list) -> int:
    return max((item["id"] for item in items), default=0) + 1


def find_by_id(items: list, item_id: int):
    return next((item for item in items if item["id"] == item_id), None)


def public_user(user: dict) -> dict:
    return {k: v for k, v in user.items() if k != "password"}


# ---------------- HEALTH ----------------
@app.get("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "app": "TaskFlow API - Kelompok Uchimayo",
        "storage": "JSON/DICT (no database)",
    })


# ---------------- AUTH ----------------
@app.post("/api/auth/register")
def register():
    body = request.get_json(silent=True) or {}
    name = (body.get("name") or "").strip()
    email = (body.get("email") or "").strip().lower()
    password = (body.get("password") or "").strip()
    role = (body.get("role") or "Member").strip()

    if not name or not email or not password:
        return jsonify({"error": "Nama, email, dan password wajib diisi."}), 400
    if any(u["email"].lower() == email for u in DB["users"]):
        return jsonify({"error": "Email sudah terdaftar."}), 409

    user = {
        "id": next_id(DB["users"]),
        "name": name,
        "email": email,
        "password": password,
        "role": role,
    }
    DB["users"].append(user)
    save_data(DB)
    return jsonify(public_user(user)), 201


@app.post("/api/auth/login")
def login():
    body = request.get_json(silent=True) or {}
    email = (body.get("email") or "").strip().lower()
    password = (body.get("password") or "").strip()

    user = next(
        (u for u in DB["users"] if u["email"].lower() == email and u["password"] == password),
        None,
    )
    if not user:
        return jsonify({"error": "Email atau password salah."}), 401
    return jsonify(public_user(user))


# ---------------- DASHBOARD (uses 3 entities: User, Project, Task) ----------------
@app.get("/api/dashboard")
def dashboard():
    projects_by_id = {p["id"]: p["title"] for p in DB["projects"]}
    users_by_id = {u["id"]: u["name"] for u in DB["users"]}

    enriched_tasks = [
        {
            **t,
            "project_title": projects_by_id.get(t["project_id"], "-"),
            "assignee_name": users_by_id.get(t["assignee_id"], "-"),
        }
        for t in DB["tasks"]
    ]
    enriched_projects = [
        {
            **p,
            "owner_name": users_by_id.get(p["owner_id"], "-"),
            "task_count": sum(1 for t in DB["tasks"] if t["project_id"] == p["id"]),
        }
        for p in DB["projects"]
    ]

    summary = {
        "total_projects": len(DB["projects"]),
        "total_tasks": len(DB["tasks"]),
        "completed_tasks": sum(1 for t in DB["tasks"] if t["status"] == "Done"),
        "total_users": len(DB["users"]),
    }

    return jsonify({
        "summary": summary,
        "users": [public_user(u) for u in DB["users"]],
        "projects": enriched_projects,
        "tasks": enriched_tasks,
    })


# ---------------- USERS CRUD ----------------
@app.get("/api/users")
def list_users():
    return jsonify([public_user(u) for u in DB["users"]])


@app.get("/api/users/<int:user_id>")
def get_user(user_id: int):
    user = find_by_id(DB["users"], user_id)
    if not user:
        return jsonify({"error": "User tidak ditemukan."}), 404
    return jsonify(public_user(user))


@app.post("/api/users")
def create_user():
    return register()


@app.put("/api/users/<int:user_id>")
def update_user(user_id: int):
    user = find_by_id(DB["users"], user_id)
    if not user:
        return jsonify({"error": "User tidak ditemukan."}), 404
    body = request.get_json(silent=True) or {}
    if "name" in body and body["name"].strip():
        user["name"] = body["name"].strip()
    if "email" in body and body["email"].strip():
        user["email"] = body["email"].strip().lower()
    if "role" in body and body["role"].strip():
        user["role"] = body["role"].strip()
    if "password" in body and body["password"].strip():
        user["password"] = body["password"].strip()
    save_data(DB)
    return jsonify(public_user(user))


@app.delete("/api/users/<int:user_id>")
def delete_user(user_id: int):
    user = find_by_id(DB["users"], user_id)
    if not user:
        return jsonify({"error": "User tidak ditemukan."}), 404
    DB["users"] = [u for u in DB["users"] if u["id"] != user_id]
    save_data(DB)
    return jsonify({"deleted": user_id})


# ---------------- PROJECTS CRUD ----------------
@app.get("/api/projects")
def list_projects():
    return jsonify(DB["projects"])


@app.get("/api/projects/<int:project_id>")
def get_project(project_id: int):
    project = find_by_id(DB["projects"], project_id)
    if not project:
        return jsonify({"error": "Project tidak ditemukan."}), 404
    return jsonify(project)


@app.post("/api/projects")
def create_project():
    body = request.get_json(silent=True) or {}
    title = (body.get("title") or "").strip()
    if not title:
        return jsonify({"error": "Judul project wajib diisi."}), 400
    project = {
        "id": next_id(DB["projects"]),
        "title": title,
        "description": (body.get("description") or "").strip(),
        "owner_id": int(body.get("owner_id") or 1),
        "created_at": str(date.today()),
    }
    DB["projects"].append(project)
    save_data(DB)
    return jsonify(project), 201


@app.put("/api/projects/<int:project_id>")
def update_project(project_id: int):
    project = find_by_id(DB["projects"], project_id)
    if not project:
        return jsonify({"error": "Project tidak ditemukan."}), 404
    body = request.get_json(silent=True) or {}
    if "title" in body and body["title"].strip():
        project["title"] = body["title"].strip()
    if "description" in body:
        project["description"] = (body["description"] or "").strip()
    if "owner_id" in body:
        project["owner_id"] = int(body["owner_id"])
    save_data(DB)
    return jsonify(project)


@app.delete("/api/projects/<int:project_id>")
def delete_project(project_id: int):
    project = find_by_id(DB["projects"], project_id)
    if not project:
        return jsonify({"error": "Project tidak ditemukan."}), 404
    DB["projects"] = [p for p in DB["projects"] if p["id"] != project_id]
    DB["tasks"] = [t for t in DB["tasks"] if t["project_id"] != project_id]
    save_data(DB)
    return jsonify({"deleted": project_id})


# ---------------- TASKS CRUD ----------------
@app.get("/api/tasks")
def list_tasks():
    return jsonify(DB["tasks"])


@app.get("/api/tasks/<int:task_id>")
def get_task(task_id: int):
    task = find_by_id(DB["tasks"], task_id)
    if not task:
        return jsonify({"error": "Task tidak ditemukan."}), 404
    return jsonify(task)


@app.post("/api/tasks")
def create_task():
    body = request.get_json(silent=True) or {}
    title = (body.get("title") or "").strip()
    if not title:
        return jsonify({"error": "Nama task wajib diisi."}), 400
    status = body.get("status") or "To Do"
    if status not in ("To Do", "In Progress", "Done"):
        status = "To Do"
    task = {
        "id": next_id(DB["tasks"]),
        "title": title,
        "status": status,
        "deadline": body.get("deadline") or str(date.today()),
        "project_id": int(body.get("project_id") or 1),
        "assignee_id": int(body.get("assignee_id") or 1),
    }
    DB["tasks"].append(task)
    save_data(DB)
    return jsonify(task), 201


@app.put("/api/tasks/<int:task_id>")
def update_task(task_id: int):
    task = find_by_id(DB["tasks"], task_id)
    if not task:
        return jsonify({"error": "Task tidak ditemukan."}), 404
    body = request.get_json(silent=True) or {}
    if "title" in body and body["title"].strip():
        task["title"] = body["title"].strip()
    if "status" in body and body["status"] in ("To Do", "In Progress", "Done"):
        task["status"] = body["status"]
    if "deadline" in body:
        task["deadline"] = body["deadline"]
    if "project_id" in body:
        task["project_id"] = int(body["project_id"])
    if "assignee_id" in body:
        task["assignee_id"] = int(body["assignee_id"])
    save_data(DB)
    return jsonify(task)


@app.delete("/api/tasks/<int:task_id>")
def delete_task(task_id: int):
    task = find_by_id(DB["tasks"], task_id)
    if not task:
        return jsonify({"error": "Task tidak ditemukan."}), 404
    DB["tasks"] = [t for t in DB["tasks"] if t["id"] != task_id]
    save_data(DB)
    return jsonify({"deleted": task_id})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
