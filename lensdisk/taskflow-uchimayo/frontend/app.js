// TaskFlow Data & API Client (Kelompok Uchimayo - IF-12-05)
// Prioritas 1: HTTP REST API Flask backend (http://localhost:5000/api)
// Fallback otomatis: Local JSON/DICT di localStorage (agar tetap 100% interaktif di Vercel)

const API_BASE = window.TASKFLOW_API_URL || 'http://localhost:5000/api';
const STORAGE_KEY = 'taskflow_uchimayo_json_db_v2';
const SESSION_KEY = 'taskflow_uchimayo_user_v2';

const SEED_DATA = {
  users: [
    { id: 1, name: 'Nabella Rahmatus Sania', email: 'nabella@uchimayo.id', password: 'password123', role: 'Backend' },
    { id: 2, name: 'Nafila Setyani', email: 'nafila@uchimayo.id', password: 'password123', role: 'QA' },
    { id: 3, name: 'Azzahra Farelika E', email: 'azzahra@uchimayo.id', password: 'password123', role: 'Front end' },
  ],
  projects: [
    { id: 1, title: 'Web Cloud App', description: 'Implementasi aplikasi TaskFlow di AWS EC2 dan Vercel (Tugas 9–12).', owner_id: 1, created_at: '2026-12-20' },
    { id: 2, title: 'UI Redesign', description: 'High-fidelity wireframe dan design system untuk halaman Dashboard & Team.', owner_id: 3, created_at: '2026-12-22' },
    { id: 3, title: 'API Service', description: 'REST API CRUD menggunakan JSON/DICT tanpa database.', owner_id: 1, created_at: '2026-12-24' },
  ],
  tasks: [
    { id: 1, title: 'Buat akun AWS & screenshot', status: 'Done', deadline: '2026-12-29', project_id: 1, assignee_id: 2 },
    { id: 2, title: 'Desain high-fidelity wireframe Figma', status: 'In Progress', deadline: '2026-12-30', project_id: 2, assignee_id: 3 },
    { id: 3, title: 'Bangun endpoint CRUD JSON/DICT', status: 'Done', deadline: '2026-12-30', project_id: 3, assignee_id: 1 },
    { id: 4, title: 'Deploy frontend ke Vercel + halaman profil', status: 'To Do', deadline: '2027-01-02', project_id: 1, assignee_id: 3 },
    { id: 5, title: 'Pengujian fitur CRUD & validasi alur', status: 'In Progress', deadline: '2027-01-03', project_id: 1, assignee_id: 2 },
    { id: 6, title: 'Dokumentasi & terminate EC2 instance', status: 'To Do', deadline: '2027-01-05', project_id: 1, assignee_id: 1 },
  ],
};

let apiMode = 'checking'; // 'api' | 'local'

function getLocalDB() {
  const raw = localStorage.getItem(STORAGE_KEY);
  if (!raw) {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(SEED_DATA));
    return structuredClone(SEED_DATA);
  }
  try {
    return JSON.parse(raw);
  } catch {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(SEED_DATA));
    return structuredClone(SEED_DATA);
  }
}

function saveLocalDB(db) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(db));
}

function nextId(items) {
  return items.reduce((max, i) => Math.max(max, Number(i.id) || 0), 0) + 1;
}

function stripPassword(user) {
  const { password, ...safe } = user;
  return safe;
}

async function detectApiMode() {
  if (apiMode !== 'checking') return apiMode;
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 900);
    const res = await fetch(`${API_BASE}/health`, { signal: ctrl.signal });
    clearTimeout(timer);
    apiMode = res.ok ? 'api' : 'local';
  } catch {
    apiMode = 'local';
  }
  return apiMode;
}

async function apiRequest(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Terjadi kesalahan server.');
  return data;
}

const TaskFlowAPI = {
  async getMode() {
    return detectApiMode();
  },

  async login(email, password) {
    if ((await detectApiMode()) === 'api') {
      return apiRequest('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password }),
      });
    }
    const db = getLocalDB();
    const user = db.users.find(
      (u) => u.email.toLowerCase() === email.toLowerCase() && u.password === password
    );
    if (!user) throw new Error('Email atau password salah.');
    return stripPassword(user);
  },

  async register({ name, email, password, role }) {
    if ((await detectApiMode()) === 'api') {
      return apiRequest('/auth/register', {
        method: 'POST',
        body: JSON.stringify({ name, email, password, role }),
      });
    }
    const db = getLocalDB();
    if (db.users.some((u) => u.email.toLowerCase() === email.toLowerCase())) {
      throw new Error('Email sudah terdaftar.');
    }
    const user = {
      id: nextId(db.users),
      name: name.trim(),
      email: email.trim().toLowerCase(),
      password,
      role: (role || 'Member').trim(),
    };
    db.users.push(user);
    saveLocalDB(db);
    return stripPassword(user);
  },

  async getDashboard() {
    if ((await detectApiMode()) === 'api') {
      return apiRequest('/dashboard');
    }
    const db = getLocalDB();
    const projMap = Object.fromEntries(db.projects.map((p) => [p.id, p.title]));
    const userMap = Object.fromEntries(db.users.map((u) => [u.id, u.name]));
    return {
      summary: {
        total_projects: db.projects.length,
        total_tasks: db.tasks.length,
        completed_tasks: db.tasks.filter((t) => t.status === 'Done').length,
        total_users: db.users.length,
      },
      users: db.users.map(stripPassword),
      projects: db.projects.map((p) => ({
        ...p,
        owner_name: userMap[p.owner_id] || '-',
        task_count: db.tasks.filter((t) => t.project_id === p.id).length,
      })),
      tasks: db.tasks.map((t) => ({
        ...t,
        project_title: projMap[t.project_id] || '-',
        assignee_name: userMap[t.assignee_id] || '-',
      })),
    };
  },

  async saveProject(project, id = null) {
    if ((await detectApiMode()) === 'api') {
      return id
        ? apiRequest(`/projects/${id}`, { method: 'PUT', body: JSON.stringify(project) })
        : apiRequest('/projects', { method: 'POST', body: JSON.stringify(project) });
    }
    const db = getLocalDB();
    if (id) {
      const idx = db.projects.findIndex((p) => p.id === Number(id));
      if (idx === -1) throw new Error('Project tidak ditemukan.');
      db.projects[idx] = { ...db.projects[idx], ...project };
    } else {
      db.projects.push({
        id: nextId(db.projects),
        title: project.title,
        description: project.description || '',
        owner_id: Number(project.owner_id || 1),
        created_at: new Date().toISOString().slice(0, 10),
      });
    }
    saveLocalDB(db);
    return true;
  },

  async deleteProject(id) {
    if ((await detectApiMode()) === 'api') {
      return apiRequest(`/projects/${id}`, { method: 'DELETE' });
    }
    const db = getLocalDB();
    db.projects = db.projects.filter((p) => p.id !== Number(id));
    db.tasks = db.tasks.filter((t) => t.project_id !== Number(id));
    saveLocalDB(db);
    return true;
  },

  async saveTask(task, id = null) {
    if ((await detectApiMode()) === 'api') {
      return id
        ? apiRequest(`/tasks/${id}`, { method: 'PUT', body: JSON.stringify(task) })
        : apiRequest('/tasks', { method: 'POST', body: JSON.stringify(task) });
    }
    const db = getLocalDB();
    if (id) {
      const idx = db.tasks.findIndex((t) => t.id === Number(id));
      if (idx === -1) throw new Error('Task tidak ditemukan.');
      db.tasks[idx] = { ...db.tasks[idx], ...task };
    } else {
      db.tasks.push({
        id: nextId(db.tasks),
        ...task,
        project_id: Number(task.project_id || 1),
        assignee_id: Number(task.assignee_id || 1),
      });
    }
    saveLocalDB(db);
    return true;
  },

  async deleteTask(id) {
    if ((await detectApiMode()) === 'api') {
      return apiRequest(`/tasks/${id}`, { method: 'DELETE' });
    }
    const db = getLocalDB();
    db.tasks = db.tasks.filter((t) => t.id !== Number(id));
    saveLocalDB(db);
    return true;
  },

  async updateUser(id, payload) {
    if ((await detectApiMode()) === 'api') {
      return apiRequest(`/users/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
    }
    const db = getLocalDB();
    const idx = db.users.findIndex((u) => u.id === Number(id));
    if (idx === -1) throw new Error('User tidak ditemukan.');
    db.users[idx] = { ...db.users[idx], ...payload };
    saveLocalDB(db);
    return stripPassword(db.users[idx]);
  },

  async deleteUser(id) {
    if ((await detectApiMode()) === 'api') {
      return apiRequest(`/users/${id}`, { method: 'DELETE' });
    }
    const db = getLocalDB();
    db.users = db.users.filter((u) => u.id !== Number(id));
    saveLocalDB(db);
    return true;
  },
};

function getSessionUser() {
  try {
    return JSON.parse(localStorage.getItem(SESSION_KEY) || 'null');
  } catch {
    return null;
  }
}

function setSessionUser(user) {
  localStorage.setItem(SESSION_KEY, JSON.stringify(user));
}

function clearSession() {
  localStorage.removeItem(SESSION_KEY);
}

function showToast(msg) {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.classList.add('show');
  setTimeout(() => el.classList.remove('show'), 2600);
}

function escapeHtml(str = '') {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function initials(name = 'U') {
  return name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((s) => s[0].toUpperCase())
    .join('');
}
