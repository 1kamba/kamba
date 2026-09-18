const express = require('express');
const serverless = require('serverless-http');
const crypto = require('crypto');
const { getStore } = require('@netlify/blobs');

const app = express();
app.use(express.json({ limit: '4mb' }));

// Rewrite Netlify function prefix back to /api/*
app.use((req, res, next) => {
  let url = req.url || '/';
  url = url.replace(/^\/\.netlify\/functions/, '');
  if (!url.startsWith('/')) url = '/' + url;
  req.url = url;
  next();
});

app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Headers', 'Content-Type, x-admin-token');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

const uid = () => crypto.randomBytes(8).toString('hex');
const SIGN_KEY = 'quiz-portal-signing-key-2025';
const tokenFor = (password) =>
  crypto.createHmac('sha256', SIGN_KEY).update(password).digest('hex');

const DEFAULT_DB = { adminPassword: 'admin123@', quizzes: [], submissions: [] };

async function getDB() {
  const store = getStore('quiz-portal');
  const data = await store.get('database', { type: 'json' });
  return data || JSON.parse(JSON.stringify(DEFAULT_DB));
}
async function saveDB(db) {
  const store = getStore('quiz-portal');
  await store.setJSON('database', db);
}

async function requireAdmin(req, res) {
  const token = req.headers['x-admin-token'];
  if (!token) { res.status(401).json({ error: 'Unauthorized' }); return null; }
  const db = await getDB();
  if (token !== tokenFor(db.adminPassword)) {
    res.status(401).json({ error: 'Unauthorized' });
    return null;
  }
  return db;
}

/* ============================ STUDENT ============================ */

app.get('/api/quizzes', async (req, res) => {
  try {
    const db = await getDB();
    const list = db.quizzes.filter(q => q.isOpen).map(q => ({
      id: q.id,
      title: q.title,
      description: q.description,
      timeLimitMinutes: q.timeLimitMinutes,
      attemptsAllowed: q.attemptsAllowed,
      questionCount: q.questions.length
    }));
    res.json({ quizzes: list });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/quiz/:id', async (req, res) => {
  try {
    const db = await getDB();
    const q = db.quizzes.find(x => x.id === req.params.id);
    if (!q) return res.status(404).json({ error: 'Quiz not found' });
    if (!q.isOpen) return res.status(403).json({ error: 'This quiz is currently closed' });
    res.json({
      quiz: {
        id: q.id,
        title: q.title,
        description: q.description,
        timeLimitMinutes: q.timeLimitMinutes,
        shuffleQuestions: q.shuffleQuestions !== false,
        shuffleOptions: q.shuffleOptions !== false,
        questions: q.questions.map(x => ({
          id: x.id,
          text: x.text,
          options: x.options,
          topic: x.topic
        }))
      }
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/submit', async (req, res) => {
  try {
    const { quizId, studentName, studentEmail, answers, timeTakenSeconds } = req.body || {};
    if (!quizId || !studentName) return res.status(400).json({ error: 'Missing quizId or studentName' });
    const db = await getDB();
    const quiz = db.quizzes.find(x => x.id === quizId);
    if (!quiz) return res.status(404).json({ error: 'Quiz not found' });

    let score = 0;
    const details = quiz.questions.map(q => {
      const chosen = answers && answers[q.id];
      const chosenIdx = (chosen === undefined || chosen === null) ? null : Number(chosen);
      const correct = chosenIdx === q.correctIndex;
      if (correct) score++;
      return {
        questionId: q.id,
        chosenIndex: chosenIdx,
        correctIndex: q.correctIndex,
        correct,
        topic: q.topic || 'General'
      };
    });

    const total = quiz.questions.length;
    const sub = {
      id: uid(),
      quizId: quiz.id,
      quizTitle: quiz.title,
      studentName: String(studentName).trim(),
      studentEmail: String(studentEmail || '').trim(),
      score,
      total,
      percent: total ? Math.round((score / total) * 100) : 0,
      timeTakenSeconds: Number(timeTakenSeconds) || 0,
      submittedAt: new Date().toISOString(),
      details
    };
    db.submissions.unshift(sub);
    await saveDB(db);
    res.json({ submission: sub });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/result/:id', async (req, res) => {
  try {
    const db = await getDB();
    const s = db.submissions.find(x => x.id === req.params.id);
    if (!s) return res.status(404).json({ error: 'Result not found' });
    const quiz = db.quizzes.find(x => x.id === s.quizId);
    res.json({
      submission: s,
      quiz: quiz ? {
        id: quiz.id,
        title: quiz.title,
        questions: quiz.questions.map(q => ({
          id: q.id,
          text: q.text,
          options: q.options,
          correctIndex: q.correctIndex,
          explanation: q.explanation
        }))
      } : null
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/my-submissions', async (req, res) => {
  try {
    const name = String(req.query.name || '').toLowerCase().trim();
    const email = String(req.query.email || '').toLowerCase().trim();
    if (!name) return res.json({ submissions: [] });
    const db = await getDB();
    const list = db.submissions
      .filter(s => s.studentName.toLowerCase() === name &&
                   (s.studentEmail || '').toLowerCase() === email)
      .map(s => ({
        id: s.id, quizId: s.quizId, quizTitle: s.quizTitle,
        score: s.score, total: s.total, percent: s.percent,
        timeTakenSeconds: s.timeTakenSeconds, submittedAt: s.submittedAt
      }));
    res.json({ submissions: list });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

/* ============================ ADMIN ============================ */

app.post('/api/admin/login', async (req, res) => {
  try {
    const { password } = req.body || {};
    const db = await getDB();
    if (password && password === db.adminPassword) {
      res.json({ token: tokenFor(db.adminPassword) });
    } else {
      res.status(401).json({ error: 'Incorrect password' });
    }
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/admin/quizzes', async (req, res) => {
  const db = await requireAdmin(req, res); if (!db) return;
  try {
    const list = db.quizzes.map(q => ({
      ...q,
      submissionCount: db.submissions.filter(s => s.quizId === q.id).length
    }));
    res.json({ quizzes: list });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/quiz', async (req, res) => {
  const db = await requireAdmin(req, res); if (!db) return;
  try {
    const body = req.body || {};
    const q = {
      ...body,
      id: body.id || uid(),
      createdAt: new Date().toISOString(),
      questions: (body.questions || []).map(x => ({ ...x, id: x.id || uid() }))
    };
    db.quizzes.unshift(q);
    await saveDB(db);
    res.json({ quiz: q });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/admin/quiz/:id', async (req, res) => {
  const db = await requireAdmin(req, res); if (!db) return;
  try {
    const idx = db.quizzes.findIndex(x => x.id === req.params.id);
    if (idx < 0) return res.status(404).json({ error: 'Quiz not found' });
    const body = req.body || {};
    const q = {
      ...body,
      id: req.params.id,
      questions: (body.questions || []).map(x => ({ ...x, id: x.id || uid() }))
    };
    delete q.submissionCount;
    db.quizzes[idx] = q;
    await saveDB(db);
    res.json({ quiz: q });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/admin/quiz/:id', async (req, res) => {
  const db = await requireAdmin(req, res); if (!db) return;
  try {
    db.quizzes = db.quizzes.filter(x => x.id !== req.params.id);
    db.submissions = db.submissions.filter(s => s.quizId !== req.params.id);
    await saveDB(db);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/admin/submissions', async (req, res) => {
  const db = await requireAdmin(req, res); if (!db) return;
  try {
    const { quizId } = req.query;
    const list = quizId ? db.submissions.filter(s => s.quizId === quizId) : db.submissions;
    res.json({ submissions: list });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/admin/submissions', async (req, res) => {
  const db = await requireAdmin(req, res); if (!db) return;
  try {
    const { ids, quizId } = req.query;
    if (ids) {
      const set = new Set(String(ids).split(','));
      db.submissions = db.submissions.filter(s => !set.has(s.id));
    } else if (quizId) {
      db.submissions = db.submissions.filter(s => s.quizId !== quizId);
    } else {
      db.submissions = [];
    }
    await saveDB(db);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/admin/password', async (req, res) => {
  const db = await requireAdmin(req, res); if (!db) return;
  try {
    const { current, newPassword } = req.body || {};
    if (current !== db.adminPassword) return res.status(401).json({ error: 'Current password is incorrect' });
    if (!newPassword || newPassword.length < 6) return res.status(400).json({ error: 'New password must be at least 6 characters' });
    db.adminPassword = newPassword;
    await saveDB(db);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/admin/backup', async (req, res) => {
  const db = await requireAdmin(req, res); if (!db) return;
  try {
    res.json({ adminPassword: db.adminPassword, quizzes: db.quizzes, submissions: db.submissions });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/restore', async (req, res) => {
  const db = await requireAdmin(req, res); if (!db) return;
  try {
    const body = req.body || {};
    if (!Array.isArray(body.quizzes)) return res.status(400).json({ error: 'Invalid backup file' });
    const newDb = {
      adminPassword: body.adminPassword || db.adminPassword,
      quizzes: body.quizzes,
      submissions: Array.isArray(body.submissions) ? body.submissions : []
    };
    await saveDB(newDb);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.all('*', (req, res) => res.status(404).json({ error: 'Not found' }));

module.exports.handler = serverless(app);