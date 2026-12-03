require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const multer = require('multer');
const session = require('express-session');
const { createClient } = require('@supabase/supabase-js');
const { v4: uuidv4 } = require('uuid');
const bcrypt = require('bcryptjs');

const app = express();
app.set('trust proxy', 1);
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 50e6 });

// ─── SUPABASE ────────────────────────────────────────────────────────────────

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

// ─── MIDDLEWARE ──────────────────────────────────────────────────────────────

app.use(express.json({ limit: '50mb' }));

app.use(session({
  secret: process.env.SESSION_SECRET || 'jeopardy-secret-change-me',
  resave: false,
  saveUninitialized: false,
  cookie: {
    maxAge: 1000 * 60 * 60 * 24 * 7,
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
  }
}));

// ─── AUTH ─────────────────────────────────────────────────────────────────────

function requireGM(req, res, next) {
  if (req.session && req.session.userId) return next();
  if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Nicht angemeldet' });
  res.redirect('/login.html');
}

// Geschützte Seiten
app.get('/gamemaster.html', requireGM, (req, res) => {
  res.sendFile('gamemaster.html', { root: __dirname + '/public' });
});
app.get('/editor.html', requireGM, (req, res) => {
  res.sendFile('editor.html', { root: __dirname + '/public' });
});

app.use(express.static(__dirname + '/public'));

// ─── AUTH ROUTES ─────────────────────────────────────────────────────────────

app.post('/api/logout', (req, res) => {
  req.session.destroy();
  res.json({ ok: true });
});

app.get('/api/auth/check', (req, res) => {
  res.json({ ok: !!(req.session && req.session.userId) });
});

// ─── USER ACCOUNTS (username + password, eigene Tabelle) ─────────────────────

const USERNAME_RE = /^[a-zA-Z0-9_\-]{4,16}$/;

app.post('/api/auth/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Benutzername und Passwort erforderlich' });
  if (!USERNAME_RE.test(username)) return res.status(400).json({ error: 'Benutzername: 4–16 Zeichen, nur Buchstaben, Zahlen, _ oder -' });
  if (password.length < 4 || password.length > 16) return res.status(400).json({ error: 'Passwort muss 4–16 Zeichen lang sein' });

  try {
    // Check username taken
    const { data: existing } = await supabase.from('users').select('id').ilike('username', username).maybeSingle();
    if (existing) return res.status(409).json({ error: 'Benutzername bereits vergeben' });

    const hash = await bcrypt.hash(password, 10);
    const id = uuidv4();
    const { error } = await supabase.from('users').insert({ id, username, password_hash: hash });
    if (error) return res.status(500).json({ error: error.message });
    res.json({ ok: true });
  } catch (e) {
    console.error('[register] Datenbank nicht erreichbar:', e.message);
    res.status(503).json({ error: 'Datenbank nicht erreichbar. Bitte später erneut versuchen.' });
  }
});

app.post('/api/auth/user-login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Benutzername und Passwort erforderlich' });

  try {
    const { data: user } = await supabase.from('users').select('id, username, password_hash').ilike('username', username).maybeSingle();
    if (!user) return res.status(401).json({ error: 'Falscher Benutzername oder Passwort' });

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Falscher Benutzername oder Passwort' });

    req.session.userId = user.id;
    req.session.username = user.username;
    res.json({ ok: true, username: user.username });
  } catch (e) {
    console.error('[login] Datenbank nicht erreichbar:', e.message);
    res.status(503).json({ error: 'Datenbank nicht erreichbar. Bitte später erneut versuchen.' });
  }
});

app.post('/api/auth/user-logout', (req, res) => {
  req.session.destroy();
  res.json({ ok: true });
});

app.get('/api/auth/me', (req, res) => {
  if (!req.session) return res.json({ loggedIn: false });
  res.json({
    loggedIn: !!req.session.userId,
    userId: req.session.userId || null,
    username: req.session.username || null,
  });
});

// ─── QUIZ REST API ────────────────────────────────────────────────────────────

app.get('/api/quizzes', requireGM, async (req, res) => {
  const userId = req.session.userId;
  let query = supabase.from('quizzes').select('id, title, categories, user_id').order('created_at', { ascending: false });
  if (userId) {
    query = query.eq('user_id', userId);
  }
  const { data, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json(data.map(q => ({
    id: q.id,
    title: q.title,
    categoryCount: (q.categories || []).length
  })));
});

app.get('/api/quizzes/:id', requireGM, async (req, res) => {
  const { data, error } = await supabase
    .from('quizzes')
    .select('*')
    .eq('id', req.params.id)
    .single();
  if (error || !data) return res.status(404).json({ error: 'Not found' });
  // Ownership check for user-accounts
  if (req.session.userId && data.user_id && data.user_id !== req.session.userId) {
    return res.status(403).json({ error: 'Kein Zugriff' });
  }
  res.json(data);
});

app.post('/api/quizzes', requireGM, async (req, res) => {
  const id = uuidv4();
  const quiz = {
    id,
    title: req.body.title || 'Neues Quiz',
    categories: req.body.categories || [],
    user_id: req.session.userId || null,
  };
  // Nur mitsenden, wenn gesetzt — so funktionieren Quizze ohne Finale auch,
  // solange die Spalte final_round noch nicht angelegt wurde.
  if (req.body.final_round) quiz.final_round = req.body.final_round;
  const { data, error } = await supabase.from('quizzes').insert(quiz).select().single();
  if (error) return res.status(500).json({ error: dbErrorMessage(error) });
  res.json(data);
});

app.put('/api/quizzes/:id', requireGM, async (req, res) => {
  const { id } = req.params;
  // Ownership check
  if (req.session.userId) {
    const { data: existing } = await supabase.from('quizzes').select('user_id').eq('id', id).single();
    if (existing && existing.user_id && existing.user_id !== req.session.userId) {
      return res.status(403).json({ error: 'Kein Zugriff' });
    }
  }
  const update = { ...req.body, id };
  const { data, error } = await supabase
    .from('quizzes')
    .update(update)
    .eq('id', id)
    .select()
    .single();
  if (error) return res.status(500).json({ error: dbErrorMessage(error) });
  if (!data) return res.status(404).json({ error: 'Not found' });
  res.json(data);
});

function dbErrorMessage(error) {
  if (/final_round/.test(error?.message || '')) {
    return 'Für das Finale fehlt die DB-Spalte. Einmalig im Supabase SQL-Editor ausführen: '
      + 'ALTER TABLE quizzes ADD COLUMN IF NOT EXISTS final_round jsonb;';
  }
  return error?.message || 'Datenbankfehler';
}

app.delete('/api/quizzes/:id', requireGM, async (req, res) => {
  const { id } = req.params;
  if (req.session.userId) {
    const { data: existing } = await supabase.from('quizzes').select('user_id').eq('id', id).single();
    if (existing && existing.user_id && existing.user_id !== req.session.userId) {
      return res.status(403).json({ error: 'Kein Zugriff' });
    }
  }
  const { error } = await supabase.from('quizzes').delete().eq('id', id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ ok: true });
});

// ─── UPLOAD → SUPABASE STORAGE ───────────────────────────────────────────────

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 50 * 1024 * 1024 }
});

app.post('/api/upload', requireGM, upload.single('file'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file' });

  const ext = req.file.originalname.split('.').pop();
  const filename = `${uuidv4()}.${ext}`;

  const { error } = await supabase.storage
    .from('media')
    .upload(filename, req.file.buffer, {
      contentType: req.file.mimetype,
      upsert: false,
    });

  if (error) return res.status(500).json({ error: error.message });

  const { data: { publicUrl } } = supabase.storage.from('media').getPublicUrl(filename);
  res.json({ url: publicUrl, type: req.file.mimetype });
});

// ─── GAME STATE ──────────────────────────────────────────────────────────────

const rooms = {};

function generateCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = '';
  for (let i = 0; i < 6; i++) code += chars[Math.floor(Math.random() * chars.length)];
  return code;
}

async function createRoom(quizId, gamemasterSocketId) {
  let code;
  do { code = generateCode(); } while (rooms[code]);

  const { data: quiz, error } = await supabase
    .from('quizzes')
    .select('*')
    .eq('id', quizId)
    .single();
  if (error || !quiz) return null;

  const board = quiz.categories.map(cat => ({
    name: cat.name,
    questions: cat.questions.map(q => ({ ...q, answered: false }))
  }));

  rooms[code] = {
    code,
    quizId,
    quiz,
    board,
    gamemasterId: gamemasterSocketId,
    players: {},
    phase: 'lobby',
    activeQuestion: null,
    buzzer: null,
    buzzOrder: [],
    lockedOut: new Set(),
    questionRevealed: false,
    buzzerClosed: false,
    // Team-Modus: 'solo' = jeder für sich, 'teams' = Punkte & Lockout pro Team
    mode: 'solo',
    teams: {},           // { teamId: { id, name, score, color } }
    // Max. Fehlversuche pro Frage (GM-einstellbar, 0 = unbegrenzt)
    maxLockouts: 3,
    // Timer state
    timer: null,         // { duration: 30, remaining: 30, running: false }
    timerInterval: null, // server-side interval handle
    // Finale (Final Jeopardy) + Stechen bei Gleichstand
    finalData: quiz.final_round || null, // { category, question, answer, tiebreakQuestion, tiebreakAnswer }
    final: null,         // { category, question, answer, answerShown, locked, revealed, entries: { key: { wager, maxWager, answer, correct } } }
    tiebreak: null,      // { question, answer, keys, guesses, numbersRevealed, answerRevealed }
    winnerName: null,
  };
  return rooms[code];
}

function getRoomBySocket(socketId) {
  return Object.values(rooms).find(
    r => r.gamemasterId === socketId || r.players[socketId]
  );
}

// ─── TEAM-HELPER ─────────────────────────────────────────────────────────────

// 16 Farben, rechnerisch auf maximalen Abstand optimiert: jeder Ton liegt
// sowohl normalsichtig als auch bei Rot-Gruen-Schwaeche (Prot-/Deuteranopie)
// klar von allen anderen entfernt und hat >=4.5:1 Kontrast zum dunklen
// Hintergrund. Die Laenge bestimmt zugleich die maximale Teamzahl.
const TEAM_COLORS = [
  '#e48b81', // Lachs
  '#ee5b2b', // Orangerot
  '#d78c42', // Ocker
  '#f0d094', // Sand
  '#eeee2b', // Gelb
  '#9ff471', // Hellgruen
  '#3eee2b', // Gruen
  '#79ecad', // Mint
  '#8ef6f6', // Cyan
  '#2b96ee', // Blau
  '#94c6f0', // Hellblau
  '#b494f0', // Lavendel
  '#d84cf0', // Magenta
  '#f471d3', // Pink
  '#e3a0c9', // Altrosa
  '#f04c85', // Himbeere
];

// Erste Farbe, die noch kein Team belegt — nie zweimal dieselbe.
function freeTeamColor(room) {
  const used = new Set(Object.values(room.teams).map(t => t.color));
  return TEAM_COLORS.find(c => !used.has(c)) || null;
}

// Die "Buzz-Einheit": im Team-Modus das Team, sonst der Spieler selbst.
// Darauf wirken Lockout und Punkte.
function buzzUnitId(room, socketId) {
  const p = room.players[socketId];
  if (!p) return null;
  if (room.mode === 'teams' && p.teamId) return 'team:' + p.teamId;
  return socketId;
}

// Öffentlich sichtbarer Name einer Buzz-Einheit (Team-Modus: nur der Teamname)
function unitLabel(room, socketId) {
  const p = room.players[socketId];
  if (!p) return null;
  if (room.mode === 'teams' && p.teamId) return room.teams[p.teamId]?.name || p.name;
  return p.name;
}

// Zählt, wie viele Einheiten überhaupt noch buzzern dürften
function activeUnitCount(room) {
  const units = new Set();
  for (const [sid, p] of Object.entries(room.players)) {
    if (!p.online) continue;
    units.add(buzzUnitId(room, sid));
  }
  return units.size;
}

// Punkte gutschreiben/abziehen — im Team-Modus aufs Team
function addScore(room, socketId, pts) {
  const p = room.players[socketId];
  if (!p) return;
  if (room.mode === 'teams' && p.teamId && room.teams[p.teamId]) {
    room.teams[p.teamId].score += pts;
  } else {
    p.score += pts;
  }
}

// Scoreboard-Einträge: im Team-Modus eine Zeile pro Team
function scoreboard(room) {
  if (room.mode === 'teams') {
    return Object.values(room.teams).map(t => ({
      id: t.id,
      name: t.name,
      score: t.score,
      color: t.color,
      isTeam: true,
      members: Object.values(room.players)
        .filter(p => p.teamId === t.id)
        .map(p => ({ name: p.name, online: p.online })),
      online: Object.values(room.players).some(p => p.teamId === t.id && p.online),
    }));
  }
  return Object.values(room.players).map(p => ({
    id: p.socketId,
    name: p.name,
    score: p.score,
    isTeam: false,
    online: p.online,
  }));
}

// ─── FINALE-HELPER ───────────────────────────────────────────────────────────
// Eine "Einheit" im Finale ist ein Team (Team-Modus) oder ein Spieler (Solo).
// Schlüssel sind stabil über Reconnects: 'team:<id>' bzw. 'p:<name klein>'.

function teamMembers(room, teamId) {
  return Object.values(room.players).filter(p => p.teamId === teamId);
}

// Kapitän = Teamgründer. Ist er offline, übernimmt das erste Mitglied, das
// online ist — sonst könnte ein Team im Finale nicht setzen.
function captainName(room, teamId) {
  const team = room.teams[teamId];
  if (!team) return null;
  const members = teamMembers(room, teamId);
  const cap = members.find(p => p.name === team.captain);
  if (cap && cap.online) return cap.name;
  const firstOnline = members.find(p => p.online);
  if (firstOnline) return firstOnline.name;
  return cap ? cap.name : (members[0]?.name || null);
}

function unitKeyOf(room, socketId) {
  const p = room.players[socketId];
  if (!p) return null;
  if (room.mode === 'teams') return p.teamId ? 'team:' + p.teamId : null;
  return 'p:' + p.name.toLowerCase();
}

function unitInfo(room, key) {
  if (key.startsWith('team:')) {
    const t = room.teams[key.slice(5)];
    if (!t) return null;
    return { key, name: t.name, color: t.color, score: t.score, isTeam: true, captain: captainName(room, t.id) };
  }
  const p = Object.values(room.players).find(pl => 'p:' + pl.name.toLowerCase() === key);
  if (!p) return null;
  return { key, name: p.name, color: null, score: p.score, isTeam: false, captain: p.name };
}

function addUnitScore(room, key, delta) {
  if (key.startsWith('team:')) {
    const t = room.teams[key.slice(5)];
    if (t) t.score += delta;
    return;
  }
  const p = Object.values(room.players).find(pl => 'p:' + pl.name.toLowerCase() === key);
  if (p) p.score += delta;
}

function finalUnitKeys(room) {
  if (room.mode === 'teams') {
    return Object.values(room.teams)
      .filter(t => teamMembers(room, t.id).length > 0)
      .map(t => 'team:' + t.id);
  }
  return Object.values(room.players).map(p => 'p:' + p.name.toLowerCase());
}

// Einheit, für die dieser Socket eingeben darf — im Team nur der Kapitän
function finalActorKey(room, socketId) {
  const key = unitKeyOf(room, socketId);
  if (!key) return null;
  const p = room.players[socketId];
  if (key.startsWith('team:') && captainName(room, p.teamId) !== p.name) return null;
  return key;
}

// Eigene Eingaben (Einsatz, Antwort, Schätzung) gehen nur an die eigene
// Einheit — der Broadcast an alle verrät sie erst bei der Auflösung.
function sendUnitPrivate(room, key) {
  const e = room.final?.entries[key];
  const guess = room.tiebreak?.guesses[key];
  for (const sid of Object.keys(room.players)) {
    if (unitKeyOf(room, sid) !== key) continue;
    io.to(sid).emit('final:mine', {
      wager: e ? e.wager : null,
      answer: e ? e.answer : '',
      guess: guess ?? null,
    });
  }
}

// Maximaler Einsatz: Stand (mind. 0) — oder vom GM festgelegt (z.B. für
// Teams im Minus, damit sie trotzdem setzen und wieder ins Plus kommen).
function wagerLimit(room, key) {
  const e = room.final?.entries[key];
  if (e && e.maxWager != null) return e.maxWager;
  return Math.max(unitInfo(room, key)?.score || 0, 0);
}

// Punkte des Finales: erst bei der gemeinsamen Auflösung verrechnet.
function finalDelta(e) {
  if (e.correct === null) return 0;
  return e.correct ? (e.wager || 0) : -(e.wager || 0);
}

function finalPublic(room, full) {
  const f = room.final;
  if (!f) return null;
  return {
    category: f.category,
    question: (full || room.phase !== 'final_wager') ? f.question : null,
    answer: (full || f.answerShown) ? f.answer : null,
    answerShown: !!f.answerShown,
    locked: !!f.locked,
    revealed: !!f.revealed,
    entries: Object.entries(f.entries).map(([key, e]) => {
      const u = unitInfo(room, key);
      if (!u) return null;
      // Bewertungen bleiben bis zur Auflösung geheim (nur GM sieht sie)
      const show = full || f.revealed;
      return {
        key, name: u.name, color: u.color, score: u.score, captain: u.captain, isTeam: u.isTeam,
        hasWagered: e.wager !== null,
        hasAnswered: !!e.answer,
        judged: e.correct !== null,
        maxWager: wagerLimit(room, key),
        customMax: e.maxWager != null,
        wager: show ? e.wager : null,
        answer: show ? e.answer : null,
        correct: show ? e.correct : null,
      };
    }).filter(Boolean),
  };
}

function tiebreakClosest(t) {
  const diffs = t.keys
    .filter(k => t.guesses[k] != null)
    .map(k => ({ k, d: Math.abs(t.guesses[k] - t.answer) }));
  if (!diffs.length) return [];
  const min = Math.min(...diffs.map(x => x.d));
  return diffs.filter(x => x.d === min).map(x => x.k);
}

function tiebreakPublic(room, full) {
  const t = room.tiebreak;
  if (!t) return null;
  const showGuesses = full || t.numbersRevealed;
  const showAnswer = full || t.answerRevealed;
  return {
    question: t.question,
    answer: showAnswer ? t.answer : null,
    numbersRevealed: !!t.numbersRevealed,
    answerRevealed: !!t.answerRevealed,
    units: t.keys.map(key => {
      const u = unitInfo(room, key);
      if (!u) return null;
      const g = t.guesses[key];
      return {
        key, name: u.name, color: u.color, score: u.score, captain: u.captain,
        hasGuessed: g != null,
        guess: showGuesses ? (g ?? null) : null,
        diff: (showAnswer && g != null) ? Math.abs(g - t.answer) : null,
      };
    }).filter(Boolean),
    closest: showAnswer ? tiebreakClosest(t) : [],
  };
}

// Liest Zahlen tolerant: "330 m", "ca. 1.200", "1.200.000", "3,5", "-12"
function parseNumber(v) {
  if (typeof v === 'number') return isFinite(v) ? v : NaN;
  const m = String(v ?? '').replace(/[\s'’]/g, '').match(/-?\d[\d.,]*/);
  if (!m) return NaN;
  let t = m[0].replace(/[.,]+$/, '');
  const neg = t.startsWith('-');
  if (neg) t = t.slice(1);
  const lastDot = t.lastIndexOf('.'), lastComma = t.lastIndexOf(',');
  if (lastDot >= 0 && lastComma >= 0) {
    // Beides vorhanden: das letzte Zeichen ist das Dezimaltrennzeichen
    const dec = lastDot > lastComma ? '.' : ',';
    const thou = dec === '.' ? ',' : '.';
    t = t.split(thou).join('').replace(dec, '.');
  } else {
    const sep = lastDot >= 0 ? '.' : lastComma >= 0 ? ',' : null;
    if (sep) {
      const parts = t.split(sep);
      // Mehrfach oder genau 3 Stellen dahinter = Tausendertrennzeichen
      const thousands = parts.length > 2 || (parts[1].length === 3 && parts[0] !== '0');
      t = thousands ? parts.join('') : parts.join('.');
    }
  }
  const n = Number(t);
  return neg ? -n : n;
}

// Finale-Daten frisch aus der DB holen — falls das Quiz nach dem Erstellen
// des Raums noch bearbeitet wurde (z.B. Schätzfrage nachgetragen).
async function refreshFinalData(room) {
  try {
    const { data } = await supabase.from('quizzes').select('final_round').eq('id', room.quizId).single();
    if (data?.final_round) room.finalData = data.final_round;
  } catch (_) { /* alte Daten behalten */ }
}

function roomPublicState(room) {
  return {
    code: room.code,
    phase: room.phase,
    board: room.board.map(cat => ({
      name: cat.name,
      questions: cat.questions.map(q => ({
        value: q.value,
        answered: q.answered,
        isDailyDouble: q.isDailyDouble,
      }))
    })),
    players: Object.values(room.players).map(p => ({
      name: p.name, score: p.score, socketId: p.socketId, online: p.online,
      teamId: p.teamId || null,
    })),
    mode: room.mode,
    teams: Object.values(room.teams).map(t => ({
      id: t.id, name: t.name, score: t.score, color: t.color,
      captain: captainName(room, t.id),
      memberCount: Object.values(room.players).filter(p => p.teamId === t.id).length,
      members: Object.values(room.players)
        .filter(p => p.teamId === t.id)
        .map(p => ({ name: p.name, online: p.online })),
    })),
    scoreboard: scoreboard(room),
    maxLockouts: room.maxLockouts,
    lockedOutCount: room.lockedOut.size,
    activeQuestion: room.activeQuestion ? {
      categoryIdx: room.activeQuestion.categoryIdx,
      questionIdx: room.activeQuestion.questionIdx,
      value: activeQ(room)?.value,
      isDailyDouble: activeQ(room)?.isDailyDouble,
      mediaType: activeQ(room)?.mediaType,
      mediaUrl: activeQ(room)?.mediaUrl,
      question: room.questionRevealed ? activeQ(room)?.question : null,
    } : null,
    questionRevealed: !!room.questionRevealed,
    buzzerClosed: !!room.buzzerClosed,
    buzzer: room.buzzer ? unitLabel(room, room.buzzer) : null,
    buzzerTeamColor: room.buzzer ? teamColorOf(room, room.buzzer) : null,
    buzzOrder: room.buzzOrder.map(id => unitLabel(room, id)).filter(Boolean),
    timer: room.timer ? {
      duration: room.timer.duration,
      remaining: room.timer.remaining,
      running: room.timer.running,
    } : null,
    hasFinal: !!room.finalData?.question,
    final: finalPublic(room, false),
    tiebreak: tiebreakPublic(room, false),
    winner: room.winnerName || null,
  };
}

function activeQ(room) {
  if (!room.activeQuestion) return null;
  const { categoryIdx, questionIdx } = room.activeQuestion;
  return room.board[categoryIdx]?.questions[questionIdx] || null;
}

function teamColorOf(room, socketId) {
  const p = room.players[socketId];
  if (!p || room.mode !== 'teams' || !p.teamId) return null;
  return room.teams[p.teamId]?.color || null;
}

function gamemasterState(room) {
  const pub = roomPublicState(room);
  // GM sieht zusätzlich, WER konkret gebuzzert hat (Spieler sehen nur das Team)
  pub.buzzerPlayerName = room.buzzer ? room.players[room.buzzer]?.name || null : null;
  pub.buzzOrderPlayers = room.buzzOrder
    .map(id => room.players[id]?.name)
    .filter(Boolean);
  if (room.activeQuestion) {
    pub.activeQuestion = {
      ...pub.activeQuestion,
      question: activeQ(room)?.question,
      answer: activeQ(room)?.answer,
    };
  }
  pub.final = finalPublic(room, true);
  pub.tiebreak = tiebreakPublic(room, true);
  pub.hasTiebreak = !!room.finalData?.tiebreakQuestion;
  pub.tiebreakDefault = {
    question: room.finalData?.tiebreakQuestion || '',
    answer: room.finalData?.tiebreakAnswer ?? '',
  };
  return pub;
}

function broadcastRoom(room) {
  io.to(room.code).emit('room:update', roomPublicState(room));
  io.to(room.gamemasterId).emit('room:update', gamemasterState(room));
}

function clearRoomTimer(room) {
  if (room.timerInterval) {
    clearInterval(room.timerInterval);
    room.timerInterval = null;
  }
}

function startRoomTimer(room) {
  clearRoomTimer(room);
  if (!room.timer) return;
  room.timer.running = true;
  room.timerInterval = setInterval(() => {
    if (!room.timer || !room.timer.running) { clearRoomTimer(room); return; }
    room.timer.remaining = Math.max(0, room.timer.remaining - 1);
    broadcastRoom(room);
    if (room.timer.remaining <= 0) {
      room.timer.running = false;
      clearRoomTimer(room);
      room.buzzerClosed = true;
      broadcastRoom(room);
      io.to(room.code).emit('timer:timeout');
    }
  }, 1000);
}

// ─── SOCKET EVENTS ───────────────────────────────────────────────────────────

io.on('connection', (socket) => {

  socket.on('gm:create_room', async ({ quizId }, cb) => {
    const room = await createRoom(quizId, socket.id);
    if (!room) return cb({ error: 'Quiz not found' });
    socket.join(room.code);
    cb({ code: room.code, state: gamemasterState(room) });
  });

  socket.on('player:join', ({ code, name }, cb) => {
    const room = rooms[code?.toUpperCase()];
    if (!room) return cb({ error: 'Raum nicht gefunden' });
    if (!name?.trim()) return cb({ error: 'Bitte Namen eingeben' });

    const playerName = name.trim().substring(0, 20);
    const existing = Object.values(room.players).find(
      p => p.name.toLowerCase() === playerName.toLowerCase() && !p.online
    );

    if (existing) {
      delete room.players[existing.socketId];
      existing.socketId = socket.id;
      existing.online = true;
      room.players[socket.id] = existing;
      if (room.buzzer === existing.socketId) room.buzzer = socket.id;
      // Solo-Modus: Lockout hing am Socket -> mitziehen. Team-Lockout bleibt bestehen.
      if (room.mode !== 'teams') room.lockedOut.delete(existing.socketId);
      socket.join(room.code);
      broadcastRoom(room);
      cb({ ok: true, state: roomPublicState(room), playerId: socket.id, rejoined: true });
      const key = unitKeyOf(room, socket.id);
      if (key && (room.final || room.tiebreak)) sendUnitPrivate(room, key);
      return;
    }

    const nameTaken = Object.values(room.players).find(
      p => p.name.toLowerCase() === playerName.toLowerCase()
    );
    if (nameTaken) return cb({ error: 'Name bereits vergeben' });

    // Nachzügler dürfen auch im laufenden Spiel beitreten (wichtig bei großen Gruppen)
    room.players[socket.id] = { name: playerName, score: 0, socketId: socket.id, online: true, teamId: null };
    socket.join(room.code);
    broadcastRoom(room);
    cb({ ok: true, state: roomPublicState(room), playerId: socket.id });
  });

  // ─── TEAMS ─────────────────────────────────────────────────────────────────

  socket.on('gm:set_mode', ({ mode }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    if (room.phase !== 'lobby') return cb?.({ error: 'Nur in der Lobby änderbar' });
    if (!['solo', 'teams'].includes(mode)) return cb?.({ error: 'Ungültiger Modus' });
    room.mode = mode;
    if (mode === 'solo') {
      // Team-Zuordnung lösen, Punkte bleiben beim Spieler
      Object.values(room.players).forEach(p => { p.teamId = null; });
    }
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  socket.on('gm:set_max_lockouts', ({ value }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    const v = parseInt(value, 10);
    if (isNaN(v) || v < 0 || v > 99) return cb?.({ error: 'Wert muss 0–99 sein' });
    room.maxLockouts = v;
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  function createTeam(room, rawName) {
    const name = (rawName || '').trim().substring(0, 20);
    if (!name) return { error: 'Bitte Teamnamen eingeben' };
    const taken = Object.values(room.teams)
      .some(t => t.name.toLowerCase() === name.toLowerCase());
    if (taken) return { error: 'Teamname bereits vergeben' };
    const color = freeTeamColor(room);
    // Ohne freie Farbe kein weiteres Team: Farben muessen eindeutig bleiben
    if (!color) return { error: `Maximal ${TEAM_COLORS.length} Teams` };
    const id = uuidv4().slice(0, 8);
    room.teams[id] = { id, name, score: 0, color };
    return { team: room.teams[id] };
  }

  socket.on('gm:create_team', ({ name }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    const r = createTeam(room, name);
    if (r.error) return cb?.({ error: r.error });
    broadcastRoom(room);
    cb?.({ ok: true, team: r.team });
  });

  socket.on('gm:delete_team', ({ teamId }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    if (!room.teams[teamId]) return cb?.({ error: 'Team nicht gefunden' });
    Object.values(room.players).forEach(p => {
      if (p.teamId === teamId) p.teamId = null;
    });
    delete room.teams[teamId];
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  // Spieler erstellt selbst ein Team (Lobby)
  socket.on('player:create_team', ({ name }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || !room.players[socket.id]) return cb?.({ error: 'Nicht im Spiel' });
    if (room.mode !== 'teams') return cb?.({ error: 'Kein Team-Modus' });
    if (room.phase !== 'lobby') return cb?.({ error: 'Spiel läuft bereits' });
    const r = createTeam(room, name);
    if (r.error) return cb?.({ error: r.error });
    leaveTeam(room, room.players[socket.id]);
    room.players[socket.id].teamId = r.team.id;
    // Wer das Team gründet, ist Kapitän (setzt im Finale den Einsatz)
    r.team.captain = room.players[socket.id].name;
    broadcastRoom(room);
    cb?.({ ok: true, teamId: r.team.id });
  });

  // Spieler verlässt sein bisheriges Team: war er Kapitän, rückt der Nächste nach
  function leaveTeam(room, player) {
    const old = player.teamId && room.teams[player.teamId];
    player.teamId = null;
    if (old && old.captain === player.name) {
      old.captain = teamMembers(room, old.id)[0]?.name || null;
    }
  }

  socket.on('player:join_team', ({ teamId }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || !room.players[socket.id]) return cb?.({ error: 'Nicht im Spiel' });
    if (room.mode !== 'teams') return cb?.({ error: 'Kein Team-Modus' });
    if (room.phase !== 'lobby') return cb?.({ error: 'Spiel läuft bereits' });
    if (!room.teams[teamId]) return cb?.({ error: 'Team nicht gefunden' });
    const player = room.players[socket.id];
    if (player.teamId !== teamId) {
      leaveTeam(room, player);
      player.teamId = teamId;
      const team = room.teams[teamId];
      const capStillIn = teamMembers(room, teamId).some(p => p.name === team.captain);
      if (!capStillIn) team.captain = player.name;
    }
    broadcastRoom(room);
    cb?.({ ok: true, teamId });
  });

  // GM legt den Kapitän fest (Lobby oder später, z.B. wenn jemand gegangen ist)
  socket.on('gm:set_captain', ({ teamId, name }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    const team = room.teams[teamId];
    if (!team) return cb?.({ error: 'Team nicht gefunden' });
    if (!teamMembers(room, teamId).some(p => p.name === name)) {
      return cb?.({ error: 'Spieler ist nicht in diesem Team' });
    }
    team.captain = name;
    broadcastRoom(room);
    if (room.final || room.tiebreak) sendUnitPrivate(room, 'team:' + teamId);
    cb?.({ ok: true });
  });

  socket.on('observer:join', ({ code }, cb) => {
    const room = rooms[code?.toUpperCase()];
    if (!room) return cb?.({ error: 'Raum nicht gefunden' });
    socket.join(room.code);
    cb?.({ ok: true, state: roomPublicState(room) });
  });

  socket.on('gm:start_game', (_, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    if (Object.keys(room.players).length === 0) return cb?.({ error: 'Keine Spieler' });
    if (room.mode === 'teams') {
      const teamCount = Object.keys(room.teams).length;
      if (teamCount < 1) return cb?.({ error: 'Mindestens ein Team anlegen' });
      const homeless = Object.values(room.players).filter(p => !p.teamId);
      if (homeless.length > 0) {
        return cb?.({ error: `Ohne Team: ${homeless.map(p => p.name).join(', ')}` });
      }
    }
    room.phase = 'board';
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  socket.on('gm:select_question', ({ categoryIdx, questionIdx }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    if (room.phase !== 'board') return;
    const q = room.board[categoryIdx]?.questions[questionIdx];
    if (!q) return;
    // Allow re-selecting answered questions (repeat feature)
    room.activeQuestion = { categoryIdx, questionIdx };
    room.buzzer = null;
    room.buzzOrder = [];
    room.lockedOut = new Set();
    room.phase = 'question';
    room.questionRevealed = true;
    room.buzzerClosed = false;
    // Reset timer if configured
    if (room.pendingTimerDuration) {
      room.timer = { duration: room.pendingTimerDuration, remaining: room.pendingTimerDuration, running: false };
    } else {
      room.timer = null;
    }
    clearRoomTimer(room);
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  socket.on('gm:reveal_question', (_, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    if (room.phase !== 'question') return;
    room.questionRevealed = true;
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  // Timer: GM sets the default duration for next question (0 = off)
  socket.on('gm:set_timer', ({ duration }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    room.pendingTimerDuration = duration > 0 ? duration : 0;
    cb?.({ ok: true });
  });

  // Timer: GM starts the countdown for the active question
  socket.on('gm:start_timer', (_, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    if (!room.timer) return cb?.({ error: 'Kein Timer konfiguriert' });
    if (room.timer.running) return cb?.({ ok: true });
    startRoomTimer(room);
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  socket.on('gm:stop_timer', (_, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    clearRoomTimer(room);
    if (room.timer) room.timer.running = false;
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  socket.on('gm:reset_timer', (_, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    clearRoomTimer(room);
    if (room.timer) {
      room.timer.remaining = room.timer.duration;
      room.timer.running = false;
    }
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  // Manual score adjustment by GM
  socket.on('gm:set_score', ({ socketId, teamId, score }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    // Im Team-Modus wird der Team-Score bearbeitet
    if (teamId || room.mode === 'teams') {
      const tid = teamId || room.players[socketId]?.teamId;
      const team = room.teams[tid];
      if (!team) return cb?.({ error: 'Team nicht gefunden' });
      const p2 = parseInt(score);
      if (isNaN(p2)) return cb?.({ error: 'Ungültiger Wert' });
      team.score = p2;
      broadcastRoom(room);
      return cb?.({ ok: true });
    }
    const player = room.players[socketId];
    if (!player) return cb?.({ error: 'Spieler nicht gefunden' });
    const parsed = parseInt(score);
    if (isNaN(parsed)) return cb?.({ error: 'Ungültiger Wert' });
    player.score = parsed;
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  socket.on('player:buzz', (_, cb) => {
    const room = getRoomBySocket(socket.id);
    // Jeder Pfad MUSS den Callback bedienen, sonst haengt der Buzzer-Button
    // auf dem Handy (bei 20 Spielern betrifft das alle ausser dem Ersten).
    if (!room || !room.players[socket.id]) return cb?.({ error: 'Nicht im Spiel' });
    if (room.phase === 'buzzed') {
      // Jemand war schneller — Reihenfolge trotzdem festhalten
      const u = buzzUnitId(room, socket.id);
      if (!room.lockedOut.has(u) && !room.buzzOrder.includes(socket.id)) {
        room.buzzOrder.push(socket.id);
        broadcastRoom(room);
      }
      return cb?.({ ok: true, tooLate: true });
    }
    if (room.phase !== 'question') return cb?.({ error: 'Gerade läuft keine Frage' });
    if (room.buzzerClosed) return cb?.({ error: 'Buzzer ist gesperrt' });
    const unit = buzzUnitId(room, socket.id);
    // maxLockouts = 0 -> unbegrenzt
    if (room.maxLockouts > 0 && room.lockedOut.size >= room.maxLockouts) {
      return cb?.({ error: 'Maximale Buzzer-Versuche erreicht' });
    }
    if (room.lockedOut.has(unit)) {
      return cb?.({ error: room.mode === 'teams' ? 'Dein Team ist gesperrt' : 'Du bist gesperrt' });
    }
    if (!room.buzzOrder.includes(socket.id)) room.buzzOrder.push(socket.id);
    if (!room.buzzer) {
      room.buzzer = socket.id;
      room.phase = 'buzzed';
      // Pause timer when someone buzzes
      if (room.timer?.running) {
        clearRoomTimer(room);
        room.timer.running = false;
      }
      broadcastRoom(room);
    }
    cb?.({ ok: true });
  });

  socket.on('gm:judge', ({ correct }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    if (room.phase !== 'buzzed') return;
    const q = activeQ(room);
    const buzzerId = room.buzzer;
    const player = room.players[buzzerId];
    if (!player || !q) return;
    const pts = q.isDailyDouble ? q.value * 2 : q.value;
    if (correct) {
      addScore(room, buzzerId, pts);
      q.answered = true;
      room.phase = 'board';
      room.activeQuestion = null;
      room.buzzer = null;
      room.buzzOrder = [];
      room.lockedOut = new Set();
      room.questionRevealed = false;
      room.buzzerClosed = false;
      clearRoomTimer(room);
      room.timer = null;
    } else {
      addScore(room, buzzerId, -pts);
      room.lockedOut.add(buzzUnitId(room, buzzerId));
      room.buzzer = null;
      room.phase = 'question';
      const limitHit = room.maxLockouts > 0 && room.lockedOut.size >= room.maxLockouts;
      room.buzzerClosed = limitHit || room.lockedOut.size >= activeUnitCount(room);
    }
    broadcastRoom(room);
    // Explizites Urteil fuer die Anzeige — zuverlaessiger als ein
    // Vergleich der Punktesumme auf Client-Seite.
    io.to(room.code).emit('judge:result', {
      correct: !!correct,
      unit: unitLabel(room, buzzerId),
      color: teamColorOf(room, buzzerId),
      points: correct ? pts : -pts,
    });
    cb?.({ ok: true });
  });

  socket.on('gm:skip_question', (_, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    if (!['question', 'buzzed'].includes(room.phase)) return;
    const q = activeQ(room);
    if (q) q.answered = true;
    room.phase = 'board';
    room.activeQuestion = null;
    room.buzzer = null;
    room.buzzOrder = [];
    room.lockedOut = new Set();
    room.questionRevealed = false;
    room.buzzerClosed = false;
    clearRoomTimer(room);
    room.timer = null;
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  // 3-2-1-Countdown vor Buzzer-Freigabe (Spannung + verhindert Vorab-Spam)
  socket.on('gm:buzz_countdown', (_, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    if (!['question', 'buzzed'].includes(room.phase)) return;
    room.buzzerClosed = true;
    broadcastRoom(room);
    let n = 3;
    io.to(room.code).emit('buzz:countdown', { n });
    const iv = setInterval(() => {
      n--;
      if (n > 0) {
        io.to(room.code).emit('buzz:countdown', { n });
      } else {
        clearInterval(iv);
        if (rooms[room.code]) {
          room.buzzerClosed = false;
          io.to(room.code).emit('buzz:countdown', { n: 0 });
          broadcastRoom(room);
        }
      }
    }, 1000);
    cb?.({ ok: true });
  });

  socket.on('gm:media', ({ action, time }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    io.to(room.code).emit('media:sync', { action, time });
    cb?.({ ok: true });
  });

  // ─── FINALE ────────────────────────────────────────────────────────────────

  function gmRoom() {
    const room = getRoomBySocket(socket.id);
    return (room && room.gamemasterId === socket.id) ? room : null;
  }

  socket.on('gm:final_start', async (_, cb) => {
    let room = gmRoom();
    if (!room) return;
    if (room.phase !== 'board') return cb?.({ error: 'Finale nur vom Spielbrett aus' });
    await refreshFinalData(room);
    room = gmRoom();
    if (!room || room.phase !== 'board') return;
    const fd = room.finalData;
    if (!fd?.question) return cb?.({ error: 'Im Quiz ist keine Finalfrage hinterlegt (Editor → Finale)' });
    const keys = finalUnitKeys(room);
    if (!keys.length) return cb?.({ error: 'Keine Teilnehmer' });
    clearRoomTimer(room);
    room.timer = null;
    room.activeQuestion = null;
    room.buzzer = null;
    room.buzzOrder = [];
    room.lockedOut = new Set();
    room.final = {
      category: fd.category || 'Finale',
      question: fd.question,
      answer: fd.answer || '',
      answerShown: false,
      locked: false,
      revealed: false,
      entries: Object.fromEntries(keys.map(k => [k, { wager: null, maxWager: null, answer: '', correct: null }])),
    };
    room.tiebreak = null;
    room.winnerName = null;
    room.phase = 'final_wager';
    broadcastRoom(room);
    keys.forEach(k => sendUnitPrivate(room, k));
    cb?.({ ok: true });
  });

  socket.on('gm:final_cancel', (_, cb) => {
    const room = gmRoom();
    if (!room) return;
    if (!['final_wager', 'final_question'].includes(room.phase)) {
      return cb?.({ error: 'Nach der ersten Auflösung nicht mehr möglich' });
    }
    clearRoomTimer(room);
    room.timer = null;
    room.final = null;
    room.phase = 'board';
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  socket.on('player:final_wager', ({ amount }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || !room.players[socket.id]) return cb?.({ error: 'Nicht im Spiel' });
    if (room.phase !== 'final_wager') return cb?.({ error: 'Einsätze sind geschlossen' });
    const key = finalActorKey(room, socket.id);
    if (!key) return cb?.({ error: 'Nur der Teamkapitän darf setzen' });
    const entry = room.final.entries[key];
    if (!entry) return cb?.({ error: 'Du nimmst am Finale nicht teil' });
    const max = wagerLimit(room, key);
    const v = parseNumber(amount);
    if (!Number.isInteger(v) || v < 0) return cb?.({ error: 'Bitte eine ganze Zahl ab 0 eingeben' });
    if (v > max) return cb?.({ error: `Maximal $${max} möglich` });
    entry.wager = v;
    broadcastRoom(room);
    sendUnitPrivate(room, key);
    cb?.({ ok: true, wager: v });
  });

  // GM legt den Maximaleinsatz einer Einheit fest (null = wieder Punktestand)
  socket.on('gm:final_set_max', ({ key, max }, cb) => {
    const room = gmRoom();
    if (!room || room.phase !== 'final_wager') return cb?.({ error: 'Nur während der Einsätze' });
    const entry = room.final.entries[key];
    if (!entry) return cb?.({ error: 'Unbekannt' });
    if (max === null || max === '') {
      entry.maxWager = null;
    } else {
      const v = parseNumber(max);
      if (!Number.isInteger(v) || v < 0) return cb?.({ error: 'Bitte eine ganze Zahl ab 0' });
      entry.maxWager = v;
    }
    const lim = wagerLimit(room, key);
    if (entry.wager !== null && entry.wager > lim) entry.wager = lim;
    broadcastRoom(room);
    sendUnitPrivate(room, key);
    cb?.({ ok: true, max: lim });
  });

  socket.on('gm:final_show_question', (_, cb) => {
    const room = gmRoom();
    if (!room) return;
    if (room.phase !== 'final_wager') return;
    // Wer nicht gesetzt hat, spielt mit Einsatz 0
    Object.values(room.final.entries).forEach(e => { if (e.wager === null) e.wager = 0; });
    room.phase = 'final_question';
    broadcastRoom(room);
    Object.keys(room.final.entries).forEach(k => sendUnitPrivate(room, k));
    cb?.({ ok: true });
  });

  socket.on('gm:final_timer', ({ seconds }, cb) => {
    const room = gmRoom();
    if (!room) return;
    if (room.phase !== 'final_question') return cb?.({ error: 'Nur während der Finalfrage' });
    const sec = Math.min(Math.max(parseInt(seconds, 10) || 30, 5), 300);
    room.timer = { duration: sec, remaining: sec, running: false };
    startRoomTimer(room);
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  socket.on('player:final_answer', ({ text }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || !room.players[socket.id]) return cb?.({ error: 'Nicht im Spiel' });
    if (room.phase !== 'final_question' || room.final.locked) return cb?.({ error: 'Antworten sind geschlossen' });
    if (room.timer && room.timer.remaining <= 0) return cb?.({ error: 'Zeit abgelaufen' });
    const key = finalActorKey(room, socket.id);
    if (!key) return cb?.({ error: 'Nur der Teamkapitän darf antworten' });
    const entry = room.final.entries[key];
    if (!entry) return cb?.({ error: 'Du nimmst am Finale nicht teil' });
    entry.answer = String(text || '').trim().substring(0, 120);
    broadcastRoom(room);
    sendUnitPrivate(room, key);
    cb?.({ ok: true });
  });

  // GM bewertet eine Einheit. Vor der Auflösung bleibt das geheim (Display
  // zeigt nur "eingeloggt"), Punkte werden erst bei gm:final_reveal verrechnet.
  // Nach der Auflösung korrigiert ein erneutes Urteil den Stand direkt.
  socket.on('gm:final_judge', ({ key, correct }, cb) => {
    const room = gmRoom();
    if (!room) return;
    if (!['final_question', 'final_reveal'].includes(room.phase)) return;
    const f = room.final;
    const entry = f.entries[key];
    if (!entry) return cb?.({ error: 'Unbekannt' });
    if (!f.locked) {
      // Erste Bewertung sperrt alle Antworten
      f.locked = true;
      clearRoomTimer(room);
      room.timer = null;
    }
    const newCorrect = correct === null ? null : !!correct;
    if (f.revealed) {
      addUnitScore(room, key, -finalDelta(entry));
      entry.correct = newCorrect;
      addUnitScore(room, key, finalDelta(entry));
    } else {
      entry.correct = newCorrect;
    }
    broadcastRoom(room);
    if (f.revealed && newCorrect !== null) {
      const u = unitInfo(room, key);
      io.to(room.code).emit('judge:result', {
        correct: newCorrect,
        unit: u?.name,
        color: u?.color || null,
        points: finalDelta(entry),
      });
    }
    cb?.({ ok: true });
  });

  // Antworten sperren, ohne schon zu bewerten
  socket.on('gm:final_lock', (_, cb) => {
    const room = gmRoom();
    if (!room || room.phase !== 'final_question') return;
    room.final.locked = true;
    clearRoomTimer(room);
    room.timer = null;
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  // Gemeinsame Auflösung: Lösung, Antworten, Einsätze zeigen + Punkte verrechnen
  function finalReveal(room) {
    const f = room.final;
    if (f.revealed) return;
    clearRoomTimer(room);
    room.timer = null;
    f.locked = true;
    f.revealed = true;
    f.answerShown = true;
    for (const [key, e] of Object.entries(f.entries)) addUnitScore(room, key, finalDelta(e));
    room.phase = 'final_reveal';
  }

  socket.on('gm:final_reveal', async (_, cb) => {
    let room = gmRoom();
    if (!room || !['final_question', 'final_reveal'].includes(room.phase)) return;
    await refreshFinalData(room); // Schätzfrage fürs Stechen-Formular aktuell halten
    room = gmRoom();
    if (!room || !['final_question', 'final_reveal'].includes(room.phase)) return;
    finalReveal(room);
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  // Finale abschließen: Gleichstand an der Spitze -> Stechen, sonst Ende
  socket.on('gm:final_finish', async (opts, cb) => {
    let room = gmRoom();
    if (!room) return;
    if (!['final_question', 'final_reveal'].includes(room.phase)) return;
    await refreshFinalData(room);
    room = gmRoom();
    if (!room || !['final_question', 'final_reveal'].includes(room.phase)) return;
    finalReveal(room);
    const keys = Object.keys(room.final.entries).filter(k => unitInfo(room, k));
    const top = Math.max(...keys.map(k => unitInfo(room, k).score));
    const tied = keys.filter(k => unitInfo(room, k).score === top);

    if (tied.length < 2 || opts?.skipTiebreak) {
      room.phase = 'end';
      broadcastRoom(room);
      return cb?.({ ok: true });
    }

    const fd = room.finalData || {};
    let question = fd.tiebreakQuestion;
    let answer = parseNumber(fd.tiebreakAnswer);
    if (opts?.question) {
      question = String(opts.question).trim();
      answer = parseNumber(opts.answer);
    }
    if (!question || isNaN(answer)) {
      broadcastRoom(room);
      return cb?.({
        needTiebreakQuestion: true,
        tied: tied.map(k => unitInfo(room, k).name),
      });
    }
    room.tiebreak = {
      question, answer, keys: tied, guesses: {},
      numbersRevealed: false, answerRevealed: false,
    };
    room.phase = 'tiebreak';
    broadcastRoom(room);
    tied.forEach(k => sendUnitPrivate(room, k));
    cb?.({ ok: true, tiebreak: true });
  });

  socket.on('player:tiebreak_guess', ({ value }, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || !room.players[socket.id]) return cb?.({ error: 'Nicht im Spiel' });
    if (room.phase !== 'tiebreak' || room.tiebreak.numbersRevealed) {
      return cb?.({ error: 'Schätzungen sind geschlossen' });
    }
    const key = finalActorKey(room, socket.id);
    if (!key) return cb?.({ error: 'Nur der Teamkapitän darf schätzen' });
    if (!room.tiebreak.keys.includes(key)) return cb?.({ error: 'Ihr seid nicht im Stechen' });
    const v = parseNumber(value);
    if (isNaN(v)) return cb?.({ error: 'Bitte eine Zahl eingeben' });
    room.tiebreak.guesses[key] = v;
    broadcastRoom(room);
    sendUnitPrivate(room, key);
    cb?.({ ok: true, guess: v });
  });

  socket.on('gm:tiebreak_reveal', ({ what }, cb) => {
    const room = gmRoom();
    if (!room || room.phase !== 'tiebreak') return;
    if (what === 'numbers') room.tiebreak.numbersRevealed = true;
    if (what === 'answer') {
      room.tiebreak.numbersRevealed = true;
      room.tiebreak.answerRevealed = true;
    }
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  socket.on('gm:pick_winner', ({ key }, cb) => {
    const room = gmRoom();
    if (!room || room.phase !== 'tiebreak') return;
    const u = unitInfo(room, key);
    if (!u) return cb?.({ error: 'Unbekannt' });
    room.winnerName = u.name;
    room.phase = 'end';
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  socket.on('gm:end_game', (_, cb) => {
    const room = getRoomBySocket(socket.id);
    if (!room || room.gamemasterId !== socket.id) return;
    clearRoomTimer(room);
    room.phase = 'end';
    broadcastRoom(room);
    cb?.({ ok: true });
  });

  socket.on('disconnect', () => {
    const room = getRoomBySocket(socket.id);
    if (!room) return;
    if (room.gamemasterId === socket.id) {
      clearRoomTimer(room);
      io.to(room.code).emit('game:closed', { reason: 'Gamemaster hat das Spiel beendet' });
      delete rooms[room.code];
      return;
    }
    if (room.players[socket.id]) {
      room.players[socket.id].online = false;
      if (room.buzzer === socket.id) {
        room.buzzer = null;
        room.lockedOut.add(buzzUnitId(room, socket.id));
        const activePlayers = Object.keys(room.players).filter(
          id => room.players[id].online && !room.lockedOut.has(buzzUnitId(room, id))
        );
        room.phase = activePlayers.length > 0 ? 'question' : 'board';
        if (room.phase === 'board') {
          room.activeQuestion = null;
          room.buzzOrder = [];
          room.lockedOut = new Set();
          clearRoomTimer(room);
          room.timer = null;
        }
      }
      broadcastRoom(room);
    }
  });
});

const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || '0.0.0.0';
server.listen(PORT, HOST, () => {
  console.log(`Jeopardy server running on http://${HOST}:${PORT}`);

  if (process.env.RENDER_EXTERNAL_URL) {
    setInterval(() => {
      const url = process.env.RENDER_EXTERNAL_URL + '/api/auth/check';
      fetch(url).catch(() => {});
    }, 10 * 60 * 1000);
  }
});
