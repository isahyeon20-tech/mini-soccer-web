const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { OAuth2Client } = require('google-auth-library');

const SECRET = process.env.JWT_SECRET || 'change-this-secret';
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const gClient = new OAuth2Client(GOOGLE_CLIENT_ID);

const db = new Database('game.db');
db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scores(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  my_goals INTEGER NOT NULL,
  cpu_goals INTEGER NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
`);
// 기존 DB 호환: google_id 컬럼이 없으면 추가
if (!db.prepare("PRAGMA table_info(users)").all().some(c => c.name === 'google_id')) {
  db.exec('ALTER TABLE users ADD COLUMN google_id TEXT');
  db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google ON users(google_id)');
}

const app = express();
app.use(express.json());

function auth(req, res, next) {
  try {
    req.user = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), SECRET);
    next();
  } catch { res.status(401).json({ error: '로그인이 필요합니다' }); }
}

function issueToken(u) {
  return { token: jwt.sign({ id: u.id, username: u.username }, SECRET, { expiresIn: '7d' }), username: u.username };
}

app.get('/api/config', (req, res) => res.json({ googleClientId: GOOGLE_CLIENT_ID }));

app.post('/api/register', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || password.length < 4)
    return res.status(400).json({ error: '아이디와 비밀번호(4자 이상)를 입력하세요' });
  try {
    db.prepare('INSERT INTO users(username,password) VALUES(?,?)').run(username, bcrypt.hashSync(password, 10));
    res.json({ ok: true });
  } catch { res.status(409).json({ error: '이미 존재하는 아이디입니다' }); }
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const u = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if (!u || !bcrypt.compareSync(password || '', u.password))
    return res.status(401).json({ error: '아이디 또는 비밀번호가 틀렸습니다' });
  res.json(issueToken(u));
});

// Google 로그인: 클라이언트가 보낸 ID 토큰을 서버에서 검증
app.post('/api/google', async (req, res) => {
  if (!GOOGLE_CLIENT_ID) return res.status(500).json({ error: '서버에 GOOGLE_CLIENT_ID가 설정되지 않았습니다' });
  try {
    const ticket = await gClient.verifyIdToken({ idToken: req.body.credential, audience: GOOGLE_CLIENT_ID });
    const p = ticket.getPayload();
    let u = db.prepare('SELECT * FROM users WHERE google_id=?').get(p.sub);
    if (!u) {
      const base = (p.name || (p.email || 'user').split('@')[0]).slice(0, 20);
      let name = base, n = 1;
      while (db.prepare('SELECT 1 FROM users WHERE username=?').get(name)) name = base + (++n);
      const randomPw = bcrypt.hashSync(crypto.randomBytes(32).toString('hex'), 10);
      const info = db.prepare('INSERT INTO users(username,password,google_id) VALUES(?,?,?)').run(name, randomPw, p.sub);
      u = { id: info.lastInsertRowid, username: name };
    }
    res.json(issueToken(u));
  } catch (e) {
    res.status(401).json({ error: 'Google 인증에 실패했습니다' });
  }
});

app.post('/api/scores', auth, (req, res) => {
  const { my, cpu } = req.body;
  db.prepare('INSERT INTO scores(user_id,my_goals,cpu_goals) VALUES(?,?,?)').run(req.user.id, +my || 0, +cpu || 0);
  res.json({ ok: true });
});

app.get('/api/scores/me', auth, (req, res) => {
  res.json(db.prepare('SELECT my_goals,cpu_goals,created_at FROM scores WHERE user_id=? ORDER BY id DESC LIMIT 20').all(req.user.id));
});

app.get('/api/ranking', (req, res) => {
  res.json(db.prepare(`
    SELECT u.username, COUNT(*) games, SUM(s.my_goals) goals,
           SUM(CASE WHEN s.my_goals>s.cpu_goals THEN 1 ELSE 0 END) wins
    FROM scores s JOIN users u ON u.id=s.user_id
    GROUP BY u.id ORDER BY wins DESC, goals DESC LIMIT 10`).all());
});

app.get('/api/feed', (req, res) => {
  res.json(db.prepare(`
    SELECT u.username, s.my_goals, s.cpu_goals, s.created_at
    FROM scores s JOIN users u ON u.id=s.user_id
    ORDER BY s.id DESC LIMIT 10`).all());
});

const PAGE = `<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">
<title>축구 게임</title>
<script src="https://accounts.google.com/gsi/client" async defer></script>
<style>
  * { box-sizing: border-box; touch-action: manipulation; }
  body { margin:0; font-family:sans-serif; background:#0b3d1e; color:#fff; text-align:center; }
  .box { max-width:480px; margin:0 auto; padding:12px; }
  input,button { font-size:16px; padding:10px; margin:4px; border-radius:8px; border:0; }
  input { width:70%; max-width:260px; }
  button { background:#ffd23f; font-weight:bold; }
  canvas { width:100%; max-width:480px; background:#2e8b3d; border:3px solid #fff; border-radius:8px; touch-action:none; }
  #game { display:none; }
  #gbtn { display:flex; justify-content:center; margin:10px 0; }
  .list { background:rgba(0,0,0,.35); border-radius:8px; padding:8px; margin:8px 0; text-align:left; font-size:14px; }
</style>
</head>
<body>
<div class="box">
  <h2>⚽ 축구 게임</h2>
  <div id="auth">
    <div id="gbtn"></div>
    <div>— 또는 —</div>
    <input id="user" placeholder="아이디"><br>
    <input id="pw" type="password" placeholder="비밀번호"><br>
    <button onclick="login()">로그인</button>
    <button onclick="register()">회원가입</button>
    <p id="msg"></p>
  </div>
  <div id="game">
    <div>👤 <span id="me"></span> <button onclick="logout()">로그아웃</button></div>
    <div id="score"></div>
    <canvas id="c" width="360" height="520"></canvas>
    <p>화면을 터치/드래그해서 이동 · 공에 닿으면 슛!</p>
    <button onclick="startGame()">새 경기 (60초)</button>
    <div class="list"><b>🏆 랭킹</b><div id="rank"></div></div>
    <div class="list"><b>🌐 최근 경기(다른 유저)</b><div id="feed"></div></div>
    <div class="list"><b>📒 내 기록</b><div id="mine"></div></div>
  </div>
</div>
<script>
var token = localStorage.getItem('token');
function $(id){ return document.getElementById(id); }
function esc(s){ return String(s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }

async function api(url, method, body) {
  var h = { 'Content-Type': 'application/json' };
  if (token) h.Authorization = 'Bearer ' + token;
  var r = await fetch(url, { method: method || 'GET', headers: h, body: body ? JSON.stringify(body) : undefined });
  var d = await r.json();
  if (!r.ok) throw new Error(d.error || '오류');
  return d;
}

function onLoggedIn(d) {
  token = d.token; localStorage.setItem('token', token); localStorage.setItem('name', d.username);
  showGame();
}

async function register() {
  try {
    await api('/api/register', 'POST', { username: $('user').value, password: $('pw').value });
    $('msg').textContent = '가입 완료! 로그인하세요.';
  } catch (e) { $('msg').textContent = e.message; }
}
async function login() {
  try {
    onLoggedIn(await api('/api/login', 'POST', { username: $('user').value, password: $('pw').value }));
  } catch (e) { $('msg').textContent = e.message; }
}
async function onGoogle(resp) {
  try {
    onLoggedIn(await api('/api/google', 'POST', { credential: resp.credential }));
  } catch (e) { $('msg').textContent = e.message; }
}
function logout() {
  localStorage.clear(); token = null;
  if (window.google && google.accounts) google.accounts.id.disableAutoSelect();
  location.reload();
}

async function initGoogle() {
  try {
    var cfg = await api('/api/config');
    if (!cfg.googleClientId) { $('gbtn').textContent = 'Google 로그인 미설정'; return; }
    var tries = 0;
    (function wait() {
      if (window.google && google.accounts && google.accounts.id) {
        google.accounts.id.initialize({ client_id: cfg.googleClientId, callback: onGoogle });
        google.accounts.id.renderButton($('gbtn'), { theme: 'filled_blue', size: 'large', text: 'signin_with', locale: 'ko' });
      } else if (tries++ < 50) setTimeout(wait, 100);
    })();
  } catch (e) {}
}

function showGame() {
  $('auth').style.display = 'none';
  $('game').style.display = 'block';
  $('me').textContent = localStorage.getItem('name');
  refresh(); startGame();
}

async function refresh() {
  try {
    var r = await api('/api/ranking');
    $('rank').innerHTML = r.map(function(x,i){ return (i+1)+'. '+esc(x.username)+' - '+x.wins+'승 / '+x.goals+'골'; }).join('<br>') || '없음';
    var f = await api('/api/feed');
    $('feed').innerHTML = f.map(function(x){ return esc(x.username)+': '+x.my_goals+':'+x.cpu_goals; }).join('<br>') || '없음';
    var m = await api('/api/scores/me');
    $('mine').innerHTML = m.map(function(x){ return esc(x.created_at)+' → '+x.my_goals+':'+x.cpu_goals; }).join('<br>') || '없음';
  } catch (e) {
    if (/로그인/.test(e.message)) logout();
  }
}

var cv = $('c'), ctx = cv.getContext('2d');
var W = cv.width, H = cv.height, goalW = 120;
var player, cpu, ball, my, cp, timeLeft, timer, raf, running = false;

function reset() {
  player = { x: W/2, y: H-80, r: 18 };
  cpu = { x: W/2, y: 80, r: 18 };
  ball = { x: W/2, y: H/2, r: 10, vx: 0, vy: 0 };
}

function startGame() {
  cancelAnimationFrame(raf); clearInterval(timer);
  my = 0; cp = 0; timeLeft = 60; running = true; reset(); updateScore();
  timer = setInterval(function(){ timeLeft--; updateScore(); if (timeLeft <= 0) endGame(); }, 1000);
  loop();
}

function updateScore() {
  $('score').textContent = '나 ' + my + ' : ' + cp + ' 컴퓨터  ⏱ ' + timeLeft + 's';
}

async function endGame() {
  running = false; clearInterval(timer);
  try { await api('/api/scores', 'POST', { my: my, cpu: cp }); } catch (e) {}
  refresh();
  alert('경기 종료! ' + my + ' : ' + cp);
}

function move(e) {
  e.preventDefault();
  var rect = cv.getBoundingClientRect();
  var t = e.touches ? e.touches[0] : e;
  player.x = (t.clientX - rect.left) * (W / rect.width);
  player.y = (t.clientY - rect.top) * (H / rect.height);
  player.x = Math.max(player.r, Math.min(W - player.r, player.x));
  player.y = Math.max(H/2, Math.min(H - player.r, player.y));
}
cv.addEventListener('touchstart', move, { passive: false });
cv.addEventListener('touchmove', move, { passive: false });
cv.addEventListener('mousemove', function(e){ if (e.buttons) move(e); });
cv.addEventListener('mousedown', move);

function hit(p) {
  var dx = ball.x - p.x, dy = ball.y - p.y, d = Math.hypot(dx, dy);
  if (d < p.r + ball.r) {
    var nx = dx/(d||1), ny = dy/(d||1);
    ball.vx = nx*8; ball.vy = ny*8;
    ball.x = p.x + nx*(p.r+ball.r);
    ball.y = p.y + ny*(p.r+ball.r);
  }
}

function update() {
  ball.x += ball.vx; ball.y += ball.vy;
  ball.vx *= 0.99; ball.vy *= 0.99;
  if (ball.x < ball.r || ball.x > W - ball.r) { ball.vx *= -1; ball.x = Math.max(ball.r, Math.min(W - ball.r, ball.x)); }
  var inGoal = Math.abs(ball.x - W/2) < goalW/2;
  if (ball.y < ball.r) {
    if (inGoal) { my++; updateScore(); reset(); return; }
    ball.vy *= -1; ball.y = ball.r;
  }
  if (ball.y > H - ball.r) {
    if (inGoal) { cp++; updateScore(); reset(); return; }
    ball.vy *= -1; ball.y = H - ball.r;
  }
  var tx = ball.y < H/2 ? ball.x : W/2;
  var ty = ball.y < H/2 ? ball.y - 20 : 80;
  cpu.x += Math.sign(tx - cpu.x) * Math.min(3, Math.abs(tx - cpu.x));
  cpu.y += Math.sign(ty - cpu.y) * Math.min(3, Math.abs(ty - cpu.y));
  cpu.y = Math.max(cpu.r, Math.min(H/2, cpu.y));
  hit(player); hit(cpu);
}

function circ(o, c) { ctx.fillStyle = c; ctx.beginPath(); ctx.arc(o.x, o.y, o.r, 0, 7); ctx.fill(); }
function draw() {
  ctx.fillStyle = '#2e8b3d'; ctx.fillRect(0, 0, W, H);
  ctx.strokeStyle = '#fff'; ctx.lineWidth = 2;
  ctx.beginPath(); ctx.moveTo(0, H/2); ctx.lineTo(W, H/2); ctx.stroke();
  ctx.beginPath(); ctx.arc(W/2, H/2, 40, 0, 7); ctx.stroke();
  ctx.fillStyle = '#fff';
  ctx.fillRect(W/2 - goalW/2, 0, goalW, 6);
  ctx.fillRect(W/2 - goalW/2, H - 6, goalW, 6);
  circ(player, '#3498db'); circ(cpu, '#e74c3c'); circ(ball, '#fff');
}

function loop() {
  if (!running) return;
  update(); draw();
  raf = requestAnimationFrame(loop);
}

if (token) showGame(); else initGoogle();
</script>
</body>
</html>`;

app.get('/', (req, res) => res.send(PAGE));

app.listen(process.env.PORT || 3000, () => console.log('http://localhost:3000'));
