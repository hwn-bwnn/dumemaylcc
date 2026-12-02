import fastify from "fastify";
import cors from "@fastify/cors";
import fastifyStatic from "@fastify/static";
import fetch from "node-fetch";
import fs from "fs";
import path from "path";
import crypto from "crypto";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ==================== CẤU HÌNH ====================
const PORT = process.env.PORT || 3000;
const MIN_SESSIONS = 5;
const KEYS_FILE = path.join(__dirname, "keys.json");

// Mật khẩu admin khó (có thể ghi đè bằng biến môi trường ADMIN_PASSWORD)
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "D3tR!x#984@Gb$2026*Z9";
const ADMIN_SALT = crypto.randomBytes(16).toString("hex");
const ADMIN_PASS_HASH = crypto.scryptSync(ADMIN_PASSWORD, ADMIN_SALT, 64);
const ADMIN_SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const adminTokens = new Map();

const API_URL_HU  = "https://wtx.tele68.com/v1/tx/lite-sessions?cp=R&cl=R&pf=web&at=83991213bfd4c554dc94bcd98979bdc5";
const API_URL_MD5 = "https://wtxmd52.tele68.com/v1/txmd5/sessions";

const PACKAGES = {
  "12h":      { label: "12h / 15k",        price: "15k",  durationMs: 12 * 60 * 60 * 1000 },
  "1d":       { label: "1d / 25k",         price: "25k",  durationMs: 24 * 60 * 60 * 1000 },
  "3d":       { label: "3d / 50k",         price: "50k",  durationMs: 3 * 24 * 60 * 60 * 1000 },
  "7d":       { label: "7d / 100k",        price: "100k", durationMs: 7 * 24 * 60 * 60 * 1000 },
  "vinhvien": { label: "Vĩnh viễn / 350k", price: "350k", durationMs: null }
};

/* ================================================================
 *  XÁC THỰC ADMIN
 * ================================================================ */
function verifyAdminPassword(inputPass) {
  if (typeof inputPass !== "string" || inputPass.length === 0) return false;
  const derived = crypto.scryptSync(inputPass, ADMIN_SALT, 64);
  return crypto.timingSafeEqual(derived, ADMIN_PASS_HASH);
}

function createAdminToken() {
  const token = crypto.randomBytes(32).toString("hex");
  const expiresAt = Date.now() + ADMIN_SESSION_TTL_MS;
  adminTokens.set(token, expiresAt);
  return { token, expiresAt };
}

function isAdminTokenValid(token) {
  if (!token || typeof token !== "string") return false;
  const exp = adminTokens.get(token);
  if (!exp) return false;
  if (exp <= Date.now()) {
    adminTokens.delete(token);
    return false;
  }
  return true;
}

async function requireAdminAuth(request, reply) {
  const authHeader = request.headers["authorization"] || "";
  const bearer = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  const token = request.headers["x-admin-token"] || bearer;
  if (!isAdminTokenValid(token)) {
    return reply.status(401).send({ error: "Chưa xác thực admin hoặc phiên đã hết hạn." });
  }
}

/* ================================================================
 *  QUẢN LÝ KEY (TẠO, KÍCH HOẠT 1 THIẾT BỊ, TỰ ĐỘNG XOÁ KHI HẾT HẠN)
 * ================================================================ */
let keysStore = [];

function loadKeysFromDisk() {
  try {
    if (fs.existsSync(KEYS_FILE)) {
      const raw = fs.readFileSync(KEYS_FILE, "utf8");
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        keysStore = parsed;
      }
    }
  } catch (e) {
    console.error("❌ Lỗi đọc keys.json:", e.message);
    keysStore = [];
  }
}

function saveKeysToDisk() {
  try {
    fs.writeFileSync(KEYS_FILE, JSON.stringify(keysStore, null, 2), "utf8");
  } catch (e) {
    console.error("❌ Lỗi ghi keys.json:", e.message);
  }
}

function randomSeg3() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let out = "";
  const bytes = crypto.randomBytes(3);
  for (let i = 0; i < 3; i++) {
    out += chars[bytes[i] % chars.length];
  }
  return out;
}

function generateUniqueKeyCode() {
  let code = "";
  do {
    code = `Detrix-${randomSeg3()}-${randomSeg3()}-${randomSeg3()}`;
  } while (keysStore.some(k => k.key === code));
  return code;
}

function purgeExpiredKeys() {
  const now = Date.now();
  const before = keysStore.length;
  keysStore = keysStore.filter(item => {
    if (!item.expiresAt) return true;
    return item.expiresAt > now;
  });
  if (keysStore.length !== before) {
    saveKeysToDisk();
  }
}

function createKeys(pkgId, count = 1) {
  purgeExpiredKeys();
  const pkg = PACKAGES[pkgId];
  if (!pkg) return null;

  const qty = Math.min(Math.max(parseInt(count, 10) || 1, 1), 50);
  const created = [];
  const now = Date.now();

  for (let i = 0; i < qty; i++) {
    const entry = {
      key: generateUniqueKeyCode(),
      pkg: pkgId,
      pkgLabel: pkg.label,
      durationMs: pkg.durationMs,
      createdAt: now,
      activatedAt: null,
      expiresAt: null,
      deviceId: null
    };
    keysStore.unshift(entry);
    created.push(entry);
  }

  saveKeysToDisk();
  return created;
}

function verifyOrActivateKey(keyCode, deviceId) {
  purgeExpiredKeys();
  const cleanKey = String(keyCode || "").trim();
  const cleanDev = String(deviceId || "").trim();

  if (!cleanKey || !cleanDev) {
    return { valid: false, reason: "Thiếu mã key hoặc ID thiết bị." };
  }

  const idx = keysStore.findIndex(k => k.key === cleanKey);
  if (idx === -1) {
    return { valid: false, reason: "Key không tồn tại hoặc đã hết hạn / bị xoá." };
  }

  const item = keysStore[idx];
  const now = Date.now();

  if (item.expiresAt && item.expiresAt <= now) {
    keysStore.splice(idx, 1);
    saveKeysToDisk();
    return { valid: false, reason: "Key đã hết hạn và đã bị xoá." };
  }

  if (!item.deviceId) {
    item.deviceId = cleanDev;
    item.activatedAt = now;
    item.expiresAt = item.durationMs ? now + item.durationMs : null;
    saveKeysToDisk();
  } else if (item.deviceId !== cleanDev) {
    return { valid: false, reason: "Key này đã được kích hoạt trên thiết bị khác (chỉ dùng 1 thiết bị)." };
  }

  const remainingMs = item.expiresAt ? Math.max(0, item.expiresAt - now) : null;
  const remainingHours = remainingMs !== null ? Number((remainingMs / (1000 * 60 * 60)).toFixed(2)) : null;

  return {
    valid: true,
    key: item.key,
    pkg: item.pkg,
    pkgLabel: item.pkgLabel,
    deviceId: item.deviceId,
    expiresAt: item.expiresAt,
    remainingMs,
    remainingHours
  };
}

function getKeysSummaryForAdmin() {
  purgeExpiredKeys();
  const now = Date.now();

  const unused = [];
  const used = [];

  for (const item of keysStore) {
    if (!item.deviceId) {
      unused.push({
        key: item.key,
        pkg: item.pkg,
        pkgLabel: item.pkgLabel,
        createdAt: item.createdAt
      });
    } else {
      const isPermanent = !item.expiresAt;
      const remMs = isPermanent ? null : Math.max(0, item.expiresAt - now);
      const remHours = isPermanent ? null : Number((remMs / (1000 * 60 * 60)).toFixed(2));
      used.push({
        key: item.key,
        pkg: item.pkg,
        pkgLabel: item.pkgLabel,
        deviceId: item.deviceId,
        activatedAt: item.activatedAt,
        expiresAt: item.expiresAt,
        isPermanent,
        remainingMs: remMs,
        remainingHours: remHours
      });
    }
  }

  return { unused, used };
}

function deleteKeyByCode(keyCode) {
  purgeExpiredKeys();
  const cleanKey = String(keyCode || "").trim();
  const before = keysStore.length;
  keysStore = keysStore.filter(k => k.key !== cleanKey);
  if (keysStore.length !== before) {
    saveKeysToDisk();
    return true;
  }
  return false;
}
/* ================================================================
 *  BẢNG MẪU CẦU & THUẬT TOÁN ENSEMBLE 4 EXPERT
 * ================================================================ */
const PATTERN_TABLE = {
  "3":         [ 0.60, "THEO"],
  "4":         [ 1.76, "THEO"],
  "5":         [ 3.87, "THEO"],
  "6":         [ 4.08, "DAO" ],
  "7":         [ 1.87, "THEO"],

  "1-1":       [ 0.83, "DAO" ],
  "1-2":       [ 0.07, "THEO"],
  "2-1":       [ 0.06, "DAO" ],
  "2-2":       [ 4.90, "DAO" ],
  "1-3":       [ 0.12, "THEO"],
  "3-1":       [ 0.00, "THEO"],
  "3-2":       [ 4.05, "THEO"],
  "2-3":       [ 1.42, "THEO"],
  "4-1":       [ 1.17, "THEO"],
  "1-4":       [ 1.32, "DAO" ],
  "4-2":       [ 3.04, "DAO" ],
  "3-3":       [ 0.00, "THEO"],

  "1-1-1":     [ 1.15, "THEO"],
  "2-1-1":     [ 2.38, "DAO" ],
  "1-1-2":     [ 0.22, "THEO"],
  "1-2-1":     [ 0.82, "THEO"],
  "2-2-1":     [ 1.03, "DAO" ],
  "1-1-3":     [ 0.18, "DAO" ],
  "1-2-2":     [ 5.06, "DAO" ],
  "1-3-1":     [ 3.79, "THEO"],
  "2-1-2":     [ 1.92, "DAO" ],
  "3-1-1":     [ 3.67, "DAO" ],
  "2-2-2":     [ 2.36, "DAO" ],
  "1-3-2":     [ 7.81, "THEO"],
  "1-1-4":     [ 1.87, "THEO"],
  "1-4-1":     [ 2.69, "THEO"],
  "1-1-2-2":   [ 2.15, "DAO" ],
  "1-1-1-3":   [ 1.89, "THEO"],

  "1-1-1-1":   [ 2.66, "THEO"],
  "2-1-1-1":   [ 2.31, "DAO" ],
  "1-1-1-2":   [ 1.44, "DAO" ],
  "1-1-2-1":   [ 0.36, "DAO" ],
  "1-2-1-1":   [ 3.85, "DAO" ],
  "2-2-1-1":   [ 4.04, "DAO" ],
  "2-1-1-1-1": [ 2.28, "THEO"],
  "1-2-2-1":   [ 1.02, "THEO"],
  "3-1-1-1":   [ 1.60, "DAO" ],
  "2-1-2-1":   [ 0.81, "THEO"],
  "2-1-1-2":   [ 1.63, "THEO"],

  "1-1-1-1-1": [ 2.16, "THEO"],
  "1-1-1-2-1": [ 0.78, "THEO"],
  "1-2-1-1-1": [ 2.11, "DAO" ],
  "1-1-2-1-1": [ 2.94, "DAO" ],
  "1-1-1-1-2": [ 0.27, "DAO" ],
};

function normSide(r) {
  if (r == null) return null;
  const s = String(r).toUpperCase();
  if (s === 'TAI' || s === 'TÀI' || s === 'T') return 'TAI';
  if (s === 'XIU' || s === 'XỈU' || s === 'X') return 'XIU';
  return null;
}
const labelSide = s => s === 'TAI' ? 'TÀI' : 'XỈU';
const opposite  = s => s === 'TAI' ? 'XIU' : 'TAI';

function judge(predict, actual) {
  const p = normSide(predict);
  const a = normSide(actual);
  if (!p || !a) return null;
  return p === a;
}

function splitBlocks(seq) {
  const blocks = [];
  let cur = 1;
  for (let i = 1; i < seq.length; i++) {
    if (seq[i] === seq[i - 1]) cur++;
    else { blocks.push(cur); cur = 1; }
  }
  blocks.push(cur);
  return { blocks, lastSide: seq[seq.length - 1] };
}

function matchPattern(blocks, pattern) {
  const k = pattern.length;
  if (blocks.length < k) return null;
  const r = blocks[blocks.length - 1];
  const ak = pattern[k - 1];
  if (r > ak) return null;
  for (let i = 0; i < k - 1; i++) {
    if (blocks[blocks.length - 1 - (k - 1 - i)] !== pattern[i]) return null;
  }
  return { prediction: r < ak ? "keep" : "flip" };
}

function expertPattern(sessions) {
  const seq = sessions.map(x => (normSide(x.result) === "TAI" ? "B" : "T"));
  const { blocks, lastSide } = splitBlocks(seq);
  const lastResult = lastSide === "B" ? "TAI" : "XIU";
  const opp        = opposite(lastResult);
  const streak     = blocks[blocks.length - 1];

  let scoreT = 0, scoreX = 0;
  const matched = [];
  const addVote = (side, w) => { if (side === "TAI") scoreT += w; else scoreX += w; };

  for (const [key, [weight, duDoan]] of Object.entries(PATTERN_TABLE)) {
    if (weight <= 0) continue;
    const pattern = key.split("-").map(Number);

    if (pattern.length === 1) {
      const n = pattern[0];
      if (n >= 3 && n <= 6 && streak === n) {
        const vote  = duDoan === "THEO" ? "keep" : "flip";
        const decay = streak >= 5 ? 0.7 : 1.0;
        const w     = weight * decay;
        if (vote === "keep") { addVote(lastResult, w); matched.push({ name: `bệt-${n}`, weight: w, vote: "keep" }); }
        else                 { addVote(opp,        w); matched.push({ name: `bệt-${n}`, weight: w, vote: "flip" }); }
      }
      continue;
    }

    const m = matchPattern(blocks, pattern);
    if (!m) continue;

    const vote = duDoan === "THEO" ? "keep" : "flip";
    const lengthBoost = 1 + (pattern.length - 2) * 0.1;
    const w = weight * lengthBoost;

    if (vote === "keep") { addVote(lastResult, w); matched.push({ name: key, weight: w, vote: "keep" }); }
    else                 { addVote(opp,        w); matched.push({ name: key, weight: w, vote: "flip" }); }
  }

  return { scoreT, scoreX, matched };
}

function expertMarkov(sessions, window = 50) {
  const seq = sessions.slice(-window).map(x => normSide(x.result));
  if (seq.length < 2) return { scoreT: 0, scoreX: 0, matched: [] };

  let tt = 0, tx = 0, xt = 0, xx = 0;
  for (let i = 1; i < seq.length; i++) {
    const a = seq[i - 1], b = seq[i];
    if (a === 'TAI' && b === 'TAI') tt++;
    else if (a === 'TAI' && b === 'XIU') tx++;
    else if (a === 'XIU' && b === 'TAI') xt++;
    else if (a === 'XIU' && b === 'XIU') xx++;
  }

  const last = seq[seq.length - 1];
  const totalFromLast = last === 'TAI' ? (tt + tx) : (xt + xx);
  if (totalFromLast < 5) return { scoreT: 0, scoreX: 0, matched: [] };

  let pTai, pXiu;
  if (last === 'TAI') { pTai = tt / totalFromLast; pXiu = tx / totalFromLast; }
  else                { pTai = xt / totalFromLast; pXiu = xx / totalFromLast; }

  const W = 1.2;
  return {
    scoreT: pTai * W,
    scoreX: pXiu * W,
    matched: [{ name: `markov(${last}→)`, weight: W, pTai, pXiu }]
  };
}

function expertStreak(sessions) {
  const seq = sessions.map(x => normSide(x.result));
  if (seq.length < 5) return { scoreT: 0, scoreX: 0, matched: [] };

  let streak = 1;
  for (let i = seq.length - 1; i > 0; i--) {
    if (seq[i] === seq[i - 1]) streak++;
    else break;
  }

  if (streak < 3) return { scoreT: 0, scoreX: 0, matched: [] };

  const last = seq[seq.length - 1];
  const flipProb = 1 / (1 + Math.exp(-(streak - 4.5) * 0.8));
  const W = 1.5;

  const side = flipProb > 0.5 ? opposite(last) : last;
  const conf = Math.abs(flipProb - 0.5) * 2;

  return {
    scoreT: side === 'TAI' ? conf * W : 0,
    scoreX: side === 'XIU' ? conf * W : 0,
    matched: [{ name: `streak-${streak}`, weight: conf * W, flipProb, side }]
  };
}

function expertMomentum(sessions, window = 10) {
  const seq = sessions.slice(-window).map(x => normSide(x.result));
  if (seq.length < window) return { scoreT: 0, scoreX: 0, matched: [] };

  const t = seq.filter(x => x === 'TAI').length;
  const x = seq.filter(x => x === 'XIU').length;
  const bias = (t - x) / window;

  if (Math.abs(bias) < 0.2) return { scoreT: 0, scoreX: 0, matched: [] };

  const W = 0.8;
  const conf = Math.abs(bias);
  return {
    scoreT: bias > 0 ? conf * W : 0,
    scoreX: bias < 0 ? conf * W : 0,
    matched: [{ name: `momentum-${window}`, weight: conf * W, bias }]
  };
}

function calibrate(diff, total, streak) {
  if (total < 1e-9) return 0.5;
  const raw = diff / total;
  let conf = 0.5 + raw * 0.45;
  if (streak >= 6) conf = Math.max(conf, 0.92);
  return Math.min(conf, 1.0);
}

function predict(sessions) {
  if (sessions.length < MIN_SESSIONS) {
    return {
      prediction: "TAI",
      confidence: 0.5,
      matchedPatterns: [],
      reason: "Không đủ dữ liệu"
    };
  }

  const seq = sessions.map(x => normSide(x.result));
  let streak = 1;
  for (let i = seq.length - 1; i > 0; i--) {
    if (seq[i] === seq[i - 1]) streak++;
    else break;
  }
  const lastSide = seq[seq.length - 1];

  if (streak >= 7) {
    return {
      prediction: lastSide,
      confidence: 1.0,
      matchedPatterns: [{ name: `bệt-${streak}`, weight: null, vote: "keep" }],
      reason: `bệt cực dài (${streak}) — theo kết quả cũ`
    };
  }

  const e1 = expertPattern(sessions);
  const e2 = expertMarkov(sessions, 50);
  const e3 = expertStreak(sessions);
  const e4 = expertMomentum(sessions, 10);

  let scoreT = e1.scoreT + e2.scoreT + e3.scoreT + e4.scoreT;
  let scoreX = e1.scoreX + e2.scoreX + e3.scoreX + e4.scoreX;
  const matched = [...e1.matched, ...e2.matched, ...e3.matched, ...e4.matched];

  const total = scoreT + scoreX;

  if (total < 1e-9) {
    return {
      prediction: lastSide,
      confidence: 0.5,
      matchedPatterns: matched,
      reason: "Không có tín hiệu rõ — theo kết quả cũ"
    };
  }

  const diff = scoreT - scoreX;
  if (Math.abs(diff) < 0.08 * total) {
    const pred = streak >= 3 ? lastSide : opposite(lastSide);
    return {
      prediction: pred,
      confidence: 0.52,
      matchedPatterns: matched,
      reason: `Gần hòa (T=${scoreT.toFixed(2)}, X=${scoreX.toFixed(2)}) — tie-break streak`
    };
  }

  const prediction = diff > 0 ? "TAI" : "XIU";
  const confidence = calibrate(Math.abs(diff), total, streak);

  return {
    prediction,
    confidence,
    matchedPatterns: matched,
    reason: `T=${scoreT.toFixed(2)} | X=${scoreX.toFixed(2)} | ${matched.length} tín hiệu`
  };
}
function parseLinesHu(data) {
  if (!data || !Array.isArray(data.list)) return [];
  return data.list.map(item => ({
    session: item.id,
    dice: item.dices,
    score: item.point,
    result: item.point >= 11 ? 'TAI' : 'XIU'
  })).sort((a, b) => a.session - b.session);
}

function parseLinesMd5(data) {
  if (!data || !Array.isArray(data.list)) return [];
  return data.list.map(item => ({
    session: item.id,
    dice: item.dices,
    score: item.point,
    result: normSide(item.resultTruyenThong) || 'XIU'
  })).sort((a, b) => a.session - b.session);
}

let huHistory  = [];
let md5History = [];
let currentSessionIdHu  = null;
let currentSessionIdMd5 = null;

let huPredictionLog  = [];
let md5PredictionLog = [];

function recordPrediction(log, session, prediction) {
  if (log.find(p => p.session === session)) return;
  log.push({
    session,
    predict:    normSide(prediction.predict),
    confidence: prediction.confidence,
    reason:     prediction.reason,
    actual:     null,
    correct:    null
  });
  if (log.length > 500) log.splice(0, log.length - 500);
}

function verifyPredictions(log, history) {
  if (!history.length) return;
  const map = new Map(history.map(h => [h.session, normSide(h.result)]));

  for (const p of log) {
    if (!map.has(p.session)) continue;
    const actual = map.get(p.session);
    if (!actual) continue;

    p.actual  = actual;
    p.correct = judge(p.predict, actual);
  }
}

function cleanupOrphanLogs(log, history) {
  if (!history.length) return;
  const maxSession = history[0].session;
  const cutoff = maxSession - 300;
  for (let i = log.length - 1; i >= 0; i--) {
    if (log[i].actual === null && log[i].session < cutoff) {
      log.splice(i, 1);
    }
  }
}

async function fetchHuData() {
  try {
    const res = await fetch(API_URL_HU);
    const data = await res.json();
    const newHistory = parseLinesHu(data);
    if (newHistory.length === 0) return;

    const lastSession = newHistory.at(-1);

    if (!currentSessionIdHu) {
      huHistory = newHistory.slice().reverse();
      currentSessionIdHu = lastSession.session;
      console.log(`✅ [HŨ] Đã tải ${newHistory.length} phiên`);
    } else if (lastSession.session > currentSessionIdHu) {
      const newRecords = newHistory.filter(r => r.session > currentSessionIdHu);
      for (const r of newRecords) huHistory.unshift(r);
      if (huHistory.length > 1000) huHistory = huHistory.slice(0, 800);
      currentSessionIdHu = lastSession.session;
      if (newRecords.length > 0) console.log(`🆕 [HŨ] +${newRecords.length} phiên mới`);
    }

    verifyPredictions(huPredictionLog, huHistory);
    cleanupOrphanLogs(huPredictionLog, huHistory);
  } catch (e) {
    console.error(`❌ [HŨ] Lỗi:`, e.message);
  }
}

async function fetchMd5Data() {
  try {
    const res = await fetch(API_URL_MD5);
    const data = await res.json();
    const newHistory = parseLinesMd5(data);
    if (newHistory.length === 0) return;

    const lastSession = newHistory.at(-1);

    if (!currentSessionIdMd5) {
      md5History = newHistory.slice().reverse();
      currentSessionIdMd5 = lastSession.session;
      console.log(`✅ [MD5] Đã tải ${newHistory.length} phiên`);
    } else if (lastSession.session > currentSessionIdMd5) {
      const newRecords = newHistory.filter(r => r.session > currentSessionIdMd5);
      for (const r of newRecords) md5History.unshift(r);
      if (md5History.length > 1000) md5History = md5History.slice(0, 800);
      currentSessionIdMd5 = lastSession.session;
      if (newRecords.length > 0) console.log(`🆕 [MD5] +${newRecords.length} phiên mới`);
    }

    verifyPredictions(md5PredictionLog, md5History);
    cleanupOrphanLogs(md5PredictionLog, md5History);
  } catch (e) {
    console.error(`❌ [MD5] Lỗi:`, e.message);
  }
}

function buildResponse(history, gameName, log) {
  const chronological = [...history].reverse();
  const last = history[0];

  const result = predict(chronological);

  const targetSession = last.session + 1;
  const alreadyExists = history.some(h => h.session === targetSession);
  if (!alreadyExists) {
    recordPrediction(log, targetSession, {
      predict:    result.prediction,
      confidence: Math.round(result.confidence * 100),
      reason:     result.reason
    });
  }

  return {
    "game":           gameName,
    "Phien Truoc":    last.session,
    "Xuc Xac":        `${last.dice[0]}; ${last.dice[1]}; ${last.dice[2]}`,
    "Ket Qua":        labelSide(normSide(last.result)),
    "Phien Hien Tai": targetSession,
    "Du Doan":        labelSide(result.prediction),
    "Ti Le":          `${Math.round(result.confidence * 100)}%`
  };
}

function buildHistoryReport(log, limit = 30) {
  const finished = log
    .filter(p => p.actual !== null && p.correct !== null)
    .sort((a, b) => b.session - a.session)
    .slice(0, limit);

  const total = finished.length;
  const dung  = finished.filter(p => p.correct === true).length;
  const sai   = finished.filter(p => p.correct === false).length;

  const history = finished.map(p => ({
    "Phien Du Doan": p.session,
    "Ket Qua":       labelSide(normSide(p.actual)),
    "Nhan Xet":      p.correct === true ? 'Đúng✅' : 'Sai❌'
  }));

  return {
    history,
    thong_ke: {
      tong:  total,
      dung,
      sai,
      ti_le: total > 0 ? `${(dung / total * 100).toFixed(1)}%` : '0%'
    }
  };
}
/* ================================================================
 *  FASTIFY SERVER
 * ================================================================ */
loadKeysFromDisk();
purgeExpiredKeys();

const app = fastify({ logger: false });
await app.register(cors, { origin: "*" });
await app.register(fastifyStatic, {
  root: __dirname,
  serve: false
});

async function requireValidKey(request, reply) {
  const key = request.headers["x-detrix-key"] || request.query.key;
  const deviceId = request.headers["x-device-id"] || request.query.deviceId;
  const check = verifyOrActivateKey(key, deviceId);
  if (!check.valid) {
    return reply.status(401).send({
      error: check.reason || "Key không hợp lệ hoặc đã hết hạn."
    });
  }
}

/* ---------- ROUTE GIAO DIỆN ---------- */
app.get("/", async (request, reply) => {
  return reply.type("text/html; charset=utf-8").send(
    fs.readFileSync(path.join(__dirname, "ccccc.html"), "utf8")
  );
});

app.get("/admin-giabao@153-923-cvc", async (request, reply) => {
  return reply.type("text/html; charset=utf-8").send(
    fs.readFileSync(path.join(__dirname, "admin.html"), "utf8")
  );
});

/* ---------- ROUTE ĐĂNG NHẬP ADMIN ---------- */
app.post("/api/admin/login", async (request, reply) => {
  const { password } = request.body || {};
  if (!verifyAdminPassword(password)) {
    return reply.status(401).send({ ok: false, error: "Mật khẩu admin không chính xác." });
  }
  const session = createAdminToken();
  return { ok: true, token: session.token, expiresAt: session.expiresAt };
});

app.get("/api/admin/session", { preHandler: requireAdminAuth }, async () => {
  return { ok: true };
});

/* ---------- ROUTE API KEY & ADMIN (YÊU CẦU ADMIN TOKEN) ---------- */
app.post("/api/key/verify", async (request) => {
  const { key, deviceId } = request.body || {};
  return verifyOrActivateKey(key, deviceId);
});

app.get("/api/admin/keys", { preHandler: requireAdminAuth }, async () => {
  return getKeysSummaryForAdmin();
});

app.post("/api/admin/keys/create", { preHandler: requireAdminAuth }, async (request, reply) => {
  const { pkg, count } = request.body || {};
  const created = createKeys(pkg, count);
  if (!created) {
    return reply.status(400).send({
      error: "Gói không hợp lệ. Chọn một trong: 12h, 1d, 3d, 7d, vinhvien"
    });
  }
  return { ok: true, created };
});

app.delete("/api/admin/keys/:code", { preHandler: requireAdminAuth }, async (request, reply) => {
  const { code } = request.params || {};
  const deleted = deleteKeyByCode(decodeURIComponent(code));
  if (!deleted) {
    return reply.status(404).send({ ok: false, error: "Không tìm thấy key." });
  }
  return { ok: true, deletedKey: decodeURIComponent(code) };
});

/* ================================================================
 *  HŨ — DỰ ĐOÁN (YÊU CẦU KEY HỢP LỆ)
 * ================================================================ */
app.get("/api/taixiu/lc79", { preHandler: requireValidKey }, async (request, reply) => {
  if (huHistory.length < MIN_SESSIONS) {
    return reply.status(503).send({
      error: "Đang phân tích dữ liệu HŨ, vui lòng chờ...",
      need: `Cần ít nhất ${MIN_SESSIONS} phiên`,
      current: huHistory.length
    });
  }
  return buildResponse(huHistory, "HŨ", huPredictionLog);
});

/* ================================================================
 *  MD5 — DỰ ĐOÁN (YÊU CẦU KEY HỢP LỆ)
 * ================================================================ */
app.get("/api/md5/lc79", { preHandler: requireValidKey }, async (request, reply) => {
  if (md5History.length < MIN_SESSIONS) {
    return reply.status(503).send({
      error: "Đang phân tích dữ liệu MD5, vui lòng chờ...",
      need: `Cần ít nhất ${MIN_SESSIONS} phiên`,
      current: md5History.length
    });
  }
  return buildResponse(md5History, "MD5", md5PredictionLog);
});

/* ================================================================
 *  HISTORY DỰ ĐOÁN (YÊU CẦU KEY HỢP LỆ)
 * ================================================================ */
app.get("/api/taixiu/lc79/prediction-history", { preHandler: requireValidKey }, async (request) => {
  const limit = Math.min(parseInt(request.query.limit) || 30, 200);
  return buildHistoryReport(huPredictionLog, limit);
});

app.get("/api/md5/lc79/prediction-history", { preHandler: requireValidKey }, async (request) => {
  const limit = Math.min(parseInt(request.query.limit) || 30, 200);
  return buildHistoryReport(md5PredictionLog, limit);
});

/* ================================================================
 *  START SERVER
 * ================================================================ */
const start = async () => {
  await Promise.all([fetchHuData(), fetchMd5Data()]);

  setInterval(fetchHuData, 5000);
  setInterval(fetchMd5Data, 5000);
  setInterval(purgeExpiredKeys, 15000);

  setInterval(() => {
    verifyPredictions(huPredictionLog, huHistory);
    verifyPredictions(md5PredictionLog, md5History);
  }, 3000);

  try {
    await app.listen({ port: PORT, host: "0.0.0.0" });
  } catch (err) {
    console.error("❌ Lỗi khởi động server:", err.message);
    process.exit(1);
  }

  console.log("\n╔══════════════════════════════════════════════════════════════╗");
  console.log("║  TÀI XỈU HŨ & MD5 — ENSEMBLE 4 EXPERT + DETRIX KEY SYSTEM  ║");
  console.log("╠══════════════════════════════════════════════════════════════╣");
  console.log(`║  🚀 Server port: ${PORT}`);
  console.log("║  🌐 Trang chính: / -> ccccc.html                             ║");
  console.log("║  🛡️ Admin:      /admin-giabao@153-923-cvc -> admin.html      ║");
  console.log("╚══════════════════════════════════════════════════════════════╝\n");
};

start();