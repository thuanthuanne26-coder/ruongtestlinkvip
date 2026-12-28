const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();

app.use(cors());
app.use(express.json({ limit: "1mb" }));

const DATA_DIR = path.join(__dirname, "data");
const DATA_FILE = path.join(DATA_DIR, "store.json");

const ADMIN_SECRET = process.env.ADMIN_SECRET || "";
const INGEST_SECRET = process.env.INGEST_SECRET || "";

const ADMIN_SESSION_TTL = 30 * 60 * 1000;
const UNUSED_KEY_LIFETIME = 30 * 24 * 60 * 60 * 1000;
const DAY = 24 * 60 * 60 * 1000;

const adminSessions = new Map();

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

// ==============================
// SO SÁNH SECRET AN TOÀN
// ==============================

function timingSafeEqual(a, b) {
  const valueA = Buffer.from(String(a));
  const valueB = Buffer.from(String(b));

  if (valueA.length !== valueB.length) {
    return false;
  }

  return crypto.timingSafeEqual(valueA, valueB);
}

// ==============================
// DỮ LIỆU
// ==============================

function loadStore() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const data = JSON.parse(
        fs.readFileSync(DATA_FILE, "utf8")
      );

      return {
        keys: Array.isArray(data.keys) ? data.keys : [],
        watchList: Array.isArray(data.watchList)
          ? data.watchList : [],
        rooms: Array.isArray(data.rooms)
          ? data.rooms : [],
        stats: {
          totalChest: Number(data.stats?.totalChest || 0),
          waiting: Number(data.stats?.waiting || 0),
          speedPerMin: Number(data.stats?.speedPerMin || 0)
        }
      };
    }
  } catch (error) {
    console.error("Lỗi đọc dữ liệu:", error.message);
  }

  return {
    keys: [],
    watchList: [],
    rooms: [],
    stats: {
      totalChest: 0,
      waiting: 0,
      speedPerMin: 0
    }
  };
}

let store = loadStore();

function saveStore() {
  const tempFile = DATA_FILE + ".tmp";

  fs.writeFileSync(
    tempFile,
    JSON.stringify(store, null, 2)
  );

  fs.renameSync(tempFile, DATA_FILE);
}

// ==============================
// KIỂM TRA USERNAME
// ==============================

function cleanUsername(value) {
  return String(value || "")
    .trim()
    .replace(/^@/, "")
    .toLowerCase();
}

function validUsername(username) {
  return /^[a-zA-Z0-9._]{2,24}$/.test(username);
}

// ==============================
// ADMIN SESSION
// ==============================

function getAdminSession(req) {
  const auth = String(req.headers.authorization || "");
  const match = auth.match(/^Bearer (.+)$/i);

  if (!match) return null;

  const token = match[1];
  const session = adminSessions.get(token);

  if (!session) return null;

  if (Date.now() >= session.expiresAt) {
    adminSessions.delete(token);
    return null;
  }

  return token;
}

function requireAdmin(req, res, next) {
  if (getAdminSession(req)) {
    return next();
  }

  const supplied = req.headers["x-admin-secret"] || "";

  if (
    ADMIN_SECRET &&
    timingSafeEqual(supplied, ADMIN_SECRET)
  ) {
    return next();
  }

  return res.status(401).json({
    ok: false,
    error: "Không có quyền quản trị"
  });
}

// ==============================
// WORKER AUTHENTICATION
// ==============================

function requireWorker(req, res, next) {
  if (!INGEST_SECRET) {
    return res.status(503).json({
      ok: false,
      error: "INGEST_SECRET chưa được cấu hình"
    });
  }

  const supplied = req.headers["x-ingest-secret"] || "";

  if (!timingSafeEqual(supplied, INGEST_SECRET)) {
    return res.status(401).json({
      ok: false,
      error: "Worker không có quyền truy cập"
    });
  }

  next();
}

// ==============================
// KIỂM TRA KEY HẾT HẠN
// ==============================

function cleanExpiredKeys() {
  const now = Date.now();
  const before = store.keys.length;

  store.keys = store.keys.filter(key => {
    if (
      key.used === true ||
      key.lastActivatedAt ||
      key.activatedAt
    ) {
      return Boolean(key.expiresAt) &&
        now < key.expiresAt;
    }

    const deadline = key.activationDeadlineAt ||
      ((key.createdAt || now) + UNUSED_KEY_LIFETIME);

    return now < deadline;
  });

  if (store.keys.length !== before) {
    saveStore();
  }
}

// ==============================
// KIỂM TRA KEY VIP
// ==============================

function requireValidKey(req, res, next) {
  cleanExpiredKeys();

  const code = String(
    req.headers["x-api-key"] || req.query.key || ""
  ).trim().toUpperCase();

  const key = store.keys.find(item =>
    item.code === code &&
    item.active &&
    (
      item.used === true ||
      Boolean(item.lastActivatedAt)
    ) &&
    item.expiresAt &&
    Date.now() < item.expiresAt
  );

  if (!key) {
    return res.status(401).json({
      ok: false,
      error: "KEY không hợp lệ hoặc đã hết hạn"
    });
  }

  req.vipKey = key;
  next();
}

// ==============================
// TẠO KEY
// ==============================

function generateKeyCode() {
  const part = () =>
    crypto.randomBytes(2).toString("hex").toUpperCase();

  return `VIP-${part()}-${part()}-${part()}-${part()}`;
}

function createUniqueKeyCode() {
  let code;

  do {
    code = generateKeyCode();
  } while (store.keys.some(key => key.code === code));

  return code;
}

// ==============================
// HEALTH CHECK
// ==============================

app.get("/api/health", (req, res) => {
  res.json({
    ok: true,
    service: "LIVE BOTS",
    time: new Date().toISOString()
  });
});

// ==============================
// ADMIN LOGIN
// ==============================

app.post("/internal/admin/login", (req, res) => {
  const supplied = String(
    (req.body && req.body.secret) || ""
  );

  if (
    !ADMIN_SECRET ||
    !timingSafeEqual(supplied, ADMIN_SECRET)
  ) {
    return res.status(401).json({
      ok: false,
      error: "Mật khẩu Admin không chính xác"
    });
  }

  const token = crypto.randomBytes(32).toString("hex");
  const expiresAt = Date.now() + ADMIN_SESSION_TTL;

  adminSessions.set(token, { expiresAt });

  res.json({
    ok: true,
    token,
    expiresAt
  });
});

// ==============================
// ADMIN LOGOUT
// ==============================

app.post("/internal/admin/logout", (req, res) => {
  const token = getAdminSession(req);

  if (token) {
    adminSessions.delete(token);
  }

  res.json({
    ok: true,
    message: "Đã đăng xuất"
  });
});

// ==============================
// KÍCH HOẠT KEY
// ==============================

app.post("/api/key/activate", (req, res) => {
  cleanExpiredKeys();

  const code = String(
    (req.body && req.body.code) || ""
  ).trim().toUpperCase();

  const key = store.keys.find(
    item => item.code === code
  );

  if (!key || !key.active) {
    return res.status(400).json({
      ok: false,
      error: "KEY không hợp lệ"
    });
  }

  if (
    key.used === true ||
    key.lastActivatedAt ||
    key.activatedAt
  ) {
    return res.status(400).json({
      ok: false,
      error: "KEY đã được sử dụng"
    });
  }

  const deadline = key.activationDeadlineAt ||
    ((key.createdAt || Date.now()) + UNUSED_KEY_LIFETIME);

  if (Date.now() >= deadline) {
    cleanExpiredKeys();

    return res.status(400).json({
      ok: false,
      error: "KEY đã quá hạn kích hoạt"
    });
  }

  const durationMs = Number(key.durationMs);

  if (![60 * 60 * 1000, DAY].includes(durationMs)) {
    return res.status(400).json({
      ok: false,
      error: "Loại KEY không hợp lệ"
    });
  }

  const now = Date.now();

  key.used = true;
  key.activatedAt = now;
  key.lastActivatedAt = now;
  key.expiresAt = now + durationMs;

  saveStore();

  res.json({
    ok: true,
    message: "Kích hoạt thành công",
    type: key.type,
    activatedAt: key.activatedAt,
    expiresAt: key.expiresAt
  });
});

// ==============================
// DANH SÁCH PHÒNG LIVE
// ==============================


function isHangingChest(type, category) {
  const t = String((type || "") + " " + (category || "")).toLowerCase();
  return t.includes("hanging") || t.includes("treo");
}
function isBag(type) {
  const t = String(type || "").toLowerCase();
  return t.includes("bag") || t.includes("túi") || t.includes("goody");
}
function isJunkGift(type) {
  const t = String(type || "").toLowerCase();
  return t.includes("like") || t.includes("heart") || t.includes("wizard") ||
         t.includes("snowy") || t.includes("ピンク") || t.includes("popular voice");
}

app.get("/api/rooms", requireValidKey, (req, res) => {
  const now = Date.now();
  const rooms = store.rooms
    .filter(room => room.status === "LIVE")
    .filter(room => !isJunkGift(room.chestType))
    .filter(room => {
      const exp = room.expiresAt || (room.updatedAt || now) + 90000;
      if (exp > now) return true;
      if (isHangingChest(room.chestType, room.category)) {
        const grace = room.graceUntil || exp + 60000;
        return grace > now;
      }
      return false;
    })
    .map(room => {
      const exp = room.expiresAt || (room.updatedAt || now) + 90000;
      let remain = Math.max(0, Math.floor((exp - now) / 1000));
      let plus = 0;
      if (remain === 0 && isHangingChest(room.chestType, room.category)) {
        const grace = room.graceUntil || exp + 60000;
        plus = Math.max(0, Math.floor((grace - now) / 1000));
      }
      return Object.assign({}, room, { remainSec: remain, plusSec: plus });
    })
    .slice(0, 10);

  res.json({
    ok: true,
    rooms,
    stats: store.stats,
    keyExpiresAt: req.vipKey.expiresAt
  });
});

// ==============================
// DANH SÁCH THEO DÕI
// ==============================

app.get("/api/watch", requireValidKey, (req, res) => {
  res.json({
    ok: true,
    users: store.watchList
  });
});

// ==============================
// THÊM TÀI KHOẢN
// ==============================

app.post("/api/watch", requireValidKey, (req, res) => {
  const username = cleanUsername(
    req.body && req.body.username
  );

  if (!validUsername(username)) {
    return res.status(400).json({
      ok: false,
      error: "Tên TikTok không hợp lệ"
    });
  }

  if (store.watchList.some(
    item => item.username === username
  )) {
    return res.status(409).json({
      ok: false,
      error: "Tài khoản đã có trong danh sách"
    });
  }

  if (store.watchList.length >= 500) {
    return res.status(400).json({
      ok: false,
      error: "Tối đa 200 tài khoản"
    });
  }

  const user = {
    id: crypto.randomUUID(),
    username,
    status: "OFFLIVE",
    updatedAt: Date.now()
  };

  store.watchList.push(user);
  saveStore();

  res.json({
    ok: true,
    user
  });
});

// ==============================
// XÓA TÀI KHOẢN
// ==============================

app.delete("/api/watch/:id", requireValidKey, (req, res) => {
  const before = store.watchList.length;

  store.watchList = store.watchList.filter(
    item => item.id !== req.params.id
  );

  if (before === store.watchList.length) {
    return res.status(404).json({
      ok: false,
      error: "Không tìm thấy tài khoản"
    });
  }

  saveStore();

  res.json({
    ok: true
  });
});

// ==============================
// XOÁ ROOM (dọn rác)
// ==============================

app.post("/internal/rooms/clear", requireWorker, (req, res) => {
  const before = store.rooms.length;
  store.rooms = [];
  saveStore();
  res.json({ ok: true, cleared: before });
});

// ==============================
// WORKER LẤY DANH SÁCH THEO DÕI
// ==============================

app.get("/internal/worker/watchlist", requireWorker, (req, res) => {
  res.json({
    ok: true,
    users: store.watchList.map(user => ({
      id: user.id,
      username: user.username
    }))
  });
});

// ==============================
// WORKER CẬP NHẬT LIVE / OFFLIVE
// ==============================

app.post("/internal/worker/status", requireWorker, (req, res) => {
  const username = cleanUsername(
    req.body && req.body.username
  );

  const status = String(
    (req.body && req.body.status) || ""
  ).toUpperCase();

  if (
    !validUsername(username) ||
    !["LIVE", "OFFLIVE"].includes(status)
  ) {
    return res.status(400).json({
      ok: false,
      error: "Dữ liệu không hợp lệ"
    });
  }

  const user = store.watchList.find(
    item => item.username === username
  );

  if (!user) {
    return res.status(404).json({
      ok: false,
      error: "Không tìm thấy tài khoản"
    });
  }

  const now = Date.now();

  user.status = status;
  user.updatedAt = now;
  user.lastCheck = now;

  if (typeof req.body.hasChest === "boolean") {
    user.hasChest = req.body.hasChest;
  }

  if (req.body.chestType !== undefined) {
    user.chestType = String(req.body.chestType).slice(0, 40);
  }

  if (status === "OFFLIVE") {
    store.rooms.forEach(room => {
      if (room.username === username) {
        room.status = "OFFLIVE";
        room.updatedAt = now;
      }
    });
  }

  saveStore();

  res.json({
    ok: true,
    user
  });
});

// ==============================
// WORKER NHẬN DỮ LIỆU RƯƠNG / TÚI
// ==============================

app.post("/api/rooms/ingest", requireWorker, (req, res) => {
  const room = req.body || {};
  const username = cleanUsername(room.username);

  if (!validUsername(username)) {
    return res.status(400).json({
      ok: false,
      error: "Username không hợp lệ"
    });
  }

  const chestCount = Number(room.chestCount || 0);

  if (
    !Number.isSafeInteger(chestCount) ||
    chestCount < 0 ||
    chestCount > 1000000
  ) {
    return res.status(400).json({
      ok: false,
      error: "Số lượng rương không hợp lệ"
    });
  }

  const now = Date.now();

  let item = store.rooms.find(
    r => r.username === username
  );

  const previousCount = item
    ? Number(item.chestCount || 0)
    : 0;

  const fields = {
    username,
    status: "LIVE",
    chestType: String(room.chestType || "unknown").slice(0, 40),
    category: String(room.category || "").slice(0, 20),
    chestCount,
    updatedAt: now,
    expiresAt: now + (Number(room.remainSec) > 0 ? Number(room.remainSec) * 1000 : 90000)
  };
  if (isHangingChest(fields.chestType, fields.category)) {
    fields.graceUntil = fields.expiresAt + 60000;
  }

  if (
    room.bagLevel !== undefined &&
    Number.isInteger(Number(room.bagLevel)) &&
    Number(room.bagLevel) >= 0 &&
    Number(room.bagLevel) <= 10
  ) {
    fields.bagLevel = Number(room.bagLevel);
  }

  if (room.ratio !== undefined) {
    fields.ratio = String(room.ratio).slice(0, 40);
  }

  if (room.box !== undefined) {
    fields.box = String(room.box).slice(0, 40);
  }
  if (room.people !== undefined) {
    fields.people = Number(room.people) || 0;
  }
  if (room.boxCurrent !== undefined) {
    fields.boxCurrent = Number(room.boxCurrent) || 0;
  }
  if (room.boxMax !== undefined) {
    fields.boxMax = Number(room.boxMax) || 0;
  }

  if (room.openedAtRemain !== undefined) {
    fields.openedAtRemain =
      String(room.openedAtRemain).slice(0, 40);
  }

  if (item) {
    Object.assign(item, fields);
  } else {
    item = {
      id: crypto.randomUUID(),
      ...fields
    };

    store.rooms.unshift(item);
  }

  store.rooms = store.rooms.slice(0, 100);

  store.stats.totalChest =
    Number(store.stats.totalChest || 0) +
    Math.max(0, chestCount - previousCount);

  const user = store.watchList.find(
    u => u.username === username
  );

  if (user) {
    user.status = "LIVE";
    user.hasChest = true;
    user.chestType = fields.chestType;
    user.lastCheck = now;
    user.updatedAt = now;
  }

  saveStore();

  res.json({
    ok: true,
    room: item
  });
});

// ==============================
// TẠO KEY VIP
// ==============================

app.post("/internal/keys/create", requireAdmin, (req, res) => {
  cleanExpiredKeys();

  const type = String(
    (req.body && req.body.type) || ""
  ).trim().toLowerCase();

  const durations = {
    "1h": {
      label: "1 giờ",
      durationMs: 60 * 60 * 1000
    },
    "1d": {
      label: "1 ngày",
      durationMs: DAY
    }
  };

  const selected = durations[type];

  if (!selected) {
    return res.status(400).json({
      ok: false,
      error: "Chỉ hỗ trợ KEY 1h hoặc 1d",
      allowedTypes: ["1h", "1d"]
    });
  }

  const now = Date.now();

  const key = {
    code: createUniqueKeyCode(),
    type,
    typeLabel: selected.label,
    durationMs: selected.durationMs,
    active: true,
    used: false,
    createdAt: now,
    activationDeadlineAt: now + UNUSED_KEY_LIFETIME,
    activatedAt: null,
    expiresAt: null
  };

  store.keys.push(key);
  saveStore();

  res.json({
    ok: true,
    message: "Tạo KEY thành công",
    key
  });
});

// ==============================
// XEM DANH SÁCH KEY
// ==============================

app.get("/internal/keys", requireAdmin, (req, res) => {
  cleanExpiredKeys();

  res.json({
    ok: true,
    keys: store.keys
  });
});

// ==============================
// XÓA KEY VIP
// ==============================

app.delete("/internal/keys/:code", requireAdmin, (req, res) => {
  const code = String(req.params.code || "")
    .trim()
    .toUpperCase();

  const index = store.keys.findIndex(
    key => key.code === code
  );

  if (index === -1) {
    return res.status(404).json({
      ok: false,
      error: "Không tìm thấy KEY"
    });
  }

  store.keys.splice(index, 1);
  saveStore();

  res.json({
    ok: true,
    message: "Đã xóa KEY thành công"
  });
});

// ==============================
// THỐNG KÊ QUẢN TRỊ
// ==============================

app.get("/internal/lookup", requireAdmin, (req, res) => {
  cleanExpiredKeys();

  res.json({
    ok: true,
    keys: store.keys.length,
    users: store.watchList.length,
    rooms: store.rooms.length
  });
});

// ==============================
// TỰ ĐỘNG DỌN KEY MỖI PHÚT
// ==============================

const cleanupTimer = setInterval(() => {
  try {
    cleanExpiredKeys();
  } catch (error) {
    console.error("Lỗi dọn KEY:", error.message);
  }
}, 60 * 1000);

if (cleanupTimer.unref) {
  cleanupTimer.unref();
}


// ==============================
// LẤY KEY MIỄN PHÍ (60s/lần theo IP)
// ==============================

const claimCooldown = new Map();

app.post("/api/key/claim", (req, res) => {
  cleanExpiredKeys();
  const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "local")
    .split(",")[0].trim();
  const now = Date.now();
  const last = claimCooldown.get(ip) || 0;
  const remain = 60000 - (now - last);
  if (remain > 0) {
    return res.status(429).json({
      ok: false,
      error: "Vui lòng chờ thêm " + Math.ceil(remain / 1000) + "s",
      remainMs: remain
    });
  }
  claimCooldown.set(ip, now);
  const dayMs = 24 * 60 * 60 * 1000;
  const key = {
    code: createUniqueKeyCode(),
    type: "1h",
    typeLabel: "1 giờ",
    durationMs: 60 * 60 * 1000,
    active: true,
    used: false,
    createdAt: now,
    activationDeadlineAt: now + dayMs,
    activatedAt: null,
    expiresAt: null
  };
  store.keys.push(key);
  saveStore();
  res.json({
    ok: true,
    message: "Lấy KEY thành công",
    key,
    hsdText: "1 ngày"
  });
});

// ==============================
// TRANG GỐC
// ==============================

app.get("/", (req, res) => {
  res.send("LIVE BOTS backend is running.");
});

// ==============================
// XỬ LÝ LỖI
// ==============================

app.use((err, req, res, next) => {
  console.error("SERVER ERROR:", err.message);

  res.status(500).json({
    ok: false,
    error: "Lỗi máy chủ"
  });
});

// ==============================
// KHỞI ĐỘNG
// ==============================

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log(`LIVE BOTS đang chạy tại cổng ${PORT}`);
});
