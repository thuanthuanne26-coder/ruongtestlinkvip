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
const adminSessions = new Map();
const DAY = 24 * 60 * 60 * 1000;
const UNUSED_KEY_LIFETIME = 30 * DAY;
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
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

// ==============================
// LƯU VÀ ĐỌC DỮ LIỆU
// ==============================

function loadStore() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const data = JSON.parse(
        fs.readFileSync(DATA_FILE, "utf8")
      );

      return {
        keys: Array.isArray(data.keys) ? data.keys : [],
        watchList: Array.isArray(data.watchList) ? data.watchList : [],
        rooms: Array.isArray(data.rooms) ? data.rooms : [],
        stats: data.stats || {
          totalChest: 0,
          waiting: 0,
          speedPerMin: 0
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
// BẢO MẬT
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
  // Hỗ trợ phiên đăng nhập Admin
  if (getAdminSession(req)) {
    return next();
  }

  // Giữ tương thích với cách xác thực Termux cũ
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
// KIỂM TRA KEY HẾT HẠN
// ==============================
// ==============================
// ĐĂNG NHẬP ADMIN
// ==============================

app.post("/internal/admin/login", (req, res) => {
    const supplied = String((req.body && req.body.secret) || "");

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
// ĐĂNG XUẤT ADMIN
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
function cleanExpiredKeys() {
  const now = Date.now();
  const before = store.keys.length;

  store.keys = store.keys.filter(key => {
    // KEY đã kích hoạt
    if (
      key.used === true ||
      key.lastActivatedAt ||
      key.activatedAt
    ) {
      return Boolean(key.expiresAt) &&
        now < key.expiresAt;
    }

    // KEY chưa kích hoạt: tối đa 30 ngày
    const deadline = key.activationDeadlineAt ||
      ((key.createdAt || now) + UNUSED_KEY_LIFETIME);

    return now < deadline;
  });

  if (store.keys.length !== before) {
    saveStore();
  }
}

// ==============================
// KIỂM TRA VIP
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
// TẠO MÃ KEY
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
  } while (
    store.keys.some(key => key.code === code)
  );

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
// KÍCH HOẠT KEY - CHỈ MỘT LẦN
// ==============================

app.post("/api/key/activate", (req, res) => {
  cleanExpiredKeys();

  const code = String(req.body.code || "")
    .trim()
    .toUpperCase();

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

  if (
    ![60 * 60 * 1000, DAY].includes(durationMs)
  ) {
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

app.get("/api/rooms", requireValidKey, (req, res) => {
  const rooms = store.rooms
    .filter(room => room.status === "LIVE")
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
  const username = String(req.body.username || "")
    .trim()
    .replace(/^@/, "")
    .toLowerCase();

  if (!/^[a-zA-Z0-9._]{2,24}$/.test(username)) {
    return res.status(400).json({
      ok: false,
      error: "Tên TikTok không hợp lệ"
    });
  }

  if (
    store.watchList.some(
      item => item.username === username
    )
  ) {
    return res.status(409).json({
      ok: false,
      error: "Tài khoản đã có trong danh sách"
    });
  }

  if (store.watchList.length >= 20) {
    return res.status(400).json({
      ok: false,
      error: "Tối đa 20 tài khoản"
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
// NHẬN DỮ LIỆU LIVE TỪ WORKER
// ==============================

app.post("/api/rooms/ingest", (req, res) => {
  const supplied = req.headers["x-ingest-secret"] || "";

  if (
    !INGEST_SECRET ||
    !timingSafeEqual(supplied, INGEST_SECRET)
  ) {
    return res.status(401).json({
      ok: false,
      error: "Không có quyền gửi dữ liệu"
    });
  }

  const room = req.body;

  if (
    !room ||
    typeof room !== "object" ||
    !room.username
  ) {
    return res.status(400).json({
      ok: false,
      error: "Dữ liệu không hợp lệ"
    });
  }

  const username = String(room.username)
    .replace(/^@/, "")
    .toLowerCase();

  const item = {
    id: crypto.randomUUID(),
    username,
    status: "LIVE",
    chestType: String(room.chestType || "unknown"),
    chestCount: Number(room.chestCount || 0),
    updatedAt: Date.now()
  };

  store.rooms.unshift(item);
  store.rooms = store.rooms.slice(0, 100);

  store.stats.totalChest += item.chestCount;

  saveStore();

  res.json({
    ok: true,
    room: item
  });
});

// ==============================
// TẠO KEY VIP - 1 GIỜ / 1 NGÀY
// ==============================

app.post("/internal/keys/create", requireAdmin, (req, res) => {
  cleanExpiredKeys();

  const type = String(req.body.type || "")
    .trim()
    .toLowerCase();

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
// TỰ ĐỘNG KIỂM TRA KEY MỖI PHÚT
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
// TRANG GỐC
// ==============================

app.get("/", (req, res) => {
  res.send("LIVE BOTS backend is running.");
});

// ==============================
// KHỞI ĐỘNG SERVER
// ==============================

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log(
    `LIVE BOTS đang chạy tại cổng ${PORT}`
  );
});
