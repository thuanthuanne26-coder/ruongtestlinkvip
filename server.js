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

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function loadStore() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      return JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
    }
  } catch (error) {
    console.error("Lỗi đọc dữ liệu:", error.message);
  }

  return {
    keys: [],
    watchList: [],
    rooms: [],
    stats: { totalChest: 0, waiting: 0, speedPerMin: 0 }
  };
}

let store = loadStore();

function saveStore() {
  fs.writeFileSync(DATA_FILE, JSON.stringify(store, null, 2));
}

function timingSafeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function requireAdmin(req, res, next) {
  const supplied = req.headers["x-admin-secret"] || "";

  if (!ADMIN_SECRET || !timingSafeEqual(supplied, ADMIN_SECRET)) {
    return res.status(401).json({ ok: false, error: "Không có quyền quản trị" });
  }

  next();
}

function requireValidKey(req, res, next) {
  const code = String(req.headers["x-api-key"] || req.query.key || "")
    .trim().toUpperCase();

  const key = store.keys.find(item =>
    item.code === code &&
    item.active &&
    (!item.expiresAt || Date.now() < item.expiresAt)
  );

  if (!key) {
    return res.status(401).json({ ok: false, error: "KEY không hợp lệ hoặc đã hết hạn" });
  }

  req.vipKey = key;
  next();
}

function generateKeyCode() {
  const part = () => crypto.randomBytes(2).toString("hex").toUpperCase();
  return `VIP-${part()}-${part()}-${part()}-${part()}`;
}

app.get("/api/health", (req, res) => {
  res.json({ ok: true, service: "LIVE BOTS", time: new Date().toISOString() });
});

app.post("/api/key/activate", (req, res) => {
  const code = String(req.body.code || "").trim().toUpperCase();

  const key = store.keys.find(item =>
    item.code === code &&
    item.active &&
    (!item.expiresAt || Date.now() < item.expiresAt)
  );

  if (!key) {
    return res.status(400).json({ ok: false, error: "KEY không hợp lệ" });
  }

  key.lastActivatedAt = Date.now();
  saveStore();

  res.json({
    ok: true,
    message: "Kích hoạt thành công",
    expiresAt: key.expiresAt
  });
});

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

app.get("/api/watch", requireValidKey, (req, res) => {
  res.json({ ok: true, users: store.watchList });
});

app.post("/api/watch", requireValidKey, (req, res) => {
  const username = String(req.body.username || "")
    .trim()
    .replace(/^@/, "")
    .toLowerCase();

  if (!/^[a-zA-Z0-9._]{2,24}$/.test(username)) {
    return res.status(400).json({ ok: false, error: "Tên TikTok không hợp lệ" });
  }

  if (store.watchList.some(item => item.username === username)) {
    return res.status(409).json({ ok: false, error: "Tài khoản đã có trong danh sách" });
  }

  if (store.watchList.length >= 20) {
    return res.status(400).json({ ok: false, error: "Tối đa 20 tài khoản" });
  }

  const user = {
    id: crypto.randomUUID(),
    username,
    status: "OFFLIVE",
    updatedAt: Date.now()
  };

  store.watchList.push(user);
  saveStore();

  res.json({ ok: true, user });
});

app.delete("/api/watch/:id", requireValidKey, (req, res) => {
  const before = store.watchList.length;
  store.watchList = store.watchList.filter(item => item.id !== req.params.id);

  if (before === store.watchList.length) {
    return res.status(404).json({ ok: false, error: "Không tìm thấy tài khoản" });
  }

  saveStore();
  res.json({ ok: true });
});

app.post("/api/rooms/ingest", (req, res) => {
  const supplied = req.headers["x-ingest-secret"] || "";

  if (!INGEST_SECRET || !timingSafeEqual(supplied, INGEST_SECRET)) {
    return res.status(401).json({ ok: false, error: "Không có quyền gửi dữ liệu" });
  }

  const room = req.body;

  if (!room || typeof room !== "object" || !room.username) {
    return res.status(400).json({ ok: false, error: "Dữ liệu không hợp lệ" });
  }

  const username = String(room.username).replace(/^@/, "").toLowerCase();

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
  res.json({ ok: true, room: item });
});

app.post("/internal/keys/create", requireAdmin, (req, res) => {
  const days = Math.max(1, Math.min(365, Number(req.body.days || 30)));

  const key = {
    code: generateKeyCode(),
    active: true,
    createdAt: Date.now(),
    expiresAt: Date.now() + days * 86400000
  };

  store.keys.push(key);
  saveStore();

  res.json({ ok: true, key });
});

app.get("/internal/keys", requireAdmin, (req, res) => {
  res.json({ ok: true, keys: store.keys });
});

app.get("/internal/lookup", requireAdmin, (req, res) => {
  res.json({
    ok: true,
    keys: store.keys.length,
    users: store.watchList.length,
    rooms: store.rooms.length
  });
});

app.get("/", (req, res) => {
  res.send("LIVE BOTS backend is running.");
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log(`LIVE BOTS đang chạy tại cổng ${PORT}`);
});
