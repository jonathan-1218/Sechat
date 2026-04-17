import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import { createServer } from "http";
import { Server } from "socket.io";
import { createDb } from "./db.js";
import { authMiddleware, signToken, verifySocketToken } from "./auth.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 4000);
const ORIGIN = process.env.FRONTEND_ORIGIN || "http://localhost:5173";

const dataDir = path.resolve(__dirname, "../data");
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

const app = express();
const httpServer = createServer(app);
const io = new Server(httpServer, {
  cors: {
    origin: ORIGIN,
    methods: ["GET", "POST"]
  }
});

app.use(cors({ origin: ORIGIN }));
app.use(express.json());

const db = await createDb();
const socketsByUserId = new Map();

async function storeEncryptedMessage({ senderId, recipientId, ciphertext, nonce, senderPublicKey }) {
  const result = await db.run(
    `
      INSERT INTO messages (sender_id, recipient_id, ciphertext, nonce, sender_public_key)
      VALUES (?, ?, ?, ?, ?)
    `,
    [senderId, recipientId, ciphertext, nonce, senderPublicKey]
  );

  const inserted = await db.get("SELECT * FROM messages WHERE id = ?", [result.lastID]);
  return inserted;
}

app.get("/api/health", (_, res) => {
  res.json({ ok: true });
});

app.post("/api/auth/signup", async (req, res) => {
  const { username, password, publicKey } = req.body;

  if (!username || !password || !publicKey) {
    return res.status(400).json({ error: "username, password, and publicKey are required" });
  }

  if (password.length < 8) {
    return res.status(400).json({ error: "Password must be at least 8 characters" });
  }

  try {
    const passwordHash = await bcrypt.hash(password, 10);
    const result = await db.run(
      "INSERT INTO users (username, password_hash, public_key) VALUES (?, ?, ?)",
      [username, passwordHash, publicKey]
    );

    const user = await db.get(
      "SELECT id, username, public_key FROM users WHERE id = ?",
      result.lastID
    );

    const token = signToken({ id: user.id, username: user.username });

    return res.status(201).json({
      token,
      user: {
        id: user.id,
        username: user.username,
        publicKey: user.public_key
      }
    });
  } catch (error) {
    if (String(error?.message || "").includes("UNIQUE")) {
      return res.status(409).json({ error: "Username already exists" });
    }
    return res.status(500).json({ error: "Signup failed" });
  }
});

app.post("/api/auth/login", async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: "username and password are required" });
  }

  const user = await db.get(
    "SELECT id, username, password_hash, public_key FROM users WHERE username = ?",
    [username]
  );

  if (!user) {
    return res.status(401).json({ error: "Invalid credentials" });
  }

  const passwordOk = await bcrypt.compare(password, user.password_hash);
  if (!passwordOk) {
    return res.status(401).json({ error: "Invalid credentials" });
  }

  const token = signToken({ id: user.id, username: user.username });

  return res.json({
    token,
    user: {
      id: user.id,
      username: user.username,
      publicKey: user.public_key
    }
  });
});

app.get("/api/users", authMiddleware, async (req, res) => {
  const users = await db.all(
    "SELECT id, username, public_key FROM users WHERE id != ? ORDER BY username ASC",
    [req.user.userId]
  );

  res.json({
    users: users.map((u) => ({
      id: u.id,
      username: u.username,
      publicKey: u.public_key
    }))
  });
});

app.get("/api/messages/:peerId", authMiddleware, async (req, res) => {
  const peerId = Number(req.params.peerId);
  if (Number.isNaN(peerId)) {
    return res.status(400).json({ error: "Invalid peer id" });
  }

  const rows = await db.all(
    `
      SELECT id, sender_id, recipient_id, ciphertext, nonce, sender_public_key, created_at
      FROM messages
      WHERE (sender_id = ? AND recipient_id = ?)
         OR (sender_id = ? AND recipient_id = ?)
      ORDER BY id ASC
    `,
    [req.user.userId, peerId, peerId, req.user.userId]
  );

  res.json({
    messages: rows.map((m) => ({
      id: m.id,
      senderId: m.sender_id,
      recipientId: m.recipient_id,
      ciphertext: m.ciphertext,
      nonce: m.nonce,
      senderPublicKey: m.sender_public_key,
      createdAt: m.created_at
    }))
  });
});

app.post("/api/messages", authMiddleware, async (req, res) => {
  const { recipientId, ciphertext, nonce, senderPublicKey } = req.body;

  if (!recipientId || !ciphertext || !nonce || !senderPublicKey) {
    return res.status(400).json({
      error: "recipientId, ciphertext, nonce, and senderPublicKey are required"
    });
  }

  const recipient = await db.get("SELECT id FROM users WHERE id = ?", [recipientId]);
  if (!recipient) {
    return res.status(404).json({ error: "Recipient not found" });
  }

  const sender = await db.get("SELECT public_key FROM users WHERE id = ?", [req.user.userId]);
  if (!sender || sender.public_key !== senderPublicKey) {
    return res.status(400).json({ error: "senderPublicKey mismatch" });
  }

  const saved = await storeEncryptedMessage({
    senderId: req.user.userId,
    recipientId,
    ciphertext,
    nonce,
    senderPublicKey
  });

  const outgoing = {
    id: saved.id,
    senderId: saved.sender_id,
    recipientId: saved.recipient_id,
    ciphertext: saved.ciphertext,
    nonce: saved.nonce,
    senderPublicKey: saved.sender_public_key,
    createdAt: saved.created_at
  };

  const recipientSocket = socketsByUserId.get(recipientId);
  if (recipientSocket) {
    io.to(recipientSocket).emit("message:new", outgoing);
  }

  return res.status(201).json({ message: outgoing });
});

io.use((socket, next) => {
  const token = socket.handshake.auth?.token;
  if (!token) {
    return next(new Error("Missing token"));
  }
  try {
    const decoded = verifySocketToken(token);
    socket.data.userId = decoded.userId;
    return next();
  } catch {
    return next(new Error("Invalid token"));
  }
});

io.on("connection", (socket) => {
  const userId = socket.data.userId;
  socketsByUserId.set(userId, socket.id);

  socket.on("disconnect", () => {
    const activeSocket = socketsByUserId.get(userId);
    if (activeSocket === socket.id) {
      socketsByUserId.delete(userId);
    }
  });
});

httpServer.listen(PORT, () => {
  // eslint-disable-next-line no-console
  console.log(`Backend running on http://localhost:${PORT}`);
});
