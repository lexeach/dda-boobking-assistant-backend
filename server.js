require("dotenv").config();
const path = require("path");
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const mongoose = require("mongoose");

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || "change-this-secret-in-production";
const MONGODB_URI = process.env.MONGODB_URI;

const assistantUserSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    passwordHash: { type: String, required: true },
    role: { type: String, enum: ["user", "admin"], default: "user" },
    status: { type: String, enum: ["pending", "approved", "blocked"], default: "pending" },
    flatFilter: { type: String, default: "" },
    expiresAt: { type: Date, default: null },
    lastLoginAt: { type: Date, default: null }
  },
  { timestamps: true }
);

const AssistantUser = mongoose.model("AssistantUser", assistantUserSchema);

function isUserPermitted(user) {
  if (!user || user.status !== "approved") return false;
  if (user.expiresAt && new Date(user.expiresAt) < new Date()) return false;
  return true;
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) {
    return res.status(401).json({ message: "Unauthorized: Missing token" });
  }
  try {
    req.auth = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ message: "Session expired or invalid token" });
  }
}

function adminOnly(req, res, next) {
  if (req.auth?.role !== "admin") {
    return res.status(403).json({ message: "Forbidden: Admin access only" });
  }
  next();
}

async function seedAdminIfConfigured() {
  const adminEmail = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
  const adminPassword = (process.env.ADMIN_PASSWORD || "").trim();
  if (!adminEmail || !adminPassword) return;

  const existing = await AssistantUser.findOne({ email: adminEmail });
  if (!existing) {
    const passwordHash = await bcrypt.hash(adminPassword, 10);
    await AssistantUser.create({
      name: "Admin",
      email: adminEmail,
      passwordHash,
      role: "admin",
      status: "approved"
    });
    console.log(`Seeded MongoDB admin account: ${adminEmail}`);
  }
}

app.get("/health", (_req, res) => {
  res.json({ ok: true, dbState: mongoose.connection.readyState });
});

app.get("/admin", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "admin.html"));
});

// 1. Register
app.post("/api/auth/register", async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    if (!name || !email || password.length < 4) {
      return res.status(400).json({ message: "Name, email, and password (min 4 chars) required." });
    }

    const exists = await AssistantUser.findOne({ email });
    if (exists) {
      return res.status(409).json({ message: "Email is already registered." });
    }

    const totalUsers = await AssistantUser.countDocuments();
    const isFirst = totalUsers === 0;
    const role = isFirst ? "admin" : "user";
    const status = isFirst ? "approved" : "pending";

    const passwordHash = await bcrypt.hash(password, 10);
    await AssistantUser.create({ name, email, passwordHash, role, status });

    return res.status(201).json({
      message: isFirst
        ? "First account created as approved Admin."
        : "Registered successfully. Wait for Admin approval.",
      status
    });
  } catch (err) {
    console.error("Register error:", err);
    return res.status(500).json({ message: "Server error during registration." });
  }
});

// 2. Login
app.post("/api/auth/login", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    const user = await AssistantUser.findOne({ email });
    if (!user) {
      return res.status(401).json({ message: "Invalid email or password." });
    }

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) {
      return res.status(401).json({ message: "Invalid email or password." });
    }

    user.lastLoginAt = new Date();
    await user.save();

    const token = jwt.sign({ userId: String(user._id), role: user.role }, JWT_SECRET, {
      expiresIn: "7d"
    });

    return res.json({
      token,
      user: {
        id: String(user._id),
        name: user.name,
        email: user.email,
        role: user.role,
        status: user.status,
        flatFilter: user.flatFilter || "",
        allowed: isUserPermitted(user)
      }
    });
  } catch (err) {
    console.error("Login error:", err);
    return res.status(500).json({ message: "Server error during login." });
  }
});

// 3. Permission check for extension
app.get("/api/me/permission", authMiddleware, async (req, res) => {
  try {
    const user = await AssistantUser.findById(req.auth.userId).lean();
    if (!user) {
      return res.status(404).json({ allowed: false, message: "User account not found." });
    }

    const allowed = isUserPermitted(user);
    return res.json({
      allowed,
      status: user.status,
      flatFilter: user.flatFilter || "",
      message: allowed
        ? "Permitted"
        : `Account status is "${user.status}". Contact Admin for permission.`
    });
  } catch (err) {
    console.error("Permission error:", err);
    return res.status(500).json({ allowed: false, message: "Permission check failed." });
  }
});

// 4. Sync user's flatFilter to MongoDB
app.put("/api/me/filter", authMiddleware, async (req, res) => {
  try {
    const flatFilter = String(req.body.flatFilter || "").trim();
    const user = await AssistantUser.findByIdAndUpdate(
      req.auth.userId,
      { flatFilter },
      { new: true }
    ).lean();
    if (!user) {
      return res.status(404).json({ message: "User not found." });
    }
    return res.json({ flatFilter: user.flatFilter || "" });
  } catch (err) {
    console.error("Filter save error:", err);
    return res.status(500).json({ message: "Failed to save flat filter." });
  }
});

// 5. Admin: List users
app.get("/api/admin/users", authMiddleware, adminOnly, async (_req, res) => {
  try {
    const users = await AssistantUser.find(
      {},
      "name email role status flatFilter lastLoginAt createdAt"
    )
      .sort({ createdAt: -1 })
      .lean();
    return res.json({
      users: users.map((u) => ({ ...u, id: String(u._id) }))
    });
  } catch (err) {
    console.error("Admin users error:", err);
    return res.status(500).json({ message: "Failed to load users." });
  }
});

// 6. Admin: Approve / Block / Pending
app.patch("/api/admin/users/:id", authMiddleware, adminOnly, async (req, res) => {
  try {
    const { status, role } = req.body;
    const update = {};
    if (status !== undefined) {
      if (!["pending", "approved", "blocked"].includes(status)) {
        return res.status(400).json({ message: "Invalid status" });
      }
      update.status = status;
    }
    if (role !== undefined) {
      if (!["user", "admin"].includes(role)) {
        return res.status(400).json({ message: "Invalid role" });
      }
      update.role = role;
    }

    const updated = await AssistantUser.findByIdAndUpdate(req.params.id, update, {
      new: true
    }).lean();
    if (!updated) {
      return res.status(404).json({ message: "User not found" });
    }
    return res.json({ user: { ...updated, id: String(updated._id) } });
  } catch (err) {
    console.error("Admin update error:", err);
    return res.status(500).json({ message: "Failed to update user" });
  }
});

async function start() {
  if (!MONGODB_URI) {
    throw new Error("MONGODB_URI environment variable is missing.");
  }
  await mongoose.connect(MONGODB_URI);
  console.log("Connected to MongoDB");
  await seedAdminIfConfigured();
  app.listen(PORT, () => {
    console.log(`DDA Assistant Backend running on port ${PORT}`);
  });
}

start().catch((err) => {
  console.error("Startup failed:", err);
  process.exit(1);
});
