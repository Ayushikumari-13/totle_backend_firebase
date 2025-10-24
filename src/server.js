// server.js
import express from "express";
import dotenv from "dotenv";
import cors from "cors";
import helmet from "helmet";
import compression from "compression";
import morgan from "morgan";
import path from "path";
import { fileURLToPath } from "url";
import http from "http";
import { Server } from "socket.io";
import { registerChatHandlers } from "./socket/chat.socket.js";
// --- CPS Generator infrastructure ---
import { registerCpsGeneratorNamespace } from "./events/cpsGeneratorEvents.js";
import { getRedis } from "./utils/redisClient.js";

import chatRoutes from "./routes/chat.routes.js";
import fs from "fs";

// ---- Routes (your existing imports) ----
import authRoutes from "./routes/UserRoutes/auth.routes.js";
import userRoutes from "./routes/UserRoutes/user.routes.js";
import adminRoutes from "./routes/UserRoutes/admin.routes.js";
import languageRoutes from "./routes/languages.routes.js";
import catalogueRoutes from "./routes/CatalogRoutes/catalogue.routes.js";
import nucleusRoutes from "./routes/UserRoutes/Nucleus.routes.js";
import testRoutes from "./routes/test.routes.js";
import streamRoutes from "./routes/SessionStreamRoutes/stream.routes.js";
import sessionRoutes from "./routes/SessionRoutes/session.routes.js";
import paymentRoutes from "./routes/PaymentRoutes/Payment.route.js";
import teachRoutes from "./routes/teach.routes.js";
import ctaRoutes from "./routes/cta.js";
import platformCtaRoutes from "./routes/platformCta.routes.js";
import FeedbackRoutes from "./routes/feedback.routes.js";
import objectiveRoutes from "./routes/Objectives/objective.routes.js";
import progressRoutes from "./routes/progressTracker.routes.js";
import insights from "./routes/insights.routes.js";
import keyResultRoutes from "./routes/Objectives/keyresult.routes.js";
import userMangaeRoutes from "./routes/nucleus.routes.js";
import attendenceRoutes from "./routes/attendance.routes.js";
import marketplaceRoutes from "./routes/MarketplaceRoutes/marrketplace.routes.js";
import epicsRoutes from "./routes/Objectives/epic.routes.js";
import featureRoutes from "./routes/Objectives/feature.routes.js";
import taskRoutes from "./routes/Objectives/task.routes.js";
import WeekOverlayRoutes from "./routes/WeekOverlay.routes.js";
import getPaidTeacher from "./routes/SessionRoutes/PaidSession.routes.js";
import EndeavorRoutes from "./routes/EndeavorRoutes/Endeavor.routes.js";
import newsfeedRoutes from "./routes/newsfeed.routes.js";
import departmentRoutes from "./routes/department.routes.js";
import cpsAdminRouter from "./routes/admin.cps.routes.js";
import researchCpsRouter from "./routes/research.cps.routes.js";
import strategyCpsRouter from "./routes/strategy/featureRoadmap.routes.js";
import opsCpsRouter from "./routes/ops.cps.routes.js";
import cpsRouter from "./routes/cps.routes.js";
import testsProgressRoutes from "./routes/tests.progress.routes.js";
import nucleusDocsRoutes from "./routes/nucleusDocs.routes.js";
import projectTaskRoutes from "./routes/projectTask.routes.js";
import projectBoardRoutes from "./routes/projectBoard.routes.js";
import researchRoutes from "./routes/research.routes.js";
import cpsLogsRoutes from "./routes/cpsLogs.routes.js";
import featureRoadmapRoutes from "./routes/strategy/featureRoadmap.routes.js";

// DB sync helpers
import { runDbSync } from "./config/syncDb.js";
import { initCpsModels } from "./Models/Cps/index.js";

// NEW: pull sequelize instances (main + admin)
import * as mainDb from "./config/database.js";
import * as adminDb from "./config/sequelize.js";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.set("trust proxy", true);

/* -------------------- CORS -------------------- */
const ORIGINS = [
  "http://localhost:3000",
  "http://127.0.0.1:3000",
  "http://localhost:5000",
  "http://localhost:5173",
  "http://127.0.0.1:5173",
  "http://localhost:4173",
  "http://127.0.0.1:4173",
  "https://totle.co",
  "https://www.totle.co",
  "https://nucleus.totle.co",
  "https://api.totle.co"
];

const corsOptions = {
  origin(origin, cb) {
    if (!origin) return cb(null, true);
    const normalized = origin.replace(/\/$/, "");
    if (
      ORIGINS.includes(normalized) ||
      /^http:\/\/localhost(:\d+)?$/.test(normalized) ||
      /^http:\/\/127\.0\.0\.1(:\d+)?$/.test(normalized)
    ) {
      return cb(null, true);
    }
    console.warn(`[CORS BLOCKED] ${origin}`);
    cb(new Error(`Not allowed by CORS: ${origin}`));
  },
  credentials: true,
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Authorization", "Content-Type"],
  optionsSuccessStatus: 204,
  maxAge: 86400,
};

app.use((req, _res, next) => {
  const normalized = req.headers.origin?.replace(/\/$/, "");
  if (normalized && !ORIGINS.includes(normalized)) {
    console.warn(`[CORS] Blocked origin: ${req.headers.origin} ${req.method} ${req.originalUrl}`);
  }
  next();
});

app.use((req, res, next) => {
  const normalized = req.headers.origin?.replace(/\/$/, "");
  if (normalized && ORIGINS.includes(normalized)) {
    res.header("Access-Control-Allow-Origin", req.headers.origin);
    res.header("Access-Control-Allow-Credentials", "true");
  }
  next();
});

app.use(cors(corsOptions));
app.options("*", cors(corsOptions));

/* -------------------- Security & middlewares -------------------- */
app.use(
  helmet({
    crossOriginResourcePolicy: false,
    crossOriginEmbedderPolicy: false,
  })
);

app.use(
  helmet.contentSecurityPolicy({
    useDefaults: false,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: [
        "'self'",
        "'unsafe-inline'",
        "'unsafe-eval'",
        "https://www.googletagmanager.com",
        "https://checkout.razorpay.com",
        "https://connect.facebook.net",
        "https://www.facebook.com",
        "https://meet.jit.si",
        "https://aframe.io",
        "https://unpkg.com",
      ],
      scriptSrcElem: [
        "'self'",
        "'unsafe-inline'",
        "'unsafe-eval'",
        "https://www.googletagmanager.com",
        "https://checkout.razorpay.com",
        "https://connect.facebook.net",
        "https://www.facebook.com",
        "https://meet.jit.si",
        "https://aframe.io",
        "https://unpkg.com",
      ],
      connectSrc: [
        "'self'",
        "https://api.totle.co",
        "wss://api.totle.co",
        "http://localhost:3000",
        "http://localhost:5000",
        "http://localhost:5173",
        "http://localhost:4173",
        "ws://localhost:3000",
        "ws://localhost:5000",
        "ws://localhost:5173",
        "ws://localhost:4173",
        "https://totle.co",
        "https://nucleus.totle.co",
        "https://www.totle.co",
        "https://api.totle.co",
        "wss://api.totle.co",
        "https://www.google-analytics.com",
        "https://stats.g.doubleclick.net",
        "https://api-bdc.io",
        "https://api.bigdatacloud.net",
        "https://ipinfo.io",
        "https://api.razorpay.com",
        "https://checkout.razorpay.com",
        "https://lumberjack.razorpay.com",
        "https://rzp.io",
        "https://meet.jit.si",
        "https://aframe.io",
        "https://connect.facebook.net",
        "https://www.facebook.com"
      ],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "data:", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "blob:", "https://*"],
      frameSrc: ["'self'", "https://checkout.razorpay.com", "https://meet.jit.si"],
      objectSrc: ["'none'"],
    },
  })
);

app.use(compression());
app.use(morgan("dev"));
app.use(express.json({ limit: "50mb" }));
app.use(express.urlencoded({ limit: "50mb", extended: true }));
app.use("/uploads", express.static(path.resolve("src/uploads")));

/* -------------------- Routes -------------------- */
app.use("/auth", authRoutes);
app.use("/users", userRoutes);
app.use("/languages", languageRoutes);
app.use("/api/languages", languageRoutes);
app.use("/admin", adminRoutes);
app.use("/api", ctaRoutes);
app.use("/api", platformCtaRoutes);
app.use("/api/newsfeed", newsfeedRoutes);
app.use("/api/catalogue", catalogueRoutes);
app.use("/api/marketplace", marketplaceRoutes);
app.use("/api/tests", testRoutes);
app.use("/api/stream", streamRoutes);
app.use("/api/payment", paymentRoutes);
app.use("/api/session", sessionRoutes);
app.use("/api/teach", teachRoutes);
app.use("/api/feedback", FeedbackRoutes);
app.use("/api/objectives", objectiveRoutes);
app.use("/api/objectives", keyResultRoutes);
app.use("/api/objectives", epicsRoutes);
app.use("/api/objectives", featureRoutes);
app.use("/api/objectives", taskRoutes);
app.use("/api", departmentRoutes);
app.use("/api/nucleus-docs", nucleusDocsRoutes);
app.use("/api/teach", insights);
app.use("/api/progress", progressRoutes);
app.use("/api/nucleus", nucleusRoutes);
app.use("/api/nucleus", userMangaeRoutes);
app.use("/api/attendance", attendenceRoutes);
app.use("/api/WeekOverlay", WeekOverlayRoutes);
app.use("/api/marketplace", getPaidTeacher);
app.use("/catalogue", EndeavorRoutes);
app.use("/api/chat", chatRoutes);
app.use("/admin/cps", cpsAdminRouter);
app.use("/research/cps", researchCpsRouter);
app.use("/strategy/cps", strategyCpsRouter);
app.use("/ops/cps", opsCpsRouter);
app.use("/api/cps", cpsRouter);
app.use("/api/strategy/roadmap", featureRoadmapRoutes);
app.use("/api/tests/progress", testsProgressRoutes);
app.use("/api/projects", projectBoardRoutes);
app.use("/api/projects", projectTaskRoutes);
app.use("/api/research", researchRoutes);
app.use("/api/cps/logs", cpsLogsRoutes);

/* -------------------- Health / Diagnostics -------------------- */
app.get("/", (_req, res) => {
  res.send("✅ TOTLE Backend API is running!");
});
app.get("/healthz", (_req, res) => res.status(200).json({ ok: true }));
app.get("/db", async (_req, res) => {
  try {
    if (typeof userDb?.$connect === "function") await userDb.$connect();
    if (typeof catalogDb?.$connect === "function") await catalogDb.$connect();
    res.json({ message: "✅ DB connected (if configured)" });
  } catch (error) {
    res.status(500).json({ message: "❌ Database connection error", error });
  }
});

// Serve static React build if present
const buildPath = path.join(__dirname, "build");
if (fs.existsSync(path.join(buildPath, "index.html"))) {
  app.use(express.static(buildPath));
  app.get("*", (req, res, next) => {
    if (req.originalUrl.startsWith("/api") || req.originalUrl.startsWith("/auth")) {
      return next();
    }
    res.sendFile(path.join(buildPath, "index.html"));
  });
} else {
  console.warn("⚠️  No React build found — skipping static frontend serving");
}

/* -------------------- Server & Socket.IO -------------------- */
const startServer = async () => {
  try {
    // Resolve sequelize instances safely (named or default export)
    const sequelize = mainDb.sequelize || mainDb.default || mainDb;
    const sequelize1 = adminDb.sequelize1 || adminDb.sequelize || adminDb.default;

    // One-time sync flag
    const SYNC_FLAG = String(process.env.DB_SYNC || "").toLowerCase();
    const shouldSync = ["1","true","yes","y","on","alter","force","sync"].includes(SYNC_FLAG);

    // Ensure schemas exist (idempotent)
    try { await sequelize.createSchema("user", { ifNotExists: true }); } catch {}
    if (sequelize1?.createSchema) {
      try { await sequelize1.createSchema("admin", { ifNotExists: true }); } catch {}
    }

    // Do the single, canonical sync path
    await runDbSync(shouldSync);

    if (shouldSync) {
      console.log("✅ Tables synced via Sequelize (one-time). Remove DB_SYNC afterwards.");
    }

    // Initialize CPS model associations after DB sync
    initCpsModels();
    console.log("✅ CPS model associations initialized");

    const PORT = process.env.PORT || 5000;

    // Redis
    const redis = getRedis();
    app.set("redis", redis);

    const server = http.createServer(app);

    const io = new Server(server, {
      path: "/socket.io",
      transports: ["websocket", "polling"],
      cors: {
        origin: (origin, cb) => {
          if (!origin) return cb(null, true);
          const normalized = origin.replace(/\/$/, "");
          if (ORIGINS.includes(normalized)) return cb(null, true);
          return cb(new Error(`Socket.IO CORS blocked: ${origin}`));
        },
        methods: ["GET", "POST"],
        allowedHeaders: ["Authorization", "Content-Type"],
        credentials: true,
      },
      allowEIO3: false,
    });

    global.io = io;

    registerChatHandlers(io);
    registerCpsGeneratorNamespace(io);

    global.emitCpsLog = (log) => {
      if (!global.io) return;
      try {
        global.io.emit("cps:observatory:update", log);
        console.log("📡 [CPS OBS] →", log.type, log.status, log.batch_id || log.id);
      } catch (err) {
        console.error("❌ [CPS OBS] Emit failed:", err.message);
      }
    };

    if (redis) {
      const sub = redis.duplicate();
      await sub.connect();
      await sub.subscribe("cps:observatory:update", (msg) => {
        try {
          const data = JSON.parse(msg);
          global.io.emit("cps:observatory:update", data);
        } catch (e) {
          console.error("[Redis→Socket] bad payload:", e.message);
        }
      });
      console.log("🔄 Redis subscriber active for cps:observatory:update");
    }

    app.set("io", io);

    io.on("connection", (socket) => {
      console.log("🔌 WebSocket connected:", socket.id);

      socket.on("join", ({ sessionId, userId, role }) => {
        if (!sessionId) return;
        socket.join(sessionId);
        console.log(`🟢 ${role ?? "user"} ${userId ?? ""} joined session ${sessionId}`);
      });

      socket.on("signal", ({ sessionId, userId, type, data }) => {
        if (!sessionId) return;
        console.log(`📡 Signal ${type} from ${userId ?? "unknown"} in ${sessionId}`);
        socket.to(sessionId).emit("signal", { sessionId, userId, type, data });
      });

      socket.on("hangup", ({ sessionId, userId }) => {
        if (!sessionId) return;
        console.log(`🔴 Hangup by ${userId ?? "unknown"} in ${sessionId}`);
        socket.to(sessionId).emit("hangup");
      });

      socket.on("disconnect", (reason) => {
        console.log(`❌ WebSocket disconnected: ${socket.id} (${reason})`);
      });
    });

    process.on("unhandledRejection", (err) => {
      console.error("UnhandledRejection:", err);
    });
    process.on("uncaughtException", (err) => {
      console.error("UncaughtException:", err);
    });

    server.listen(PORT, () => {
      console.log(`🚀 Server running with WebSocket on port ${PORT}`);
    });
  } catch (error) {
    console.error("❌ Error during database setup or server start:", error);
  }
};

(async () => {
  await startServer();
})();