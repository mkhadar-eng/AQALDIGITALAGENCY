require("dotenv").config()
const express = require("express")
const mysql = require("mysql2/promise")
const cors = require("cors")
const helmet = require("helmet")
const rateLimit = require("express-rate-limit")

const app = express()
app.set("trust proxy", 1)
app.use(helmet())
app.use(express.json({ limit: "10kb" }))
app.use(
  cors({
    origin: process.env.ALLOWED_ORIGIN && process.env.ALLOWED_ORIGIN !== "*"
      ? process.env.ALLOWED_ORIGIN.split(",").map(s => s.trim())
      : "*",
    methods: ["GET", "POST"]
  })
)

// ---------- DATABASE ----------
const db = mysql.createPool({
  host: process.env.DB_HOST || "localhost",
   port: process.env.DB_PORT || "3306",
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASSWORD || "",
  database: process.env.DB_NAME || "aqal_agency",
  allowPublicKeyRetrieval:process.env.DB_ALLOW_PK === "true",
  ssl: process.env.DB_SSL === "true" ? { minVersion: 'TLSv1.2', rejectUnauthorized: true } : undefined,
  waitForConnections: true,
  connectionLimit: 10
})

async function initDb() {
  await db.execute(`
    CREATE TABLE IF NOT EXISTS services (
      id INT UNSIGNED PRIMARY KEY AUTO_INCREMENT,
      name VARCHAR(100) NOT NULL UNIQUE,
      is_active TINYINT(1) NOT NULL DEFAULT 1,
      sort_order INT NOT NULL DEFAULT 0
    ) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
  `)
  await db.query(
    `INSERT IGNORE INTO services (name, sort_order) VALUES
      ('Social Media Management', 1),
      ('Graphic Design', 2),
      ('Video Creation', 3),
      ('Website Design', 4),
      ('Branding & Logo Design', 5),
      ('Digital Marketing', 6)`
  )
  await db.execute(`
    CREATE TABLE IF NOT EXISTS contact_messages (
      id INT UNSIGNED PRIMARY KEY AUTO_INCREMENT,
      full_name VARCHAR(100) NOT NULL,
      email VARCHAR(254) NOT NULL,
      service VARCHAR(100) NOT NULL,
      message TEXT NOT NULL,
      ip_address VARCHAR(45) NULL,
      status ENUM('new','read','replied') NOT NULL DEFAULT 'new',
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_status (status),
      INDEX idx_created (created_at)
    ) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
  `)
}

// Allowed services come from the `services` table (cached for 60 seconds)
let serviceCache = { list: [], time: 0 }
async function getServices() {
  if (Date.now() - serviceCache.time < 60000) return serviceCache.list
  const [rows] = await db.query("SELECT name FROM services WHERE is_active = 1 ORDER BY sort_order, id")
  serviceCache = { list: rows.map(r => r.name), time: Date.now() }
  return serviceCache.list
}

// ---------- VALIDATION ----------
// Removes control characters and trims
function clean(value) {
  if (typeof value !== "string") return ""
  return value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "").trim()
}

function validateContact(body, allowedServices) {
  const errors = {}

  const fullName = clean(body.fullName).replace(/\s+/g, " ")
  const email = clean(body.email).toLowerCase()
  const service = clean(body.service)
  const message = clean(body.message)

  // Full name
  if (!fullName) errors.fullName = "Full name is required"
  else if (fullName.length < 2) errors.fullName = "Full name must be at least 2 characters"
  else if (fullName.length > 100) errors.fullName = "Full name must be no more than 100 characters"
  else if (!/^[\p{L}\p{M}][\p{L}\p{M}\s'.-]*$/u.test(fullName))
    errors.fullName = "Full name can only contain letters, spaces, apostrophes, dots and hyphens"

  // Email
  if (!email) errors.email = "Email address is required"
  else if (email.length > 254) errors.email = "Email address is too long"
  else if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email))
    errors.email = "Please enter a valid email address"

  // Service
  if (!service) errors.service = "Please choose a service"
  else if (allowedServices.length > 0 && !allowedServices.includes(service)) errors.service = "Please choose a valid service"

  // Message
  if (!message) errors.message = "Message is required"
  else if (message.length < 10) errors.message = "Message must be at least 10 characters"
  else if (message.length > 2000) errors.message = "Message must be no more than 2000 characters"

  return { errors, data: { fullName, email, service, message } }
}

// ---------- RATE LIMIT (anti-spam) ----------
const contactLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5, // 5 submissions per IP per 15 minutes
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, message: "Too many messages sent. Please try again later." }
})

// ---------- ROUTES ----------
app.get("/api/services", async (req, res) => {
  try {
    res.json({ success: true, services: await getServices() })
  } catch (err) {
    console.error(err)
    res.status(500).json({ success: false, message: "Server error" })
  }
})

app.get("/api/health", (req, res) => res.json({ ok: true }))

app.post("/api/contact", contactLimiter, async (req, res) => {
  try {
    // Honeypot: real users never fill this hidden field, bots do.
    // Pretend success so bots don't retry.
    if (req.body && req.body.website) {
      return res.status(201).json({ success: true, message: "Message sent successfully" })
    }

    const allowedServices = await getServices()
    const { errors, data } = validateContact(req.body || {}, allowedServices)
    if (Object.keys(errors).length > 0) {
      return res.status(400).json({ success: false, errors })
    }

    const [result] = await db.execute(
      "INSERT INTO contact_messages (full_name, email, service, message, ip_address) VALUES (?, ?, ?, ?, ?)",
      [data.fullName, data.email, data.service, data.message, req.ip || null]
    )

    return res.status(201).json({
      success: true,
      message: "Thank you! Your message has been sent. We'll get back to you soon.",
      id: result.insertId
    })
  } catch (err) {
    console.error("Contact form error:", err)
    return res.status(500).json({ success: false, message: "Something went wrong. Please try again later." })
  }
})

// Admin: list messages (protected by a secret key in the request header)
function requireAdmin(req, res, next) {
  const key = req.get("x-admin-key")
  if (!process.env.ADMIN_KEY || key !== process.env.ADMIN_KEY) {
    return res.status(401).json({ success: false, message: "Unauthorized" })
  }
  next()
}

app.get("/api/contact", requireAdmin, async (req, res) => {
  try {
    const [rows] = await db.query(
      "SELECT id, full_name, email, service, message, status, created_at FROM contact_messages ORDER BY created_at DESC LIMIT 200"
    )
    res.json({ success: true, messages: rows })
  } catch (err) {
    console.error(err)
    res.status(500).json({ success: false, message: "Server error" })
  }
})

// ---------- START ----------
const PORT = process.env.PORT || 3000
initDb()
  .then(() => app.listen(PORT, () => console.log(`API running on http://localhost:${PORT}`)))
  .catch(err => {
    console.error("Could not connect to MySQL:", err.message)
    process.exit(1)
  })
