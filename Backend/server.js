require('dotenv').config({ path: require('path').join(__dirname, '.env') });
const express    = require('express');
const cors       = require('cors');
const bcrypt     = require('bcrypt');
const jwt        = require('jsonwebtoken');
const admin      = require('firebase-admin');
const nodemailer = require('nodemailer');
const rateLimit  = require('express-rate-limit');

// ── Rate Limiters ─────────────────────────────────────────────────────────────
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts. Please try again in 15 minutes.' },
});
const otpLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many OTP requests. Please try again in 15 minutes.' },
});

// ── HTML sanitizer (prevents injection in email templates) ────────────────────
function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]
  );
}

// ── Firebase Init ────────────────────────────────────────────────────────────
const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });

// ── Nodemailer Transporter ───────────────────────────────────────────────────
const transporter = nodemailer.createTransport({
  host: 'smtp.gmail.com',
  port: 465,
  secure: true,
  auth: {
    user: process.env.EMAIL_FROM,
    pass: process.env.EMAIL_PASSWORD,
  },
});

function buildVoterEmail(voterName, eventName, startStr, endStr, platformUrl) {
  return `<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"/></head>
<body style="margin:0;padding:0;background:#f4f4f4;font-family:'Segoe UI',Arial,sans-serif">
  <table width="100%" cellpadding="0" cellspacing="0" style="padding:32px 0">
    <tr><td align="center">
      <table width="560" cellpadding="0" cellspacing="0" style="background:#fff;border-radius:10px;overflow:hidden;border:1px solid #e0e0e0">
        <tr><td style="background:#1a237e;padding:28px 32px">
          <div style="font-size:1.1rem;font-weight:700;color:#fff;letter-spacing:0.04em">IEEE Voting System</div>
          <div style="font-size:0.85rem;color:#9fa8da;margin-top:4px">${eventName}</div>
        </td></tr>
        <tr><td style="padding:32px">
          <p style="margin:0 0 8px;font-size:0.95rem;color:#333">Dear <strong>${voterName}</strong>,</p>
          <p style="margin:0 0 20px;font-size:0.88rem;color:#555;line-height:1.6">
            You have been registered as an eligible voter for the election
            <strong>&ldquo;${eventName}&rdquo;</strong>.
            Please find the voting period details below.
          </p>
          <table width="100%" style="background:#f8f8f8;border-radius:8px;padding:16px;border:1px solid #eee" cellpadding="0" cellspacing="0">
            <tr>
              <td style="font-size:0.82rem;color:#888;padding:4px 0">Election</td>
              <td style="font-size:0.82rem;color:#333;font-weight:600;text-align:right;padding:4px 0">${eventName}</td>
            </tr>
            <tr>
              <td style="font-size:0.82rem;color:#888;padding:4px 0">Voting opens</td>
              <td style="font-size:0.82rem;color:#333;font-weight:600;text-align:right;padding:4px 0">${startStr}</td>
            </tr>
            <tr>
              <td style="font-size:0.82rem;color:#888;padding:4px 0">Voting closes</td>
              <td style="font-size:0.82rem;color:#333;font-weight:600;text-align:right;padding:4px 0">${endStr}</td>
            </tr>
          </table>
          <div style="text-align:center;margin:28px 0 8px">
            <a href="${platformUrl}" target="_blank"
               style="display:inline-block;background:#1a237e;color:#fff;text-decoration:none;
                      padding:12px 32px;border-radius:8px;font-size:0.88rem;font-weight:600;
                      letter-spacing:0.03em">
              Go to Voting Platform &rarr;
            </a>
          </div>
          <p style="margin:24px 0 0;font-size:0.82rem;color:#aaa">
            If you believe you received this email by mistake, please disregard it.
          </p>
        </td></tr>
        <tr><td style="background:#f0f0f0;padding:14px 32px;font-size:0.75rem;color:#aaa;text-align:center">
          Sent by IEEE Voting Administration
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>`;
}
const db = admin.firestore();

// ── Express Setup ────────────────────────────────────────────────────────────
const app = express();
app.use(express.json({ limit: '10kb' }));
app.use(cors({ origin: process.env.FRONTEND_ORIGIN || '*' }));
app.set('trust proxy', 1); // Required for rate limiting behind Heroku's proxy

// ── POST /api/login (unified — admin + voter) ─────────────────────────────────
app.post('/api/login', authLimiter, async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ error: 'Username/email and password are required.' });
    }
    // Guard against Firestore doc ID path traversal (slashes create subcollections)
    if (typeof username !== 'string' || username.includes('/') || username.length > 128) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    // 1 — Try admin collection (doc ID = username)
    const adminDoc = await db.collection('admins').doc(username).get();
    if (adminDoc.exists) {
      const match = await bcrypt.compare(password, adminDoc.data().passwordHash);
      if (!match) return res.status(401).json({ error: 'Invalid credentials.' });
      const token = jwt.sign({ username, role: 'admin' }, process.env.JWT_SECRET, { expiresIn: '8h' });
      return res.json({ token, role: 'admin', username });
    }

    // 2 — Try voter collection (matched by email)
    const voterSnap = await db.collection('voters')
      .where('email', '==', username.toLowerCase())
      .limit(1)
      .get();
    if (!voterSnap.empty) {
      const voter = voterSnap.docs[0].data();
      const match = await bcrypt.compare(password, voter.passwordHash);
      if (!match) return res.status(401).json({ error: 'Invalid credentials.' });
      const token = jwt.sign(
        { email: username.toLowerCase(), role: 'voter' },
        process.env.JWT_SECRET,
        { expiresIn: '8h' }
      );
      return res.json({ token, role: 'voter', name: voter.name, email: username.toLowerCase() });
    }

    return res.status(401).json({ error: 'Invalid credentials.' });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// ── GET /api/verify ──────────────────────────────────────────────────────────
// Protected: validates a Bearer token
app.get('/api/verify', (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'No token provided.' });
  }

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    return res.json({ valid: true, username: decoded.username });
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token.' });
  }
});

// ── Auth Middleware ───────────────────────────────────────────────────────────
function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'No token provided.' });
  }
  try {
    const payload = jwt.verify(authHeader.split(' ')[1], process.env.JWT_SECRET);
    if (payload.role !== 'admin') {
      return res.status(403).json({ error: 'Forbidden.' });
    }
    req.admin = payload;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token.' });
  }
}

// ── POST /api/events ──────────────────────────────────────────────────────────
app.post('/api/events', authenticate, async (req, res) => {
  try {
    const { name, startDate, endDate, voters, positions } = req.body;

    // Basic validation
    if (!name || !name.trim()) {
      return res.status(400).json({ error: 'Event name is required.' });
    }
    if (!startDate || !endDate) {
      return res.status(400).json({ error: 'Start and end date are required.' });
    }
    if (new Date(endDate) <= new Date(startDate)) {
      return res.status(400).json({ error: 'End date must be after start date.' });
    }
    if (!Array.isArray(voters) || voters.length === 0) {
      return res.status(400).json({ error: 'At least one eligible voter is required.' });
    }
    if (!Array.isArray(positions) || positions.length === 0) {
      return res.status(400).json({ error: 'At least one position is required.' });
    }

    const eventRef = await db.collection('events').add({
      name: name.trim(),
      startDate: new Date(startDate),
      endDate: new Date(endDate),
      voters,
      positions,
      createdBy: req.admin.username,
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
    });

    return res.status(201).json({ id: eventRef.id });
  } catch (err) {
    console.error('Create event error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// ── GET /api/events ───────────────────────────────────────────────────────────
app.get('/api/events', authenticate, async (req, res) => {
  try {
    const snapshot = await db.collection('events').orderBy('createdAt', 'desc').get();
    const events = snapshot.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
    return res.json(events);
  } catch (err) {
    console.error('Get events error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// ── PUT /api/events/:id ───────────────────────────────────────────────────────
app.put('/api/events/:id', authenticate, async (req, res) => {
  try {
    const { id } = req.params;
    const { name, startDate, endDate, voters, positions } = req.body;

    if (!endDate) {
      return res.status(400).json({ error: 'End date is required.' });
    }

    const eventDoc = await db.collection('events').doc(id).get();
    if (!eventDoc.exists) {
      return res.status(404).json({ error: 'Event not found.' });
    }

    const eventData  = eventDoc.data();
    const eventStart = eventData.startDate.toDate
      ? eventData.startDate.toDate()
      : new Date(eventData.startDate);
    const isOngoing  = new Date() >= eventStart;

    const updates = { endDate: new Date(endDate) };

    if (Array.isArray(voters)) updates.voters = voters;

    if (!isOngoing) {
      // Full update — start date, name and positions are also modifiable
      if (name && name.trim()) updates.name = name.trim();
      if (startDate) {
        if (new Date(endDate) <= new Date(startDate)) {
          return res.status(400).json({ error: 'End date must be after start date.' });
        }
        updates.startDate = new Date(startDate);
      }
      if (Array.isArray(positions)) updates.positions = positions;
    }

    await db.collection('events').doc(id).update(updates);
    return res.json({ id });
  } catch (err) {
    console.error('Update event error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});
// ── POST /api/events/:id/notify ─────────────────────────────────────────────
app.post('/api/events/:id/notify', authenticate, async (req, res) => {
  try {
    const { id } = req.params;
    const eventDoc = await db.collection('events').doc(id).get();
    if (!eventDoc.exists) return res.status(404).json({ error: 'Event not found.' });

    const ev = eventDoc.data();
    const voters = ev.voters || [];
    if (!voters.length) return res.status(400).json({ error: 'No voters registered for this event.' });

    const platformUrl = process.env.FRONTEND_ORIGIN && process.env.FRONTEND_ORIGIN !== '*'
      ? process.env.FRONTEND_ORIGIN
      : 'https://ieee-voting.vercel.app';
    const eventName = ev.name || 'IEEE Election';

    const toDate = (v) => v?.toDate ? v.toDate() : new Date(v);
    const fmt = (d) => d.toLocaleString('en-GB', {
      day: '2-digit', month: 'short', year: 'numeric',
      hour: '2-digit', minute: '2-digit',
    });
    const startStr = fmt(toDate(ev.startDate));
    const endStr   = fmt(toDate(ev.endDate));

    const eligible = voters.filter(v => v.email);

    // Respond immediately so the frontend fetch does not time out
    res.json({ queued: eligible.length });

    // Send emails in the background with a delay between each to avoid Gmail rate-limiting
    (async () => {
      let sent = 0;
      const failed = [];
      for (const voter of eligible) {
        try {
          await transporter.sendMail({
            from: `"IEEE Voting System" <${process.env.EMAIL_FROM}>`,
            to: voter.email,
            subject: 'You are invited to vote — IEEE Election',
            html: buildVoterEmail(voter.name || voter.email, eventName, startStr, endStr, platformUrl),
          });
          sent++;
        } catch (e) {
          console.error(`Failed to send to ${voter.email}:`, e.message);
          failed.push(voter.email);
        }

      }
      console.log(`Notify job done — sent: ${sent}, failed: ${failed.length}`, failed.length ? failed : '');
    })();
  } catch (err) {
    console.error('Notify error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// ── GET /api/events/:id/results ──────────────────────────────────────────────
app.get('/api/events/:id/results', authenticate, async (req, res) => {
  try {
    const { id } = req.params;
    const eventDoc = await db.collection('events').doc(id).get();
    if (!eventDoc.exists) return res.status(404).json({ error: 'Event not found.' });

    const eventData = eventDoc.data();
    const positions = eventData.positions || [];
    const totalVoters = (eventData.voters || []).length;

    const snapshot = await db.collection('events').doc(id).collection('submissions').get();
    const submissions = snapshot.docs.map(doc => doc.data());
    const totalSubmissions = submissions.length;

    // Build tally: { positionName: { candidateName: count } }
    // candidates are stored as { name } objects
    const tally = {};
    for (const pos of positions) {
      tally[pos.name] = {};
      for (const cand of (pos.candidates || [])) {
        const candName = typeof cand === 'string' ? cand : cand.name;
        tally[pos.name][candName] = 0;
      }
    }
    for (const sub of submissions) {
      const votes = sub.votes || {};
      for (const [posName, candName] of Object.entries(votes)) {
        if (tally[posName] !== undefined && candName) {
          tally[posName][candName] = (tally[posName][candName] || 0) + 1;
        }
      }
    }

    const results = positions.map(pos => ({
      name: pos.name,
      candidates: (pos.candidates || []).map(cand => {
        const candName = typeof cand === 'string' ? cand : cand.name;
        return { name: candName, count: tally[pos.name]?.[candName] || 0 };
      }).sort((a, b) => b.count - a.count),
    }));

    return res.json({ results, totalSubmissions, totalVoters });
  } catch (err) {
    console.error('Get results error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// ── GET /api/events/:id/submissions ──────────────────────────────────────────────
app.get('/api/events/:id/submissions', authenticate, async (req, res) => {
  try {
    const { id } = req.params;
    const eventDoc = await db.collection('events').doc(id).get();
    if (!eventDoc.exists) return res.status(404).json({ error: 'Event not found.' });

    const snapshot = await db.collection('events').doc(id).collection('submissions').get();
    const submittedEmails = snapshot.docs.map(doc => doc.data().voterEmail).filter(Boolean);
    return res.json({ submittedEmails });
  } catch (err) {
    console.error('Get submissions error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// ── Voter Auth ────────────────────────────────────────────────────────────────

function buildOtpEmail(otp) {
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"/></head>
<body style="margin:0;padding:0;background:#f4f4f4;font-family:'Segoe UI',Arial,sans-serif">
  <table width="100%" cellpadding="0" cellspacing="0" style="padding:32px 0">
    <tr><td align="center">
      <table width="480" cellpadding="0" cellspacing="0" style="background:#fff;border-radius:10px;overflow:hidden;border:1px solid #e0e0e0">
        <tr><td style="background:#1a237e;padding:24px 32px">
          <div style="font-size:1rem;font-weight:700;color:#fff;letter-spacing:0.04em">IEEE Voting System</div>
        </td></tr>
        <tr><td style="padding:36px 32px;text-align:center">
          <p style="margin:0 0 8px;font-size:0.9rem;color:#555">Your verification code</p>
          <div style="font-size:2.6rem;font-weight:800;letter-spacing:0.18em;color:#1a237e;margin:12px 0 20px">${otp}</div>
          <p style="margin:0;font-size:0.8rem;color:#aaa">This code expires in <strong>10 minutes</strong>. Do not share it with anyone.</p>
        </td></tr>
        <tr><td style="background:#f0f0f0;padding:12px 32px;font-size:0.72rem;color:#aaa;text-align:center">
          If you did not request this, please ignore this email.
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>`;
}

// POST /api/voter/send-otp ─────────────────────────────────────────────────────
app.post('/api/voter/send-otp', otpLimiter, async (req, res) => {
  try {
    const { email } = req.body;
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: 'A valid email is required.' });
    }
    const emailLower = email.toLowerCase();

    const existing = await db.collection('voters').where('email', '==', emailLower).limit(1).get();
    if (!existing.empty) {
      return res.status(409).json({ error: 'An account with this email already exists.' });
    }

    const otp     = String(Math.floor(100000 + Math.random() * 900000));
    const otpHash = await bcrypt.hash(otp, 10);
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000);

    await db.collection('otps').doc(emailLower).set({
      otpHash,
      expiresAt: admin.firestore.Timestamp.fromDate(expiresAt),
      attempts: 0,
    });

    await transporter.sendMail({
      from: `"IEEE Voting System" <${process.env.EMAIL_FROM}>`,
      to: email,
      subject: 'Your verification code — IEEE Voting',
      html: buildOtpEmail(otp),
    });

    return res.json({ message: 'OTP sent.' });
  } catch (err) {
    console.error('Send OTP error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// POST /api/voter/signup ───────────────────────────────────────────────────────
app.post('/api/voter/signup', authLimiter, async (req, res) => {
  try {
    const { name, email, password, otp } = req.body;
    if (!name || !email || !password || !otp) {
      return res.status(400).json({ error: 'All fields are required.' });
    }
    if (password.length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters.' });
    }
    const emailLower = email.toLowerCase();

    const otpDoc = await db.collection('otps').doc(emailLower).get();
    if (!otpDoc.exists) {
      return res.status(400).json({ error: 'No OTP found. Please request a new one.' });
    }
    const otpData = otpDoc.data();

    if (new Date() > otpData.expiresAt.toDate()) {
      await db.collection('otps').doc(emailLower).delete();
      return res.status(400).json({ error: 'OTP expired. Please request a new one.' });
    }
    if (otpData.attempts >= 5) {
      await db.collection('otps').doc(emailLower).delete();
      return res.status(400).json({ error: 'Too many failed attempts. Please request a new OTP.' });
    }

    const otpValid = await bcrypt.compare(otp, otpData.otpHash);
    if (!otpValid) {
      await db.collection('otps').doc(emailLower).update({
        attempts: admin.firestore.FieldValue.increment(1),
      });
      return res.status(400).json({ error: 'Invalid OTP.' });
    }

    const alreadyExists = await db.collection('voters').where('email', '==', emailLower).limit(1).get();
    if (!alreadyExists.empty) {
      return res.status(409).json({ error: 'An account with this email already exists.' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    await db.collection('voters').add({
      name: escapeHtml(name.trim()),
      email: emailLower,
      passwordHash,
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
    });
    await db.collection('otps').doc(emailLower).delete();

    const token = jwt.sign({ email: emailLower, role: 'voter' }, process.env.JWT_SECRET, { expiresIn: '8h' });
    return res.json({ token, name: escapeHtml(name.trim()), email: emailLower });
  } catch (err) {
    console.error('Signup error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// POST /api/voter/login ────────────────────────────────────────────────────────
app.post('/api/voter/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }
    const emailLower = email.toLowerCase();

    const snap = await db.collection('voters').where('email', '==', emailLower).limit(1).get();
    if (snap.empty) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }
    const voter = snap.docs[0].data();
    const match = await bcrypt.compare(password, voter.passwordHash);
    if (!match) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    const token = jwt.sign({ email: emailLower, role: 'voter' }, process.env.JWT_SECRET, { expiresIn: '8h' });
    return res.json({ token, name: voter.name, email: emailLower });
  } catch (err) {
    console.error('Voter login error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// ── Voter dashboard middleware ─────────────────────────────────────────────────
function authenticateVoter(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Unauthorized.' });
  }
  try {
    const payload = jwt.verify(auth.split(' ')[1], process.env.JWT_SECRET);
    if (payload.role !== 'voter') return res.status(403).json({ error: 'Forbidden.' });
    req.voter = payload;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token.' });
  }
}

// GET /api/voter/events ────────────────────────────────────────────────────────
app.get('/api/voter/events', authenticateVoter, async (req, res) => {
  try {
    const email = req.voter.email.toLowerCase();
    const snapshot = await db.collection('events').orderBy('startDate', 'desc').get();
    const now = new Date();

    const myEvents = [];
    for (const doc of snapshot.docs) {
      const ev = doc.data();
      const voters = ev.voters || [];
      if (!voters.some(v => v.email.toLowerCase() === email)) continue;

      const toDate = (v) => v?.toDate ? v.toDate() : new Date(v);
      const start  = toDate(ev.startDate);
      const end    = toDate(ev.endDate);
      const status = now < start ? 'upcoming' : now <= end ? 'ongoing' : 'ended';

      // Check if voter already submitted
      const subSnap = await db.collection('events').doc(doc.id)
        .collection('submissions')
        .where('voterEmail', '==', email)
        .limit(1)
        .get();

      myEvents.push({
        id:        doc.id,
        name:      ev.name || '',
        startDate: ev.startDate,
        endDate:   ev.endDate,
        positions: ev.positions || [],
        status,
        hasVoted:  !subSnap.empty,
      });
    }

    return res.json({ events: myEvents });
  } catch (err) {
    console.error('Voter events error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// POST /api/voter/events/:id/submit ───────────────────────────────────────────
app.post('/api/voter/events/:id/submit', authenticateVoter, async (req, res) => {
  try {
    const { id }    = req.params;
    const email     = req.voter.email.toLowerCase();
    const { votes } = req.body; // { "PositionName": "CandidateName" }

    if (!votes || typeof votes !== 'object' || Array.isArray(votes)) {
      return res.status(400).json({ error: 'Invalid votes payload.' });
    }

    const eventDoc = await db.collection('events').doc(id).get();
    if (!eventDoc.exists) return res.status(404).json({ error: 'Event not found.' });

    const ev = eventDoc.data();

    // Check voter is registered for this event
    const voters = ev.voters || [];
    if (!voters.some(v => v.email.toLowerCase() === email)) {
      return res.status(403).json({ error: 'You are not registered for this event.' });
    }

    // Check event is currently ongoing
    const toDate = (v) => v?.toDate ? v.toDate() : new Date(v);
    const now = new Date();
    if (now < toDate(ev.startDate)) return res.status(400).json({ error: 'Voting has not started yet.' });
    if (now > toDate(ev.endDate))   return res.status(400).json({ error: 'Voting has ended.' });

    // Prevent double voting
    const existing = await db.collection('events').doc(id)
      .collection('submissions')
      .where('voterEmail', '==', email)
      .limit(1)
      .get();
    if (!existing.empty) {
      return res.status(409).json({ error: 'You have already voted in this event.' });
    }

    // Sanitise: only keep votes for valid positions and candidates
    // candidates stored as { name } objects, so resolve names first
    const positionCandidates = {};
    for (const p of (ev.positions || [])) {
      positionCandidates[p.name] = (p.candidates || []).map(c =>
        typeof c === 'string' ? c : c.name
      );
    }
    const cleanVotes = {};
    for (const [pos, cand] of Object.entries(votes)) {
      if (
        positionCandidates[pos] &&
        typeof cand === 'string' &&
        positionCandidates[pos].includes(cand.trim())
      ) {
        cleanVotes[pos] = cand.trim();
      }
    }

    await db.collection('events').doc(id).collection('submissions').add({
      voterEmail:  email,
      votes:       cleanVotes,
      submittedAt: admin.firestore.FieldValue.serverTimestamp(),
    });

    return res.json({ message: 'Vote submitted successfully.' });
  } catch (err) {
    console.error('Submit vote error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// ── Start ─────────────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`Backend running on http://localhost:${PORT}`));
