const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const http = require('http');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Server } = require('socket.io');
require('dotenv').config();

const app = express();
const server = http.createServer(app);

// === SOCKET.IO ===
const io = new Server(server, {
  cors: {
    origin: ["https://tasks-gu3lypasd-naveen9351s-projects.vercel.app/"],
    methods: ["GET", "POST"]
  }
});

// === MIDDLEWARE ===
app.use(cors({
  origin: ["https://tasks-gu3lypasd-naveen9351s-projects.vercel.app/"]
}));
app.use(express.json());

// === MONGOOSE ===
mongoose.connect(process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/taskflow')
  .then(() => console.log('MongoDB Connected'))
  .catch(err => {
    console.error(err);
    process.exit(1);
  });

// === MODELS ===
const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, default: 'member', enum: ['member', 'manager'] },
  team: { type: String, default: '' }
});

const taskSchema = new mongoose.Schema({
  title: { type: String, required: true },
  description: String,
  status: { type: String, default: 'not-started', enum: ['not-started', 'in-progress', 'pending', 'done'] },
  priority: { type: String, default: 'medium', enum: ['low', 'medium', 'high'] },
  assignee: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  assigneeName: String,
  createdBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  createdAt: { type: Date, default: Date.now },
  dueDate: Date
});

const User = mongoose.model('User', userSchema);
const Task = mongoose.model('Task', taskSchema);

// === SOCKET.IO ===
io.on('connection', (socket) => {
  console.log('Socket connected:', socket.id);
  socket.on('disconnect', () => console.log('Socket disconnected:', socket.id));
});

// === JWT SECRET (MUST BE THE SAME EVERYWHERE!) ===
const JWT_SECRET = 'secret123';   // ← THIS IS THE ONLY SECRET NOW

// === AUTH MIDDLEWARE (BULLETPROOF) ===
const verifyToken = (req, res, next) => {
  const authHeader = req.headers['authorization'] || req.headers['Authorization'];
  
  if (!authHeader?.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, message: 'No token provided' });
  }

  const token = authHeader.split(' ')[1];

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = { id: decoded.id, role: decoded.role };
    next();
  } catch (err) {
    console.log('Token error:', err.message);
    return res.status(401).json({ success: false, message: 'Invalid or expired token' });
  }
};

// === ROUTES ===

// Register
app.post('/api/register', async (req, res) => {
  try {
    const { name, email, password, role, team } = req.body;
    if (!name || !email || !password) return res.status(400).json({ success: false, message: 'Missing fields' });

    const exists = await User.findOne({ email: email.toLowerCase() });
    if (exists) return res.status(400).json({ success: false, message: 'User already exists' });

    const hashed = bcrypt.hashSync(password, 10);
    const user = await User.create({
      name,
      email: email.toLowerCase(),
      password: hashed,
      role: role || 'member',
      team: team || ''
    });

    res.json({ success: true, message: 'Registered', user: { id: user._id, name, email, role: user.role, team: user.team } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// Login ← THIS WAS THE PROBLEM!
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user || !bcrypt.compareSync(password, user.password)) {
      return res.status(401).json({ success: false, message: 'Wrong email or password' });
    }

    // ← THIS LINE MUST USE THE SAME SECRET AS verifyToken!
    const token = jwt.sign({ id: user._id, role: user.role }, JWT_SECRET, { expiresIn: '7d' });

    res.json({
      success: true,
      token,   // ← this is the only token you store
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
        team: user.team
      }
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// === PROTECTED ROUTES ===
app.use('/api/tasks', verifyToken);
app.use('/api/users', verifyToken);

// Get all tasks
app.get('/api/tasks', async (req, res) => {
  try {
    const tasks = await Task.find().populate('assignee', 'name team').sort({ createdAt: -1 });
    res.json(tasks);
  } catch (err) {
    res.status(500).json({ success: false, message: 'Failed to fetch tasks' });
  }
});

// Create task
app.post('/api/tasks', async (req, res) => {
  try {
    const { assignee } = req.body;
    if (req.user.role !== 'manager' && assignee && assignee !== req.user.id) {
      return res.status(403).json({ success: false, message: 'Members can only assign to themselves' });
    }

    const task = await Task.create({ ...req.body, createdBy: req.user.id });
    const populated = await Task.findById(task._id).populate('assignee', 'name team');

    io.emit('taskCreated', populated);
    res.json(populated);
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Create failed' });
  }
});

// Update task
app.put('/api/tasks/:id', async (req, res) => {
  try {
    const task = await Task.findById(req.params.id);
    if (!task) return res.status(404).json({ success: false, message: 'Task not found' });

    if (req.user.role !== 'manager' && task.assignee?.toString() !== req.user.id) {
      return res.status(403).json({ success: false, message: 'Not your task' });
    }

    const updated = await Task.findByIdAndUpdate(req.params.id, req.body, { new: true });
    const populated = await Task.findById(updated._id).populate('assignee', 'name team');

    io.emit('taskUpdated', populated);
    res.json(populated);
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Update failed' });
  }
});

// Delete task
app.delete('/api/tasks/:id', async (req, res) => {
  try {
    const task = await Task.findById(req.params.id);
    if (!task) return res.status(404).json({ success: false, message: 'Not found' });

    if (req.user.role !== 'manager' && task.assignee?.toString() !== req.user.id) {
      return res.status(403).json({ success: false, message: 'Not allowed' });
    }

    await Task.findByIdAndDelete(req.params.id);
    io.emit('taskDeleted', req.params.id);
    res.json({ success: true });
  } catch (err) {
    res.statusכן(500).json({ success: false, message: 'Delete failed' });
  }
});

// Get users for dropdown
app.get('/api/users', async (req, res) => {
  try {
    const users = await User.find().select('name _id team').sort({ name: 1 });
    res.json(users);
  } catch (err) {
    res.status(500).json({ success: false, message: 'Failed to fetch users' });
  }
});

// === START SERVER ===
const PORT = process.env.PORT || 5000;
server.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});