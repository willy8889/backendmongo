require("dotenv").config();
const express = require("express");
const cookieParser = require("cookie-parser");
const jwt = require("jsonwebtoken");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt"); // Change to "bcryptjs" if you installed bcryptjs

const app = express();
const port = process.env.PORT || 3000;

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

// 1. CONNECT TO MONGODB ATLAS
mongoose
  .connect(process.env.MONG_URI)
  .then(() => console.log("Connected to MongoDB Atlas"))
  .catch((err) => console.error("MongoDB connection error:", err));

// 2. USER SCHEMA & MODEL
const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true, trim: true },
  password: { type: String, required: true },
});

const col1 = mongoose.model("col1", userSchema,"col1");

// MIDDLEWARE: Verify JWT from HttpOnly cookie
function verifyToken(req, res, next) {
  const token = req.cookies.token;

  if (!token) {
    return res
      .status(403)
      .send(`Access denied. No cookie token found. <a href="/">Log in</a>`);
  }

  jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
    if (err) {
      return res
        .status(401)
        .send(`Invalid or expired token. <a href="/">Log in again</a>`);
    }

    req.user = decoded;
    next();
  });
}

// PUBLIC ROUTE: Login Page
app.get("/", (req, res) => {
  res.send(`<!DOCTYPE html>
    <html>
    <head>
      <title>Login</title>
      <style>
        body { font-family: sans-serif; max-width: 320px; margin: 60px auto; }
        input, button { width: 100%; padding: 10px; margin: 8px 0; box-sizing: border-box; }
        button { background: #007bff; color: white; border: none; cursor: pointer; }
        p { font-size: 14px; text-align: center; }
      </style>
    </head>
    <body>
      <h2>Login</h2>
      <form action="/login" method="POST">
        <input type="text" name="username" placeholder="Username" required />
        <input type="password" name="password" placeholder="Password" required />
        <button type="submit">Log In</button>
      </form>
      <p>New user? <a href="/register">Create an account</a></p>
    </body>
    </html>
  `);
});

// PUBLIC ROUTE: Registration Page
app.get("/register", (req, res) => {
  res.send(`<!DOCTYPE html>
    <html>
    <head>
      <title>Register</title>
      <style>
        body { font-family: sans-serif; max-width: 320px; margin: 60px auto; }
        input, button { width: 100%; padding: 10px; margin: 8px 0; box-sizing: border-box; }
        button { background: #28a745; color: white; border: none; cursor: pointer; }
        p { font-size: 14px; text-align: center; }
      </style>
    </head>
    <body>
      <h2>Create Account</h2>
      <form action="/register" method="POST">
        <input type="text" name="username" placeholder="Choose Username" required />
        <input type="password" name="password" placeholder="Choose Password" required />
        <button type="submit">Register</button>
      </form>
      <p>Already have an account? <a href="/">Log in here</a></p>
    </body>
    </html>
  `);
});

// PUBLIC ROUTE: Handle Registration Form Submission
app.post("/register", async (req, res) => {
  try {
    const { username, password } = req.body;

    // Hash password before saving to MongoDB
    const hashedPassword = await bcrypt.hash(password, 12);

    await col1.create({
      username,
      password: hashedPassword,
    });

    res.send(`
      <p>Account created for <strong>${username}</strong>!</p>
      <a href="/">Go to Login</a>
    `);
  } catch (err) {
    if (err.code === 11000) {
      return res
        .status(400)
        .send(`Username already taken. <a href="/register">Try another</a>`);
    }
    res.status(500).send(`Registration error: ${err.message}`);
  }
});

// PUBLIC ROUTE: Handle Login Form Submission
app.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    const user = await col1.findOne({ username });
    if (!user) {
      return res.status(401).send(`Invalid credentials. <a href="/">Try again</a>`);
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).send(`Invalid credentials. <a href="/">Try again</a>`);
    }

    const token = jwt.sign(
      { userId: user._id, username: user.username },
      process.env.JWT_SECRET,
      { expiresIn: "1h" }
    );

    res.cookie("token", token, {
      httpOnly: true,
      maxAge: 3600000,
    });

    return res.redirect("/dashboard");
  } catch (err) {
    res.status(500).send(`Server error: ${err.message}`);
  }
});

// PROTECTED ROUTE: Dashboard
app.get("/dashboard", verifyToken, (req, res) => {
  res.send(`
    <h2>Dashboard</h2>
    <p>Access Granted! Welcome, <strong>${req.user.username}</strong>.</p>
    <a href="/profile">Go to Protected Profile</a> | 
    <a href="/logout">Log Out</a>
  `);
});

// PROTECTED ROUTE: Profile
app.get("/profile", verifyToken, (req, res) => {
  res.send(`
    <h2>Profile Page</h2>
    <p>Still authenticated automatically via cookie for <strong>${req.user.username}</strong>!</p>
    <a href="/dashboard">Back to Dashboard</a> | 
    <a href="/logout">Log Out</a>
  `);
});

// PUBLIC ROUTE: Logout
app.get("/logout", (req, res) => {
  res.clearCookie("token");
  res.redirect("/");
});

app.listen(port, () => {
  console.log(`Server listening on http://localhost:${port}`);
});
