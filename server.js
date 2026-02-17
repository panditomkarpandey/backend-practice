const express = require("express");
const mongoose = require("mongoose");
require("dotenv").config();
const User = require("./models/user");
const dns = require("dns");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

dns.setServers(["8.8.8.8", "8.8.4.4"]);

const app = express();
app.use(express.json());

mongoose
  .connect(process.env.MONGODB_URI)
  .then(() => console.log("MongoDB Connected"))
  .catch((err) => console.log("MongoDB Connection Error:", err));

app.get("/", (req, res) => {
  res.send("Hello World!");
});

app.get("/login", (req, res) => {
  res.send("good day");
});

app.get("/login/signup", (req, res) => {
  res.send("good morning");
});

app.post("/api/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // Basic validation
    if (!name || !email || !password) {
      return res.status(400).json({
        message: "All fields are required",
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await User.create({
      name,
      email,
      password: hashedPassword,
    });

    res.status(201).json({
      message: "User registered successfully",
      user,
    });
  } catch (error) {
    res.status(500).json({
      message: "Registration failed",
      error: error.message,
    });
  }
});

//login route

app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    // 1️⃣ Basic validation
    if (!email || !password) {
      return res.status(400).json({
        message: "Email and password required",
      });
    }

    // 2️⃣ Check user exists
    const user = await User.findOne({ email });

    if (!user) {
      return res.status(404).json({
        message: "User not found",
      });
    }

    // 3️⃣ Check password match

    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
      return res.status(401).json({
        message: "Invalid password",
      });
    }

    // 4️⃣ Generate JWT token
    const token = jwt.sign(
      { id: user._id }, // Payload
      "mysecretkey", // Secret key
      { expiresIn: "1h" }, // Expiry time
    );

    // 5️⃣ Send response (without password)
    res.status(200).json({
      message: "Login successful",
      token,
    });
  } catch (error) {
    res.status(500).json({
      message: "Login failed",
      error: error.message,
    });
  }
});

console.log("LOGIN ROUTE FILE RUNNING");

app.get("/api/profile", async (req, res) => {
  try {
    // 1️⃣ Header se token lo
    const token = req.headers.authorization;

    if (!token) {
      return res.status(401).json({
        message: "No token provided",
      });
    }

    // 2️⃣ Token verify karo
    const decoded = jwt.verify(token, "mysecretkey");

    // 3️⃣ User find karo
    const user = await User.findById(decoded.id).select("-password");

    res.status(200).json(user);
  } catch (error) {
    res.status(401).json({
      message: "Invalid token",
    });
  }
});

app.listen(5500, () => {
  console.log(`Example app listening on port 5500`);
  console.log(`http://localhost:5500`);
});
