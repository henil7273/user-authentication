import User from "../models/User.js";
import Token from "../models/Token.js";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";

export const getUsers = async (req, res) => {
  try {
    const users = await User.find();
    res.json(users);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
};

export const createUser = async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // Check if user exists
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ message: "User already exists" });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Save user
    const newUser = new User({
      name,
      email,
      password: hashedPassword,
    });

    await newUser.save();

    res.status(201).json({ message: "User created successfully", user: newUser });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
};

export const loginUser = async (req, res) => {
  const { email, password } = req.body;

  try {
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: "User not found" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ message: "Invalid password" });

    // Access Token (10s)
    const accessToken = jwt.sign(
      { id: user._id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: "10s" }
    );

    // Refresh Token (30m)
    const refreshToken = jwt.sign(
      { id: user._id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: "30m" }
    );

    // Hash before storing in DB
    const hashedToken = await bcrypt.hash(refreshToken, 10);

    // Save hashed refresh token
    await Token.create({
      userId: user._id,
      token: hashedToken,
      expiresAt: new Date(Date.now() + 30 * 60 * 1000), // 30 min
    });

    // Send raw refresh token to frontend
    res.json({
      message: "Login successful",
      accessToken,
      refreshToken, // raw token for client
      user: { id: user._id, name: user.name, email: user.email },
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
};

export const refreshToken = async (req, res) => {
  const { refreshToken } = req.body;

  if (!refreshToken) return res.status(401).json({ message: "No refresh token provided" });

  try {
    const storedToken = await Token.findOne({ token: refreshToken });
    if (!storedToken) return res.status(403).json({ message: "Invalid refresh token" });

    jwt.verify(refreshToken, process.env.JWT_SECRET, async (err, decoded) => {
      if (err) return res.status(403).json({ message: "Refresh token expired or invalid" });

      const newAccessToken = jwt.sign(
        { id: decoded.id, email: decoded.email },
        process.env.JWT_SECRET,
        { expiresIn: "10s" }
      );

      const newRefreshToken = jwt.sign(
        { id: decoded.id, email: decoded.email },
        process.env.JWT_SECRET,
        { expiresIn: "30m" }
      );

      console.log("access token ", storedToken.token);
      console.log("refresh token ", newRefreshToken);
      storedToken.token = newRefreshToken;
      storedToken.expiresAt = new Date(Date.now() + 30 * 60 * 1000);
      await storedToken.save();

      res.json({ accessToken: newAccessToken, refreshToken: newRefreshToken });
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
};

export const getuserdetails = async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select("-password");
    res.json({ user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
};

export const logoutUser = async (req, res) => {
  try {
    const { token: refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ message: "No token provided" });
    }

    // Fetch all stored tokens
    const tokens = await Token.find({});
    let deleted = false;

    for (const dbToken of tokens) {
      const match = await bcrypt.compare(refreshToken, dbToken.token);
      if (match) {
        await Token.deleteOne({ _id: dbToken._id });
        deleted = true;
        break;
      }
    }

    if (!deleted) {
      return res.status(404).json({ message: "Token not found in DB" });
    }

    res.clearCookie("jwt"); // optional if you set cookies
    return res.status(200).json({ message: "Logged out successfully" });
  } catch (err) {
    console.error("Logout error:", err);
    return res.status(500).json({ message: "Logout failed", error: err.message });
  }
};



