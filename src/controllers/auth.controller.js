const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const db = require("../config/db");
const jwtConfig = require("../config/jwt");
const crypto = require("crypto");
const nodemailer = require("nodemailer");

const sendEmail = require("../utils/sendEmail");

/* REGISTER */
exports.register = async (req, res) => {
  const { name, email, password, confirmPassword } = req.body;

  // Validate required fields
  if (!name || !email || !password || !confirmPassword) {
    return res.status(400).json({ message: "All fields are required" });
  }

  // Validate password match
  if (password !== confirmPassword) {
    return res.status(400).json({ message: "Passwords do not match" });
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  db.query(
    "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
    [name, email, hashedPassword],
    (err) => {
      if (err) return res.status(400).json({ message: "Email already exists" });

      res.status(201).json({ message: "User registered successfully" });
    }
  );
};

/* LOGIN */
exports.login = (req, res) => {
  const { email, password } = req.body;

  db.query(
    "SELECT * FROM users WHERE email = ?",
    [email],
    async (err, result) => {
      if (!result.length)
        return res.status(404).json({ message: "User not found" });

      const user = result[0];
      const isMatch = await bcrypt.compare(password, user.password);

      if (!isMatch)
        return res.status(401).json({ message: "Invalid credentials" });

      const token = jwt.sign({ id: user.id }, jwtConfig.secret, {
        expiresIn: jwtConfig.expiresIn,
      });

      res.json({
        token,
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
        },
      });
    }
  );
};

/* GET PROFILE */
exports.profile = (req, res) => {
  db.query(
    "SELECT id, name, email FROM users WHERE id=?",
    [req.userId],
    (err, result) => {
      res.json(result[0]);
    }
  );
};

/* UPDATE PROFILE */
exports.updateProfile = async (req, res) => {
  const { name, password, confirmPassword } = req.body;

  // Validate password if provided
  if (password) {
    if (!confirmPassword) {
      return res.status(400).json({ message: "Please confirm your password" });
    }
    if (password !== confirmPassword) {
      return res.status(400).json({ message: "Passwords do not match" });
    }
    if (password.length < 6) {
      return res
        .status(400)
        .json({ message: "Password must be at least 6 characters" });
    }
  }

  // Build update query dynamically
  const updates = [];
  const values = [];

  if (name) {
    updates.push("name = ?");
    values.push(name);
  }

  if (password) {
    const hashedPassword = await bcrypt.hash(password, 10);
    updates.push("password = ?");
    values.push(hashedPassword);
  }

  if (updates.length === 0) {
    return res.status(400).json({ message: "No fields to update" });
  }

  values.push(req.userId);

  db.query(
    `UPDATE users SET ${updates.join(", ")} WHERE id = ?`,
    values,
    (err) => {
      if (err) {
        return res.status(500).json({ message: "Failed to update profile" });
      }

      // Fetch updated user data
      db.query(
        "SELECT id, name, email FROM users WHERE id = ?",
        [req.userId],
        (err, result) => {
          if (err || !result.length) {
            return res
              .status(500)
              .json({ message: "Failed to fetch updated profile" });
          }
          res.json({
            message: "Profile updated successfully",
            user: result[0],
          });
        }
      );
    }
  );
};

/* FORGOT PASSWORD */
exports.forgotPassword = (req, res) => {
  const { email } = req.body;

  if (!email) return res.status(400).json({ message: "Email is required" });

  db.query(
    "SELECT id, email FROM users WHERE email = ?",
    [email],
    async (err, result) => {
      if (err) return res.status(500).json({ message: "Database error" });

      // Always return success (security reason)
      if (!result.length) {
        return res.json({
          message: "If this email exists, a reset link has been sent",
        });
      }

      const userEmail = result[0].email;

      // Generate token
      const resetToken = crypto.randomBytes(32).toString("hex");

      // Hash token to store in DB
      const hashedToken = crypto
        .createHash("sha256")
        .update(resetToken)
        .digest("hex");

      const expiry = new Date(Date.now() + 15 * 60 * 1000); // 15 min

      // Store hashed token and expiry
      db.query(
        "UPDATE users SET reset_token=?, reset_token_expiry=? WHERE email=?",
        [hashedToken, expiry, userEmail]
      );

      // Generate reset link for frontend (Vite on port 5173)
      const resetLink = `${process.env.FRONTEND_URL}/reset-password?token=${resetToken}&email=${userEmail}`;

      // Send email
      await sendEmail(
        userEmail,
        "Reset Password",
        `Click the link to reset your password:\n\n${resetLink}`
      );

      res.json({
        message: "If this email exists, a reset link has been sent",
      });
    }
  );
};

/* RESET PASSWORD */
// const crypto = require("crypto");
// const bcrypt = require("bcryptjs");
// const db = require("../config/db");

exports.resetPassword = async (req, res) => {
  const { email, token, newPassword, confirmPassword } = req.body;

  if (!email || !token || !newPassword || !confirmPassword) {
    return res.status(400).json({ message: "All fields are required" });
  }

  if (newPassword !== confirmPassword) {
    return res.status(400).json({ message: "Passwords do not match" });
  }

  // Hash the token from URL
  const hashedToken = crypto.createHash("sha256").update(token).digest("hex");

  // Check token & expiry
  db.query(
    "SELECT id, reset_token_expiry FROM users WHERE email=? AND reset_token=?",
    [email, hashedToken],
    async (err, result) => {
      if (err) return res.status(500).json({ message: "Database error" });
      if (!result.length)
        return res.status(400).json({ message: "Invalid or expired token" });

      const expiry = new Date(result[0].reset_token_expiry);
      if (expiry < new Date()) {
        return res.status(400).json({ message: "Token has expired" });
      }

      // Hash new password
      const hashedPassword = await bcrypt.hash(newPassword, 10);

      // Update password & clear token
      db.query(
        "UPDATE users SET password=?, reset_token=NULL, reset_token_expiry=NULL WHERE email=?",
        [hashedPassword, email],
        (err) => {
          if (err)
            return res
              .status(500)
              .json({ message: "Failed to reset password" });

          res.json({ message: "Password reset successful" });
        }
      );
    }
  );
};
