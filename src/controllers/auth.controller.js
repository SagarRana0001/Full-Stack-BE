const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const db = require("../config/db");
const jwtConfig = require("../config/jwt");
const { sendOTPEmail } = require("../config/email");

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
          email: user.email
        }
      });
    }
  );
};

/* FORGOT PASSWORD - SEND OTP */
exports.forgotPassword = async (req, res) => {
  const { email } = req.body;

  // Generate 6-digit OTP
  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  const expiry = new Date(Date.now() + 15 * 60 * 1000); // 15 minutes

  db.query(
    "UPDATE users SET reset_token=?, reset_token_expiry=? WHERE email=?",
    [otp, expiry, email],
    async (err, result) => {
      if (err) {
        return res.status(500).json({ message: "Failed to generate OTP" });
      }
      if (!result.affectedRows) {
        return res.status(404).json({ message: "Email not found" });
      }

      // Send OTP via email
      try {
        await sendOTPEmail(email, otp);
        res.json({
          message: "OTP has been sent to your email address",
        });
      } catch (emailError) {
        console.error("Error sending email:", emailError);
        
        // Development fallback: If email not configured, return OTP in response for testing
        if (emailError.code === "EMAIL_NOT_CONFIGURED" && process.env.NODE_ENV !== "production") {
          console.log("⚠️  Email not configured. OTP for development:", otp);
          res.json({
            message: "OTP generated (Email service not configured - Development mode)",
            otp: otp, // Only in development
            development: true
          });
          return;
        }
        
        // Provide more specific error messages
        let errorMessage = "Failed to send email. Please try again later.";
        
        if (emailError.code === "EMAIL_NOT_CONFIGURED") {
          errorMessage = "Email service is not configured. Please contact administrator.";
          console.error("⚠️  SMTP credentials missing in .env file");
        } else if (emailError.code === "EAUTH") {
          errorMessage = "Email authentication failed. Please check SMTP credentials.";
          console.error("⚠️  Invalid SMTP credentials");
        } else if (emailError.code === "ECONNECTION") {
          errorMessage = "Could not connect to email server. Please try again later.";
          console.error("⚠️  SMTP connection failed");
        } else if (emailError.response) {
          errorMessage = `Email server error: ${emailError.response}`;
        }
        
        res.status(500).json({ 
          message: errorMessage,
          error: process.env.NODE_ENV === "development" ? emailError.message : undefined
        });
      }
    }
  );
};

/* VERIFY OTP */
exports.verifyOTP = (req, res) => {
  const { email, otp } = req.body;

  db.query(
    "SELECT * FROM users WHERE email = ? AND reset_token = ? AND reset_token_expiry > NOW()",
    [email, otp],
    (err, result) => {
      if (err) {
        return res.status(500).json({ message: "Failed to verify OTP" });
      }
      if (!result.length) {
        return res.status(400).json({ message: "Invalid or expired OTP" });
      }

      // OTP verified successfully - return success (no auto-login)
      res.json({ 
        message: "OTP verified successfully",
        verified: true
      });
    }
  );
};

/* RESET PASSWORD WITH OTP */
exports.resetPassword = async (req, res) => {
  const { email, otp, newPassword, confirmPassword } = req.body;

  // Validate password match
  if (newPassword !== confirmPassword) {
    return res.status(400).json({ message: "Passwords do not match" });
  }

  if (newPassword.length < 6) {
    return res.status(400).json({ message: "Password must be at least 6 characters" });
  }

  // Verify OTP first
  db.query(
    "SELECT * FROM users WHERE email = ? AND reset_token = ? AND reset_token_expiry > NOW()",
    [email, otp],
    async (err, result) => {
      if (err) {
        return res.status(500).json({ message: "Failed to verify OTP" });
      }
      if (!result.length) {
        return res.status(400).json({ message: "Invalid or expired OTP" });
      }

      // OTP verified, update password
      const hashed = await bcrypt.hash(newPassword, 10);

      db.query(
        "UPDATE users SET password=?, reset_token=NULL, reset_token_expiry=NULL WHERE email=? AND reset_token=?",
        [hashed, email, otp],
        (err, updateResult) => {
          if (err) {
            return res.status(500).json({ message: "Failed to reset password" });
          }
          if (!updateResult.affectedRows) {
            return res.status(400).json({ message: "Failed to reset password" });
          }

          res.json({ message: "Password reset successful" });
        }
      );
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
      return res.status(400).json({ message: "Password must be at least 6 characters" });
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
            return res.status(500).json({ message: "Failed to fetch updated profile" });
          }
          res.json({ 
            message: "Profile updated successfully",
            user: result[0]
          });
        }
      );
    }
  );
};
