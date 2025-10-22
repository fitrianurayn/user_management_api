import jwt from 'jsonwebtoken';
import bcrypt from 'bcrypt';
import dotenv from 'dotenv';
import pool from '../config/db.js';
import { createUser, findUserByEmail } from '../models/userModel.js';
import cloudinary from '../config/cloudinary.js';
import streamifier from 'streamifier';

dotenv.config();


// AUTH: REGISTER & LOGIN
export const register = async (req, res) => {
  try {
    const { username, email, password } = req.body;

    if (!email.includes('@') || password.length < 6) {
      return res.status(400).json({ message: 'Invalid email or password too short' });
    }

    const newUser = await createUser(username, email, password);
    res.status(201).json(newUser);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: 'Error registering user' });
  }
};


export const login = async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await findUserByEmail(email);

    if (!user) return res.status(404).json({ message: 'User not found' });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ message: 'Invalid credentials' });

    const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET);
    res.json({ token });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: 'Error logging in' });
  }
};


// CRUD: GET USER DATA
export const getUsers = async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT id, username, email, role, avatar_url FROM users');
    res.json(rows);
  } catch (error) {
    res.status(500).json({ message: 'Error fetching users' });
  }
};


// UPLOAD AVATAR (CLOUDINARY)
export const uploadAvatar = async (req, res) => {
  try {

    if (!req.file) return res.status(400).json({ message: 'No file uploaded' });

    const uploadStream = () =>
      new Promise((resolve, reject) => {
        const stream = cloudinary.uploader.upload_stream(
          { folder: 'avatars' },
          (err, result) => {
            if (err) reject(err);
            else resolve(result);
          }
        );
        streamifier.createReadStream(req.file.buffer).pipe(stream);
      });

    const result = await uploadStream();
    const { id } = req.user;

    await pool.query('UPDATE users SET avatar_url = $1, updated_at = NOW() WHERE id = $2', [result.secure_url, id]);

    res.json({ message: 'Avatar uploaded', url: result.secure_url });
  } catch (err) {
    console.error(err); // debug error
    res.status(500).json({ message: 'Upload failed', error: err.message });
  }
};


//EDIT PROFILE
export const editProfile = async (req, res) => {
  try {
    const userId = req.user.id; // dari JWT
    const { username, email, password } = req.body;

    // Validasi input
    if (email && !email.includes('@')) return res.status(400).json({ message: 'Invalid email' });
    if (password && password.length < 6) return res.status(400).json({ message: 'Password too short' });

    // Hash password jika diubah
    let hashedPassword = null;
    if (password) hashedPassword = await bcrypt.hash(password, 10);

    // Update database
    const query = `
      UPDATE users
      SET username = COALESCE($1, username),
          email = COALESCE($2, email),
          password = COALESCE($3, password),
          updated_at = NOW()
      WHERE id = $4
      RETURNING id, username, email, role, avatar_url
    `;
    const { rows } = await pool.query(query, [username, email, hashedPassword, userId]);
    res.json({ message: 'Profile updated', user: rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Failed to update profile', error: err.message });
  }
};

// DELETE PROFILE
export const deleteProfile = async (req, res) => {
  try {
    const userId = req.user.id; // ambil dari JWT

    // Hapus user dari database
    await pool.query('DELETE FROM users WHERE id = $1', [userId]);

    res.json({ message: 'Account deleted successfully' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Failed to delete account', error: err.message });
  }
};
