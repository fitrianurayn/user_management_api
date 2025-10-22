import express from 'express';
import { register, login, getUsers, uploadAvatar, editProfile, deleteProfile } from '../controllers/userController.js';
import { verifyToken } from '../middleware/auth.js';
import upload from '../middleware/upload.js';

const router = express.Router();

// ✅ Auth routes
router.post('/register', register);
router.post('/login', login);


// ✅ Protected routes
router.get('/', verifyToken, getUsers);
router.post('/avatar', verifyToken, upload.single('file'), uploadAvatar);
router.put('/me', verifyToken, editProfile);
router.delete('/me', verifyToken, deleteProfile);

export default router;
