import express from "express";
import { getUsers, createUser, loginUser, getuserdetails, refreshToken, logoutUser } from "../controllers/userController.js";
import { authMiddleware } from "../middleware/authmiddleware.js";

const router = express.Router();

router.get("/", authMiddleware ,getUsers);
router.post("/" ,createUser);
router.post("/login", loginUser);
router.get("/me", authMiddleware, getuserdetails);
router.post("/refresh", refreshToken);
router.post("/logout", logoutUser);


export default router;
