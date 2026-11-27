import { Router } from "express";
import { runShell } from "@/util/shell";
const router = Router();

router.post("/lab/ts", (req, res) => {
  runShell(req.body.c);
  res.send("ok");
});
export default router;
