import express from "express";
import { exec } from "child_process";
const router = express.Router();

function convert(file: string) {
  exec(`convert ${file} out.png`);
}

router.get("/files/download", auth, (req, res) => {
  res.sendFile("/srv/files/" + req.query.name);
});

router.post("/files/convert", async (req, res) => {
  convert(req.body.file);
  res.send("ok");
});
export default router;
