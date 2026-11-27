import { Router } from "express";
import axios from "axios";
const router = Router();

router.get("/products/one", async (req, res) => {
  const id = parseInt(req.query.id as string);
  res.json(await dataSource.query("SELECT * FROM product WHERE id = " + id));
});

router.get("/products/find", async (req, res) => {
  const rows = await repo.createQueryBuilder("p").where(`p.name = '${req.query.name}'`).getMany();
  res.json(rows);
});
router.get("/products/price", async (req, res) => {
  const r = await axios.get(process.env.PRICE_API + "/internal/report?name=" + req.query.n);
  res.json(r.data);
});
router.put("/products/:id", async (req, res) => {
  await Product.update(req.body, { where: { id: req.params.id } });
  res.json({ ok: true });
});
export default router;
