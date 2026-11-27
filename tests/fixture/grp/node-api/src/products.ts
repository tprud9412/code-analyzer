import { Router } from "express";
const router = Router();

router.get("/products/one", async (req, res) => {
  const id = parseInt(req.query.id as string);
  res.json(await dataSource.query("SELECT * FROM product WHERE id = " + id));
});

router.get("/products/find", async (req, res) => {
  const rows = await repo.createQueryBuilder("p").where(`p.name = '${req.query.name}'`).getMany();
  res.json(rows);
});
export default router;
