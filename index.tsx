import express from "express@4";
import { MongoClient } from "mongodb@6";
import jwt from "jsonwebtoken@9";
import { createHash } from "node:crypto";

const url = Bun.env.MONGO_URL!;
const SECRET = createHash("sha256").update("jwt:" + url).digest("hex");
const db = (await new MongoClient(url).connect()).db("shop");
const users = db.collection<any>("users"), products = db.collection<any>("products"), orders = db.collection<any>("orders");

const seed = [["p1", "Wireless Headphones", 1999], ["p2", "Smart Watch", 2999], ["p3", "Backpack", 999], ["p4", "Water Bottle", 399], ["p5", "Desk Lamp", 749], ["p6", "Keyboard", 1299]];
for (const [id, name, price] of seed) await products.updateOne({ _id: id }, { $set: { name, price } }, { upsert: true });

const app = express();
app.use((req, res, next) => {
  res.set({ "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Content-Type, Authorization", "Access-Control-Allow-Methods": "GET, POST" });
  req.method === "OPTIONS" ? res.sendStatus(204) : next();
});
app.use(express.json({ limit: "20kb" }));

const wrap = (fn: any) => (req: any, res: any) => fn(req, res).catch((e: any) => { console.error(e); res.status(500).json({ error: "Server error" }); });
const auth = (req: any, res: any, next: any) => {
  try { req.user = jwt.verify((req.headers.authorization || "").slice(7), SECRET); next(); }
  catch { res.status(401).json({ error: "Please log in" }); }
};
const token = (email: string) => ({ email, token: jwt.sign({ email }, SECRET, { expiresIn: "1d" }) });
const creds = (b: any) => ({ email: String(b?.email || "").trim().toLowerCase(), password: String(b?.password || "") });

app.get("/", (_q, res) => res.json({ ok: true, routes: ["POST /api/register", "POST /api/login", "GET /api/products", "GET /api/orders", "POST /api/orders"] }));
app.post("/api/register", wrap(async (req: any, res: any) => {
  const { email, password } = creds(req.body);
  if (!/^\S+@\S+\.\S+$/.test(email) || password.length < 6) return res.status(400).json({ error: "Enter a valid email and a password of 6+ characters" });
  try { await users.insertOne({ _id: email, hash: await Bun.password.hash(password) }); }
  catch (e: any) { if (e.code === 11000) return res.status(409).json({ error: "Account already exists" }); throw e; }
  res.status(201).json(token(email));
}));
app.post("/api/login", wrap(async (req: any, res: any) => {
  const { email, password } = creds(req.body);
  const u = await users.findOne({ _id: email });
  if (!u || !password || !(await Bun.password.verify(password, u.hash))) return res.status(401).json({ error: "Wrong email or password" });
  res.json(token(email));
}));
app.get("/api/products", wrap(async (_q: any, res: any) => res.json(await products.find().sort({ _id: 1 }).toArray())));
app.get("/api/orders", auth, wrap(async (req: any, res: any) => res.json(await orders.find({ email: req.user.email }).sort({ createdAt: -1 }).limit(50).toArray())));
app.post("/api/orders", auth, wrap(async (req: any, res: any) => {
  const list = Array.isArray(req.body?.items) ? req.body.items.slice(0, 20) : [];
  const items: any[] = [];
  for (const i of list) {
    const p = await products.findOne({ _id: String(i?.id) });
    const qty = Number(i?.qty);
    if (!p || !Number.isInteger(qty) || qty < 1 || qty > 10) return res.status(400).json({ error: "Invalid cart (maximum 10 of each item)" });
    items.push({ id: p._id, name: p.name, price: p.price, qty });
  }
  if (!items.length) return res.status(400).json({ error: "Cart is empty" });
  const order = { email: req.user.email, items, total: items.reduce((s, i) => s + i.price * i.qty, 0), status: "Placed", createdAt: new Date() };
  await orders.insertOne(order);
  res.status(201).json(order);
}));

app.listen(Number(Bun.env.PORT || 3000), () => console.log("API ready"));
