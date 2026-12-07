const express = require("express");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { fail, detail } = require("../utils/http");

const router = express.Router();

/** Trả danh mục quyền cố định, có thể lọc theo resource. */
async function listPermissions(req, res) {
  const details = Object.keys(req.query).filter((key) => key !== "resource").map((key) => detail(key, "FIELD_NOT_ALLOWED", `Không hỗ trợ tham số '${key}'.`));
  if (req.query.resource !== undefined && typeof req.query.resource !== "string") details.push(detail("resource", "INVALID_VALUE", "resource phải là chuỗi."));
  if (details.length) return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  const filter = req.query.resource ? { resource: req.query.resource } : {};
  const data = await Permission.find(filter).sort({ resource: 1, code: 1 }).select("-_id code resource action description").lean();
  return res.json({ data, meta: { totalItems: data.length } });
}

router.use(authenticate);
router.get("/", requirePermission("permissions:read"), listPermissions);
module.exports = router;
