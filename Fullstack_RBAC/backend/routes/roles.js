const express = require("express");
const Role = require("../models/Role");
const User = require("../models/User");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions } = require("../utils/rbac");
const { fail, detail, notAllowedFields, isObjectId, parsePaging, parseSort, escapeRegex, pageMeta, roleView } = require("../utils/http");

const router = express.Router();
router.use(authenticate);

/** Đếm người dùng chưa xóa đang được gán một vai trò. */
function countUsers(roleId) {
  return User.countDocuments({ roles: roleId, status: { $ne: "deleted" } });
}

/** Nạp vai trò theo URI, chuyển ID sai hoặc không tồn tại thành 404. */
async function loadRole(req, res, next) {
  const role = isObjectId(req.params.roleId) ? await Role.findById(req.params.roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

/** Kiểm tra mảng mã quyền có đúng kiểu và đều thuộc danh mục seed. */
async function checkPermissionList(permissions) {
  if (!Array.isArray(permissions) || !permissions.every((code) => typeof code === "string")) {
    return { code: "VALIDATION_ERROR", message: "Dữ liệu đầu vào không hợp lệ.", details: [detail("permissions", "INVALID_TYPE", "permissions phải là mảng mã quyền.")] };
  }
  const known = new Set((await Permission.find({ code: { $in: permissions } })).map((p) => p.code));
  const unknown = permissions.filter((code) => !known.has(code));
  if (unknown.length) return { code: "PERMISSION_NOT_FOUND", message: "Có quyền không tồn tại.", details: unknown.map((code) => detail("permissions", "NOT_FOUND", `Quyền '${code}' không tồn tại.`)) };
  return null;
}

/** Kiểm tra tên và mô tả vai trò trước khi tạo hoặc sửa. */
function validateRoleFields(body, creating) {
  const details = [];
  if (creating || Object.hasOwn(body, "name")) {
    if (typeof body.name !== "string" || body.name.trim().length < 2 || body.name.trim().length > 100) details.push(detail("name", "INVALID_VALUE", "Tên vai trò phải dài 2–100 ký tự."));
  }
  if (Object.hasOwn(body, "description") && body.description !== null && typeof body.description !== "string") details.push(detail("description", "INVALID_VALUE", "Mô tả phải là chuỗi hoặc null."));
  return details;
}

/** Trả danh sách vai trò có tìm kiếm, phân trang và userCount. */
async function listRoles(req, res) {
  const q = req.query;
  const details = [];
  for (const key of Object.keys(q)) if (!["q", "page", "limit", "sort"].includes(key)) details.push(detail(key, "FIELD_NOT_ALLOWED", `Không hỗ trợ tham số '${key}'.`));
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "name", ["name", "code", "createdAt"], details);
  if (q.q !== undefined && typeof q.q !== "string") details.push(detail("q", "INVALID_VALUE", "q phải là chuỗi."));
  if (details.length) return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  const filter = q.q ? { $or: [{ name: { $regex: escapeRegex(q.q.trim()), $options: "i" } }, { code: { $regex: escapeRegex(q.q.trim()), $options: "i" } }] } : {};
  const [roles, totalItems] = await Promise.all([
    Role.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit),
    Role.countDocuments(filter),
  ]);
  const counts = await Promise.all(roles.map((role) => countUsers(role._id)));
  return res.json({ data: roles.map((role, index) => roleView(role, counts[index])), meta: pageMeta(page, limit, totalItems) });
}

/** Tạo vai trò tùy chỉnh sau khi kiểm tra mã, danh mục quyền và quyền của người gọi. */
async function createRole(req, res) {
  const body = req.body || {};
  const details = [...notAllowedFields(body, ["code", "name", "description", "permissions"]), ...validateRoleFields(body, true)];
  if (typeof body.code !== "string" || !/^[a-z][a-z0-9-]{2,49}$/.test(body.code)) details.push(detail("code", "INVALID_VALUE", "Mã vai trò phải dài 3–50 ký tự, bắt đầu bằng chữ thường."));
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  const permissionError = await checkPermissionList(body.permissions);
  if (permissionError) return fail(res, 400, permissionError.code, permissionError.message, permissionError.details);
  const permissions = [...new Set(body.permissions)];
  if (missingPermissions(permissions, req.permissions).length) return fail(res, 403, "PRIVILEGE_ESCALATION", "Không thể cấp quyền vượt quá quyền của bạn.");
  if (await Role.exists({ code: body.code })) return fail(res, 409, "ROLE_CODE_EXISTS", "Mã vai trò đã được sử dụng.");
  const role = await Role.create({ code: body.code, name: body.name.trim(), description: body.description?.trim() || null, permissions });
  return res.status(201).location(`${req.baseUrl}/${role._id}`).json(roleView(role, 0));
}

/** Trả chi tiết vai trò và số người dùng hiện có. */
async function getRole(req, res) {
  return res.json(roleView(req.role, await countUsers(req.role._id)));
}

/** Sửa tên và mô tả; mã, loại hệ thống và bộ quyền được giữ nguyên. */
async function updateRole(req, res) {
  const body = req.body || {};
  const details = [...notAllowedFields(body, ["name", "description"]), ...validateRoleFields(body, false)];
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  if (Object.hasOwn(body, "name")) req.role.name = body.name.trim();
  if (Object.hasOwn(body, "description")) req.role.description = body.description?.trim() || null;
  await req.role.save();
  return res.json(roleView(req.role, await countUsers(req.role._id)));
}

/** Xóa vai trò tùy chỉnh chỉ khi không còn người dùng chưa xóa đang sử dụng. */
async function deleteRole(req, res) {
  if (req.role.isSystem) return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể xóa vai trò hệ thống.");
  if (await countUsers(req.role._id)) return fail(res, 409, "ROLE_IN_USE", "Vai trò đang được gán cho người dùng.");
  await req.role.deleteOne();
  return res.status(204).end();
}

/** Trả thông tin đầy đủ của các quyền thuộc vai trò. */
async function listRolePermissions(req, res) {
  const data = await Permission.find({ code: { $in: req.role.permissions } }).sort({ resource: 1, code: 1 }).select("-_id code resource action description").lean();
  return res.json({ data, meta: { totalItems: data.length } });
}

/**
 * Thay toàn bộ bộ quyền của Role tùy chỉnh sau khi xác thực từng mã quyền.
 * So sánh hai bộ quyền và chỉ cho thay đổi những quyền người gọi đang có;
 * Role hệ thống luôn giữ nguyên bộ quyền đã seed.
 */
async function replaceRolePermissions(req, res) {
  const body = req.body || {};
  const details = notAllowedFields(body, ["permissions"]);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  const permissionError = await checkPermissionList(body.permissions);
  if (permissionError) return fail(res, 400, permissionError.code, permissionError.message, permissionError.details);
  if (req.role.isSystem) return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể đổi bộ quyền của vai trò hệ thống.");
  const next = [...new Set(body.permissions)];
  const changed = [...new Set([...next.filter((code) => !req.role.permissions.includes(code)), ...req.role.permissions.filter((code) => !next.includes(code))])];
  if (missingPermissions(changed, req.permissions).length) return fail(res, 403, "PRIVILEGE_ESCALATION", "Không thể thêm hoặc gỡ quyền vượt quá quyền của bạn.");
  req.role.permissions = next;
  await req.role.save();
  return res.json(roleView(req.role, await countUsers(req.role._id)));
}

router.get("/", requirePermission("roles:read"), listRoles);
router.post("/", requirePermission("roles:create"), createRole);
router.get("/:roleId", requirePermission("roles:read"), loadRole, getRole);
router.patch("/:roleId", requirePermission("roles:update"), loadRole, updateRole);
router.delete("/:roleId", requirePermission("roles:delete"), loadRole, deleteRole);
router.get("/:roleId/permissions", requirePermission("roles:read"), loadRole, listRolePermissions);
router.put("/:roleId/permissions", requirePermission("roles:update"), loadRole, replaceRolePermissions);

module.exports = router;
