const express = require("express");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const Role = require("../models/Role");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions, isLastSuperAdmin } = require("../utils/rbac");
const { fail, detail, notAllowedFields, isObjectId, parsePaging, parseSort, escapeRegex, pageMeta, userView, roleSummary } = require("../utils/http");

const router = express.Router();
const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;
router.use(authenticate);

/** Nạp người dùng chưa xóa theo URI và chuẩn hóa ID sai thành 404. */
async function loadUser(req, res, next) {
  const user = isObjectId(req.params.userId)
    ? await User.findOne({ _id: req.params.userId, status: { $ne: "deleted" } }).populate("roles") : null;
  if (!user) return fail(res, 404, "USER_NOT_FOUND", "Không tìm thấy người dùng.");
  req.target = user;
  next();
}

/** Nạp vai trò theo URI cho thao tác gán và gỡ. */
async function loadRole(req, res, next) {
  const role = isObjectId(req.params.roleId) ? await Role.findById(req.params.roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

/** Kiểm tra các trường User cơ bản trước khi ghi dữ liệu. */
function validateUserFields(body, creating) {
  const details = [];
  if (creating || Object.hasOwn(body, "email")) {
    if (typeof body.email !== "string" || !/^\S+@\S+\.\S+$/.test(body.email.trim())) details.push(detail("email", "INVALID_VALUE", "Email không đúng định dạng."));
  }
  if (creating || Object.hasOwn(body, "fullName")) {
    if (typeof body.fullName !== "string" || body.fullName.trim().length < 2 || body.fullName.trim().length > 100) details.push(detail("fullName", "INVALID_VALUE", "Họ tên phải dài 2–100 ký tự."));
  }
  if (Object.hasOwn(body, "phone") && body.phone !== null && (typeof body.phone !== "string" || !/^\+[1-9]\d{7,14}$/.test(body.phone))) {
    details.push(detail("phone", "INVALID_VALUE", "Số điện thoại phải theo E.164, ví dụ +84912345678."));
  }
  return details;
}

/** Trả danh sách User chưa xóa sau khi lọc, tìm kiếm, sắp xếp và phân trang. */
async function listUsers(req, res) {
  const q = req.query;
  const details = [];
  for (const key of Object.keys(q)) if (!["q", "status", "roleId", "sort", "page", "limit"].includes(key)) details.push(detail(key, "FIELD_NOT_ALLOWED", `Không hỗ trợ tham số '${key}'.`));
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "-createdAt", ["fullName", "email", "createdAt", "lastLoginAt"], details);
  if (q.status && !["active", "locked"].includes(q.status)) details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
  if (q.roleId && !isObjectId(q.roleId)) details.push(detail("roleId", "INVALID_VALUE", "roleId không hợp lệ."));
  if (q.q !== undefined && (typeof q.q !== "string" || q.q.trim().length < 2)) details.push(detail("q", "INVALID_VALUE", "q phải có ít nhất 2 ký tự."));
  if (details.length) return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);

  const filter = { status: q.status || { $ne: "deleted" } };
  if (q.roleId) filter.roles = q.roleId;
  if (q.q) {
    const re = { $regex: escapeRegex(q.q.trim()), $options: "i" };
    filter.$or = [{ fullName: re }, { email: re }];
  }
  const [items, totalItems] = await Promise.all([
    User.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit).populate("roles"),
    User.countDocuments(filter),
  ]);
  return res.json({ data: items.map(userView), meta: pageMeta(page, limit, totalItems) });
}

/**
 * Tạo User từ allow-list, kiểm tra định dạng và băm mật khẩu trước khi ghi.
 * Nếu roleIds rỗng thì gán member; nếu có roleIds thì kiểm tra roles:assign,
 * sự tồn tại của từng Role và việc leo thang đặc quyền trước khi tạo.
 */
async function createUser(req, res) {
  const body = req.body || {};
  const details = [...notAllowedFields(body, ["email", "fullName", "phone", "password", "roleIds"]), ...validateUserFields(body, true)];
  if (typeof body.password !== "string" || !PASSWORD_RE.test(body.password)) details.push(detail("password", "WEAK_PASSWORD", "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."));
  if (Object.hasOwn(body, "roleIds") && (!Array.isArray(body.roleIds) || !body.roleIds.every(isObjectId))) details.push(detail("roleIds", "INVALID_VALUE", "roleIds phải là mảng ObjectId hợp lệ."));
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  const roleIds = [...new Set(body.roleIds || [])];
  let roles;
  if (roleIds.length) {
    if (!req.permissions.has("roles:assign")) return fail(res, 403, "FORBIDDEN", "Gán vai trò khi tạo người dùng cần quyền roles:assign.");
    roles = await Role.find({ _id: { $in: roleIds } });
    if (roles.length !== roleIds.length) return fail(res, 400, "ROLE_NOT_FOUND", "Có vai trò không tồn tại trong roleIds.");
    if (roles.some((role) => missingPermissions(role.permissions, req.permissions).length)) return fail(res, 403, "PRIVILEGE_ESCALATION", "Không thể gán vai trò có quyền vượt quá quyền của bạn.");
  } else {
    roles = await Role.find({ code: "member" });
    if (!roles.length) throw new Error("Thiếu vai trò member. Hãy chạy seed.");
  }
  const email = body.email.trim().toLowerCase();
  if (await User.exists({ email })) return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
  const user = await User.create({
    email, fullName: body.fullName.trim(), phone: body.phone ?? null,
    passwordHash: await bcrypt.hash(body.password, 10), roles: roles.map((role) => role._id),
  });
  await user.populate("roles");
  return res.status(201).location(`${req.baseUrl}/${user._id}`).json(userView(user));
}

/** Trả chi tiết User đã được middleware nạp. */
function getUser(req, res) {
  return res.json(userView(req.target));
}

/**
 * Áp dụng PATCH chỉ cho những trường được gửi để giữ nguyên dữ liệu còn lại.
 * Từ chối tự khóa, khóa super-admin active cuối cùng và đổi sang email đã có.
 */
async function updateUser(req, res) {
  const body = req.body || {};
  const details = [...notAllowedFields(body, ["fullName", "phone", "email", "status"]), ...validateUserFields(body, false)];
  if (Object.hasOwn(body, "status") && !["active", "locked"].includes(body.status)) details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  const target = req.target;
  if (body.status === "locked" && String(target._id) === String(req.user._id)) return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự khóa tài khoản.");
  if (body.status === "locked" && target.status === "active" && await isLastSuperAdmin(target)) return fail(res, 409, "LAST_SUPER_ADMIN", "Phải còn ít nhất một super-admin đang hoạt động.");
  if (Object.hasOwn(body, "email")) {
    const email = body.email.trim().toLowerCase();
    if (email !== target.email && await User.exists({ email })) return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
    body.email = email;
  }
  if (Object.hasOwn(body, "fullName")) body.fullName = body.fullName.trim();
  for (const key of ["fullName", "phone", "email", "status"]) if (Object.hasOwn(body, key)) target[key] = body[key];
  await target.save();
  return res.json(userView(target));
}

/** Xóa mềm User và chặn xóa chính mình hoặc super-admin active cuối cùng. */
async function deleteUser(req, res) {
  const target = req.target;
  if (String(target._id) === String(req.user._id)) return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự xóa tài khoản.");
  if (target.status === "active" && await isLastSuperAdmin(target)) return fail(res, 409, "LAST_SUPER_ADMIN", "Phải còn ít nhất một super-admin đang hoạt động.");
  target.status = "deleted";
  await target.save();
  return res.status(204).end();
}

/** Trả danh sách vai trò rút gọn của một User. */
function listUserRoles(req, res) {
  const data = req.target.roles.filter(Boolean).map(roleSummary);
  return res.json({ data, meta: { totalItems: data.length } });
}

/** Gán vai trò theo cách idempotent sau khi kiểm tra chống leo thang quyền. */
async function assignRole(req, res) {
  const details = notAllowedFields(req.body || {}, []);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Endpoint này không nhận body.", details);
  if (missingPermissions(req.role.permissions, req.permissions).length) return fail(res, 403, "PRIVILEGE_ESCALATION", "Không thể gán vai trò có quyền vượt quá quyền của bạn.");
  await User.updateOne({ _id: req.target._id }, { $addToSet: { roles: req.role._id } });
  return res.status(204).end();
}

/**
 * Gỡ Role bằng $pull nên lời gọi lặp lại vẫn trả 204.
 * Chặn tự gỡ, gỡ Role vượt quyền và làm mất super-admin active cuối cùng.
 */
async function unassignRole(req, res) {
  const details = notAllowedFields(req.body || {}, []);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Endpoint này không nhận body.", details);
  const assigned = req.target.roles.some((role) => String(role._id || role) === String(req.role._id));
  if (assigned && String(req.target._id) === String(req.user._id)) return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự gỡ vai trò của mình.");
  if (missingPermissions(req.role.permissions, req.permissions).length) return fail(res, 403, "PRIVILEGE_ESCALATION", "Không thể gỡ vai trò có quyền vượt quá quyền của bạn.");
  if (assigned && req.role.code === "super-admin" && req.target.status === "active" && await isLastSuperAdmin(req.target)) return fail(res, 409, "LAST_SUPER_ADMIN", "Phải còn ít nhất một super-admin đang hoạt động.");
  await User.updateOne({ _id: req.target._id }, { $pull: { roles: req.role._id } });
  return res.status(204).end();
}

router.get("/", requirePermission("users:read"), listUsers);
router.post("/", requirePermission("users:create"), createUser);
router.get("/:userId", requirePermission("users:read"), loadUser, getUser);
router.patch("/:userId", requirePermission("users:update"), loadUser, updateUser);
router.delete("/:userId", requirePermission("users:delete"), loadUser, deleteUser);
router.get("/:userId/roles", requirePermission("users:read"), loadUser, listUserRoles);
router.put("/:userId/roles/:roleId", requirePermission("roles:assign"), loadUser, loadRole, assignRole);
router.delete("/:userId/roles/:roleId", requirePermission("roles:assign"), loadUser, loadRole, unassignRole);

module.exports = router;
