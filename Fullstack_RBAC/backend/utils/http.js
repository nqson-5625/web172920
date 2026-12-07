const mongoose = require("mongoose");

/** Gửi mọi lỗi API theo cùng một cấu trúc để frontend xử lý thống nhất. */
function fail(res, status, code, message, details) {
  const error = { code, message };
  if (details?.length) error.details = details;
  return res.status(status).json({ error });
}

/** Tạo thông tin lỗi gắn với một trường đầu vào. */
function detail(field, issue, message) {
  return { field, issue, message };
}

/** Phát hiện trường ngoài danh sách cho phép nhằm ngăn gán thuộc tính tùy ý. */
function notAllowedFields(body, allowed) {
  return Object.keys(body || {}).filter((key) => !allowed.includes(key))
    .map((key) => detail(key, "FIELD_NOT_ALLOWED", `Trường '${key}' không được phép.`));
}

/** Kiểm tra ID MongoDB đúng cả định dạng lẫn độ dài chuẩn. */
function isObjectId(id) {
  return /^[a-f\d]{24}$/i.test(String(id));
}

/** Đọc page và limit, thêm lỗi vào details nếu tham số sai. */
function parsePaging(query, details) {
  const page = query.page === undefined ? 1 : Number(query.page);
  const limit = query.limit === undefined ? 10 : Number(query.limit);
  if (!Number.isInteger(page) || page < 1) details.push(detail("page", "INVALID_VALUE", "page phải là số nguyên ≥ 1."));
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) details.push(detail("limit", "OUT_OF_RANGE", "limit phải từ 1 đến 100."));
  return { page, limit };
}

/** Chuyển chuỗi sort thành chỉ thị sắp xếp MongoDB sau khi kiểm tra allow-list. */
function parseSort(raw, allowed, details) {
  const sort = {};
  for (const part of String(raw).split(",").map((s) => s.trim()).filter(Boolean)) {
    const field = part.replace(/^-/, "");
    if (!allowed.includes(field)) {
      details.push(detail("sort", "FIELD_NOT_SORTABLE", `Không sắp xếp được theo '${field}'.`));
      continue;
    }
    sort[field] = part.startsWith("-") ? -1 : 1;
  }
  return sort;
}

/** Thoát ký tự đặc biệt trước khi dùng từ khóa tìm kiếm trong biểu thức chính quy. */
function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Tạo metadata phân trang cho response danh sách. */
function pageMeta(page, limit, totalItems) {
  return { page, limit, totalItems, totalPages: Math.max(1, Math.ceil(totalItems / limit)) };
}

/** Chỉ trả các trường vai trò cần thiết khi vai trò nằm trong User. */
function roleSummary(role) {
  return { id: String(role._id), code: role.code, name: role.name };
}

/** Biểu diễn User theo hợp đồng API và loại bỏ hoàn toàn passwordHash. */
function userView(user) {
  return {
    id: String(user._id), email: user.email, fullName: user.fullName,
    phone: user.phone, status: user.status,
    roles: (user.roles || []).filter((role) => role?.code).map(roleSummary),
    lastLoginAt: user.lastLoginAt, createdAt: user.createdAt, updatedAt: user.updatedAt,
  };
}

/** Biểu diễn Role kèm số tài khoản chưa xóa đang dùng vai trò đó. */
function roleView(role, userCount) {
  return {
    id: String(role._id), code: role.code, name: role.name,
    description: role.description, isSystem: role.isSystem,
    permissions: [...role.permissions], userCount,
    createdAt: role.createdAt, updatedAt: role.updatedAt,
  };
}

module.exports = { fail, detail, notAllowedFields, isObjectId, parsePaging, parseSort, escapeRegex, pageMeta, roleSummary, userView, roleView };
