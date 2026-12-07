const Role = require("../models/Role");
const User = require("../models/User");

/** Trả các quyền người gọi chưa có trong tập quyền sắp gán hoặc gỡ. */
function missingPermissions(codes, myPermissions) {
  return [...new Set(codes)].filter((code) => !myPermissions.has(code));
}

/** Kiểm tra việc khóa, xóa hoặc gỡ vai trò có làm mất super-admin active cuối cùng. */
async function isLastSuperAdmin(user) {
  const superAdmin = await Role.findOne({ code: "super-admin" });
  if (!superAdmin || !user.roles.some((role) => String(role._id || role) === String(superAdmin._id))) return false;
  const others = await User.countDocuments({ _id: { $ne: user._id }, status: "active", roles: superAdmin._id });
  return others === 0;
}

module.exports = { missingPermissions, isLastSuperAdmin };
