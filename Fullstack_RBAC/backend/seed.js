require("dotenv").config();
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");

const PERMISSIONS = [
  ["users:read", "Xem danh sách và chi tiết người dùng"],
  ["users:create", "Tạo người dùng"],
  ["users:update", "Sửa thông tin, khóa/mở khóa người dùng"],
  ["users:delete", "Xóa người dùng"],
  ["roles:read", "Xem vai trò và quyền của vai trò"],
  ["roles:create", "Tạo vai trò"],
  ["roles:update", "Sửa vai trò, thay bộ quyền của vai trò"],
  ["roles:delete", "Xóa vai trò"],
  ["roles:assign", "Gán/gỡ vai trò cho người dùng"],
  ["permissions:read", "Xem danh mục quyền"],
].map(([code, description]) => ({ code, resource: code.split(":")[0], action: code.split(":")[1], description }));

const ALL = PERMISSIONS.map((permission) => permission.code);
const ROLES = [
  { code: "super-admin", name: "Quản trị viên tối cao", isSystem: true, permissions: ALL },
  { code: "user-manager", name: "Quản lý người dùng", isSystem: true, permissions: ["users:read", "users:create", "users:update", "roles:read", "roles:assign", "permissions:read"] },
  { code: "auditor", name: "Kiểm toán viên", isSystem: true, permissions: ["users:read", "roles:read", "permissions:read"] },
  { code: "member", name: "Thành viên", isSystem: true, permissions: [] },
  { code: "tro-giang", name: "Trợ giảng", isSystem: false, permissions: ["users:read", "roles:read"] },
];

// Dữ liệu tối thiểu theo mục III.1.11: tài khoản đầu là super-admin của sinh viên.
const USERS = [
  {
    "email": "son.nq235418@sis.hust.edu.vn",
    "fullName": "Nguyễn Quang Sơn",
    "phone": "+84123456789",
    "password": "Admin@2026",
    "roles": [
      "super-admin"
    ]
  },
  {
    "email": "cuong.nh235285@sis.hust.edu.vn",
    "fullName": "Nguyễn Huy Cường",
    "phone": null,
    "password": "Manager@2026",
    "roles": [
      "user-manager"
    ]
  },
  {
    "email": "an.npq235255@sis.hust.edu.vn",
    "fullName": "Nguyễn Phan Quốc An",
    "phone": null,
    "password": "Auditor@2026",
    "roles": [
      "auditor",
      "tro-giang"
    ]
  },
  {
    "email": "son.dt235413@sis.hust.edu.vn",
    "fullName": "Đỗ Thanh Sơn",
    "phone": null,
    "password": "Member@2026",
    "roles": [
      "member"
    ]
  },
  {
    "email": "thanh.vv235433@sis.hust.edu.vn",
    "fullName": "Vũ Văn Thành",
    "phone": null,
    "password": "Member@2026",
    "roles": [
      "member"
    ]
  }
];

/** Xóa dữ liệu cũ của ba collection rồi tạo lại danh mục quyền, vai trò và User. */
async function seed() {
  if (!process.env.MONGODB_URI) throw new Error("Thiếu MONGODB_URI trong .env.");
  await mongoose.connect(process.env.MONGODB_URI);
  try {
    await Promise.all([Permission.deleteMany({}), Role.deleteMany({}), User.deleteMany({})]);
    await Promise.all([Permission.init(), Role.init(), User.init()]);
    await Permission.insertMany(PERMISSIONS);
    const roles = await Role.insertMany(ROLES);
    const roleId = Object.fromEntries(roles.map((role) => [role.code, role._id]));
    for (const user of USERS) {
      await User.create({
        email: user.email, fullName: user.fullName, phone: user.phone ?? null,
        passwordHash: await bcrypt.hash(user.password, 10),
        roles: user.roles.map((code) => roleId[code]),
      });
    }
    console.log(`Đã tạo ${PERMISSIONS.length} quyền, ${roles.length} vai trò, ${USERS.length} người dùng.`);
  } finally {
    await mongoose.disconnect();
  }
}

if (require.main === module) seed().catch((err) => { console.error("Seed thất bại:", err); process.exitCode = 1; });

module.exports = { seed, USERS };
