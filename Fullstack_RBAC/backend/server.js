require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const { fail, detail } = require("./utils/http");

const app = express();
const allowedOrigins = new Set([
  ...(process.env.CORS_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean),
  "https://www.sonnq235418.id.vn",
]);

/** Chỉ chấp nhận các origin đã khai báo và website triển khai; Postman không có Origin vẫn được phép. */
function allowOrigin(origin, callback) {
  callback(null, !origin || allowedOrigins.has(origin));
}

app.use(cors({
  origin: allowOrigin,
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
  allowedHeaders: ["Authorization", "Content-Type"],
  exposedHeaders: ["Location"],
}));
app.use(express.json({ limit: "100kb" }));
app.use("/api/v1", require("./routes/auth"));
app.use("/api/v1/users", require("./routes/users"));
app.use("/api/v1/roles", require("./routes/roles"));
app.use("/api/v1/permissions", require("./routes/permissions"));

/** Trả JSON 404 cho URI không được định nghĩa. */
function endpointNotFound(req, res) {
  return fail(res, 404, "ENDPOINT_NOT_FOUND", `Không có endpoint ${req.method} ${req.path}.`);
}

/** Chuyển lỗi JSON, validation, unique index và lỗi bất ngờ sang hợp đồng lỗi API. */
function handleError(err, req, res, next) {
  if (err.type === "entity.parse.failed") return fail(res, 400, "MALFORMED_JSON", "Body không phải JSON hợp lệ.");
  if (err.name === "ValidationError") {
    const details = Object.values(err.errors).map((item) => detail(item.path, item.kind === "required" ? "REQUIRED" : "INVALID_VALUE", item.message));
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }
  if (err.code === 11000) {
    if (err.keyPattern?.email) return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
    if (err.keyPattern?.code) return fail(res, 409, "ROLE_CODE_EXISTS", "Mã vai trò đã được sử dụng.");
  }
  console.error(err);
  return fail(res, 500, "INTERNAL_ERROR", "Đã có lỗi phía server. Vui lòng thử lại sau.");
}

app.use(endpointNotFound);
app.use(handleError);

/** Kết nối MongoDB trước khi mở cổng HTTP để tránh nhận request khi chưa sẵn sàng. */
async function main() {
  if (!process.env.MONGODB_URI || !process.env.JWT_SECRET) throw new Error("Thiếu MONGODB_URI hoặc JWT_SECRET trong .env.");
  await mongoose.connect(process.env.MONGODB_URI);
  const port = Number(process.env.PORT || 3001);
  app.listen(port, () => console.log(`Server running on http://localhost:${port}`));
}

if (require.main === module) {
  main().catch((err) => { console.error("Khởi động thất bại:", err); process.exitCode = 1; });
}

module.exports = app;
