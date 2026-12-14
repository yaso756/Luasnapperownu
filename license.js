import { get, put } from "@vercel/blob";
import { createHash } from "node:crypto";
import { isUtf8 } from "node:buffer";

const hash = (s) => createHash("sha256").update(s).digest("hex");
const read = (path) => get(path, { access: "private", useCache: false });
// Use conditional writes so two simultaneous activations cannot overwrite each other.
const write = (path, bytes, f) =>
  put(path, bytes, {
    contentType: "application/octet-stream",
    access: "private",
    addRandomSuffix: false,
    ...(f
      ? { allowOverwrite: true, ifMatch: f.blob.etag }
      : { allowOverwrite: false }),
  });

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "private, no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  const reply = (code, message, info = {}) =>
    res.status(code).json({ message, ...info });
  if (
    req.method !== "POST" ||
    req.headers["content-type"]?.split(";")[0] !== "application/json"
  )
    return reply(405, "POST JSON only");
  try {
    const {
      action,
      key,
      device,
      days = 0,
      guild,
      panel,
      file,
    } = req.body || {};
    const token = req.headers.authorization?.match(/^Bearer (.+)$/)?.[1];
    const admin = token && hash(token) === process.env.ADMIN_SHA256;
    if (!["activate", "download"].includes(action) && !admin)
      return reply(401, "رمز الإدارة غير صحيح");
    const scope =
      typeof guild === "string" &&
      typeof panel === "string" &&
      /^\d{5,22}$/.test(guild) &&
      /^[a-zA-Z0-9_-]{1,48}$/.test(panel)
        ? guild + "/" + panel
        : null;
    const asset = "panels/" + scope + ".bin";
    if (["publish", "update", "grant", "download"].includes(action) && !scope)
      return reply(400, "تأكد من رقم السيرفر واسم اللوحة");
    // Private panel files never use the public raw path.
    if (action === "publish" || action === "update") {
      if (typeof file !== "string" || file.length > 1398104)
        return reply(400, "حجم غير صالح");
      const data = Buffer.from(file, "base64");
      if (
        data.length > 1048576 ||
        !isUtf8(data) ||
        data.includes(0) ||
        !data.toString().trim()
      )
        return reply(400, "اختر ملفًا نصيًا صالحًا حتى 1 MB");
      const prior = await read(asset);
      if (prior) await prior.stream.cancel();
      if (prior && action === "publish")
        return reply(
          409,
          "اللوحة موجودة. استخدم تحديث الملف أو اختر اسمًا آخر",
        );
      if (!prior && action === "update") return reply(404, "اللوحة غير موجودة");
      await write(asset, data, prior);
      return reply(
        200,
        prior
          ? "تم تحديث الملف بنفس الرابط"
          : "تم إنشاء اللوحة. سجّل مفتاحًا الآن",
      );
    }
    if (
      typeof key !== "string" ||
      !/^(?:KINGMOR-[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}|LUASNAPPER-[0-9A-F]{8}-[0-9A-F]{8})$/.test(
        key,
      )
    )
      return reply(400, "Invalid Key");
    const path = "licenses/" + hash(key) + ".json";
    const f = await read(path);
    let record = f ? await new Response(f.stream).json() : null;
    const now = Date.now();
    const fresh = () => ({
      created: now,
      expires: days ? now + days * 86400000 : 0,
      disabled: false,
      bound: null,
      history: [],
    });
    let message = "";
    if (!Number.isInteger(days) || days < 0 || days > 3650)
      return reply(400, "مدة غير صالحة");
    if (action === "grant") {
      const a = await read(asset);
      if (!a) return reply(404, "أنشئ اللوحة أولًا");
      await a.stream.cancel();
      if (!record) record = fresh();
      if (record.disabled || (record.expires && record.expires <= now))
        return reply(403, "Invalid Key");
      if (record.scope && record.scope !== scope)
        return reply(409, "المفتاح مرتبط بلوحة أخرى");
      if (record.scope === scope)
        return reply(200, "المفتاح مرتبط بهذه اللوحة");
      record.scope = scope;
      message = "تم ربط المفتاح باللوحة";
    } else if (action === "create") {
      if (record) return reply(409, "المفتاح مسجل بالفعل");
      record = fresh();
      message = "تم تسجيل المفتاح";
    } else if (!record) return reply(404, "Invalid Key");
    else if (action === "status")
      return reply(
        200,
        "بيانات الترخيص" + (record.scope ? " • " + record.scope : ""),
        {
          info: {
            ...record,
            bound: !!record.bound,
            history: record.history.map((h) =>
              h.action === "grant" ? { ...h, action: "create" } : h,
            ),
          },
        },
      );
    else if (action === "revoke") {
      record.disabled = true;
      message = "تم إلغاء المفتاح";
    } else if (action === "reset") {
      record.bound = null;
      message = "تم فك ارتباط المتصفح";
    } else if (action === "activate" || action === "download") {
      if (
        record.disabled ||
        (record.expires && record.expires <= now) ||
        (action === "download" && record.scope !== scope)
      )
        return reply(403, "Invalid Key");
      if (typeof device !== "string" || !/^[a-f0-9]{64}$/.test(device))
        return reply(400, "معرّف غير صالح");
      const id = hash(device);
      if (record.bound && record.bound !== id)
        return reply(403, "Device Mismatch");
      if (!record.bound) {
        record.bound = id;
        record.history = [
          { action: "activate", time: now },
          ...record.history,
        ].slice(0, 12);
        await write(path, JSON.stringify(record), f);
      }
      if (action === "activate") return reply(200, "المفتاح صالح لهذا المتصفح");
      const a = await read(asset);
      if (!a) return reply(404, "الملف غير موجود");
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="${panel}.txt"`,
      );
      res.setHeader("Content-Type", "application/octet-stream");
      res.setHeader("Content-Security-Policy", "default-src 'none'; sandbox");
      return res
        .status(200)
        .end(Buffer.from(await new Response(a.stream).arrayBuffer()));
    } else return reply(400, "طلب غير صالح");
    record.history = [{ action, time: now }, ...record.history].slice(0, 12);
    await write(path, JSON.stringify(record), f);
    return reply(200, message);
  } catch (e) {
    console.error(e.name);
    return reply(503, "تعذر حفظ التغييرات أو التحقق. حاول مجددًا");
  }
}
